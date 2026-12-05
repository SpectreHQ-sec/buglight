"""The mailbox channel: parsing what a server sends, and never leaking
how we logged in. A message is target data; the IMAP credential is not."""

import imaplib

import pytest

from buglight import mail as mail_mod
from buglight.config import MailboxProfile


def raw_mail(
    *,
    message_id="<m1@acme.test>",
    subject="Confirm your account",
    body="Welcome. Code: 482913. Go to https://acme.test/verify?tok=abc.",
    content_type='text/plain; charset="utf-8"',
    extra_headers=(
        "From: noreply@acme.test\n"
        "To: acme-a@buglight.test\n"
        "Date: Tue, 30 Nov 2026 12:00:00 +0000"
    ),
) -> bytes:
    return (
        f"{extra_headers}\n"
        f"Subject: {subject}\n"
        f"Message-ID: {message_id}\n"
        f"MIME-Version: 1.0\n"
        f"Content-Type: {content_type}\n\n"
        f"{body}\n"
    ).encode()


def test_extract_tokens_dedups_and_trims():
    text = (
        "See https://acme.test/a and https://acme.test/a. "
        "Code 482913 or 482913, or 1234."
    )
    links, codes = mail_mod.extract_tokens(text)
    assert links == ["https://acme.test/a"]
    assert codes == ["482913", "1234"]


def test_parse_message_plain():
    m = mail_mod.parse_message(raw_mail())
    assert m.message_id == "m1@acme.test"
    assert m.subject == "Confirm your account"
    assert m.from_addr == "noreply@acme.test"
    assert "Welcome" in m.body
    assert m.links == ("https://acme.test/verify?tok=abc",)
    assert "482913" in m.codes
    assert m.received_at.startswith("2026-11-30")


def test_parse_message_prefers_plain_over_html():
    boundary = "BOUND"
    raw = (
        "From: noreply@acme.test\nTo: acme-a@buglight.test\n"
        "Subject: hi\nMessage-ID: <m2@acme.test>\n"
        f'Content-Type: multipart/alternative; boundary="{boundary}"\n\n'
        f"--{boundary}\n"
        'Content-Type: text/plain; charset="utf-8"\n\n'
        "plain body with code 111122\n"
        f"--{boundary}\n"
        'Content-Type: text/html; charset="utf-8"\n\n'
        "<p>html body with code 999988</p>\n"
        f"--{boundary}--\n"
    ).encode()
    m = mail_mod.parse_message(raw)
    assert "plain body" in m.body
    assert "html body" not in m.body
    assert "111122" in m.codes


def test_parse_message_html_fallback_strips_tags():
    m = mail_mod.parse_message(
        raw_mail(
            content_type='text/html; charset="utf-8"',
            body="<p>Click <a href='https://acme.test/v'>here</a>, code 777766</p>",
        )
    )
    assert "<p>" not in m.body
    assert "here" in m.body
    assert m.links == ("https://acme.test/v",)
    assert "777766" in m.codes


def test_parse_message_without_message_id_gets_stable_dedup_key():
    raw = raw_mail(message_id="")
    raw = raw.replace(b"Message-ID: \n", b"")
    a = mail_mod.parse_message(raw)
    b = mail_mod.parse_message(raw)
    assert a.message_id == b.message_id
    assert a.message_id.startswith("derived-")
    other = mail_mod.parse_message(raw_mail(message_id="", body="different"))
    assert other.message_id != a.message_id


class FakeIMAP:
    """The shape fetch_messages uses: select, search, fetch, logout."""

    def __init__(self, raws: list[bytes]):
        self.raws = raws
        self.logged_out = False
        self.searched = None

    def select(self, folder):
        return ("OK", [str(len(self.raws)).encode()])

    def search(self, charset, *terms):
        self.searched = terms
        nums = b" ".join(str(i + 1).encode() for i in range(len(self.raws)))
        return ("OK", [nums])

    def fetch(self, num, spec):
        i = int(num) - 1
        return ("OK", [(b"%s (RFC822 {n}" % num, self.raws[i]), b")"])

    def logout(self):
        self.logged_out = True


def test_fetch_messages_parses_and_orders_oldest_first():
    raws = [
        raw_mail(message_id="<a@x>", body="first"),
        raw_mail(message_id="<b@x>", body="second"),
    ]
    fake = FakeIMAP(raws)
    out = mail_mod.fetch_messages(
        MailboxProfile(nick="box", host="imap.x", password="hunter2"),
        "acme-a@buglight.test",
        connector=lambda profile: fake,
    )
    assert [m.body.strip().split(".")[0] for m in out] == ["first", "second"]
    assert fake.searched == ("TO", '"acme-a@buglight.test"')
    assert fake.logged_out


def test_fetch_messages_respects_limit():
    raws = [raw_mail(message_id=f"<{i}@x>", body=f"m{i}") for i in range(5)]
    fake = FakeIMAP(raws)
    out = mail_mod.fetch_messages(
        MailboxProfile(nick="box"),
        "a@x",
        connector=lambda profile: fake,
        limit=2,
    )
    assert len(out) == 2  # the latest two


def test_mail_error_names_the_mailbox_but_never_the_credential():
    profile = MailboxProfile(nick="acme-imap", host="imap.x", password="hunter2")

    def boom(_profile):
        raise imaplib.IMAP4.error("AUTH failed")

    with pytest.raises(mail_mod.MailError) as exc:
        mail_mod.fetch_messages(profile, "a@x", connector=boom)
    assert "acme-imap" in str(exc.value)
    assert "hunter2" not in str(exc.value)
