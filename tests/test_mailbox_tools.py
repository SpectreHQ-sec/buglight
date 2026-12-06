"""The mailbox tools through the one dispatch: the store is the record,
the agent names the identity, and no credential moves from the config."""

import json
from pathlib import Path

import pytest

from buglight import config as config_mod
from buglight import mail as mail_mod
from buglight.graph import Store
from buglight.tools import ToolRefused, WriteContext, call


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def cfg() -> config_mod.Config:
    return config_mod.Config(
        path=Path("/nonexistent/config.toml"),
        identities={
            "acme-a": config_mod.Identity(
                nick="acme-a",
                kind="form",
                login="acme-a@buglight.test",
                password="p-a",
                email="acme-a@buglight.test",
                mailbox="imap",
            ),
            "no-mail": config_mod.Identity(
                nick="no-mail", kind="bearer", password="p-b"
            ),
            "no-addr": config_mod.Identity(
                nick="no-addr", kind="bearer", mailbox="imap"
            ),
            "bad-box": config_mod.Identity(
                nick="bad-box", kind="bearer", mailbox="nope", email="x@y.z"
            ),
        },
        mailboxes={
            "imap": config_mod.MailboxProfile(
                nick="imap", host="imap.x", user="u", password="hunter2"
            )
        },
    )


def ctx_for(store) -> WriteContext:
    return WriteContext(store=store, role="worker", config=cfg())


def fake_messages() -> list[mail_mod.MailMessage]:
    return [
        mail_mod.MailMessage(
            message_id="m1@acme.test",
            from_addr="noreply@acme.test",
            to_addr="acme-a@buglight.test",
            subject="Confirm your account",
            body="Code: 482913, go to https://acme.test/verify?tok=abc",
            received_at="2026-11-30T12:00:00",
            links=("https://acme.test/verify?tok=abc",),
            codes=("482913",),
        )
    ]


def test_mailbox_check_stores_dedups_and_flags_new(store, monkeypatch):
    monkeypatch.setattr(mail_mod, "fetch_messages", lambda *a, **k: fake_messages())
    ctx = ctx_for(store)

    first = call(
        ctx, "mailbox_check", {"identity": "acme-a", "note": "waiting on mail"}
    )
    assert first["count"] == 1
    assert first["messages"][0]["new"] is True
    assert first["messages"][0]["subject"] == "Confirm your account"

    second = call(ctx, "mailbox_check", {"identity": "acme-a"})
    assert second["count"] == 0  # nothing new: the message was already the record
    assert len(second["messages"]) == 1  # and nothing was duplicated
    assert second["messages"][0]["new"] is False


def test_mailbox_check_links_the_intent(store, monkeypatch):
    monkeypatch.setattr(mail_mod, "fetch_messages", lambda *a, **k: fake_messages())
    i = store.add_node("intent", "open", {"summary": "register account b"})
    ctx = WriteContext(store=store, role="worker", config=cfg(), intent_id=i)
    call(ctx, "mailbox_check", {"identity": "acme-a"})
    row = store.db.execute("SELECT intent_id, note FROM mail_message").fetchone()
    assert row["intent_id"] == i


def test_mailbox_check_points_at_the_read(store, monkeypatch):
    """The read door only opens once mail is stored, so the pull result is
    where the model learns the read exists - the same honesty as any
    other pointer out of a result."""
    monkeypatch.setattr(mail_mod, "fetch_messages", lambda *a, **k: fake_messages())
    ctx = ctx_for(store)
    out = call(ctx, "mailbox_check", {"identity": "acme-a"})
    assert out["read_bodies"] == "mailbox_read"


def test_mailbox_read_gives_body_and_tokens(store, monkeypatch):
    monkeypatch.setattr(mail_mod, "fetch_messages", lambda *a, **k: fake_messages())
    ctx = ctx_for(store)
    call(ctx, "mailbox_check", {"identity": "acme-a"})
    msg_id = store.db.execute("SELECT id FROM mail_message").fetchone()["id"]

    out = call(ctx, "mailbox_read", {"message_id": msg_id})
    body = out["message"]["body"]
    assert "Code: 482913" in body
    assert out["message"]["codes"] == ["482913"]
    assert out["message"]["links"] == ["https://acme.test/verify?tok=abc"]


def test_unknown_identity_refusal_lists_known_nicks(store):
    with pytest.raises(ToolRefused) as exc:
        call(ctx_for(store), "mailbox_check", {"identity": "ghost"})
    assert "acme-a" in str(exc.value)  # what exists, named
    assert "hunter2" not in str(exc.value)  # no value, ever


def test_identity_without_mailbox_is_refused(store):
    with pytest.raises(ToolRefused, match="no mailbox"):
        call(ctx_for(store), "mailbox_check", {"identity": "no-mail"})


def test_identity_without_address_is_refused(store):
    with pytest.raises(ToolRefused, match="no address"):
        call(ctx_for(store), "mailbox_check", {"identity": "no-addr"})


def test_unknown_mailbox_is_refused(store):
    with pytest.raises(ToolRefused, match="no mailbox 'nope'"):
        call(ctx_for(store), "mailbox_check", {"identity": "bad-box"})


def test_read_of_missing_message_is_refused(store):
    with pytest.raises(ToolRefused, match="no message"):
        call(ctx_for(store), "mailbox_read", {"message_id": 999})


def test_no_config_value_reaches_the_agent(store, monkeypatch):
    monkeypatch.setattr(mail_mod, "fetch_messages", lambda *a, **k: fake_messages())
    ctx = ctx_for(store)
    out = call(ctx, "mailbox_check", {"identity": "acme-a"})
    dump = json.dumps(out) + json.dumps(
        call(ctx, "mailbox_read", {"message_id": out["messages"][0]["id"]})
    )
    assert "hunter2" not in dump  # the IMAP password
    assert "p-a" not in dump  # the identity's credential


def test_without_a_config_the_tool_reads_the_stores_own(tmp_path, monkeypatch):
    """A tool knows only its store; the project's access sits next to it, the
    accounts in the global file."""
    g = tmp_path / "global.toml"
    g.write_text(
        "[identity.acme-a]\nemail = 'acme-a@buglight.test'\nmailbox = 'imap'\n\n"
        "[mailbox.imap]\nhost = 'imap.x'\n"
    )
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(g))
    (tmp_path / "config").mkdir()
    (tmp_path / "data").mkdir()
    (tmp_path / "config" / "config.toml").write_text(
        "[access]\nidentities = ['acme-a']\nmailboxes = ['imap']\n"
    )
    monkeypatch.setattr(mail_mod, "fetch_messages", lambda *a, **k: fake_messages())
    with Store(tmp_path / "data" / "db.sqlite") as s:
        out = call(WriteContext(store=s), "mailbox_check", {"identity": "acme-a"})
        assert out["count"] == 1
        with pytest.raises(ToolRefused, match="no identity 'acme-b'"):
            call(WriteContext(store=s), "mailbox_check", {"identity": "acme-b"})


def test_a_broken_project_config_is_a_refusal(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "data").mkdir()
    (tmp_path / "config" / "config.toml").write_text("[identity.acme-a\n")
    with Store(tmp_path / "data" / "db.sqlite") as s:
        with pytest.raises(ToolRefused, match="project config unreadable"):
            call(WriteContext(store=s), "mailbox_check", {"identity": "acme-a"})
