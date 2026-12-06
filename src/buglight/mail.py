"""Mailbox: a named identity can receive mail.

The workbench does not run a mail server - it reads one. IMAP settings live
under ``[mailbox.<nick>]`` in the project config, and a message belongs to the
identity whose address it was sent to. What the agent sees is messages: they
are target data, like any traffic row. What it never sees is the IMAP
credential - that value lives in the config and stays there.

Like the OAST channel, fetching is on demand and the store is the record:
``mailbox_check`` pulls and stores, so nothing is fetched-and-forgotten.
Verification mails are the point - a confirmation link or code is how an
account becomes usable, and the same channel serves password resets when a
flow needs them."""

from __future__ import annotations

import hashlib
import imaplib
import re
from dataclasses import dataclass, field
from email import message_from_bytes
from email.utils import parsedate_to_datetime

from .config import MailboxProfile


class MailError(RuntimeError):
    """The server said no, or said nothing we can read. The message says
    why - and never carries the credential."""


@dataclass(frozen=True)
class MailMessage:
    """One message: who sent it, what it says, and what can be acted on."""

    message_id: str
    from_addr: str = ""
    to_addr: str = ""
    subject: str = ""
    body: str = ""
    received_at: str = ""
    links: tuple[str, ...] = field(default_factory=tuple)
    codes: tuple[str, ...] = field(default_factory=tuple)


_LINK_RE = re.compile(r"""https?://[^\s<>"']+""")
_CODE_RE = re.compile(r"\b(\d{4,8})\b")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HREF_RE = re.compile(r"""(?:href|src)=["']([^"']+)["']""")


def extract_tokens(text: str) -> tuple[list[str], list[str]]:
    """The actionable bits of a message: links in order, and short numeric
    codes (a one-time code is usually 4-8 digits). Deduped, order kept."""
    links: list[str] = []
    for m in _LINK_RE.findall(text or ""):
        m = m.rstrip(".,);")
        if m not in links:
            links.append(m)
    codes: list[str] = []
    for m in _CODE_RE.findall(text or ""):
        if m not in codes:
            codes.append(m)
    return links, codes


def _strip_html(html: str) -> str:
    """Tags go, URLs stay: an <a href> carries its link into the text, so a
    verification link survives the HTML-to-text fall."""

    def keep_urls(m: re.Match) -> str:
        hrefs = _HREF_RE.findall(m.group(0))
        return f" {' '.join(hrefs)} " if hrefs else " "

    return _HTML_TAG_RE.sub(keep_urls, html)


def _body_of(msg) -> str:
    """text/plain first (what a human reads), HTML as a tag-stripped
    fallback. A message with neither is an empty body, not an error."""
    plain, html = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            disp = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            try:
                text = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                text = text.decode(charset, errors="replace")
            except (LookupError, ValueError):
                continue
            if part.get_content_type() == "text/plain" and not plain:
                plain = text
            elif part.get_content_type() == "text/html" and not html:
                html = text
    else:
        try:
            text = msg.get_payload(decode=True) or b""
            charset = msg.get_content_charset() or "utf-8"
            text = text.decode(charset, errors="replace")
        except (LookupError, ValueError):
            text = ""
        if msg.get_content_type() == "text/html":
            html = text
        else:
            plain = text
    return plain or _strip_html(html)


def parse_message(raw: bytes) -> MailMessage:
    """Bytes on the wire to a MailMessage. The dedup key is Message-ID; a
    message without one falls back to a digest of its content, so a mail
    server's quirks never break dedup."""
    msg = message_from_bytes(raw)
    mid = (msg.get("Message-ID") or "").strip().strip("<>")
    from_addr = (msg.get("From") or "").strip()
    to_addr = (msg.get("To") or "").strip()
    subject = (msg.get("Subject") or "").strip()
    body = _body_of(msg)
    received = (msg.get("Date") or "").strip()
    try:
        received = parsedate_to_datetime(received).isoformat()
    except (TypeError, ValueError):
        pass  # keep the raw header: a weird date is still a date
    if not mid:
        digest = hashlib.sha256(
            f"{from_addr}|{to_addr}|{subject}|{received}|{body[:256]}".encode()
        ).hexdigest()
        mid = f"derived-{digest[:32]}"
    links, codes = extract_tokens(body)
    return MailMessage(
        message_id=mid,
        from_addr=from_addr,
        to_addr=to_addr,
        subject=subject,
        body=body,
        received_at=received,
        links=tuple(links),
        codes=tuple(codes),
    )


def _connect(profile: MailboxProfile):
    """A logged-in IMAP connection. Any failure is a MailError naming the
    mailbox - the credential never appears in a message."""
    try:
        if profile.ssl:
            conn = imaplib.IMAP4_SSL(profile.host, profile.port)
        else:
            conn = imaplib.IMAP4(profile.host, profile.port)
        conn.login(profile.user, profile.password)
        return conn
    except (OSError, imaplib.IMAP4.error) as exc:
        raise MailError(f"mailbox {profile.nick!r}: {exc}") from exc


def fetch_messages(
    profile: MailboxProfile,
    address: str,
    *,
    connector=None,
    limit: int = 25,
) -> list[MailMessage]:
    """The latest mail sent to ``address``, oldest first. On demand: this
    runs when a worker asks, not on a timer. The connector seam is where
    tests stand in for a real server."""
    connect = connector or _connect
    conn = None
    try:
        conn = connect(profile)
        typ, _ = conn.select(profile.folder)
        if typ != "OK":
            raise MailError(f"mailbox {profile.nick!r}: cannot open {profile.folder}")
        typ, data = conn.search(None, "TO", f'"{address}"')
        if typ != "OK":
            raise MailError(f"mailbox {profile.nick!r}: search failed")
        nums = [n for n in (data[0] or b"").split()][-max(1, int(limit)) :]
        out: list[MailMessage] = []
        for num in nums:
            typ, data = conn.fetch(num, "(RFC822)")
            if typ != "OK":
                continue
            raw = b""
            for item in data or []:
                if (
                    isinstance(item, tuple)
                    and len(item) > 1
                    and isinstance(item[1], bytes)
                ):
                    raw = item[1]
                    break
            if raw:
                out.append(parse_message(raw))
        return out
    except (OSError, imaplib.IMAP4.error) as exc:
        raise MailError(f"mailbox {profile.nick!r}: {exc}") from exc
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:  # a broken logout says nothing about the mail
                pass
