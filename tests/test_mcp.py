"""The MCP write side runs through the same dispatch as the engine - one
discipline behind both faces. These tests drive the real server object."""

import asyncio
import json

import httpx
import pytest

from buglight.mcp_server import create_server


@pytest.fixture()
def server(tmp_path):
    from buglight.project import init_project

    init_project("demo", tmp_path / "ws")
    return create_server(root=tmp_path / "ws")


def call_tool(server, name, **args):
    """Run one tool and unwrap its result to plain Python. A refusal (is_error
    result or ToolError) surfaces as RuntimeError with the reason."""
    out = asyncio.run(server.call_tool(name, args))
    if getattr(out, "is_error", False):
        raise RuntimeError(out.content[0].text)
    sc = getattr(out, "structured_content", None)
    if sc is not None:
        return sc.get("result", sc) if isinstance(sc, dict) else sc
    text = out.content[0].text if getattr(out, "content", None) else str(out)
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return text


def test_write_tools_live_on_the_server(server, tmp_path):
    out = call_tool(server, "fact_record", project="demo", summary="ids are sequential")
    assert out["id"] > 0
    # a real captured exchange for the proof to cite
    from buglight.graph import project_store

    store = project_store(tmp_path / "ws" / "demo")
    cur = store.db.execute(
        "INSERT INTO traffic (method, url, host, status) "
        "VALUES ('GET','https://demo.test/orders/1','demo.test',200)"
    )
    store.db.commit()
    out2 = call_tool(
        server,
        "finding_report",
        project="demo",
        title="IDOR on /orders",
        vuln_class="idor",
        evidence=[{"kind": "traffic", "ref": str(cur.lastrowid), "quote": "200 OK"}],
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    )
    assert out2["id"] > 0
    found = call_tool(server, "finding_list", project="demo")
    assert found[0]["title"] == "IDOR on /orders"
    assert found[0]["severity"] == "high"  # computed from the vector


def test_gates_are_the_same_on_the_mcp_face(server):
    with pytest.raises(Exception, match="evidence"):
        call_tool(
            server,
            "finding_report",
            project="demo",
            title="vibe",
            vuln_class="idor",
            evidence=[],
        )
    call_tool(server, "goal_add", project="demo", text="x")
    with pytest.raises(Exception, match="backing"):
        call_tool(server, "goal_prove", project="demo", goal_id=1, proof="trust me")


def test_human_calls_work_on_the_mcp_face(server):
    # hint_close, and the faces that demanded the operator role and used to
    # refuse everything: the human's surface plays the human.
    hid = call_tool(server, "hint_add", project="demo", text="look here")["id"]
    out = call_tool(server, "hint_close", project="demo", hint_id=hid, state="consumed")
    assert out == {"id": hid, "state": "consumed"}
    call_tool(server, "goal_add", project="demo", text="y")
    out = call_tool(server, "goal_close", project="demo", goal_id=1, state="abandoned")
    assert out["state"] == "abandoned"


def test_kill_is_not_a_tool_here(server):
    for name in ("kill", "scope_edit"):
        with pytest.raises(Exception):
            call_tool(server, name, project="demo")
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert "kill" not in names and "scope_edit" not in names


# ---------------------------------------------------------------- send
# The egress probe on the MCP face: the external harness sends through the
# same governor as the engine - scope before the wire, exchange in traffic.


def mk_send_env(server, tmp_path, monkeypatch, handler, identities=None):
    """Scope for acme.test, a mock transport behind the egress seam."""
    from buglight.egress import Egress, Governor

    (tmp_path / "ws" / "demo" / "config" / "scope.toml").write_text(
        '[[rule]]\nkind = "domain"\nvalue = "acme.test"\n'
    )

    def fake_make(proj, cfg):
        gov = Governor("balanced", sleep=lambda s: None, jitter=False)
        return Egress(
            proj.store(),
            proj.scope_rules(),
            transport=httpx.MockTransport(handler),
            blob_dir=proj.blobs_path,
            governor=gov,
            sleep=lambda s: None,
            identities=identities,
        )

    monkeypatch.setattr("buglight.mcp_server._make_egress", fake_make)


def test_send_probes_through_the_governor(server, tmp_path, monkeypatch):
    def handler(request):
        return httpx.Response(
            200, text="hello from the target", headers={"content-type": "text/plain"}
        )

    mk_send_env(server, tmp_path, monkeypatch, handler)
    out = call_tool(
        server, "send", project="demo", method="GET", url="https://acme.test/api/orders"
    )
    assert out["status"] == 200
    assert out["body"] == "hello from the target"
    assert out["traffic_id"] > 0

    from buglight.project import get_project

    with get_project("demo", tmp_path / "ws").store() as s:
        row = s.db.execute("SELECT * FROM traffic").fetchone()
        assert row["actor"] == "harness"
        assert row["status"] == 200


def test_send_refuses_out_of_scope_before_the_wire(server, tmp_path, monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200)

    mk_send_env(server, tmp_path, monkeypatch, handler)
    with pytest.raises(Exception, match="refused"):
        call_tool(
            server, "send", project="demo", method="GET", url="https://elsewhere.test/"
        )
    assert calls == []


def test_send_never_returns_the_identity_secret(server, tmp_path, monkeypatch):
    from buglight.config import Identity

    def handler(request):
        assert request.headers["authorization"] == "Bearer token-a-8811"
        return httpx.Response(
            200, text="ok", headers={"set-cookie": "sid=super-secret-session"}
        )

    mk_send_env(
        server,
        tmp_path,
        monkeypatch,
        handler,
        identities={
            "acme-a": Identity(nick="acme-a", kind="bearer", password="token-a-8811")
        },
    )
    out = call_tool(
        server,
        "send",
        project="demo",
        method="GET",
        url="https://acme.test/api/me",
        identity="acme-a",
    )
    shown = json.dumps(out)
    assert "super-secret-session" not in shown
    assert "token-a-8811" not in shown
    assert "[fingerprint:" in shown


def test_send_names_an_unknown_identity_as_a_refusal(server, tmp_path, monkeypatch):
    mk_send_env(server, tmp_path, monkeypatch, lambda r: httpx.Response(200))
    with pytest.raises(Exception, match="refused"):
        call_tool(
            server,
            "send",
            project="demo",
            method="GET",
            url="https://acme.test/",
            identity="nobody",
        )


def test_mailbox_tools_live_on_the_server(server, tmp_path, monkeypatch):
    from buglight import mail as mail_mod

    # accounts live in the global file; the project only lists what it may use
    g = tmp_path / "global.toml"
    g.write_text(
        "[identity.acme-a]\n"
        "kind = 'form'\n"
        "email = 'acme-a@buglight.test'\n"
        "mailbox = 'imap'\n\n"
        "[mailbox.imap]\n"
        "host = 'imap.x'\n"
        "password = 'hunter2'\n"
    )
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(g))
    cfgp = tmp_path / "ws" / "demo" / "config" / "config.toml"
    cfgp.write_text("[access]\nidentities = ['acme-a']\nmailboxes = ['imap']\n")
    monkeypatch.setattr(
        mail_mod,
        "fetch_messages",
        lambda *a, **k: [mail_mod.MailMessage(message_id="m1", body="Code 482913")],
    )
    out = call_tool(server, "mailbox_check", project="demo", identity="acme-a")
    assert out["count"] == 1
    read = call_tool(
        server, "mailbox_read", project="demo", message_id=out["messages"][0]["id"]
    )
    assert "482913" in read["message"]["body"]
    assert "hunter2" not in json.dumps(out) + json.dumps(read)
