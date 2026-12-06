"""Config is split by owner: the global file holds the workspace root and the
model roster (``[llm.*]`` with its API keys), shared by every engagement;
identities, mailboxes, OAST servers, wire headers and the tool filter belong to
one project's ``config/config.toml``, with no inheritance between projects.

A missing file is fine; a malformed or misplaced section is not - a typo in a
file holding secrets must never be papered over, and a section left in the
wrong file must not be silently dropped."""

import stat
from pathlib import Path

import pytest

from buglight import config as config_mod
from buglight import project as project_mod


def test_missing_files_give_defaults(tmp_path):
    cfg = config_mod.load(tmp_path / "nope.toml")
    assert cfg.identities == {}
    assert cfg.egress_headers == {}
    assert cfg.tool_filter is None
    ws = config_mod.load_workspace(tmp_path / "nope.toml")
    assert ws.root == Path("~/bugbounty").expanduser()
    assert ws.llm == {}


def test_full_project_config(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text(
        """
[identity.acme-bot]
kind = "form"
login = "hunter@buglight.home"
password = "s3cret"
mailbox = "acme-imap"
"""
    )
    cfg = config_mod.load(p)
    ident = cfg.identities["acme-bot"]
    assert ident.login == "hunter@buglight.home"
    assert ident.password == "s3cret"  # secrets stay in config, not in the store


def test_global_file_holds_the_model_roster(tmp_path):
    """Models and keys are yours, not an engagement's: they live in the global
    file, pasted once, and every project reads the same roster."""
    p = tmp_path / "global.toml"
    p.write_text(
        '[workspace]\nroot = "/tmp/bb"\n\n'
        '[llm.default]\nprovider = "openai"\nmodel = "gpt-5"\napi_key = "sk-x"\n\n'
        '[llm.local]\nmodel = "qwen3:8b"\nbase_url = "http://127.0.0.1:11434/v1"\n'
    )
    ws = config_mod.load_workspace(p)
    assert ws.root == Path("/tmp/bb")
    assert ws.llm["default"].model == "gpt-5"
    assert ws.llm["default"].api_key == "sk-x"
    assert ws.llm["local"].base_url == "http://127.0.0.1:11434/v1"


def test_env_override_names_the_workspace(tmp_path, monkeypatch):
    p = tmp_path / "elsewhere.toml"
    p.write_text('[workspace]\nroot = "/tmp/bb"\n')
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(p))
    assert config_mod.load_workspace().root == Path("/tmp/bb")


@pytest.mark.parametrize("section", config_mod.PROJECT_SECTIONS)
def test_global_file_refuses_project_sections(tmp_path, section):
    """A project section in the global file would leak one program's accounts
    into another: dropping it quietly is worse than failing loudly."""
    p = tmp_path / "global.toml"
    body = "[egress.headers]\nUser-Agent = 'x'\n" if section == "egress" else ""
    p.write_text(f'[workspace]\nroot = "/tmp/bb"\n\n{body or f"[{section}]"}\n')
    with pytest.raises(config_mod.ConfigError, match=r"belong to a project"):
        config_mod.load_workspace(p)


@pytest.mark.parametrize("section", config_mod.GLOBAL_SECTIONS)
def test_project_file_refuses_global_sections(tmp_path, section):
    """[workspace] and [llm.*] are global - a project file that carries them
    is a mistake naming the global file, not a per-project override."""
    p = tmp_path / "config.toml"
    p.write_text(f"[{section}.x]\n" if section == "llm" else '[workspace]\nroot="/x"\n')
    with pytest.raises(config_mod.ConfigError, match=r"is global"):
        config_mod.load(p)


def test_malformed_toml_names_the_file(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text("[identity.a\n")
    with pytest.raises(config_mod.ConfigError, match=str(p)):
        config_mod.load(p)


def test_init_writes_a_private_inert_template(tmp_path):
    """0600 because it will hold secrets; every section commented out so a
    fresh project sends nothing it was not told to; never clobbered."""
    proj = project_mod.init_project("acme", tmp_path)
    assert proj.config_path == proj.config_dir / "config.toml"
    assert stat.S_IMODE(proj.config_path.stat().st_mode) == 0o600
    cfg = proj.config()
    assert (cfg.identities, cfg.egress_headers) == ({}, {})
    assert cfg.tool_filter is None

    proj.config_path.write_text("[egress.headers]\nUser-Agent = 'hackerone/me'\n")
    project_mod.init_project("acme", tmp_path)  # idempotent
    assert proj.config().egress_headers == {"User-Agent": "hackerone/me"}


def test_projects_share_nothing_but_the_model_roster(tmp_path):
    """Two programs, two configs: one program's accounts and header never ride
    on the other's requests - there is no project layer to inherit from. The
    model roster is the one thing they share, and it is global by design."""
    a = project_mod.init_project("acme", tmp_path)
    b = project_mod.init_project("globex", tmp_path)
    a.config_path.write_text(
        "[identity.acme-a]\nkind = 'bearer'\npassword = 't'\n\n"
        "[egress.headers]\nUser-Agent = 'hackerone/me'\n"
    )
    assert set(a.config().identities) == {"acme-a"}
    cb = b.config()
    assert (cb.identities, cb.egress_headers) == ({}, {})


def test_egress_headers_are_parsed(tmp_path):
    """The researcher identification some programs expect on the wire -
    optional, and any name the program asks for, not just User-Agent."""
    p = tmp_path / "config.toml"
    p.write_text(
        """
[egress.headers]
User-Agent = "hackerone/spectrehq"
X-Buglight-Engagement = "crypto-com"
"""
    )
    cfg = config_mod.load(p)
    assert cfg.egress_headers == {
        "User-Agent": "hackerone/spectrehq",
        "X-Buglight-Engagement": "crypto-com",
    }


def test_egress_header_values_must_be_strings(tmp_path):
    # a table under [egress.headers] is a typo, not a header - same rule
    # as the rest of the file: loud error over silent papering
    p = tmp_path / "config.toml"
    p.write_text("[egress.headers]\nUser-Agent = { oops = true }\n")
    with pytest.raises(ValueError, match="egress.headers.User-Agent"):
        config_mod.load(p)


def test_mailbox_profiles_and_identity_address(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text(
        """
[identity.acme-a]
kind = "form"
login = "acme-a"
password = "s3cret"
email = "acme-a@buglight.test"
mailbox = "acme-imap"

[mailbox.acme-imap]
host = "imap.buglight.test"
port = 143
user = "post@buglight.test"
password = "imap-s3cret"
folder = "INBOX"
ssl = false
"""
    )
    cfg = config_mod.load(p)
    box = cfg.mailboxes["acme-imap"]
    assert (box.host, box.port, box.user, box.ssl) == (
        "imap.buglight.test",
        143,
        "post@buglight.test",
        False,
    )
    assert box.password == "imap-s3cret"  # this file only
    ident = cfg.identities["acme-a"]
    assert ident.email == "acme-a@buglight.test"
    assert ident.mailbox == "acme-imap"
    assert "email" not in ident.data and "mailbox" not in ident.data  # known keys


# ---------------------------------------------------- [tool_filter] switch


def test_tool_filter_section_is_the_switch(tmp_path):
    """Absent, the feature does not exist - every result rides as it always
    has. Present, it is on with its dial; the model it uses is an ordinary
    [llm.<nick>] profile from the global roster (resolved at build time)."""
    p = tmp_path / "config.toml"
    p.write_text("[egress.headers]\nUser-Agent = 'x'\n")
    assert config_mod.load(p).tool_filter is None

    p.write_text('[tool_filter]\nllm = "local"\nmin_chars = 900\n')
    tf = config_mod.load(p).tool_filter
    assert tf.llm == "local"
    assert tf.min_chars == 900


def test_tool_filter_defaults_and_needs_its_model(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[tool_filter]\nllm = "local"\n')
    assert config_mod.load(p).tool_filter.min_chars == 1500
    p.write_text("[tool_filter]\nmin_chars = 900\n")
    with pytest.raises(ValueError, match="tool_filter.llm"):
        config_mod.load(p)
