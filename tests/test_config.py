"""Config is split by owner: the accounts are yours, the access is the project's.

The global file holds every definition and secret - the workspace root, the
model roster [llm.*], and the accounts ([identity.*] with passwords,
[mailbox.*] with passwords, [oast.*] with tokens). A project file holds no
credentials: an [access] section references, by nick, what the engagement may
use. The effective config a tool sees is the intersection - deny-by-default.

A missing file is fine; a malformed or misplaced section is not - a typo in a
file holding secrets must never be papered over, and an account defined in the
wrong file must not be silently honored."""

import stat
from pathlib import Path

import pytest

from buglight import config as config_mod
from buglight import project as project_mod


def test_missing_files_give_defaults(tmp_path):
    access = config_mod.load(tmp_path / "nope.toml")
    assert access.identities == frozenset()
    assert access.mailboxes == frozenset()
    assert access.oast == frozenset()
    assert access.egress_headers == {}
    assert access.tool_filter is None
    ws = config_mod.load_workspace(tmp_path / "nope.toml")
    assert ws.root == Path("~/bugbounty").expanduser()
    assert (ws.llm, ws.identities, ws.mailboxes, ws.oast) == ({}, {}, {}, {})


def test_global_file_holds_every_account(tmp_path):
    """Models, identities, mailboxes and OAST servers - with their secrets -
    all live in the one shared file, pasted once."""
    p = tmp_path / "global.toml"
    p.write_text(
        '[workspace]\nroot = "/tmp/bb"\n\n'
        '[llm.default]\nmodel = "gpt-5"\napi_key = "sk-x"\n\n'
        '[identity.acme-a]\nkind = "bearer"\npassword = "t"\n'
        'email = "acme-a@buglight.test"\nmailbox = "imap"\n\n'
        '[mailbox.imap]\nhost = "imap.buglight.test"\npassword = "s3cret"\n\n'
        '[oast.default]\nurl = "https://oast.pro"\ntoken = "oast-tok"\n'
    )
    ws = config_mod.load_workspace(p)
    assert ws.root == Path("/tmp/bb")
    assert ws.llm["default"].api_key == "sk-x"
    assert ws.identities["acme-a"].password == "t"
    assert ws.identities["acme-a"].mailbox == "imap"
    assert ws.mailboxes["imap"].password == "s3cret"
    assert ws.oast["default"].token == "oast-tok"


def test_project_file_is_access_lists_only(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text(
        "[access]\n"
        'identities = ["acme-a", "acme-b"]\n'
        'mailboxes = ["imap"]\n'
        'oast = ["default"]\n\n'
        '[egress.headers]\nUser-Agent = "hackerone/me"\n'
    )
    access = config_mod.load(p)
    assert access.identities == {"acme-a", "acme-b"}
    assert access.mailboxes == {"imap"}
    assert access.oast == {"default"}
    assert access.egress_headers == {"User-Agent": "hackerone/me"}


def test_resolve_intersects_access_with_the_global_accounts():
    """The effective config keeps only the accounts the project lists AND the
    global file defines - deny-by-default, and a listed-but-undefined nick is
    simply dropped (refused later, like any unknown nick)."""
    ws = config_mod.Workspace(
        path=Path("g"),
        root=Path("/tmp/bb"),
        identities={
            "acme-a": config_mod.Identity(nick="acme-a", mailbox="imap"),
            "acme-b": config_mod.Identity(nick="acme-b"),
        },
        mailboxes={"imap": config_mod.MailboxProfile(nick="imap", host="h")},
        oast={"default": config_mod.OASTProfile(nick="default")},
    )
    access = config_mod.ProjectAccess(
        path=Path("p"),
        identities=frozenset({"acme-a", "ghost"}),  # ghost is undefined globally
        mailboxes=frozenset({"imap"}),
        oast=frozenset(),  # deny-by-default: no oast allowed
    )
    cfg = config_mod.resolve(access, ws)
    assert set(cfg.identities) == {"acme-a"}  # acme-b not listed, ghost undefined
    assert set(cfg.mailboxes) == {"imap"}
    assert cfg.oast == {}
    assert cfg.path == Path("p")


def test_env_override_names_the_workspace(tmp_path, monkeypatch):
    p = tmp_path / "elsewhere.toml"
    p.write_text('[workspace]\nroot = "/tmp/bb"\n')
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(p))
    assert config_mod.load_workspace().root == Path("/tmp/bb")


@pytest.mark.parametrize("section", config_mod.PROJECT_SECTIONS)
def test_global_file_refuses_project_sections(tmp_path, section):
    """An [access]/[egress]/[tool_filter] in the shared file has nothing to
    scope: it is a mistake naming the project file."""
    p = tmp_path / "global.toml"
    body = {
        "egress": "[egress.headers]\nUser-Agent = 'x'\n",
        "tool_filter": "[tool_filter]\nllm = 'local'\n",
        "access": "[access]\nidentities = []\n",
    }[section]
    p.write_text(f'[workspace]\nroot = "/tmp/bb"\n\n{body}')
    with pytest.raises(config_mod.ConfigError, match=r"belong to a project"):
        config_mod.load_workspace(p)


@pytest.mark.parametrize("section", config_mod.GLOBAL_SECTIONS)
def test_project_file_refuses_global_sections(tmp_path, section):
    """Accounts, the roster and the workspace are global - a project that
    defines one is a mistake naming the global file. The project references."""
    p = tmp_path / "config.toml"
    p.write_text(
        '[workspace]\nroot="/x"\n' if section == "workspace" else f"[{section}.x]\n"
    )
    with pytest.raises(config_mod.ConfigError, match=r"is global"):
        config_mod.load(p)


def test_malformed_toml_names_the_file(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text("[access\n")
    with pytest.raises(config_mod.ConfigError, match=str(p)):
        config_mod.load(p)


def test_access_entries_must_be_lists_of_strings(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[access]\nidentities = "acme-a"\n')  # a bare string is a typo
    with pytest.raises(config_mod.ConfigError, match="access.identities"):
        config_mod.load(p)


def test_init_writes_a_private_inert_template(tmp_path):
    """0600 because the global file will hold secrets; the project template is
    every section commented out so a fresh project may use nothing; never
    clobbered."""
    proj = project_mod.init_project("acme", tmp_path)
    assert proj.config_path == proj.config_dir / "config.toml"
    assert stat.S_IMODE(proj.config_path.stat().st_mode) == 0o600
    cfg = proj.config()  # no global file -> empty roster -> empty effective config
    assert (cfg.identities, cfg.mailboxes, cfg.oast, cfg.egress_headers) == (
        {},
        {},
        {},
        {},
    )
    assert cfg.tool_filter is None

    proj.config_path.write_text("[egress.headers]\nUser-Agent = 'hackerone/me'\n")
    project_mod.init_project("acme", tmp_path)  # idempotent
    assert proj.config().egress_headers == {"User-Agent": "hackerone/me"}


def test_a_global_account_not_in_access_is_not_usable(tmp_path, monkeypatch):
    """The gate is real: an identity defined globally but absent from the
    project's [access] does not appear in the effective config, so its use is
    refused like any unknown nick."""
    g = tmp_path / "global.toml"
    g.write_text(
        f'[workspace]\nroot = "{tmp_path}"\n\n'
        '[identity.acme-a]\nkind = "bearer"\npassword = "t"\n\n'
        '[identity.acme-b]\nkind = "bearer"\npassword = "t"\n'
    )
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(g))
    proj = project_mod.init_project("acme", tmp_path)
    proj.config_path.write_text('[access]\nidentities = ["acme-a"]\n')
    cfg = proj.config()
    assert set(cfg.identities) == {"acme-a"}  # acme-b exists globally, not here


def test_egress_header_values_must_be_strings(tmp_path):
    # a table under [egress.headers] is a typo, not a header - loud over silent
    p = tmp_path / "config.toml"
    p.write_text("[egress.headers]\nUser-Agent = { oops = true }\n")
    with pytest.raises(ValueError, match="egress.headers.User-Agent"):
        config_mod.load(p)


# ---------------------------------------------------- [tool_filter] switch


def test_tool_filter_section_is_the_switch(tmp_path):
    """Absent, the feature does not exist. Present, it is on with its dial; the
    model it names is an [llm.<nick>] from the global roster (resolved later)."""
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
