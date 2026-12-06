"""Project = folder: init creates the contract, discover finds it, nothing else."""

import pytest

from buglight import project as project_mod
from buglight import runconfig


def test_init_creates_the_contract(tmp_path):
    proj = project_mod.init_project("acme", tmp_path)
    assert proj.path == tmp_path / "acme"
    assert proj.blobs_path.is_dir()
    # every project config file is laid down, even before the panel runs
    assert proj.scope_path.exists()
    assert proj.config_path.exists()
    assert proj.run_config_path.exists()
    # the run template is inert: it parses to the defaults the engine would use
    assert proj.run_settings() == runconfig.RunSettings()
    # the store materializes on first open
    s = proj.store()
    try:
        s.asset_upsert("root_domain", "acme.test")
    finally:
        s.close()
    assert proj.store_path.exists()


def test_init_is_idempotent_and_never_clobbers_scope_or_dial(tmp_path):
    proj = project_mod.init_project("acme", tmp_path)
    proj.scope_path.write_text('[[rule]]\nkind = "domain"\nvalue = "keep.me"\n')
    proj.run_config_path.write_text('noise = "stealth"\n')
    project_mod.init_project("acme", tmp_path)
    assert "keep.me" in proj.scope_path.read_text()
    assert proj.run_settings().noise == "stealth"  # saved dial survives re-init


def test_discover_is_a_directory_scan(tmp_path):
    project_mod.init_project("alpha", tmp_path)
    project_mod.init_project("beta", tmp_path)
    # a plain folder is not a project
    (tmp_path / "notes").mkdir()
    (tmp_path / "stray.txt").write_text("x")
    names = [p.name for p in project_mod.discover(tmp_path)]
    assert names == ["alpha", "beta"]  # sorted, no "notes"


def test_scope_rules_load_and_reload(tmp_path):
    proj = project_mod.init_project("acme", tmp_path)
    rules = proj.scope_rules()
    assert rules and rules[0].value == "acme.test"
    proj.scope_path.write_text('[[rule]]\nkind = "domain"\nvalue = "new.tld"\n')
    assert proj.scope_rules()[0].value == "acme.test"  # cached
    assert proj.reload_scope()[0].value == "new.tld"


def test_scope_toml_rejects_bad_kind(tmp_path):
    p = tmp_path / "scope.toml"
    p.write_text('[[rule]]\nkind = "nope"\nvalue = "x"\n')
    with pytest.raises(ValueError, match="kind"):
        project_mod.load_rules(p)


def test_missing_scope_means_nothing_allowed(tmp_path):
    from buglight.scope import decide, load_rules

    assert load_rules(tmp_path / "absent.toml") == []
    assert not decide("https://anything.test/", []).in_scope
