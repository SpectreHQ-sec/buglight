"""CLI: exit codes are a contract - scope check is 0 in, 1 out, 2 broken."""

from buglight.cli import main


def test_init_and_list(tmp_path, capsys):
    assert main(["init", "acme", "--root", str(tmp_path)]) == 0
    assert main(["list", "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "acme" in out and "config.toml" in out


def test_scope_check_exit_codes(tmp_path):
    main(["init", "acme", "--root", str(tmp_path)])
    scope = tmp_path / "acme" / "config" / "scope.toml"
    scope.write_text(
        '[[rule]]\nkind = "wildcard"\nvalue = "*.acme.test"\n'
        '[[rule]]\nkind = "url"\nvalue = "https://api.acme.test/admin"\n'
        "in_scope = false\n"
    )
    assert (
        main(
            [
                "scope",
                "check",
                "https://api.acme.test/",
                "--project",
                "acme",
                "--root",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "scope",
                "check",
                "https://evil.test/",
                "--project",
                "acme",
                "--root",
                str(tmp_path),
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "scope",
                "check",
                "https://api.acme.test/admin",
                "--project",
                "acme",
                "--root",
                str(tmp_path),
            ]
        )
        == 1
    )  # exclusion wins


def test_scope_check_needs_a_source(capsys):
    assert main(["scope", "check", "https://x.test/"]) == 2


def test_serve_needs_the_extras(tmp_path, monkeypatch):
    """Without fastapi/uvicorn, serve says how to fix it - honest, exit 2."""
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name in ("uvicorn", "fastapi"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert main(["serve", "--root", str(tmp_path)]) == 2


def test_run_needs_a_real_project(tmp_path):
    main(["init", "acme", "--root", str(tmp_path)])
    assert main(["run", "nope", "--root", str(tmp_path)]) == 2


def test_stale_global_sections_exit_2_naming_the_move(tmp_path, monkeypatch, capsys):
    """A header or identity left in the global file was honored once; now it
    stops the CLI and says where it belongs instead of vanishing silently."""
    g = tmp_path / "global.toml"
    g.write_text(
        f'[workspace]\nroot = "{tmp_path}"\n\n'
        "[egress.headers]\nUser-Agent = 'hackerone/me'\n"
    )
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(g))
    assert main(["list"]) == 2
    err = capsys.readouterr().err
    assert "[egress]" in err and "config/config.toml" in err


def test_init_names_the_project_config(tmp_path, capsys):
    assert main(["init", "acme", "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert str(tmp_path / "acme" / "config" / "config.toml") in out


def test_run_refuses_a_broken_dial_naming_the_file(tmp_path, capsys):
    """buglight run reads the panel's run.toml for every flag not given; a
    malformed one stops it before anything is sent."""
    main(["init", "acme", "--root", str(tmp_path)])
    rt = tmp_path / "acme" / "config" / "run.toml"
    rt.write_text('noise = "loud"\n')
    assert main(["run", "acme", "--root", str(tmp_path)]) == 2
    assert str(rt) in capsys.readouterr().err
