# Example configuration

Copy-paste starting points for a buglight engagement, with placeholder values
(no real secrets). They mirror the real file layout one-to-one:

- `global/config.toml` -> `~/.config/buglight/config.toml` (or the path in
  `BUGLIGHT_CONFIG`). Every account and key, shared across engagements; keep it
  `0600`. A project never holds a credential - it references these by nick.
- `project/config/config.toml` -> `<workspace>/<project>/config/config.toml`.
  Which global accounts this engagement may use (deny-by-default) plus egress
  settings. No secrets.
- `project/config/scope.toml` -> the consent: what may be touched.
- `project/config/run.toml` -> engine dials (models, parallelism, governor).

`buglight init <name>` already writes commented versions of the project files;
these filled-in examples show the options in use. Replace every `REPLACE_ME`
and the `acme.test` / `example.test` placeholders with your own values before
pointing buglight at them.
