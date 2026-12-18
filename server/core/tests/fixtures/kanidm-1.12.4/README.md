Server configuration files shipped by upstream Kanidm, vendored unchanged so that
`kubidmd` is tested to accept every configuration an upstream deployment may run
with (drop-in compatibility). Do not edit them.

- `examples_*`, `scripts_*`, `server_daemon_debian_*`: from upstream tag `v1.12.4`
  (path with `/` replaced by `_`).
- `legacy_v1.11.0_*`: unversioned (legacy format) examples from upstream tag
  `v1.11.0`, still accepted by upstream `v1.12.4`.
