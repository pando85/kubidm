# Guided Web UI (Experimental)

Kubidm has an experimental guided presentation of the web UI: a mascot that explains the credential setup and profile
pages as users go through them, reset links included. It is off by default. The other pages, such as signing in, the
apps page and the administration, have no explanations.

The guided UI changes presentation only. It does not change which sign-in methods are offered, how credentials are
checked, how sessions are issued, or what any endpoint does. It is experimental: its look and wording may change between
releases.

## Turning it on

The server reads two environment variables when it starts. Restart the server after changing them.

### `KUBIDM_GUIDED_UI`

How much guidance to show. Values are not case sensitive, and surrounding spaces are ignored.

| Value                                    | Meaning                                                                                        |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `off` (also `0`, `false`, `no`, empty)   | The default. The standard web UI, with no guide.                                               |
| `subtle`                                 | Compact feedback from the mascot, with less proactive explanation.                             |
| `full` (also `1`, `true`, `yes` or `on`) | The full guide: explanations of each step, recommendations and the mascot on the guided pages. |

When the variable is unset, or set to a value not listed here, the guided UI is off.

### `KUBIDM_GUIDED_MOTION`

How much the mascot may move, when the guided UI is on. Values are not case sensitive.

| Value                          | Meaning                                                     |
| ------------------------------ | ----------------------------------------------------------- |
| `auto` (the default, or empty) | Animated, unless the user's device asks for reduced motion. |
| `full`                         | Animated, unless the user's device asks for reduced motion. |
| `reduced`                      | Still artwork, no animation.                                |
| `static`                       | Still artwork, no animation.                                |

When the variable is unset, or set to a value not listed here, it is `auto`. A device that asks for reduced motion
(`prefers-reduced-motion`) never gets the animation. Nothing in the UI depends on the animation.

## Examples

### Docker

```bash
docker create --name kubidmd \
  -p '443:8443' \
  -p '636:3636' \
  -v kubidmd:/data \
  -e KUBIDM_GUIDED_UI=subtle \
  ghcr.io/pando85/kubidmd:latest
```

### Helm

Set the variables with the chart's `env` value:

```yaml
env:
  - name: KUBIDM_GUIDED_UI
    value: full
  - name: KUBIDM_GUIDED_MOTION
    value: reduced
```

### systemd

Add a drop-in with `systemctl edit kubidmd.service`:

```ini
[Service]
Environment=KUBIDM_GUIDED_UI=subtle
```

Then restart the server with `systemctl restart kubidmd.service`.

## Turning it off

Remove the variable, or set it to `off`, and restart the server.

Developers reviewing the guided UI can find the local review tooling in `server/core/UI_LAB.md`.
