# Guided Web UI

On the pages where people change their own settings, a small crab explains in plain words what a thing is, how it helps
and what to do next. It is meant for people who don't work in IT.

It explains the credentials, the profile, the Wi-Fi password, adding a device, and the pages behind a credential reset
link. The other pages, such as signing in, the apps page and the administration, have no explanations.

The guide only explains. It does not change which sign-in methods are offered, how credentials are checked, how sessions
are issued, or what any other endpoint does. Warnings, rules and errors always stand on the page itself as well.

## Each person decides

The guide is on for everybody until a person turns it off:

- Every message has the button **Don't show me tips again**. It turns off all messages at once, without a question. An
  **Undo** button follows.
- The switch **Show tips** at the end of the profile page turns them off and on again. An ordinary session is enough:
  nobody has to unlock the profile for it.

The choice is stored on the account of the person, so it counts in every browser, and for nobody else who uses the same
browser. If it can't be stored there, a cookie keeps it for this account in this browser for up to a year. That happens
on a server in maintenance, and for accounts that are not people, such as `admin`.

Behind a reset link the choice only counts for reset links in this browser, for 30 days. It is never written to an
account, not even if somebody is signed in.

## The setting for everybody

The server reads two environment variables when it starts. Restart the server after changing them.

### `KUBIDM_GUIDED_UI`

How much guidance to show. Values are not case sensitive, and surrounding spaces are ignored.

| Value                                    | Meaning                                                                              |
| ---------------------------------------- | ------------------------------------------------------------------------------------ |
| `full` (also `1`, `true`, `yes` or `on`) | The default. A message on every page and step of the guide.                          |
| `subtle`                                 | Smaller, and only where something is missing and on the steps that set something up. |
| `off` (also `0`, `false`, `no`, empty)   | No guide for anybody. The profile has no switch for it either.                       |

When the variable is not set, the guide is on. A value that is not listed here turns it off.

### `KUBIDM_GUIDED_MOTION`

Whether the crab may move. Values are not case sensitive.

| Value                          | Meaning                                                                                            |
| ------------------------------ | -------------------------------------------------------------------------------------------------- |
| `auto` (the default, or empty) | Still pictures. Kubidm has no animated crab yet; once it has one, this will use it.                |
| `full`                         | Loads the player for the animated crab, for development. Without the animation, the pictures stay. |
| `reduced`                      | Still pictures.                                                                                    |
| `static`                       | Still pictures.                                                                                    |

When the variable is unset, or set to a value not listed here, it is `auto`. A device that asks for reduced motion
(`prefers-reduced-motion`) never gets the animation. Nothing in the UI depends on it.

## Examples

### Docker

```bash
docker create --name kubidmd \
  -p '443:8443' \
  -p '636:3636' \
  -v kubidmd:/data \
  -e KUBIDM_GUIDED_UI=off \
  ghcr.io/pando85/kubidmd:latest
```

### Helm

Set the variable with the chart's `env` value:

```yaml
env:
  - name: KUBIDM_GUIDED_UI
    value: "off"
```

### systemd

Add a drop-in with `systemctl edit kubidmd.service`:

```ini
[Service]
Environment=KUBIDM_GUIDED_UI=off
```

Then restart the server with `systemctl restart kubidmd.service`.

Developers reviewing the guide can find the local review tooling in `server/core/UI_LAB.md`.
