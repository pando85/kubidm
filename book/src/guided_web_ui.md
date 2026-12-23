# Guided Web UI

On the pages where people change their own settings, a small crab explains in plain words what a thing is, how it helps
and what to do next. It is meant for people who don't work in IT.

It explains the credentials, the profile, the Wi-Fi password, adding a device, and the pages behind a credential reset
link. The other pages, such as signing in, the apps page and the administration, have no explanations.

The crab comes to the thing that it explains, and says it in a small bubble. **Got it**, the Escape key or a click
beside it sends it away. Then it rests beside the content, and a click on it brings the message back. The more often
somebody has seen a message, the quieter the crab gets. It does not come while somebody types.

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
| `auto` (the default, or empty) | With `KUBIDM_GUIDED_UI=full`, the crab moves about on the page and says the messages in a bubble.  |
| `full`                         | For development: loads the player for another animation, which does not exist yet. Still pictures. |
| `reduced`                      | Nothing moves. The messages stand in the page, with still pictures.                                |
| `static`                       | The same as `reduced`.                                                                             |

When the variable is unset, or set to a value not listed here, it is `auto`. A device that asks for reduced motion
(`prefers-reduced-motion`) never gets the animation: there the crab and its bubble only fade in and out. Nothing in the
UI depends on it. Without JavaScript, or if a part of the crab can't be loaded, the messages stand in the page.

The browser remembers which messages somebody has seen, in its local storage and separately for each account. It holds
no name, and the server never gets it. Somebody who knows the UUID of an account and can look into the local storage of
a shared browser can find out that this account was used there.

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
