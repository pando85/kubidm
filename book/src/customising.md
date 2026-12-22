# Customising

Kubidm supports customising various aspects such as the site display name, site image, and display names and images for
each application.

## Changing the site

### Updating the display Name

By default, the display name is `Kubidm <hostname>` which is visible when logged in. To modify the display name, run the
following

```bash
kubidm system domain set-displayname <new-display-name> -D admin
```

### Updating the site image

Similarly instead of the default Ferris the crab logo, the image on the signin page can be updated or reset with the
below commands. The image must satisfy the following conditions:

1. Maximum 1024 x 1024 pixels
2. Less than 256 KB
3. Is a supported image file type: png, jpg, gif, svg, webp

```bash
kubidm system domain set-image <file-path> [image-type] -D admin

kubidm system domain remove-image -D admin
```

### Branding the web UI

The branding settings hold the colours, login page texts, links and images of the web UI. Members of `domain_admins`
(such as `admin`) manage them:

```bash
kubidm system domain branding show
kubidm system domain branding set primary_color '#0a5c36' -D admin
kubidm system domain branding set support_url https://help.example.com -D admin
kubidm system domain branding reset primary_color support_url -D admin

kubidm system domain branding set-image favicon <file-path> [image-type] -D admin
kubidm system domain branding reset-image favicon -D admin
```

> [!NOTE]
>
> The server stores, validates and publishes these settings. The web UI pages don't use them yet, except for the display
> name and logo stored in the domain. The pages follow in later releases.

| Setting                                                                           | Value                                                        |
| --------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `display_name`                                                                    | Plain text, at most 100 characters. The domain display name. |
| `primary_color`, `accent_color`, `navbar_color`, `link_color`                     | A colour in the form `#rrggbb`                               |
| `primary_color_dark`, `accent_color_dark`, `navbar_color_dark`, `link_color_dark` | The same, for dark mode                                      |
| `color_mode`                                                                      | `light`, `dark` or `auto` (follow the operating system)      |
| `login_heading`                                                                   | Plain text, at most 100 characters                           |
| `login_notice`                                                                    | Plain text, at most 1000 characters                          |
| `support_url`, `privacy_url`, `terms_url`                                         | An `https` link without credentials, at most 2048 bytes      |
| `logo`, `logo_dark`, `favicon`                                                    | An image, with the limits of the site image                  |

`display_name` and `logo` are the site display name and site image from above, not copies of them.

Texts are a single line and can't contain `<` or `>`: they are never treated as HTML. A setting can't hold CSS.

The display name is the exception. It is an upstream attribute without these limits, and only the `branding` commands
and `/v1/domain/_branding` check it. `set-displayname`, the generic attribute API and an existing database can hold any
text, so every page that shows `display_name` must escape it.

> [!WARNING]
>
> In a replicated deployment, upgrade every replica to a version with branding settings before you store one, other than
> `display_name` and `logo`. An older replica can't apply the change, and it then stops receiving **all** replicated
> changes. To recover, upgrade that replica, or reset every stored branding setting and image. Defaults in `server.toml`
> are not replicated and are safe.

#### Defaults in the server configuration

The `[branding]` section of `server.toml` sets defaults with the same names. The images are paths of files that the
server reads when it starts. Each key can also be set with an environment variable, such as
`KUBIDM_BRANDING_PRIMARY_COLOR`. The [Helm chart](https://github.com/pando85/kubidm/tree/master/charts/kubidm) has the
same settings under `branding`.

```toml
[branding]
display_name = "Example ID"
primary_color = "#0a5c36"
support_url = "https://help.example.com"
favicon = "/data/branding/favicon.png"
```

For each setting on its own, the first of these that is set applies:

1. the value stored in the domain, which all replicas share
2. the default of the server: the environment variable, then `server.toml`
3. the built-in default

A reset removes the stored value, so the server's default applies again. The colours fall back one by one: a stored
light colour doesn't change the dark one.

The defaults belong to one server. Use the same ones on every replica. `kubidmd configtest` checks them, including the
image files, and the server doesn't start with an invalid one.

#### API

`GET /v1/domain/_branding` returns the branding in effect, and `GET /ui/images/branding/<image>` an image. Both are
public, because the login page needs them. `PATCH /v1/domain/_branding` changes the stored settings: a string sets a
setting, `null` resets it.

```json
{ "primary_color": "#0a5c36", "login_notice": null }
```

## Changing a resource server

### Updating the display name

Each application can have its display name updated with the following

```bash
kubidm system oauth2 set-displayname <NAME> <displayname> -D idm_admin
```

### Updating the image

Each application can have its image updated or reset with the following commands. The image is subject to the same
restrictions as the site image above.

```bash
kubidm system oauth2 set-image <NAME> <file-path> [image-type] -D idm_admin

kubidm system oauth2 remove-image <NAME> -D idm_admin
```

## Custom CSS

You can mount a custom CSS file over `/hpkg/override.css` in the container to add your own styles. For example with
Docker:

```bash
docker run \
    -p 443:8443 \
    -v kubidmd:/data \
    --mount type=bind,src=./your/override.css,dst=/hpkg/override.css \
    ghcr.io/pando85/kubidmd:latest
```
