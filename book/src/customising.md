# Customising

Kubidm supports customising various aspects such as the site display name, site image, and display names and images for
each application.

## Branding

You can give the web interface the name, logo, colours, texts and links of your company. The settings are part of the
server configuration, so they can live in Git with it. There is one brand per installation.

```toml
# server.toml
[branding]
display_name = "Quillmoor Works"
logo = "/branding/logo.svg"
primary_color = "#5a2380"
support_url = "https://help.example.com"
```

Each setting is also an environment variable, for example `KUBIDM_BRANDING_DISPLAY_NAME`. A variable wins over the file.
Every setting is optional.

| Setting                                   | Value                                                                                                                              |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `display_name`                            | The name, at most 64 characters                                                                                                    |
| `logo`                                    | Path of an image file. If it is at least twice as wide as high, the name beside it is hidden                                       |
| `logo_dark`                               | Path of the logo for dark mode. Without it, `logo` stands on a white plate                                                         |
| `favicon`                                 | Path of the image for browser tabs and bookmarks                                                                                   |
| `primary_color`, `primary_color_dark`     | Buttons, as `"#rrggbb"`                                                                                                            |
| `navbar_color`, `navbar_color_dark`       | The area behind the name and logo                                                                                                  |
| `link_color`, `link_color_dark`           | Links, the focus ring and checked boxes                                                                                            |
| `color_mode`                              | `auto` (follow the system of the user, the default), `light` or `dark`                                                             |
| `login_heading`                           | The sentence of the first sign-in page, at most 100 characters. If an application waits for the sign-in, the page names it instead |
| `login_notice`                            | A notice above the username field, at most 500 characters                                                                          |
| `support_url`, `privacy_url`, `terms_url` | Links in the footer of every page. They must start with `https://`                                                                 |

Good to know:

- **Restart the server after a change**, also after a change of an image file. Give every replica the same settings.
- **Check first.** `kubidmd configtest` fails, as the server does at startup, on an unknown setting, an invalid value or
  a file that it can't read, and names the setting.
- **One colour is enough.** Colours that you leave out derive from the ones you set: `navbar_color` and `link_color`
  from `primary_color`, and the `_dark` colours from the light ones. They are made lighter or darker until they are
  readable. A colour that you set is never changed.
- **Contrast.** The server picks black or white text for buttons and the navbar. `configtest` and the server log warn
  when links have a contrast under 4.5:1 to the page, or buttons under 3:1. A warning does not stop the server.
- **Images** are PNG, JPEG, GIF, WebP or SVG, at most 1024 x 1024 pixels and 256 KiB. The content of the file decides on
  the type, not its name. The server reads only the files that you name.
- **The configuration wins over the database.** `display_name` and `logo` hide the
  [display name and image that are stored in the domain](#changing-the-site), and the server says so in its log when it
  starts. Without them, the stored ones are shown as before.
- The stored display name is still the one in authenticator apps and passkey prompts, and in what applications read from
  the server. If you use both, give them the same name.
- `[branding.text.<language>]` is reserved for translations and refused for now.

### Docker

```bash
docker run \
    -p 443:8443 \
    -v kubidmd:/data \
    --mount type=bind,src=./branding,dst=/branding,readonly \
    -e KUBIDM_BRANDING_DISPLAY_NAME="Quillmoor Works" \
    -e KUBIDM_BRANDING_LOGO=/branding/logo.svg \
    -e KUBIDM_BRANDING_PRIMARY_COLOR="#5a2380" \
    ghcr.io/pando85/kubidmd:latest
```

### Helm

Put the images into a ConfigMap, and the rest into the values of the chart:

```bash
kubectl -n idm create configmap kubidm-branding --from-file=logo.svg --from-file=favicon.png
```

```yaml
branding:
  displayName: Quillmoor Works
  primaryColor: "#5a2380" # quote colours: an unquoted # starts a comment
  supportUrl: https://help.example.com
  images:
    existingConfigMap: kubidm-branding
    logo: logo.svg
    favicon: favicon.png
```

### Kaniop

The `Kanidm` resource of [Kaniop](https://github.com/pando85/kaniop) passes environment variables and volumes to the
server. With the same ConfigMap:

```yaml
apiVersion: kaniop.rs/v1beta1
kind: Kanidm
metadata:
  name: idm
  namespace: idm
spec:
  domain: idm.example.com
  image: ghcr.io/pando85/kubidmd:latest
  env:
    - name: KUBIDM_BRANDING_DISPLAY_NAME
      value: Quillmoor Works
    - name: KUBIDM_BRANDING_LOGO
      value: /branding/logo.svg
    - name: KUBIDM_BRANDING_PRIMARY_COLOR
      value: "#5a2380"
  volumes:
    - name: branding
      configMap:
        name: kubidm-branding
  volumeMounts:
    - name: branding
      mountPath: /branding
      readOnly: true
```

`spec.domainAppearance` keeps working. It stores the name and image in the database, so `KUBIDM_BRANDING_DISPLAY_NAME`
and `KUBIDM_BRANDING_LOGO` win over it.

## Changing the site

These commands store a name and an image in the database, for all replicas and without a restart. The
[branding settings](#branding) win over them.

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

You can mount a custom CSS file over `/hpkg/override.css` in the container to add your own styles. It is loaded after
all other stylesheets, also after the [branding settings](#branding), so its rules win over equally specific ones. The
web interface is being redesigned step by step: check your file after each upgrade. For example with Docker:

```bash
docker run \
    -p 443:8443 \
    -v kubidmd:/data \
    --mount type=bind,src=./your/override.css,dst=/hpkg/override.css \
    ghcr.io/pando85/kubidmd:latest
```
