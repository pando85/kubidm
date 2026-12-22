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
all other stylesheets, so its rules win over equally specific ones. The web interface is being redesigned step by step:
check your file after each upgrade. For example with Docker:

```bash
docker run \
    -p 443:8443 \
    -v kubidmd:/data \
    --mount type=bind,src=./your/override.css,dst=/hpkg/override.css \
    ghcr.io/pando85/kubidmd:latest
```
