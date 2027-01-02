#!/bin/sh
# What an operator of Quillmoor Works runs. Nothing here changes Kubidm itself.

# 1 The server: the [branding] part of server.toml, and the images.
docker run -d --name kubidmd -p 443:8443 \
  -v kubidmd:/data \
  -v "$PWD/server.toml:/data/server.toml:ro" \
  -v "$PWD/branding:/branding:ro" \
  ghcr.io/pando85/kubidmd:devel
# 2 Only for the second step, the CSS. Add these lines to the command above:
#   -v "$PWD/css/override.css:/hpkg/override.css:ro" \
#   -v "$PWD/css/fonts/quillmoor-display-500.woff2:/hpkg/fonts/quillmoor-display-500.woff2:ro" \
#   -v "$PWD/css/fonts/quillmoor-display-700.woff2:/hpkg/fonts/quillmoor-display-700.woff2:ro" \
# 3 Without the crab, for everyone:
#   -e KUBIDM_GUIDED_UI=off \

# The name in authenticator apps and passkey prompts. It is stored in the database.
kubidm system domain set-displayname "Quillmoor Works" -D admin

# Applications: <name> <display name> <host> <section on the apps page> <group>
while IFS='|' read -r name title host section group; do
  kubidm system oauth2 create-public "$name" "$title" "https://$host.quillmoor.example/" -D idm_admin
  kubidm system oauth2 add-redirect-url "$name" "https://$host.quillmoor.example/cb" -D idm_admin
  kubidm system oauth2 update-scope-map "$name" "$group" openid profile email groups -D idm_admin
  kubidm system oauth2 set-tags "$name" "$section" -D idm_admin
  kubidm system oauth2 set-image "$name" "apps/$name.svg" -D idm_admin
done <<'APPS'
letterbox|Letterbox|mail|everyday|mill_staff
shift_rota|Shift Rota|rota|everyday|mill_staff
mill_handbook|Mill Handbook|handbook|everyday|mill_staff
stockroom|Stockroom|stock|production|press_hall
press_floor|Press Floor|press|production|press_hall
ink_recipes|Ink Recipes|ink|production|press_hall
order_ledger|Order Ledger|orders|office|accounts
payslips|Payslips|pay|office|mill_staff
APPS
