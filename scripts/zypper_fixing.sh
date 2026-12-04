#!/bin/bash

# makes sure the repos are configured because the containers are derpy sometimes

set -e

#disable the openh264 repo
if [ "$(zypper lr | grep -ci 'repo-openh264')" -eq 1 ]; then
    echo "Disabling openh264 repo"
    zypper mr -d -f repo-openh264
fi

# add the non-oss repo if it doesn't exist
echo "Adding the non-oss repo"
if [ "$(zypper lr | grep -c 'repo-non-oss')" -eq 0 ]; then
    zypper ar -f -n 'Non-OSS' http://download.opensuse.org/tumbleweed/repo/non-oss/ repo-non-oss
fi

# update the repos and make sure the ones we want are enabled
zypper mr -k repo-oss
zypper mr -k repo-non-oss
zypper mr -k repo-update
# clean cached metadata to avoid stale references to files that mirrors may have rotated out
zypper clean --all
# force the refresh because zypper is too silly to work out it needs to do it itself.
#
# download.opensuse.org answers with a redirect to a single mirror, and a mirror that lags behind
# its sync publishes repomd.xml files that point at metadata it does not have yet, which fails the
# whole refresh with "File './repodata/...-appdata.xml.gz' not found on medium". Asking the same
# mirror again is pointless (it stays broken for hours), so walk these roots and keep the first one
# that serves complete metadata. Each of them publishes the same paths below its root, so switching
# mirrors is only a prefix swap in the repository files. openSUSE's own CDN comes first because it
# is the source the mirrors are synced from; the geo redirect and an independent mirror follow it
# as fallbacks in case the CDN is ever unavailable.
MIRROR_ROOTS=(
    https://downloadcontentcdn.opensuse.org
    http://download.opensuse.org
    https://ftp.fau.de/opensuse
)

cp -a /etc/zypp/repos.d /tmp/repos.d.orig
refreshed=0
for root in "${MIRROR_ROOTS[@]}"; do
    echo "Pointing the repositories at $root"
    rm -rf /etc/zypp/repos.d
    cp -a /tmp/repos.d.orig /etc/zypp/repos.d
    for f in /etc/zypp/repos.d/*.repo; do
        [ -f "$f" ] || continue
        sed -i -E "s#^baseurl=https?://download\.opensuse\.org#baseurl=${root}#" "$f"
    done
    if zypper ref --force; then
        refreshed=1
        break
    fi
    echo "The repositories at $root are not usable, trying the next mirror..." >&2
done
if [ "$refreshed" -ne 1 ]; then
    echo "No mirror served complete repository metadata" >&2
    exit 1
fi
rm -rf /tmp/repos.d.orig

# show which mirror is failing if an error occurs (otherwise zypper shows the wrong mirror url)
MAX_RETRIES=5
for i in $(seq 1 $MAX_RETRIES); do
    if zypper -v dup -y; then
        break
    fi
    if [ "$i" -eq "$MAX_RETRIES" ]; then
        echo "zypper dup failed after $MAX_RETRIES attempts" >&2
        exit 1
    fi
    DELAY=$((i * 15))
    echo "zypper dup failed (attempt $i/$MAX_RETRIES), retrying in ${DELAY}s..."
    sleep "$DELAY"
done
