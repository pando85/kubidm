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
# force the refresh because zypper is too silly to work out it needs to do it itself
# retry a few times because openSUSE mirrors can be temporarily out of sync
for i in 1 2 3; do
    if zypper ref --force; then
        break
    fi
    if [ "$i" -eq 3 ]; then
        echo "zypper ref failed after 3 attempts" >&2
        exit 1
    fi
    echo "zypper ref failed (attempt $i), retrying in 10s..."
    sleep 10
done
# show which mirror is failing if an error occurs (otherwise zypper shows the wrong mirror url)
for i in 1 2 3; do
    if zypper -v dup -y; then
        break
    fi
    if [ "$i" -eq 3 ]; then
        echo "zypper dup failed after 3 attempts" >&2
        exit 1
    fi
    echo "zypper dup failed (attempt $i), retrying in 10s..."
    sleep 10
done
