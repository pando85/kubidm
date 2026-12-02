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
# force the refresh because zypper is too silly to work out it needs to do it itself
# retry several times because openSUSE mirrors can be transiently out of sync
MAX_RETRIES=5
for i in $(seq 1 $MAX_RETRIES); do
    if zypper ref --force; then
        break
    fi
    if [ "$i" -eq "$MAX_RETRIES" ]; then
        echo "zypper ref failed after $MAX_RETRIES attempts"
        exit 1
    fi
    DELAY=$((i * 15))
    echo "zypper ref failed (attempt $i/$MAX_RETRIES), retrying in ${DELAY}s..."
    # clean cache again before retry in case stale metadata is the cause
    zypper clean --all
    sleep "$DELAY"
done
# show which mirror is failing if an error occurs (otherwise zypper shows the wrong mirror url)
for i in $(seq 1 $MAX_RETRIES); do
    if zypper -v dup -y; then
        break
    fi
    if [ "$i" -eq "$MAX_RETRIES" ]; then
        echo "zypper dup failed after $MAX_RETRIES attempts"
        exit 1
    fi
    DELAY=$((i * 15))
    echo "zypper dup failed (attempt $i/$MAX_RETRIES), retrying in ${DELAY}s..."
    sleep "$DELAY"
done
