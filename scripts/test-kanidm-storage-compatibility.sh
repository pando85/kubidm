#!/usr/bin/env bash
# Use actual upstream binaries to create data; never point them at a converted DB.
set -Eeuo pipefail

upstream_daemon="$1"
upstream_cli="$2"
fork_daemon="$3"
fork_cli="$4"
source_kind="$5"
credential_probe="$6"
# Optional: a newer upstream daemon that first upgrades the source database, for
# migration paths that upstream only supports through an intermediate release.
intermediate_daemon="${7:-}"
# Optional: keep the generated databases, backups and logs (test credentials only).
artifact_dir="${COMPAT_ARTIFACT_DIR:-}"
# Optional: stable or pre-release, to fail if the fork is not the build that the caller meant.
expected_build="${COMPAT_FORK_BUILD:-}"
work="$(mktemp -d)"
pid=""
probe_pid=""
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [ -n "$probe_pid" ]; then
        kill "$probe_pid" 2>/dev/null || true
        wait "$probe_pid" 2>/dev/null || true
    fi
    if [ -n "$artifact_dir" ]; then
        mkdir -p "$artifact_dir"
        (cd "$work" && find . -maxdepth 2 \( -name '*.json' -o -name '*.log' -o -name '*.db' \) \
            -not -path './home.*' -exec cp --parents -t "$artifact_dir" {} +) || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "Compatibility test failed at line $LINENO" >&2; if [ -f "$work/server.log" ]; then tail -n 80 "$work/server.log" >&2; fi' ERR
umask 077

# A pre-release repeats the domain migration at every start and marks the database. A stable
# release does neither here, so the two take different paths through a migration.
fork_version="$("$fork_daemon" version | awk '$1 == "kubidmd" { print $2 }')"
test -n "$fork_version"
fork_build=stable
if [[ "$fork_version" == *-* ]]; then
    fork_build=pre-release
fi
echo "Source: $source_kind, fork: $fork_version ($fork_build build)"
if [ -n "$expected_build" ] && [ "$expected_build" != "$fork_build" ]; then
    echo "Expected a $expected_build build of the fork, got $fork_version" >&2
    exit 1
fi

config() {
    db_variant="$1"
    mkdir -p "$work/$db_variant"
    cat > "$work/server.toml" <<EOF
version = "2"
bindaddress = "127.0.0.1:8443"
ldapbindaddress = "127.0.0.1:3636"
db_fs_type = "zfs"
db_path = "$work/$db_variant/idm.db"
tls_chain = "$work/chain.pem"
tls_key = "$work/key.pem"
adminbindpath = "$work/admin.sock"
domain = "localhost"
origin = "https://localhost:8443"

[online_backup]
schedule = "@daily"
compression = "nocompression"
enabled = false
EOF
    export KANIDM_CONFIG="$work/server.toml"
    export KUBIDM_CONFIG="$work/server.toml"
}
export KANIDM_URL="https://localhost:8443"
export KUBIDM_URL="$KANIDM_URL"
config upstream
"$upstream_daemon" cert-generate
ca="$work/chain.pem"
if [ -f "$work/ca.pem" ]; then
    ca="$work/ca.pem"
fi
export KANIDM_CA_PATH="$ca"
export KUBIDM_CA_PATH="$ca"

start() {
    local daemon="$1"
    echo "=== $(basename "$daemon") server: $db_variant" >> "$work/server.log"
    "$daemon" server >> "$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 60); do
        if ! kill -0 "$pid" 2>/dev/null; then
            tail -n 200 "$work/server.log" >&2
            return 1
        fi
        if curl --cacert "$ca" -fsS "$KANIDM_URL/status" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    tail -n 200 "$work/server.log" >&2
    return 1
}
stop() {
    kill "$pid"
    local status=0
    wait "$pid" || status=$?
    pid=""
    if [ "$status" -ne 0 ] && [ "$status" -ne 143 ]; then
        tail -n 200 "$work/server.log" >&2
        return "$status"
    fi
}

fresh_login() {
    local cli="$1"
    export HOME
    HOME="$(mktemp -d "$work/home.XXXXXX")"
    export XDG_CACHE_HOME="$HOME/.cache"
    export XDG_CONFIG_HOME="$HOME/.config"
    "$cli" login -D idm_admin@localhost --password "$password"
}

snapshot() {
    local cli="$1" dir="$2"
    mkdir -p "$dir"
    "$cli" person get compat-person -D idm_admin@localhost -o json |
        jq -eS '.attrs | {uuid,name} | select(.uuid | length > 0)' > "$dir/person.json"
    "$cli" group get compat-group -D idm_admin@localhost -o json |
        jq -eS '.attrs | {uuid,name,member} | select((.uuid | length > 0) and (.member | length > 0))' > "$dir/group.json"
    "$cli" system oauth2 get compat-oauth -D idm_admin@localhost -o json |
        jq -eS '.attrs | {uuid,oauth2_rs_scope_map} | select((.uuid | length > 0) and (.oauth2_rs_scope_map | length > 0))' > "$dir/oauth.json"
    "$cli" system oauth2 show-basic-secret compat-oauth -D idm_admin@localhost -o json |
        jq -er '.secret | select(length > 0)' > "$dir/secret"
    curl --cacert "$ca" -fsS "$KANIDM_URL/oauth2/openid/compat-oauth/public_key.jwk" |
        jq -eS 'select(.keys | length > 0)' > "$dir/jwks.json"
}
check_fixture() {
    local variant="$1"
    fresh_login "$fork_cli"
    snapshot "$fork_cli" "$work/actual"
    # Compare without printing credentials or private keys in the logs.
    for field in person.json group.json oauth.json secret jwks.json; do
        if ! cmp -s "$work/expected/$field" "$work/actual/$field"; then
            echo "Mismatch after $variant: $field" >&2
            return 1
        fi
    done
    local approval_uuid
    approval_uuid="$(jq -er .UUID_IDM_APPROVAL_ADMINS scripts/kubidm-uuid-registry.json)"
    "$fork_cli" group get idm_approval_admins -D idm_admin@localhost -o json |
        jq -e --arg uuid "$approval_uuid" '.attrs.uuid[0] == $uuid' >/dev/null
    probe_command "$variant"
}
# Upgrade the current variant with the intermediate upstream release, if any.
intermediate_upgrade() {
    if [ -n "$intermediate_daemon" ]; then
        echo "Upgrading with intermediate upstream release"
        start "$intermediate_daemon"
        stop
    fi
}
reject_invalid_levels() {
    # Exercise production (not cfg(test)) skip/downgrade checks. An incompatible
    # domain must be rejected before replacing the already working destination.
    local base="$1" domain_level invalid_level expected_error
    domain_level="$(backup_domain_level "$base")"
    for direction in future skip; do
        if [ "$direction" = future ]; then
            invalid_level=$((domain_level + 1))
            expected_error='MG0010DowngradeNotAllowed|downgrade which is NOT SUPPORTED'
        else
            invalid_level=$((domain_level - 2))
            expected_error='MG0008SkipUpgradeAttempted|skip update which is NOT SUPPORTED'
        fi
        jq --arg uuid "$domain_uuid" --argjson level "$invalid_level" '(.entries[].ent.V3.attrs | select(.uuid.US == $uuid) | .version.UI) = [$level]' \
            "$base" > "$work/$direction.json"
        if "$fork_daemon" database restore "$work/$direction.json" >"$work/$direction.log" 2>&1; then
            echo "Unexpected acceptance of $direction domain level $invalid_level" >&2
            exit 1
        fi
        if ! grep -Eiq "$expected_error" "$work/$direction.log"; then
            echo "Unexpected rejection reason for $direction domain level $invalid_level" >&2
            cat "$work/$direction.log" >&2
            exit 1
        fi
        echo "Rejected $direction domain level $invalid_level as expected"
        start "$fork_daemon"
        check_fixture rejected
        stop
    done
}
backup_domain_level() {
    jq -er --arg uuid "$domain_uuid" '.entries[].ent.V3.attrs | select(.uuid.US == $uuid) | .version.UI[0]' "$1"
}
domain_uuid="$(grep -oP 'pub const UUID_DOMAIN_INFO: Uuid = uuid!\("\K[0-9a-f-]+' server/lib/src/constants/uuids.rs)"

echo "Creating original upstream fixture ($source_kind)"
start "$upstream_daemon"
recover_account() {
    "$upstream_daemon" scripting recover-account "$1" 2>&1 | jq -Rr 'fromjson? | .output // empty'
}
password="$(recover_account idm_admin)"
test -n "$password"
admin_password="$(recover_account admin)"
test -n "$admin_password"
fresh_login "$upstream_cli"
"$upstream_cli" person create compat-person "Compatibility Fixture" -D idm_admin@localhost
"$upstream_cli" group create compat-group -D idm_admin@localhost
"$upstream_cli" group add-members compat-group compat-person -D idm_admin@localhost
"$upstream_cli" system oauth2 create compat-oauth "Compatibility OAuth" "https://localhost:10443" -D idm_admin@localhost
"$upstream_cli" system oauth2 update-scope-map compat-oauth compat-group openid -D idm_admin@localhost
export COMPAT_CA="$ca" COMPAT_PASSWORD="$password" COMPAT_ADMIN_PASSWORD="$admin_password"
coproc CREDENTIALS { KUBIDM_DEV_YOLO=1 "$credential_probe"; }
probe_pid="$CREDENTIALS_PID"
exec {probe_in}>&"${CREDENTIALS[1]}"
exec {probe_out}<&"${CREDENTIALS[0]}"
probe_command() {
    local reply
    printf "%s\n" "$1" >&"$probe_in"
    read -r -t 90 -u "$probe_out" reply
    test "$reply" = ok
    echo "Credential continuity passed: $1"
}
read -r -t 90 -u "$probe_out" reply
test "$reply" = ok
unset COMPAT_PASSWORD COMPAT_ADMIN_PASSWORD
snapshot "$upstream_cli" "$work/expected"
stop
"$upstream_daemon" database backup "$work/upstream.json" --compression nocompression
test -s "$work/upstream.json"
sha256sum "$work/upstream.json" > "$work/source.sha256"
mkdir "$work/copied"
cp -a "$work/upstream/." "$work/copied/"
config copied
intermediate_upgrade
# The newest upstream state the fork starts from: identity is compared to it.
baseline="$work/upstream.json"
if [ -n "$intermediate_daemon" ]; then
    "$intermediate_daemon" database backup "$work/intermediate.json" --compression nocompression
    baseline="$work/intermediate.json"
fi
echo "Migrating copied upstream database"
# The backups are taken before any client signs in, which changes the account. The first
# start serves clients in the "restored" case below.
start "$fork_daemon"
stop
"$fork_daemon" database backup "$work/converted.json" --compression nocompression
# A restart alone must not change data.
start "$fork_daemon"
stop
"$fork_daemon" database backup "$work/restarted.json" --compression nocompression
python3 scripts/check-storage-backup-identity.py --upstream "$baseline" \
    --fork "$work/converted.json" --restarted "$work/restarted.json" --build "$fork_build"
start "$fork_daemon"
check_fixture copied
stop

# A matching-series backup must be directly restorable by the fork. For a previous
# series, restore with its original binary first, then upgrade the resulting database.
same_series=0
if [ "$(backup_domain_level "$work/upstream.json")" = "$(backup_domain_level "$work/converted.json")" ]; then
    same_series=1
fi
echo "Migrating restored upstream backup"
config restored
if [ "$same_series" = 1 ]; then
    "$fork_daemon" database restore "$work/upstream.json"
else
    "$upstream_daemon" database restore "$work/upstream.json"
    intermediate_upgrade
fi
start "$fork_daemon"
check_fixture restored
stop
if [ "$same_series" = 1 ] && [ "$fork_build" = stable ]; then
    # Both binaries were built with release version metadata. Assert the real
    # upstream fixture is untainted; never change attributes independently of
    # their replication change state.
    jq -e --arg uuid "$domain_uuid" '[.entries[].ent.V3.attrs | select(.uuid.US == $uuid) | (.domain_development_taint.BO // [false])] == [[false]]' "$work/upstream.json" >/dev/null
    echo "Testing same-domain bootstrap without development taint"
    config untainted
    "$fork_daemon" database restore "$work/upstream.json"
    start "$fork_daemon"
    check_fixture untainted
    stop
fi
"$fork_daemon" database backup "$work/fork.json" --compression nocompression
"$fork_daemon" database verify-backup "$work/fork.json" --level full
echo "Restoring converted database"
config roundtrip
"$fork_daemon" database restore "$work/fork.json"
start "$fork_daemon"
check_fixture roundtrip
stop
# Matching-series legs use the exact upstream fixture; older legs the converted one.
if [ "$same_series" = 1 ]; then
    reject_invalid_levels "$work/upstream.json"
else
    reject_invalid_levels "$work/fork.json"
fi

# A structurally valid but incompatible backup must fail without replacing the
# existing target. Do not let a successful rejection mask a later data loss.
jq -e 'has("version")' "$work/fork.json" >/dev/null
jq '.version = "999.0"' "$work/fork.json" > "$work/incompatible.json"
if "$fork_daemon" database restore "$work/incompatible.json" >"$work/rejected.log" 2>&1; then
    echo "Unexpected acceptance of incompatible backup" >&2
    exit 1
fi
grep -Eiq "unable to be restored|MismatchedRestoreVersion|version.*can not" "$work/rejected.log"
start "$fork_daemon"
check_fixture rejected
stop
sha256sum -c "$work/source.sha256"
printf "exit\n" >&"$probe_in"
wait "$probe_pid"
probe_pid=""
echo "Upstream-generated database migration and backup round trip: OK"
