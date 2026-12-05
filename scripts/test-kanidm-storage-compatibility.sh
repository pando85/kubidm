#!/usr/bin/env bash
# Use actual upstream binaries to create data; never point them at a converted DB.
set -euo pipefail

upstream_daemon="$1"
upstream_cli="$2"
fork_daemon="$3"
fork_cli="$4"
source_kind="$5"
work="$(mktemp -d)"
pid=""
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "Compatibility test failed at line $LINENO" >&2; if [ -f "$work/server.log" ]; then tail -n 80 "$work/server.log" >&2; fi' ERR
umask 077

config() {
    local variant="$1"
    mkdir -p "$work/$variant"
    cat > "$work/server.toml" <<EOF
version = "2"
bindaddress = "127.0.0.1:8443"
db_fs_type = "zfs"
db_path = "$work/$variant/idm.db"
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
    "$daemon" server > "$work/server.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 60); do
        if ! kill -0 "$pid" 2>/dev/null; then
            cat "$work/server.log" >&2
            return 1
        fi
        if curl --cacert "$ca" -fsS "$KANIDM_URL/status" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    cat "$work/server.log" >&2
    return 1
}
stop() {
    kill "$pid"
    local status=0
    wait "$pid" || status=$?
    pid=""
    if [ "$status" -ne 0 ] && [ "$status" -ne 143 ]; then
        cat "$work/server.log" >&2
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
    "$fork_cli" group get idm_approval_admins -D idm_admin@localhost -o json |
        jq -e '.attrs.uuid[0] | startswith("00000000-0000-0000-0000-00004b55")' >/dev/null
}

echo "Creating original upstream fixture ($source_kind)"
start "$upstream_daemon"
password="$("$upstream_daemon" scripting recover-account idm_admin 2>&1 |
    jq -Rr 'fromjson? | .output // empty')"
test -n "$password"
fresh_login "$upstream_cli"
"$upstream_cli" person create compat-person "Compatibility Fixture" -D idm_admin@localhost
"$upstream_cli" group create compat-group -D idm_admin@localhost
"$upstream_cli" group add-members compat-group compat-person -D idm_admin@localhost
"$upstream_cli" system oauth2 create compat-oauth "Compatibility OAuth" "https://localhost:10443" -D idm_admin@localhost
"$upstream_cli" system oauth2 update-scope-map compat-oauth compat-group openid -D idm_admin@localhost
snapshot "$upstream_cli" "$work/expected"
stop
"$upstream_daemon" database backup "$work/upstream.json" --compression nocompression
test -s "$work/upstream.json"
mkdir "$work/copied"
cp -a "$work/upstream/." "$work/copied/"
echo "Migrating copied upstream database"
config copied
start "$fork_daemon"
check_fixture copied
stop
start "$fork_daemon"
check_fixture restarted
stop

# A matching-series backup must be directly restorable by the fork. For a previous
# series, restore with its original binary first, then upgrade the resulting database.
echo "Migrating restored upstream backup"
config restored
if [ "$source_kind" = merged ]; then
    "$fork_daemon" database restore "$work/upstream.json"
else
    "$upstream_daemon" database restore "$work/upstream.json"
fi
start "$fork_daemon"
check_fixture restored
stop
"$fork_daemon" database backup "$work/fork.json" --compression nocompression
"$fork_daemon" database verify-backup "$work/fork.json" --level full
echo "Restoring converted database"
config roundtrip
"$fork_daemon" database restore "$work/fork.json"
start "$fork_daemon"
check_fixture roundtrip
stop
echo "Upstream-generated database migration and backup round trip: OK"
