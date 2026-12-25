#!/usr/bin/env bash
# Rolling upgrade of two replicating servers, from the previous Kubidm release, with containers.
#
# Flow:
#   1. Baseline on the previous release: nodes A and B pull from each other. Fatal on failure.
#   2. Upgrade B while A goes on serving. Changes made on A in the meantime must arrive, and
#      then changes in both directions while the versions differ.
#   3. Refresh each node from the other one, across the two versions.
#   4. Upgrade A in the same way. Both nodes must end up with the same content.
#
# A change is always the same three things: a new group with a member, a deleted person and a
# session that the person ended. Each has its own person and session, made in the baseline, and the test checks
# there that both nodes know them.
#
# Nodes replicate while their versions differ only within a stable MAJOR.MINOR series, or if both
# are pre-releases of the same one (see book/src/server_updates.md). For any other pair, such as a
# release candidate and the stable release, phases 2 and 3 check that the nodes refuse each other
# and keep their content, and phase 4 that everything arrives after the upgrade.
#
# Every input can be overridden through the environment, see CONFIG in upgrade-test-lib.sh.

# shellcheck disable=SC2034 # used in upgrade-test-lib.sh
TEST_NAME=upgrade-two-nodes
# shellcheck source=scripts/upgrade-test-nodes-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/upgrade-test-nodes-lib.sh"

TAGS=(old-a old-b b-down mixed-a mixed-b refresh1-a refresh1-b refresh2-a refresh2-b a-down new-a new-b)
# A server that both nodes knew and that has been gone for longer than the changelog, see v_plant.
GONE_SERVER="6e1d1c54-5e0b-4c5c-9d8f-0f6a3b1f7a11"

# ----------------------------------------------------------------------------
# Sessions
# ----------------------------------------------------------------------------
session_known() {
    # session_known <token-file>: the server has it on record, and doesn't only trust a new token.
    # idm_admin can't see the sessions of others, so the person asks.
    local id
    id="$(session_id "$1")"
    api -H "Authorization: Bearer $(cat "$1")" "${ORIGIN}/v1/account/upg_person/_user_auth_token" |
        jq -e --arg id "${id}" 'any(.[]; .session_id == $id)' >/dev/null
    echo "ok session ${id} is on record"
}

# ----------------------------------------------------------------------------
# A change, and whether it has arrived
# ----------------------------------------------------------------------------
# What the change of this tag will act on is there, and its session works.
before_change() {
    # before_change <node> <tag>
    node "$1"
    admin_login
    expect_eq "$1: group upg_new_$2" null "$(get_entry group "upg_new_$2" | jq -c .)"
    expect_eq "$1: person upg_del_$2" "upg_del_$2" "$(get_entry person "upg_del_$2" | jq -r '.attrs.name[0]')"
    expect_eq "$1: session $2" 200 "$(token_status "${STATE}/session-$2")"
    session_known "${STATE}/session-$2"
}

change() {
    # change <node> <tag>
    node "$1"
    admin_login
    admin_api -d "{\"attrs\":{\"name\":[\"upg_new_$2\"]}}" "${ORIGIN}/v1/group"
    admin_api -d '["upg_person"]' "${ORIGIN}/v1/group/upg_new_$2/_attr/member"
    admin_api -X DELETE "${ORIGIN}/v1/person/upg_del_$2"
    # idm_admin may not end the sessions of others, so the person logs out.
    api -H "Authorization: Bearer $(cat "${STATE}/session-$2")" "${ORIGIN}/v1/logout"
    echo
    echo "$2" >>"${STATE}/changed"
}

has_change() {
    # has_change <node> <tag>
    node "$1"
    admin_login
    expect_eq "$1: members of upg_new_$2" "[\"upg_person@${DOMAIN}\"]" \
        "$(get_entry group "upg_new_$2" | jq -c '.attrs.member')"
    expect_eq "$1: deleted person upg_del_$2" null "$(get_entry person "upg_del_$2" | jq -c .)"
    expect_eq "$1: revoked session $2" 401 "$(token_status "${STATE}/session-$2")"
}

# change_arrives <from> <tag>: a change on one node reaches the other one.
change_arrives() {
    change "$1" "$2"
    wait_until "${ARRIVE_TIMEOUT}" has_change "$(other "$1")" "$2"
}

# Every change so far is there, also after a refresh or a restart: nothing came back.
all_changes() {
    # all_changes <nodes>
    local n tag
    for n in $1; do
        while read -r tag; do
            wait_until "${ARRIVE_TIMEOUT}" has_change "${n}" "${tag}"
        done <"${STATE}/changed"
        node "${n}"
        login_is upg_person "${PW}" "${BASE}/upg_person.json"
        expect_eq "${n}: session that nobody revoked" 200 "$(token_status "${STATE}/session-keep")"
    done
}

# ----------------------------------------------------------------------------
# Refresh
# ----------------------------------------------------------------------------
# With versions that don't replicate. The answer of the command is only shown.
v_refresh_refused() {
    # v_refresh_refused <node> <supplier>
    local before
    before="$(log_count "$1" 'Replication refresh was successful')"
    refresh_from "$1" "$2" || true
    docker logs "${SERVER}" 2>&1 | grep 'Unable to proceed with consumer refresh' | tail -n 1
    expect_eq "refreshes that node $1 logged" "${before}" \
        "$(log_count "$1" 'Replication refresh was successful')"
}

# A node remembers the last change of each server whose changes it has all trimmed, and passes
# that on in a refresh. That takes 7 days to happen, so write it into the stopped database: one
# old change ID, in the table of all change IDs. Older versions take it for an old range.
v_plant() {
    # v_plant <node>
    local dir="${STATE}/plant"
    node "$1"
    rm -rf "${dir}"
    get_file /data/. "${dir}"
    python3 - "${dir}/kubidm.db" "${GONE_SERVER}" <<'EOF'
import json, sqlite3, sys, time

path, server = sys.argv[1:]
db = sqlite3.connect(path)
(sample,) = db.execute("SELECT cid FROM ruv LIMIT 1").fetchone()
cid = json.loads(sample)
assert sorted(cid) == ["s", "t"] and sorted(cid["t"]) == ["nanos", "secs"], sample
cid = {"t": {"secs": int(time.time()) - 30 * 86400, "nanos": 0}, "s": server}
db.execute("INSERT INTO ruv (cid) VALUES (?)", (json.dumps(cid, separators=(",", ":")),))
db.commit()
# Everything into the main file: the write-ahead log can still have changes of the server.
assert db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
db.close()
EOF
    put_file "${dir}/kubidm.db" /data/kubidm.db
    # The image has no shell to delete the old log. An empty one is the same as none.
    : >"${dir}/empty"
    put_file "${dir}/empty" /data/kubidm.db-wal
    echo "ok node $1 has the last change of ${GONE_SERVER}, 30 days old"
}

knows_gone_server() {
    # knows_gone_server <node> <image> <dump>
    node "$1"
    dump "$2" "$3"
    jq -e --arg s "${GONE_SERVER}" 'any(.repl_meta.V1.ruv[]; .s == $s)' "${STATE}/$3.json" >/dev/null
    echo "ok node $1 knows the server that is gone"
}

# ----------------------------------------------------------------------------
# Versions that don't replicate
# ----------------------------------------------------------------------------
v_pull_refused() {
    # v_pull_refused <node>
    wait_until "${ARRIVE_TIMEOUT}" pull_refused "$1"
}

pull_refused() {
    node "$1"
    docker logs "${SERVER}" 2>&1 | grep 'Unable to proceed with consumer incremental' | tail -n 1
    echo "ok node $1 refuses the changes of the other version"
}

# ----------------------------------------------------------------------------
# Setup / seeding (fatal)
# ----------------------------------------------------------------------------
version_of() { docker run --rm --label "${LABEL}" "$1" /sbin/kubidmd version | awk '{ print $2 }'; }

s_preflight() {
    local tool image old new
    for tool in docker curl jq python3 diff awk sed timeout gunzip; do
        command -v "${tool}" >/dev/null || {
            echo "missing required tool: ${tool}"
            return 1
        }
    done
    docker info >/dev/null
    for image in "${OLD_SERVER_IMAGE}" "${NEW_SERVER_IMAGE}"; do
        ensure_image "${image}"
        echo "${image} -> $(docker image inspect -f '{{.Id}}' "${image}")"
    done
    old="$(version_of "${OLD_SERVER_IMAGE}")"
    new="$(version_of "${NEW_SERVER_IMAGE}")"
    [[ -n "${old}" && -n "${new}" ]]
    # Same MAJOR.MINOR, and both or none a pre-release.
    if [[ "$(kind_of "${old}")" == "$(kind_of "${new}")" ]]; then
        echo yes >"${STATE}/replicates"
    else
        echo no >"${STATE}/replicates"
    fi
    echo "${old} -> ${new}" >"${STATE}/versions"
}

# kind_of 1.13.0-rc.3 -> "1.13 pre", kind_of 1.13.0 -> "1.13 stable"
kind_of() {
    local series
    series="$(cut -d. -f1,2 <<<"$1")"
    if [[ "$1" == *-* ]]; then echo "${series} pre"; else echo "${series} stable"; fi
}

s_start_old() {
    start_replicating
    healthy "a b"
}

s_seed() {
    local tag name session
    node a
    admin_login
    admin_api -X PUT -d '["any"]' "${ORIGIN}/v1/group/idm_all_persons/_attr/credential_type_minimum"
    for name in upg_person "${TAGS[@]/#/upg_del_}"; do
        admin_api -d "{\"attrs\":{\"name\":[\"${name}\"],\"displayname\":[\"${name}\"]}}" "${ORIGIN}/v1/person"
    done
    session="$(admin_api "${ORIGIN}/v1/person/upg_person/_credential/_update" | jq -ec '.[0]')"
    admin_api -d "$(jq -cn --arg p "${PW}" --argjson t "${session}" '[{password: $p}, $t]')" \
        "${ORIGIN}/v1/credential/_update" | jq -e '.can_commit == true' >/dev/null
    admin_api -d "${session}" "${ORIGIN}/v1/credential/_commit"
    get_entry person upg_person | jq -e '{uuid: .attrs.uuid[0]}' >"${BASE}/upg_person.json"
    for tag in keep "${TAGS[@]}"; do
        http_password_auth upg_person "${PW}" >"${STATE}/session-${tag}"
        [[ -s "${STATE}/session-${tag}" ]]
    done
    : >"${STATE}/changed"
}

s_seed_arrives() {
    local n tag
    for n in a b; do
        for tag in "${TAGS[@]}"; do
            wait_until "${ARRIVE_TIMEOUT}" before_change "${n}" "${tag}"
        done
    done
}

s_baseline_replicates() {
    change_arrives a old-a
    change_arrives b old-b
    all_changes "a b"
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
phase "Rolling upgrade of two nodes from ${OLD_VERSION} (${RUN_ID})"
log "old: ${OLD_SERVER_IMAGE} | new: ${NEW_SERVER_IMAGE}"
log "work dir: ${WORK_DIR}"
log "artifacts: ${ARTIFACT_DIR}"

phase "1. Baseline: nodes A and B on ${OLD_VERSION} (fatal on failure)"
step "preflight: tools and images" s_preflight
step "create volumes, network, configuration and certificates" s_create_nodes
step "start both nodes, B refreshes itself from A" s_start_old
step "seed persons and sessions on A" s_seed
step "the seed is on both nodes" s_seed_arrives
step "changes replicate in both directions" s_baseline_replicates
REPLICATES="$(cat "${STATE}/replicates")"
log "$(cat "${STATE}/versions"): the two versions must replicate with each other: ${REPLICATES}"

phase "2. Upgrade B, A stays on ${OLD_VERSION}"
stop_node b
check_up a "B is down: a group, a deletion and a revocation on A" change a b-down
start_node_checked "B: the new version starts" b new "${NEW_SERVER_IMAGE}"
if [[ "${REPLICATES}" == yes ]]; then
    check_up "a b" "mixed: all changes made while B was down arrive on B" all_changes b
    check_up "a b" "mixed: a change on A (old) arrives on B (new)" change_arrives a mixed-a
    check_up "a b" "mixed: a change on B (new) arrives on A (old)" change_arrives b mixed-b
    check_up "a b" "mixed: both nodes are ready and replication is healthy" healthy "a b"
else
    check_up "a b" "mixed: B (new) refuses the changes of A (old)" v_pull_refused b
    check_up "a b" "mixed: A (old) refuses the changes of B (new)" v_pull_refused a
    check_up "a b" "mixed: a change on A" change a mixed-a
    check_up "a b" "mixed: a change on B" change b mixed-b
fi

phase "3. Refresh between the two versions"
if [[ "${REPLICATES}" == yes ]]; then
    check_up "a b" "refresh B (new) from A (old)" v_refresh b a
    check_up "a b" "after it: no change is lost or undone" all_changes "a b"
    check_up "a b" "after it: a change on A arrives on B" change_arrives a refresh1-a
    check_up "a b" "after it: a change on B arrives on A" change_arrives b refresh1-b
    stop_node b
    check "B remembers a server that has been gone for 30 days" v_plant b
    start_node_checked "B: the new version starts again" b new-again "${NEW_SERVER_IMAGE}"
    check_up "a b" "refresh A (old) from B (new)" v_refresh a b
    check_up "a b" "the refresh told A (old) about the server that is gone" \
        knows_gone_server a "${OLD_SERVER_IMAGE}" refreshed-a
    check_up "a b" "after it: no change is lost or undone" all_changes "a b"
    check_up "a b" "after it: a change on A arrives on B" change_arrives a refresh2-a
    check_up "a b" "after it: a change on B arrives on A" change_arrives b refresh2-b
    check_up "a b" "after it: both nodes are ready and replication is healthy" healthy "a b"
else
    check_up "a b" "a refresh of B (new) from A (old) is refused" v_refresh_refused b a
    check_up "a b" "a refresh of A (old) from B (new) is refused" v_refresh_refused a b
    check_up "a b" "the content of B is still there" has_change b mixed-b
    check_up "a b" "the content of A is still there" has_change a mixed-a
fi

phase "4. Upgrade A"
stop_node a
check_up b "A is down: a group, a deletion and a revocation on B" change b a-down
start_node_checked "A: the new version starts" a new "${NEW_SERVER_IMAGE}"
check_up "a b" "upgraded: every change from before and during the upgrade is on both nodes" all_changes "a b"
check_up "a b" "upgraded: a change on A arrives on B" change_arrives a new-a
check_up "a b" "upgraded: a change on B arrives on A" change_arrives b new-b
check_up "a b" "upgraded: both nodes are ready and replication is healthy" healthy "a b"
check_up "a b" "upgraded: both nodes have the same content" v_same_content
stop_node a
stop_node b
check "upgraded: the database of A verifies" v_verify_node a
check "upgraded: the database of B verifies" v_verify_node b

finish "Rolling upgrade of two nodes: $(cat "${STATE}/versions")"
