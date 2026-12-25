#!/usr/bin/env bash
# Upgrade from the previous Kubidm release, end to end, with containers.
#
# Flow:
#   1. Baseline on the previous release: start it, seed data with its CLI, record what is
#      there and take a backup. Every step is fatal: if the old release is not fine, the
#      test itself is broken.
#   2. Upgrade: start the new image on the same volume. Data, logins, reset links and the
#      new features are checked. These checks are not fatal, so one run reports every gap.
#   3. The old release on the upgraded database. If the upgrade raised the extension level,
#      it must refuse the database and change nothing in it. If both have the same level,
#      as for a patch release, it must start on it and read what the new one wrote.
#   4. The way back, as documented in book/src/runbooks/upgrade_kubidm.md: move the database
#      aside and restore the backup with the old release. Where the old release refuses the
#      upgraded database, restoring straight over it is tried first and only reported:
#      releases up to 1.13.0-rc.3 can't do it, later ones must. Make it a check, and the
#      documented way back, once OLD_VERSION is later than that.
#
# Every input can be overridden through the environment, see CONFIG in upgrade-test-lib.sh.

# shellcheck disable=SC2034 # used in upgrade-test-lib.sh
TEST_NAME=upgrade-from-release
# shellcheck source=scripts/upgrade-test-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/upgrade-test-lib.sh"

LINK_PW="Upgrade-Test-Link-Pw-28461-z"
ADMIN_TOKENS="${STATE}/admin-tokens.json"

# ----------------------------------------------------------------------------
# Docker / client helpers
# ----------------------------------------------------------------------------

# The CLI of the previous release, for every read and write: what differs between two
# captures then comes from the server.
tools() {
    local tokens="$1"
    shift
    docker run --rm -i --label "${LABEL}" --network "${NET}" \
        --mount "type=bind,src=${CA},target=/ca.pem,readonly" \
        --mount "type=bind,src=${tokens},target=/root/.cache/kubidm_tokens" \
        -e "KUBIDM_URL=${ORIGIN}" -e "KUBIDM_CA_PATH=/ca.pem" -e "KUBIDM_NAME=idm_admin" \
        "${OLD_TOOLS_IMAGE}" /sbin/kubidm "$@" </dev/null
}

adm() { tools "${ADMIN_TOKENS}" "$@"; }

admin_bearer() {
    jq -r '.instances[""].tokens | to_entries | map(select(.key | startswith("idm_admin"))) | .[0].value // empty' "${ADMIN_TOKENS}"
}

# Write privileges last 10 minutes: log in again after every server start.
admin_login() {
    echo '{"instances":{}}' >"${ADMIN_TOKENS}"
    chmod 666 "${ADMIN_TOKENS}"
    adm login -D idm_admin --password "$(cat "${STATE}/idm_admin.pw")"
    [[ -n "$(admin_bearer)" ]]
}

admin_api() {
    api -H "Authorization: Bearer $(admin_bearer)" "$@"
}

start_server() {
    # start_server <tag> <image>
    echo "$1" >"${STATE}/${SERVER}.tag"
    docker run -d --name "${SERVER}" --label "${LABEL}" --network "${NET}" --network-alias "${DOMAIN}" \
        -p "127.0.0.1::8443" -v "${VOL}:/data" "$2" || return 1
    wait_for_server || return 1
    wait_for_docker_health || return 1
}

# start_checked <check-name> <tag> <image>: like a check, but in this shell, which keeps
# the published port.
start_checked() {
    local name="$1" logf
    new_check_log "${name}"
    logf="${CHECK_LOG}"
    if start_server "$2" "$3" >"${logf}" 2>&1; then
        SERVER_UP=1
        record PASS "${name}" "${logf}"
    else
        record FAIL "${name}" "${logf}"
        stop_server
    fi
}

# ----------------------------------------------------------------------------
# What is recorded before and compared after
# ----------------------------------------------------------------------------
FP_PERSON='.attrs | {uuid: .uuid[0], name, spn, displayname,
  memberof: ((.memberof // []) | sort), directmemberof: ((.directmemberof // []) | sort)}'
FP_GROUP='.attrs | {uuid: .uuid[0], name, spn, member: ((.member // []) | sort), memberof: ((.memberof // []) | sort)}'
FP_OAUTH2='.attrs | {uuid: .uuid[0], name, spn, displayname, oauth2_rs_origin_landing,
  oauth2_rs_scope_map: ((.oauth2_rs_scope_map // []) | sort), key_internal_data: ((.key_internal_data // []) | sort),
  memberof: ((.memberof // []) | sort)}'

capture() {
    # capture <out-dir>
    local out="$1" name
    mkdir -p "${out}"
    admin_login
    for name in upg_person upg_link upg_hp; do
        adm person get "${name}" -o json | jq -S "${FP_PERSON}" >"${out}/person-${name}.json"
        jq -e '.uuid != null' "${out}/person-${name}.json" >/dev/null
    done
    for name in upg_group upg_temp; do
        adm group get "${name}" -o json | jq -S "${FP_GROUP}" >"${out}/group-${name}.json"
        jq -e '.uuid != null' "${out}/group-${name}.json" >/dev/null
    done
    admin_api "${ORIGIN}/v1/group/upg_temp/_time_bounded_member" | jq -S 'sort_by(.member)' >"${out}/grants.json"
    # Two empty captures would compare as equal: require what was seeded.
    jq -e 'map(select(.state == "active")) | length == 1' "${out}/grants.json" >/dev/null
    jq -e --arg d "@${DOMAIN}" \
        '.memberof | (index("upg_group" + $d) != null) and (index("upg_temp" + $d) != null)' \
        "${out}/person-upg_person.json" >/dev/null
    jq -e --arg d "@${DOMAIN}" '.memberof | index("idm_people_admins" + $d) != null' \
        "${out}/person-upg_hp.json" >/dev/null
    adm system oauth2 get upg_rp -o json | jq -S "${FP_OAUTH2}" >"${out}/oauth2.json"
    jq -e '.uuid != null and (.oauth2_rs_scope_map | length > 0)' "${out}/oauth2.json" >/dev/null
    adm system oauth2 show-basic-secret upg_rp -o json | jq -er .secret >"${out}/secret"
    api "${ORIGIN}/oauth2/openid/upg_rp/public_key.jwk" | jq -S '.keys | sort_by(.kid)' >"${out}/jwks.json"
    jq -e 'length > 0' "${out}/jwks.json" >/dev/null
}

# ----------------------------------------------------------------------------
# Verification functions
# ----------------------------------------------------------------------------

v_data_unchanged() {
    # v_data_unchanged <tag>
    local out="${STATE}/actual-$1" rc=0 file
    capture "${out}"
    for file in "${BASE}"/*; do
        expect_same_file "$(basename "${file}")" "${file}" "${out}/$(basename "${file}")" || rc=1
    done
    return "${rc}"
}

v_password() {
    login_is upg_person "${PW}" "${BASE}/person-upg_person.json"
}

# Runs last on a server: a wrong password locks the credential for a moment.
v_wrong_password() {
    local token
    token="$(http_password_auth upg_person "definitely-not-the-password")"
    if [[ -n "${token}" ]]; then
        echo "a wrong password logs in"
        return 1
    fi
    echo "ok a wrong password is refused"
}

v_admin_login() {
    admin_login
    echo "ok idm_admin logs in with its password of before"
}

# new_link <person> <file>
new_link() {
    admin_api "${ORIGIN}/v1/person/$1/_credential/_update_intent/86400" | jq -er .token >"$2"
}

# exchange <link> <body-file>: prints the HTTP status
exchange() {
    curl -sS --max-time 30 --cacert "${CA}" --connect-to "${DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" \
        -H 'Content-Type: application/json' -d "$(jq -cn --arg t "$1" '$t')" \
        -o "$2" -w '%{http_code}' "${ORIGIN}/v1/credential/_exchange_intent"
}

# The link opens, saves a password that then logs in, and does not open a second time.
use_link() {
    # use_link <person> <link-file>
    local body="${STATE}/exchange.${BASHPID}" status session
    status="$(exchange "$(cat "$2")" "${body}")"
    if [[ "${status}" != 200 ]]; then
        cat "${body}"
    fi
    expect_eq "reset link of $1 opens" 200 "${status}"
    session="$(jq -ec '.[0]' "${body}")"
    api -H 'Content-Type: application/json' \
        -d "$(jq -cn --arg p "${LINK_PW}" --argjson t "${session}" '[{password: $p}, $t]')" \
        "${ORIGIN}/v1/credential/_update" | jq -e '.can_commit == true' >/dev/null
    api -H 'Content-Type: application/json' -d "${session}" "${ORIGIN}/v1/credential/_commit"
    echo
    login_is "$1" "${LINK_PW}"
    status="$(exchange "$(cat "$2")" "${body}")"
    if [[ "${status}" == 200 ]]; then
        echo "a used link opens again"
        return 1
    fi
    echo "ok the used link does not open again (HTTP ${status})"
}

v_link_opens() {
    # v_link_opens <person>
    local body="${STATE}/exchange.${BASHPID}" status
    status="$(exchange "$(cat "${STATE}/link-$1")" "${body}")"
    if [[ "${status}" != 200 ]]; then
        cat "${body}"
    fi
    expect_eq "reset link of $1 opens" 200 "${status}"
}

# A link that does not exist must fail in another way than a refused one, or the refusal
# below proves nothing.
v_unknown_link() {
    local body="${STATE}/exchange.${BASHPID}" status
    status="$(exchange "upg-no-such-link" "${body}")"
    cat "${body}"
    echo
    if [[ "${status}" == 200 || "${status}" == 403 ]] || grep -qi cu0011 "${body}"; then
        echo "an unknown link gives HTTP ${status}, like a refused one"
        return 1
    fi
    echo "ok an unknown link gives another error (HTTP ${status})"
}

v_high_privilege_link_refused() {
    local body="${STATE}/exchange.${BASHPID}" status
    status="$(exchange "$(cat "${STATE}/link-upg_hp")" "${body}")"
    cat "${body}"
    echo
    expect_eq "link from before the upgrade, account high privilege now: HTTP status" 403 "${status}"
    grep -qi cu0011 "${body}"
    echo "ok the refusal is CU0011"
    v_unknown_link
}

# Succeeds when the guide is on, fails when it is off. Ends the check when the profile page
# has no switch, so that "off" is never read from a page that shows something else.
guide_is_on() {
    # guide_is_on <token>
    local page tag
    page="$(api -H "Authorization: Bearer $1" "${ORIGIN}/ui/profile" | tr '\n' ' ')"
    tag="$(grep -o '<input[^>]*id="tips-on"[^>]*>' <<<"${page}")" || {
        echo "no switch for the guide on the profile page"
        exit 1
    }
    [[ "${tag}" == *" checked"* ]]
}

v_guide_saved() {
    local token i
    token="$(http_password_auth upg_person "${PW}")"
    # On by default, or the test proves nothing.
    if ! guide_is_on "${token}"; then
        echo "the guide is off before anybody turned it off"
        return 1
    fi
    # A session is recorded a moment after the login. Until then the server answers 200 and
    # keeps the choice in a cookie only.
    for i in $(seq 1 50); do
        api -D "${STATE}/guide.headers" -o /dev/null -H "Authorization: Bearer ${token}" -H 'HX-Request: true' \
            -d tips=off -d moment=profile-locked "${ORIGIN}/ui/api/guide"
        if ! grep -Eiq '^set-cookie: kubidm-guide=[0-9a-f]{8}-' "${STATE}/guide.headers"; then
            break
        fi
        if [[ "${i}" -ge 50 ]]; then
            echo "the choice was never stored on the account"
            return 1
        fi
        sleep 0.2
    done
    v_guide_still_off
}

v_guide_still_off() {
    local token
    token="$(http_password_auth upg_person "${PW}")" # a new session, and no cookies
    if guide_is_on "${token}"; then
        echo "the guide is on again in a new session"
        return 1
    fi
    echo "ok the guide stays off in a new session without cookies"
}

v_new_data() {
    admin_login
    adm person create upg_after "Upgrade After"
    new_link upg_after "${STATE}/link-upg_after"
    echo "ok upg_after and a reset link for it made on the new version"
}

v_stored_upgraded() {
    local uuid
    uuid="$(jq -er .uuid "${BASE}/person-upg_person.json")"
    expect_eq "extension level of the upgraded database" "${NEW_LEVEL}" "$(level "${STATE}/upgraded.json")"
    jq -e --arg u "${uuid}" \
        '.entries[].ent.V3.attrs | select(.uuid.US == $u) | .ui_guide_hidden.BO == [true]' \
        "${STATE}/upgraded.json" >/dev/null
    echo "ok ui_guide_hidden is stored on upg_person"
    # In the entry of upg_after: links of the old release can carry an issuer too.
    jq -e 'any(.entries[].ent.V3.attrs | tostring; contains("upg_after") and contains("\"KUBIDM_ISSUED\""))' \
        "${STATE}/upgraded.json" >/dev/null
    echo "ok upg_after is stored, and its reset link records its issuer (KUBIDM_ISSUED)"
}

# The old release on the upgraded database: it must stop with an error. It can fail at
# either of two points, and the log says at which one.
v_old_refuses() {
    local rc=0
    timeout 120 docker run --name "${RUN_ID}-refused" --label "${LABEL}" -v "${VOL}:/data" \
        "${OLD_SERVER_IMAGE}" >"${STATE}/refused.log" 2>&1 || rc=$?
    docker rm -f "${RUN_ID}-refused" >/dev/null 2>&1 || true
    cp "${STATE}/refused.log" "${ARTIFACT_DIR}/containers/server-old-refused.log"
    cat "${STATE}/refused.log"
    if [[ "${rc}" -eq 0 || "${rc}" -eq 124 ]]; then
        echo "${OLD_VERSION} did not stop with an error (exit ${rc}, 124 means it kept running)"
        return 1
    fi
    if grep -q 'migrated by a newer Kubidm release' "${STATE}/refused.log"; then
        echo "RESULT ${OLD_VERSION} exits ${rc}: it names the newer release"
    elif grep -q 'unknown variant .KUBIDM_' "${STATE}/refused.log"; then
        echo "RESULT ${OLD_VERSION} exits ${rc}: it can not load the database, no word about a newer release:"
        grep -E 'unknown variant .KUBIDM_|Failed to' "${STATE}/refused.log" | head -n 8 | sed 's/^/ok   /'
    else
        echo "${OLD_VERSION} failed for another reason"
        return 1
    fi
}

v_refusal_changed_nothing() {
    dump "${NEW_SERVER_IMAGE}" after-refusal
    normalise "${STATE}/upgraded.json" >"${STATE}/upgraded.norm.json"
    normalise "${STATE}/after-refusal.json" >"${STATE}/after-refusal.norm.json"
    expect_same_file "database content" "${STATE}/upgraded.norm.json" "${STATE}/after-refusal.norm.json"
}

db_checksums() {
    docker run --rm --label "${LABEL}" -v "${VOL}:/data" "${OLD_TOOLS_IMAGE}" sh -c \
        'cd /data && for f in kubidm.db kubidm.db-wal kubidm.db-journal; do if [ -e "$f" ]; then sha256sum "$f"; fi; done'
}

# Not a check yet: 1.13.0-rc.3 and older can't restore straight over a newer database, later
# releases can. What happens is printed, so that the documentation can be held against it.
restore_over_report() {
    local rc=0
    dump "${NEW_SERVER_IMAGE}" before-restore-over >/dev/null
    db_checksums >"${STATE}/sums-before"
    offline "${OLD_SERVER_IMAGE}" database restore /data/pre-upgrade.json.gz >"${STATE}/restore-over.log" 2>&1 || rc=$?
    db_checksums >"${STATE}/sums-after"
    cp "${STATE}/restore-over.log" "${ARTIFACT_DIR}/containers/restore-over.log"

    echo "RESULT database restore of ${OLD_VERSION} over the upgraded database: exit ${rc}"
    grep -E 'unknown variant|Failed to|Unable to|was replaced by|Restore Success' "${STATE}/restore-over.log" | head -n 10 || true
    if cmp -s "${STATE}/sums-before" "${STATE}/sums-after"; then
        echo "RESULT database files: same bytes as before"
    else
        echo "RESULT database files: bytes differ"
        diff "${STATE}/sums-before" "${STATE}/sums-after" || true
    fi
    if dump "${NEW_SERVER_IMAGE}" after-restore-over >"${STATE}/after-restore-over.log" 2>&1; then
        normalise "${STATE}/before-restore-over.json" >"${STATE}/before-restore-over.norm.json"
        normalise "${STATE}/after-restore-over.json" >"${STATE}/after-restore-over.norm.json"
        if cmp -s "${STATE}/before-restore-over.norm.json" "${STATE}/after-restore-over.norm.json"; then
            echo "RESULT database content, read by the new version: unchanged"
        else
            echo "RESULT database content, read by the new version: CHANGED"
            if [[ "${rc}" -ne 0 && -n "${GITHUB_ACTIONS:-}" ]]; then
                echo "::warning::a failed restore changed the upgraded database" >&3
            fi
        fi
    else
        echo "RESULT the new version can NOT read the database any more:"
        tail -n 20 "${STATE}/after-restore-over.log"
        if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
            echo "::warning::the new version can not read the database after the restore" >&3
        fi
    fi
}

# The commands of the runbook, on this volume: see "Roll back" in
# book/src/runbooks/upgrade_kubidm.md. Keep them the same.
v_documented_rollback() {
    docker run --rm --label "${LABEL}" -v "${VOL}:/data" "${OLD_TOOLS_IMAGE}" sh -c '
        set -e
        cd /data
        mkdir upgraded
        mv kubidm.db upgraded/
        for file in kubidm.db-wal kubidm.db-shm kubidm.db-journal; do
            if [ -e "$file" ]; then mv "$file" upgraded/; fi
        done
        test -s upgraded/kubidm.db
        ls -l . upgraded'
    offline "${OLD_SERVER_IMAGE}" database restore /data/pre-upgrade.json.gz
    echo "ok the database was moved aside and the backup restored into a new one"
}

v_stored_restored() {
    dump "${OLD_SERVER_IMAGE}" restored
    expect_eq "extension level after the way back" "${OLD_LEVEL}" "$(level "${STATE}/restored.json")"
    if grep -q upg_after "${STATE}/restored.json"; then
        echo "upg_after, made after the upgrade, is still there"
        return 1
    fi
    echo "ok upg_after is gone: the restore replaced the data"
}

# ----------------------------------------------------------------------------
# Setup / seeding (fatal)
# ----------------------------------------------------------------------------
s_preflight() {
    local tool image
    for tool in docker curl jq diff awk sed timeout cmp gunzip; do
        command -v "${tool}" >/dev/null || {
            echo "missing required tool: ${tool}"
            return 1
        }
    done
    docker info >/dev/null
    for image in "${OLD_SERVER_IMAGE}" "${OLD_TOOLS_IMAGE}" "${NEW_SERVER_IMAGE}"; do
        ensure_image "${image}"
        echo "${image} -> $(docker image inspect -f '{{.Id}}' "${image}")"
    done
    docker run --rm --label "${LABEL}" "${OLD_SERVER_IMAGE}" /sbin/kubidmd version
    docker run --rm --label "${LABEL}" "${NEW_SERVER_IMAGE}" /sbin/kubidmd version
}

s_create_volume_and_config() {
    docker network create --label "${LABEL}" "${NET}" >/dev/null
    docker volume create --label "${LABEL}" "${VOL}" >/dev/null
    cat >"${WORK_DIR}/server.toml" <<EOF
version = "2"
bindaddress = "0.0.0.0:8443"
db_path = "/data/kubidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
domain = "${DOMAIN}"
origin = "${ORIGIN}"
log_level = "info"
EOF
    chmod 644 "${WORK_DIR}/server.toml"
    docker create --name "${RUN_ID}-init" --label "${LABEL}" -v "${VOL}:/data" "${OLD_SERVER_IMAGE}" >/dev/null
    docker cp "${WORK_DIR}/server.toml" "${RUN_ID}-init:/data/server.toml"
    docker rm "${RUN_ID}-init" >/dev/null
    offline "${OLD_SERVER_IMAGE}" cert-generate
    docker create --name "${RUN_ID}-certs" --label "${LABEL}" -v "${VOL}:/data" "${OLD_SERVER_IMAGE}" >/dev/null
    docker cp "${RUN_ID}-certs:/data/ca.pem" "${CA}"
    docker rm "${RUN_ID}-certs" >/dev/null
    chmod 644 "${CA}"
}

s_start_old() {
    start_server old "${OLD_SERVER_IMAGE}"
    # shellcheck disable=SC2034 # used in upgrade-test-lib.sh
    SERVER_UP=1
    docker exec "${SERVER}" /sbin/kubidmd scripting recover-account idm_admin |
        jq -er 'select(.status == "ok") | .output' >"${STATE}/idm_admin.pw"
    admin_login
}

s_seed() {
    local session name
    adm group account-policy credential-type-minimum idm_all_persons any
    for name in upg_person upg_link upg_hp upg_self; do
        adm person create "${name}" "Upgrade Test ${name}"
    done
    session="$(admin_api "${ORIGIN}/v1/person/upg_person/_credential/_update" | jq -ec '.[0]')"
    admin_api -H 'Content-Type: application/json' \
        -d "$(jq -cn --arg p "${PW}" --argjson t "${session}" '[{password: $p}, $t]')" \
        "${ORIGIN}/v1/credential/_update" | jq -e '.can_commit == true' >/dev/null
    admin_api -H 'Content-Type: application/json' -d "${session}" "${ORIGIN}/v1/credential/_commit"
    echo
    adm group create upg_group
    adm group add-members upg_group upg_person
    adm group create upg_temp
    adm group enable-temporary upg_temp --max 7d
    adm group grant-temporary upg_temp upg_person --for 6d
    adm system oauth2 create upg_rp "Upgrade RP" https://app.upgrade.test
    adm system oauth2 update-scope-map upg_rp upg_group openid profile email
    for name in upg_link upg_hp upg_self; do
        new_link "${name}" "${STATE}/link-${name}"
    done
    # Only now: the links above were made for an account that was not high privilege.
    adm group add-members idm_people_admins upg_hp
}

s_self_test() {
    local fn
    for fn in "$@"; do
        echo "## self-test ${fn}"
        # shellcheck disable=SC2086 # the function and its arguments
        ${fn}
    done
}

s_backup_old() {
    v_verify "${OLD_SERVER_IMAGE}"
    # The backup of the runbook, taken and checked as it says, and the same content as
    # plain JSON to look into.
    offline "${OLD_SERVER_IMAGE}" database backup /data/pre-upgrade.json.gz
    # It restores into a scratch database in TMPDIR, and the server image has no /tmp.
    docker run --rm --label "${LABEL}" -v "${VOL}:/data" -e TMPDIR=/data "${OLD_SERVER_IMAGE}" \
        /sbin/kubidmd database verify-backup -l full /data/pre-upgrade.json.gz
    dump "${OLD_SERVER_IMAGE}" pre-upgrade
    expect_eq "extension level of ${OLD_VERSION}" "${OLD_LEVEL}" "$(level "${STATE}/pre-upgrade.json")"
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
phase "Upgrade from ${OLD_VERSION} (${RUN_ID})"
log "old: ${OLD_SERVER_IMAGE} | ${OLD_TOOLS_IMAGE}, extension level ${OLD_LEVEL}"
log "new: ${NEW_SERVER_IMAGE}, extension level ${NEW_LEVEL}"
log "work dir: ${WORK_DIR}"
log "artifacts: ${ARTIFACT_DIR}"

phase "1. Baseline on ${OLD_VERSION} (fatal on failure)"
step "preflight: tools and images" s_preflight
step "create volume, network, server.toml and certificates" s_create_volume_and_config
step "start ${OLD_VERSION} and recover idm_admin" s_start_old
step "seed persons, groups, a temporary grant, an OAuth2 client and reset links" s_seed
step "record the baseline" capture "${BASE}"
step "self-test of the checks on ${OLD_VERSION}" s_self_test \
    v_ready "v_data_unchanged old" v_password "use_link upg_self ${STATE}/link-upg_self" \
    "v_link_opens upg_hp" v_unknown_link v_wrong_password
stop_server
step "verify and back up the stopped database" s_backup_old

phase "2. Upgrade: the new image on the same volume"
start_checked "new version starts on the data of ${OLD_VERSION}" upgraded "${NEW_SERVER_IMAGE}"
check_srv "upgraded: ready" v_ready
check_srv "upgraded: idm_admin login" v_admin_login
check_srv "upgraded: persons, groups, temporary grant, OAuth2 client, secret and keys unchanged" v_data_unchanged upgraded
check_srv "upgraded: password login" v_password
check_srv "upgraded: a reset link from before the upgrade works once" use_link upg_link "${STATE}/link-upg_link"
# A link made before extension level 8 has no issuer on record, and ends if the account is high
# privilege now. A later one ends only if its issuer may no longer reset the account, and
# idm_admin, who made this one, still may.
if ((OLD_LEVEL < 8)); then
    check_srv "upgraded: an old link of a now high privilege account is refused" v_high_privilege_link_refused
else
    check_srv "upgraded: an old link of a now high privilege account opens for its issuer" v_link_opens upg_hp
fi
check_srv "upgraded: turning the guide off is stored on the account" v_guide_saved
check_srv "upgraded: a new person and a new reset link" v_new_data
# Last on this server.
check_srv "upgraded: wrong password refused" v_wrong_password
stop_server
check "upgraded: database verifies" v_verify "${NEW_SERVER_IMAGE}"
check "upgraded: database can be dumped" dump "${NEW_SERVER_IMAGE}" upgraded
check "upgraded: extension level and new data are stored" v_stored_upgraded

phase "3. ${OLD_VERSION} on the upgraded database"
if ((OLD_LEVEL < NEW_LEVEL)); then
    check "${OLD_VERSION} refuses the upgraded database" v_old_refuses
    check "the refusal changed nothing" v_refusal_changed_nothing
else
    start_checked "${OLD_VERSION} starts on the upgraded database (same extension level)" old-again "${OLD_SERVER_IMAGE}"
    check_srv "${OLD_VERSION} again: ready" v_ready
    check_srv "${OLD_VERSION} again: persons, groups, temporary grant, OAuth2 client, secret and keys unchanged" \
        v_data_unchanged old-again
    check_srv "${OLD_VERSION} again: password login" v_password
    check_srv "${OLD_VERSION} again: the guide is still off" v_guide_still_off
    check_srv "${OLD_VERSION} again: a reset link made by the new version opens" v_link_opens upg_after
    stop_server
    check "${OLD_VERSION} again: database verifies" v_verify "${OLD_SERVER_IMAGE}"
fi
start_checked "new version starts again" upgraded-again "${NEW_SERVER_IMAGE}"
check_srv "again: ready" v_ready
check_srv "again: persons, groups, temporary grant, OAuth2 client, secret and keys unchanged" v_data_unchanged again
check_srv "again: password login" v_password
check_srv "again: the guide is still off" v_guide_still_off
stop_server

phase "4. The way back to ${OLD_VERSION}"
if ((OLD_LEVEL < NEW_LEVEL)); then
    new_check_log "restore straight over the upgraded database"
    if (restore_over_report) >"${CHECK_LOG}" 2>&1; then
        record INFO "restore straight over the upgraded database" "${CHECK_LOG}"
    else
        record INFO "restore straight over the upgraded database: the report itself failed" "${CHECK_LOG}"
    fi
else
    record "N/A" "restore straight over the upgraded database" "" \
        "${OLD_VERSION} reads it: this would undo the upgrade before the way back is tried"
fi
check "documented way back: move the database aside, restore with ${OLD_VERSION}" v_documented_rollback
start_checked "${OLD_VERSION} starts on the restored database" rolled-back "${OLD_SERVER_IMAGE}"
check_srv "rolled back: ready" v_ready
check_srv "rolled back: idm_admin login" v_admin_login
check_srv "rolled back: persons, groups, temporary grant, OAuth2 client, secret and keys as before" v_data_unchanged rolled-back
check_srv "rolled back: password login" v_password
check_srv "rolled back: the reset link used after the upgrade works again" use_link upg_link "${STATE}/link-upg_link"
stop_server
check "rolled back: database verifies" v_verify "${OLD_SERVER_IMAGE}"
check "rolled back: old extension level, data of after the upgrade gone" v_stored_restored

finish "Upgrade from ${OLD_VERSION}"
