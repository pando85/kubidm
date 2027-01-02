#!/usr/bin/env bash
# Migration of two replicating Kanidm servers, with the data of a real domain, to Kubidm.
#
# Flow:
#   1. Baseline: two Kanidm servers A and B that pull from each other, with persons (password,
#      TOTP and backup codes, unix password, SSH keys, RADIUS), nested groups, a delegated
#      administrator, policies, service accounts with API tokens, OAuth2 clients with signed-in
#      users, sessions and deleted persons. Also an own access rule, a disabled built-in rule,
#      members added to and removed from built-in groups, groups that are members of each other,
#      a deleted group and a restored one. Fatal on failure.
#   2. The documented steps (book/src/migrating-from-kanidm.md#replicated-deployments): stop both
#      and back them up, start B with the Kubidm image, make changes on B, then start A with the
#      Kubidm image. Nothing may be lost: not an entry, not a value, not a login, session or
#      token. Nobody may get back an access that was taken away.
#   3. The step for a node that doesn't converge: A refreshes itself from B.
#   4. Against the documentation, on copies of the same two Kanidm servers: A goes on serving
#      with Kanidm, and takes changes, while B already runs Kubidm. The two must refuse each
#      other, and the changes of both must be there once A runs Kubidm too.
#
# A change is always the same: a new group with a member, a person who leaves a group, a deleted
# person, a new password, a revoked API token and a session that the person ended. A delegated
# administrator makes the first four. Each change has its own objects, made in the baseline.
#
# The Kubidm image gets the volume, configuration, command names and HTTP headers of Kanidm.
# Every input can be overridden through the environment, see CONFIG in upgrade-test-lib.sh.
# test-kanidm-image-swap.sh does the same for one server, with the tools, LDAP and RADIUS images.

# shellcheck disable=SC2034 # used in the libraries
{
    TEST_NAME=kanidm-two-nodes
    # The latest Kanidm release.
    OLD_VERSION="${OLD_VERSION:-1.12.4}"
    OLD_LEVEL="${OLD_LEVEL:-none}"
    OLD_SERVER_IMAGE="${OLD_SERVER_IMAGE:-docker.io/kanidm/server:${OLD_VERSION}}"
    DAEMON=/sbin/kanidmd
    DB_FILE=kanidm.db
    AUTH_HEADER=X-KANIDM-AUTH-SESSION-ID
}
# shellcheck source=scripts/upgrade-test-nodes-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/upgrade-test-nodes-lib.sh"

TAGS=(kanidm-a kanidm-b between new-a new-b refreshed-a refreshed-b mixed-a mixed-b both-a both-b)
# One OAuth2 refresh token for each run of `access`: a refresh token works only once.
RUNS=(baseline-a baseline-b first second-a second-b refreshed both-a both-b)
UNIX_PW="Upgrade-Test-Unix-Pw-20417-k"
NEW_PW="Upgrade-Test-Changed-Pw-66120-w"
SSH_KEYS=(
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPbVFDgRdPbbZPTSCNBPc6EkbIFRNRUuMZKwbVvlnGsv laptop"
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMtLmUVkBXYUCxBvZNYzYyHhHFCzCQ7XnVU8nSyXNmaG desktop"
)
REDIRECT="https://app.upgrade.test/oauth2/result"
# The groups of upg_person that no change touches. One is new in 1.13, with every person in it.
UNCHANGED_GROUPS='.groups |= (map(select(tostring | test("upg_(new|leave)_|idm_people_self_display_name_write")
    | not)) | sort)'
# A token names each group twice, and one of them is its UUID.
CLAIMS="del(.iat, .exp, .nbf, .auth_time, .jti, .at_hash, .nonce, .updated_at, .acr, .amr)
    | .groups |= map(select(contains(\"@\"))) | ${UNCHANGED_GROUPS}"
PKCE_VERIFIER="upgrade-test-verifier-0123456789-0123456789-abcdef"

# ----------------------------------------------------------------------------
# Requests, to the node of `node`
# ----------------------------------------------------------------------------
as() {
    # as <token-file> <curl arguments...>
    local token
    token="$(cat "$1")"
    shift
    api -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' "$@"
}

# The status of a request that may fail.
status_as() {
    # status_as <token-file> <curl arguments...>
    local token
    token="$(cat "$1")"
    shift
    curl -sS --max-time 30 --cacert "${CA}" --connect-to "${DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" \
        -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' -o /dev/null -w '%{http_code}' "$@"
}

auth_step() {
    # auth_step <session or empty> <step as JSON> [curl arguments...]: prints the answer, also of an error
    local session=() body
    [[ -z "$1" ]] || session=(-H "${AUTH_HEADER}: $1")
    body="$(jq -cn --argjson s "$2" '{step: $s}')"
    shift 2
    curl -sS --max-time 30 --cacert "${CA}" --connect-to "${DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" \
        -H 'Content-Type: application/json' "${session[@]}" -d "${body}" "$@" "${ORIGIN}/v1/auth"
}

# Prints the session token, or nothing when the login is refused. After a wrong password the
# server refuses every login of the account for a moment: that is no answer yet.
login() {
    # login <person> <mechanism> <credential as JSON>...
    local deadline=$((SECONDS + 20)) out
    while ((SECONDS < deadline)); do
        out="$(login_once "$@")"
        if ! grep -q 'temporarily locked' <<<"${out}"; then
            echo "$1: $(jq -c '.state | del(.success)' <<<"${out}")" >&2
            jq -r '.state.success // empty' <<<"${out}"
            return 0
        fi
        sleep 0.3
    done
    echo "$1 is still locked"
    return 1
}

login_once() {
    local hdr="${STATE}/login-headers.${BASHPID}" mechanism="$2" sid out credential
    out="$(auth_step "" "$(jq -cn --arg u "$1" '{init2: {username: $u, issue: "token", privileged: true}}')" -D "${hdr}")"
    sid="$(awk -F': ' -v h="${AUTH_HEADER}" 'tolower($1) == tolower(h) { print $2 }' "${hdr}" | tr -d '\r')"
    shift 2
    if jq -e '.state.choose?' <<<"${out}" >/dev/null; then
        out="$(auth_step "${sid}" "{\"begin\":\"${mechanism}\"}")"
        for credential in "$@"; do
            jq -e '.state.continue?' <<<"${out}" >/dev/null || break
            out="$(auth_step "${sid}" "{\"cred\":${credential}}")"
        done
    fi
    # An unknown account is a plain text, everything else has a state.
    jq -ce 'if type == "string" then {state: {refused: .}} else select(.state) end' <<<"${out}"
}

password() { jq -cn --arg p "$1" '{password: $p}'; }

logs_in() {
    # logs_in <person> <password> [uuid]
    local token="${STATE}/logs-in.${BASHPID}" uuid
    login "$1" password "$(password "$2")" >"${token}"
    uuid="$(as "${token}" "${ORIGIN}/v1/self" | jq -er '.youare.attrs.uuid[0]')"
    expect_eq "$1 logs in, uuid" "${3:-${uuid}}" "${uuid}"
}

# The current code of a TOTP secret, as the server gave it when it was set up.
totp() {
    python3 - "$1" <<'PY'
import hashlib, hmac, json, struct, sys, time

secret = json.load(open(sys.argv[1]))
counter = struct.pack(">Q", int(time.time()) // secret["step"])
digest = hmac.new(bytes(secret["secret"]), counter, getattr(hashlib, secret["algo"].lower())).digest()
offset = digest[-1] & 15
print((struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 10 ** secret["digits"])
PY
}

mfa_login() {
    login upg_admin passwordmfa "{\"totp\":$(totp "${STATE}/totp.json")}" "$(password "${PW}")"
}

backup_code_login() {
    # backup_code_login <number>
    login upg_admin passwordbackupcode "$(jq -c --argjson n "$1" '{backupcode: .[$n]}' "${STATE}/backup-codes.json")" \
        "$(password "${PW}")"
}

# The delegated administrator, with one session for each node (see admin_login).
delegate() {
    DELEGATE="${STATE}/${SERVER}.delegate"
    if [[ ! -s "${DELEGATE}" || "$(token_status "${DELEGATE}")" != 200 ]]; then
        mfa_login >"${DELEGATE}"
    fi
    [[ -s "${DELEGATE}" ]]
}

set_credentials() {
    # set_credentials <token-file> <person> <request as JSON>...: prints the last answer
    local session request out by="$1" person="$2"
    shift 2
    session="$(as "${by}" "${ORIGIN}/v1/person/${person}/_credential/_update" | jq -ec '.[0]')"
    for request in "$@"; do
        if [[ "${request}" == totp ]]; then
            as "${by}" -d "$(jq -cn --argjson t "${session}" '["totpgenerate", $t]')" \
                "${ORIGIN}/v1/credential/_update" | jq -e '.mfaregstate.TotpCheck' >"${STATE}/totp.json"
            request="{\"totpverify\":[$(totp "${STATE}/totp.json"),\"phone\"]}"
        fi
        out="$(as "${by}" -d "$(jq -cn --argjson r "${request}" --argjson t "${session}" '[$r, $t]')" \
            "${ORIGIN}/v1/credential/_update")"
    done
    jq -e '.can_commit == true' <<<"${out}" >/dev/null
    as "${by}" -d "${session}" "${ORIGIN}/v1/credential/_commit" >&2
    echo "${out}"
}

# ----------------------------------------------------------------------------
# OAuth2
# ----------------------------------------------------------------------------
# Signs upg_person in to a client with the code flow, and prints the answer with the tokens.
oauth2_sign_in() {
    # oauth2_sign_in <client> [secret]
    local request out headers="${STATE}/oauth2-headers.${BASHPID}" code challenge client
    challenge="$(printf %s "${PKCE_VERIFIER}" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
    request="$(jq -cn --arg c "$1" --arg r "${REDIRECT}" --arg p "${challenge}" '{response_type: "code",
        client_id: $c, redirect_uri: $r, scope: "openid profile email groups", state: "st", nonce: "no",
        code_challenge: $p, code_challenge_method: "S256"}')"
    out="$(as "${STATE}/session-keep" -D "${headers}" -d "${request}" "${ORIGIN}/oauth2/authorise")"
    if jq -e '.ConsentRequested' <<<"${out}" >/dev/null; then
        as "${STATE}/session-keep" -D "${headers}" -d "$(jq -c '.ConsentRequested.consent_token' <<<"${out}")" \
            "${ORIGIN}/oauth2/authorise/permit" >&2
    fi
    code="$(tr -d '\r' <"${headers}" | sed -n 's/^location: .*[?&]code=\([^&]*\).*/\1/ip')"
    [[ -n "${code}" ]]
    client=(--data-urlencode "client_id=$1")
    [[ -z "${2:-}" ]] || client=(-u "$1:$2")
    api "${client[@]}" -d grant_type=authorization_code --data-urlencode "code@"<(printf %s "${code}") \
        --data-urlencode "redirect_uri=${REDIRECT}" --data-urlencode "code_verifier=${PKCE_VERIFIER}" \
        "${ORIGIN}/oauth2/token"
}

# The payload of a JWS from standard input.
claims() {
    jq -Rer 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/")
        | . + ("===="[:((4 - length % 4) % 4)]) | @base64d | fromjson'
}

v_oauth2() {
    # v_oauth2 <node> <run>
    local secret out
    secret="$(cat "${STATE}/oauth2-secret")"
    api -u "upg_app:${secret}" -d grant_type=client_credentials "${ORIGIN}/oauth2/token" |
        jq -e '.access_token | length > 0' >/dev/null
    echo "ok $1: the client secret of upg_app"
    out="$(api -u "upg_app:${secret}" --data-urlencode "token=$(jq -r .access_token "${STATE}/oauth2-$2.json")" \
        "${ORIGIN}/oauth2/token/introspect")"
    expect_eq "$1: access token from before" true "$(jq -c .active <<<"${out}")"
    out="$(api -u "upg_app:${secret}" -d grant_type=refresh_token \
        --data-urlencode "refresh_token=$(jq -r .refresh_token "${STATE}/oauth2-$2.json")" "${ORIGIN}/oauth2/token")"
    jq -r .id_token <<<"${out}" | claims | jq -S "${CLAIMS}" \
        >"${STATE}/claims.$1"
    if [[ ! -e "${BASE}/claims.json" ]]; then
        cp "${STATE}/claims.$1" "${BASE}/claims.json"
    fi
    expect_same_file "$1: signed-in user refreshes, claims" "${BASE}/claims.json" "${STATE}/claims.$1"
    api "${ORIGIN}/oauth2/openid/upg_app/public_key.jwk" | jq -S '.keys | sort_by(.kid)' >"${STATE}/jwks.$1"
    expect_same_file "$1: signing keys" "${BASE}/jwks.json" "${STATE}/jwks.$1"
    oauth2_sign_in upg_app "${secret}" | jq -e .id_token >/dev/null
    oauth2_sign_in upg_spa | jq -e .id_token >/dev/null
    echo "ok $1: new sign-ins to upg_app (secret) and upg_spa (public)"
}

# ----------------------------------------------------------------------------
# Access: who gets in, with what, and who doesn't
# ----------------------------------------------------------------------------
v_login() {
    # v_login <node>
    logs_in upg_person "${PW}" "$(jq -r .uuid "${BASE}/upg_person.json")"
    expect_eq "$1: wrong password" "" "$(login upg_person password "$(password wrong-password-1)")"
    [[ -n "$(mfa_login)" ]]
    echo "ok $1: password and TOTP"
    expect_eq "$1: password without TOTP" "" "$(login upg_admin password "$(password "${PW}")")"
    expect_eq "$1: used backup code" "" "$(backup_code_login 0)"
    expect_eq "$1: expired person" "" "$(login upg_expired password "$(password "${PW}")")"
    expect_eq "$1: deleted person" "" "$(login upg_trashed password "$(password "${PW}")")"
}

v_tokens() {
    # v_tokens <node>
    expect_eq "$1: session of upg_person" 200 "$(token_status "${STATE}/session-keep")"
    admin_login
    expect_eq "$1: both API tokens on record" "true true" "$(api_token_known ro) $(api_token_known rw)"
    expect_eq "$1: read-only API token" 200 "$(token_status "${STATE}/token-ro")"
    expect_eq "$1: read-write API token" 200 "$(token_status "${STATE}/token-rw")"
    expect_eq "$1: an API token writes" 200 "$(status_as "${STATE}/token-rw" -X PUT -d '["Owned by the CI"]' \
        "${ORIGIN}/v1/group/upg_ci/_attr/description")"
    expect_eq "$1: the read-only one doesn't" 403 "$(status_as "${STATE}/token-ro" -X PUT -d '["x"]' \
        "${ORIGIN}/v1/group/upg_ci/_attr/description")"
}

v_unix() {
    # v_unix <node>
    local auth="${ORIGIN}/v1/account/upg_person/_unix/_auth"
    as "${STATE}/token-ro" "${ORIGIN}/v1/account/upg_person/_ssh_pubkeys" | jq -S 'sort' >"${STATE}/ssh.$1"
    as "${STATE}/token-ro" "${ORIGIN}/v1/account/upg_person/_unix/_token" | jq -S "${UNCHANGED_GROUPS}" \
        >"${STATE}/unix.$1"
    as "${STATE}/token-ro" "${ORIGIN}/v1/account/upg_person/_radius/_token" | jq -S "${UNCHANGED_GROUPS}" \
        >"${STATE}/radius.$1"
    local f
    for f in ssh unix radius; do
        if [[ ! -e "${BASE}/${f}.json" ]]; then
            cp "${STATE}/${f}.$1" "${BASE}/${f}.json"
        fi
        jq -e 'length > 0' "${BASE}/${f}.json" >/dev/null
        expect_same_file "$1: ${f} token" "${BASE}/${f}.json" "${STATE}/${f}.$1"
    done
    expect_eq "$1: unix password" "upg_person" \
        "$(as "${STATE}/token-ro" -d "$(jq -cn --arg p "${UNIX_PW}" '{value: $p}')" "${auth}" | jq -r '.name')"
    expect_eq "$1: wrong unix password" null \
        "$(as "${STATE}/token-ro" -d '{"value":"wrong-password-1"}' "${auth}" | jq -c .)"
}

v_rights() {
    # v_rights <node>: what the delegated administrator may do, and a plain person not.
    local target="${ORIGIN}/v1/person/upg_expired/_attr/legalname"
    delegate
    expect_eq "$1: the delegated administrator edits a person" 200 \
        "$(status_as "${DELEGATE}" -X PUT -d '["Former Colleague"]' "${target}")"
    login upg_person password "$(password "${PW}")" >"${STATE}/plain.$1"
    [[ "$(status_as "${STATE}/plain.$1" -X PUT -d '["Hacked"]' "${target}")" =~ ^40[34]$ ]]
    echo "ok $1: a plain person may not"
    expect_eq "$1: a person may not change the own display name (removed right)" 403 \
        "$(status_as "${STATE}/plain.$1" -X PUT -d '["Changed"]' "${ORIGIN}/v1/person/upg_person/_attr/displayname")"
}

# ----------------------------------------------------------------------------
# Access rules, built-in groups and groups of groups
# ----------------------------------------------------------------------------
# A new session of `admin`, a system administrator: who may read every group and access rule.
system_login() {
    login admin password "$(password "$(cat "${STATE}/admin.pw")")"
}

# A request that must be refused. The server says 404 if the account can't even see the entry.
expect_refused() {
    # expect_refused <what> <token-file> <curl arguments...>
    local what="$1" status
    shift
    status="$(status_as "$@")"
    if [[ ! "${status}" =~ ^40[34]$ ]]; then
        echo "MISMATCH ${what}: expected 403 or 404, got ${status}"
        return 1
    fi
    echo "ok ${what}: ${status}"
}

# The upg_ names in a list of an entry, without the domain.
names() {
    # names <person|group> <name> <attribute>
    get_entry "$1" "$2" | jq -r --arg a "$3" \
        '[(.attrs[$a] // [])[] | split("@")[0] | select(startswith("upg_"))] | sort | join(" ")'
}

# The rule is for upg_loop_b and its scope are the members of upg_ruled_scope. It grants reading
# and changing their description.
v_own_rule() {
    # v_own_rule <node>
    local ruled="${STATE}/ruled.$1" plain="${STATE}/not-ruled.$1" group="${ORIGIN}/v1/group"
    login upg_ruled password "$(password "${PW}")" >"${ruled}"
    expect_eq "$1: the own access rule grants: a group in its scope" 200 \
        "$(status_as "${ruled}" -X PUT -d '["Ruled"]' "${group}/upg_ruled_group/_attr/description")"
    expect_refused "$1: not a group outside of it" "${ruled}" -X PUT -d '["Ruled"]' \
        "${group}/upg_unruled_group/_attr/description"
    expect_refused "$1: not another attribute" "${ruled}" -X PUT -d '["upg_ruled"]' \
        "${group}/upg_ruled_group/_attr/member"
    login upg_person password "$(password "${PW}")" >"${plain}"
    expect_refused "$1: not a person whom the rule is not for" "${plain}" -X PUT -d '["Hacked"]' \
        "${group}/upg_ruled_group/_attr/description"
}

v_disabled_rule() {
    # v_disabled_rule <node>
    local sysadmin="${STATE}/system.$1" out
    system_login >"${sysadmin}"
    expect_refused "$1: what the disabled idm_acp_domain_admin granted" "${sysadmin}" -X PUT -d '["Renamed"]' \
        "${ORIGIN}/v1/domain/_attr/domain_display_name"
    out="$(as "${sysadmin}" -d '{"filter":{"eq":["name","idm_acp_domain_admin"]}}' "${ORIGIN}/v1/raw/search")"
    expect_eq "$1: idm_acp_domain_admin is disabled" '["false"]' "$(jq -c '.entries[0].attrs.acp_enable' <<<"${out}")"
}

# upg_desk was added to idm_service_desk, upg_vips to idm_high_privilege, and upg_former_vips was
# added to it and removed again. The service desk may not touch who is in idm_high_privilege.
v_builtin_groups() {
    # v_builtin_groups <node>
    local sysadmin="${STATE}/system.$1" desk="${STATE}/desk.$1" person="${ORIGIN}/v1/person"
    local expiry='["2099-01-01T00:00:00Z"]'
    system_login >"${sysadmin}"
    expect_eq "$1: own groups in idm_high_privilege" upg_vips \
        "$(ADMIN="$(cat "${sysadmin}")" names group idm_high_privilege member)"
    login upg_desk password "$(password "${PW}")" >"${desk}"
    expect_eq "$1: the service desk changes a person who left idm_high_privilege" 200 \
        "$(status_as "${desk}" -X PUT -d "${expiry}" "${person}/upg_former_vip/_attr/account_expire")"
    expect_refused "$1: but not one who is in it" "${desk}" -X PUT -d "${expiry}" \
        "${person}/upg_vip/_attr/account_expire"
}

# upg_loop_a, upg_loop_b and upg_loop_c are members of each other, and upg_ruled is in the first
# one. upg_ruled was also in upg_gone, which is deleted, and in upg_back, which is restored.
v_groups() {
    # v_groups <node>
    local group loop="upg_loop_a upg_loop_b upg_loop_c"
    admin_login
    expect_eq "$1: groups of upg_ruled" "upg_back upg_back_holder ${loop}" "$(names person upg_ruled memberof)"
    for group in ${loop}; do
        expect_eq "$1: groups of ${group}, itself included" "${loop}" "$(names group "${group}" memberof)"
    done
    expect_eq "$1: members of the restored upg_back" upg_ruled "$(names group upg_back member)"
    expect_eq "$1: deleted group upg_gone" null "$(get_entry group upg_gone | jq -c .)"
    expect_eq "$1: members of upg_gone_holder" "" "$(names group upg_gone_holder member)"
}

access() {
    # access <node> <run>
    node "$1"
    v_login "$1"
    v_tokens "$1"
    v_unix "$1"
    v_rights "$1"
    v_oauth2 "$1" "$2"
    v_own_rule "$1"
    v_disabled_rule "$1"
    v_builtin_groups "$1"
    v_groups "$1"
}

# ----------------------------------------------------------------------------
# A change, and whether it has arrived
# ----------------------------------------------------------------------------
# Each change has a service account of its own, so that each revoked token is one change. If two
# Kanidm servers that don't reach each other revoke two tokens of one account, only the later change
# of its token list stays. Kubidm keeps both, see the unit tests in repl/tests/api_tokens.rs.
account_of() {
    case "$1" in
        ro | rw) echo upg_svc ;;
        *) echo "upg_svc_$1" ;;
    esac
}

# Is the API token on record? A server takes a new token for five minutes without that, so that
# replication has time to bring it: a request with the token proves nothing here.
api_token_known() {
    # api_token_known <label>
    admin_api "${ORIGIN}/v1/service_account/$(account_of "$1")/_api_token" |
        jq -c --arg id "$(cat "${STATE}/token-id-$1")" 'any(.[]; .token_id == $id)'
}

before_change() {
    # before_change <node> <tag>
    node "$1"
    admin_login
    expect_eq "$1: group upg_new_$2" null "$(get_entry group "upg_new_$2" | jq -c .)"
    expect_eq "$1: members of upg_leave_$2" "[\"upg_person@${DOMAIN}\"]" \
        "$(get_entry group "upg_leave_$2" | jq -c '.attrs.member')"
    expect_eq "$1: person upg_del_$2" "upg_del_$2" "$(get_entry person "upg_del_$2" | jq -r '.attrs.name[0]')"
    expect_eq "$1: person upg_pw_$2" "upg_pw_$2" "$(get_entry person "upg_pw_$2" | jq -r '.attrs.name[0]')"
    expect_eq "$1: API token $2" true "$(api_token_known "$2")"
    expect_eq "$1: session $2" 200 "$(token_status "${STATE}/session-$2")"
}

change() {
    # change <node> <tag>
    node "$1"
    admin_login
    delegate
    as "${DELEGATE}" -d "{\"attrs\":{\"name\":[\"upg_new_$2\"]}}" "${ORIGIN}/v1/group"
    as "${DELEGATE}" -d '["upg_person"]' "${ORIGIN}/v1/group/upg_new_$2/_attr/member"
    as "${DELEGATE}" -X DELETE -d '["upg_person"]' "${ORIGIN}/v1/group/upg_leave_$2/_attr/member"
    as "${DELEGATE}" -X DELETE "${ORIGIN}/v1/person/upg_del_$2"
    set_credentials "${DELEGATE}" "upg_pw_$2" "$(password "${NEW_PW}")" >/dev/null
    admin_api -X DELETE "${ORIGIN}/v1/service_account/upg_svc_$2/_api_token/$(cat "${STATE}/token-id-$2")"
    api -H "Authorization: Bearer $(cat "${STATE}/session-$2")" "${ORIGIN}/v1/logout"
    echo
    echo "$2" >>"${CHANGED}"
}

has_change() {
    # has_change <node> <tag>
    node "$1"
    admin_login
    expect_eq "$1: members of upg_new_$2" "[\"upg_person@${DOMAIN}\"]" \
        "$(get_entry group "upg_new_$2" | jq -c '.attrs.member')"
    expect_eq "$1: members of upg_leave_$2" null "$(get_entry group "upg_leave_$2" | jq -c '.attrs.member')"
    expect_eq "$1: groups of upg_person" "true false" "$(get_entry person upg_person |
        jq -r --arg n "upg_new_$2@${DOMAIN}" --arg l "upg_leave_$2@${DOMAIN}" \
            '.attrs.memberof | "\(any(.[]; . == $n)) \(any(.[]; . == $l))"')"
    expect_eq "$1: deleted person upg_del_$2" null "$(get_entry person "upg_del_$2" | jq -c .)"
    expect_eq "$1: revoked API token $2" false "$(api_token_known "$2")"
    expect_eq "$1: ended session $2" 401 "$(token_status "${STATE}/session-$2")"
    expect_eq "$1: old password of upg_pw_$2" "" "$(login "upg_pw_$2" password "$(password "${PW}")")"
    logs_in "upg_pw_$2" "${NEW_PW}"
}

change_arrives() {
    # change_arrives <from> <tag>
    change "$1" "$2"
    wait_until "${ARRIVE_TIMEOUT}" has_change "$(other "$1")" "$2"
}

# Every change so far is there: nothing was lost or came back.
all_changes() {
    # all_changes <nodes>
    local n tag
    for n in $1; do
        while read -r tag; do
            wait_until "${ARRIVE_TIMEOUT}" has_change "${n}" "${tag}"
        done <"${CHANGED}"
    done
}

# ----------------------------------------------------------------------------
# Data
# ----------------------------------------------------------------------------
# The documented backup, of the stopped Kanidm server. It is also what the rest compares with.
v_backup() {
    # v_backup <node>
    node "$1"
    dump "${OLD_SERVER_IMAGE}" "kanidm-$1"
    echo "ok node $1: $(jq '.entries | length' "${STATE}/kanidm-$1.json") entries in the backup"
}

# Every entry and value of the Kanidm backup is still there.
v_nothing_lost() {
    # v_nothing_lost <node>
    node "$1"
    dump "${NEW_SERVER_IMAGE}" "kubidm-$1"
    expect_eq "extension level of $1" "${NEW_LEVEL}" "$(level "${STATE}/kubidm-$1.json")"
    python3 - "${STATE}/kanidm-$1.json" "${STATE}/kubidm-$1.json" <<'PY'
import json, sys

old, new = (
    {e["ent"]["V3"]["attrs"]["uuid"]["US"]: e["ent"]["V3"]["attrs"] for e in json.load(open(f))["entries"]}
    for f in sys.argv[1:]
)


recycled = {u for u, attrs in old.items() if "recycled" in json.dumps(attrs["class"])}


def normal(value):
    # Sets are written in any order.
    if isinstance(value, dict):
        return {k: normal(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted((normal(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    return value


def changes_with_versions(uuid, attr):
    # What a server writes itself: change IDs, and the texts and rules of its built-in entries.
    # The members and policies of those are of the administrators.
    builtin = uuid.startswith("00000000-0000-0000-0000-")
    return attr == "last_modified_cid" or builtin and (attr in ("description", "version") or attr.startswith("acp_"))


def values(attr):
    ((_, content),) = normal(attr).items()
    if isinstance(content, list):
        return {json.dumps(v, sort_keys=True) for v in content}
    return {json.dumps(content, sort_keys=True)}


lost = 0
for uuid, attrs in sorted(old.items()):
    name = json.dumps(attrs.get("name", attrs.get("class")))
    if uuid not in new:
        lost += 1
        print(f"LOST entry {uuid} {name}")
        continue
    for attr, content in sorted(attrs.items()):
        gone = values(content) - values(new[uuid].get(attr, {"": []}))
        if attr == "dynmember":
            # Kanidm keeps a deleted person in them until the next change.
            gone -= {json.dumps(u) for u in recycled}
        if gone and not changes_with_versions(uuid, attr):
            lost += 1
            print(f"LOST {uuid} {name} {attr}: {sorted(gone)}"[:600])
if lost:
    sys.exit(1)
print(f"ok {len(old)} entries of Kanidm, none lost a value; {len(new)} entries now")
PY
}

copy_volume() {
    # copy_volume <from> <to>
    local n
    docker volume create --label "${LABEL}" "$2" >/dev/null
    for n in "$1" "$2"; do
        docker create --name "$n-cp" --label "${LABEL}" -v "$n:/data" "${OLD_SERVER_IMAGE}" >/dev/null
    done
    docker cp "$1-cp:/data/." - | docker cp - "$2-cp:/data"
    docker rm "$1-cp" "$2-cp" >/dev/null
}

v_revive() {
    # v_revive <node>
    local id
    node "$1"
    login admin password "$(password "$(cat "${STATE}/admin.pw")")" >"${STATE}/sysadmin"
    id="$(cat "${STATE}/trashed-id")"
    # Not idm_admin: the recycle bin belongs to the system administrators.
    as "${STATE}/sysadmin" -X POST "${ORIGIN}/v1/recycle_bin/${id}/_revive"
    logs_in upg_trashed "${PW}" "${id}"
}

v_refresh_documented() {
    # v_refresh_documented <node>
    node "$1"
    timeout 90 docker exec "${SERVER}" "${DAEMON}" refresh-replication-consumer \
        --i-want-to-refresh-this-servers-database 2>&1
    wait_until "${ARRIVE_TIMEOUT}" refresh_logged "$1"
}

refresh_logged() {
    [[ "$(log_count "$1" 'Replication refresh was successful')" -gt 0 ]]
    echo "ok node $1 logged a successful refresh"
}

# Restores the group that was deleted with Kanidm.
v_revive_group() {
    # v_revive_group <node>
    local sysadmin="${STATE}/system.$1"
    node "$1"
    system_login >"${sysadmin}"
    as "${sysadmin}" -X POST "${ORIGIN}/v1/recycle_bin/$(cat "${STATE}/gone-id")/_revive"
    admin_login
    expect_eq "$1: members of the restored upg_gone" upg_ruled "$(names group upg_gone member)"
    expect_eq "$1: members of upg_gone_holder" upg_gone "$(names group upg_gone_holder member)"
    expect_eq "$1: groups of upg_ruled" \
        "upg_back upg_back_holder upg_gone upg_gone_holder upg_loop_a upg_loop_b upg_loop_c" \
        "$(names person upg_ruled memberof)"
}

# Members of a built-in group: idm_unix_admins, whose entry each server writes again when it
# starts with a new version.
member_added() {
    # member_added <node> <member>
    node "$1"
    admin_login
    admin_api -d "[\"$2\"]" "${ORIGIN}/v1/group/idm_unix_admins/_attr/member"
}

member_removed() {
    # member_removed <node> <member>
    node "$1"
    admin_login
    admin_api -X DELETE -d "[\"$2\"]" "${ORIGIN}/v1/group/idm_unix_admins/_attr/member"
}

is_member() {
    # is_member <node> <member> <true or false>
    node "$1"
    admin_login
    expect_eq "$1: $2 in idm_unix_admins" "$3" "$(get_entry group idm_unix_admins |
        jq --arg m "$2@${DOMAIN}" '(.attrs.member // []) | any(.[]; . == $m)')"
}

members_are() {
    # members_are <member> <true or false>: on both servers
    wait_until "${ARRIVE_TIMEOUT}" is_member a "$@"
    wait_until "${ARRIVE_TIMEOUT}" is_member b "$@"
}

# idm_admins is a default member of idm_unix_admins. The migration adds it again, see "Default
# members of built-in groups" in the migration guide. That is documented behaviour, as is this:
remove_default_member() {
    member_removed a idm_admins
    members_are idm_admins false
}

# A release candidate or devel build repeats the migration of its domain level at every start, and
# adds the default member again each time. A stable release does not.
default_member_after_restart() {
    local version added=false
    version="$(docker run --rm --label "${LABEL}" "${NEW_SERVER_IMAGE}" "${DAEMON}" version | awk '{ print $2 }')"
    [[ -n "${version}" ]]
    echo "version of ${NEW_SERVER_IMAGE}: ${version}"
    [[ "${version}" != *-* ]] || added=true
    members_are idm_admins "${added}"
}

v_disabled_rules() {
    local n
    for n in a b; do
        node "${n}"
        v_disabled_rule "${n}"
    done
}

pull_refused() {
    # pull_refused <node>
    [[ "$(log_count "$1" 'Unable to proceed with consumer incremental')" -gt 0 ]]
    echo "ok node $1 refuses the changes of the other product"
}

# ----------------------------------------------------------------------------
# Setup / seeding (fatal)
# ----------------------------------------------------------------------------
s_preflight() {
    local tool image
    for tool in docker curl jq python3 openssl diff awk sed timeout gunzip; do
        command -v "${tool}" >/dev/null || {
            echo "missing required tool: ${tool}"
            return 1
        }
    done
    docker info >/dev/null
    for image in "${OLD_SERVER_IMAGE}" "${NEW_SERVER_IMAGE}"; do
        ensure_image "${image}"
        echo "${image} -> $(docker image inspect -f '{{.Id}}' "${image}")"
        docker run --rm --label "${LABEL}" "${image}" "${DAEMON}" version
    done
}

new_person() {
    # new_person <name>: with the password PW
    admin_api -d "$(jq -cn --arg n "$1" '{attrs: {name: [$n], displayname: ["Person " + $n]}}')" "${ORIGIN}/v1/person"
    set_credentials "${ADMIN_FILE}" "$1" "$(password "${PW}")" >/dev/null
}

new_group() {
    # new_group <name> [member...]
    local name="$1"
    shift
    admin_api -d "{\"attrs\":{\"name\":[\"${name}\"]}}" "${ORIGIN}/v1/group"
    if (($# > 0)); then
        admin_api -d "$(jq -cn '$ARGS.positional' --args "$@")" "${ORIGIN}/v1/group/${name}/_attr/member"
    fi
}

new_service_account() {
    admin_api -d "{\"attrs\":{\"name\":[\"$1\"],\"displayname\":[\"CI\"],\"entry_managed_by\":[\"idm_admin\"]}}" \
        "${ORIGIN}/v1/service_account"
}

new_api_token() {
    # new_api_token <label> <read-write: true or false>
    admin_api -d "{\"label\":\"$1\",\"expiry\":null,\"read_write\":$2}" "${ORIGIN}/v1/service_account/$(account_of "$1")/_api_token" |
        jq -er . >"${STATE}/token-$1"
    claims <"${STATE}/token-$1" | jq -er .token_id >"${STATE}/token-id-$1"
}

s_seed_people() {
    local tag key
    node a
    docker exec "${SERVER}" "${DAEMON}" scripting recover-account admin |
        jq -er 'select(.status == "ok") | .output' >"${STATE}/admin.pw"
    admin_login
    ADMIN_FILE="${STATE}/${SERVER}.admin"
    # Persons need MFA by default.
    admin_api -X PUT -d '["any"]' "${ORIGIN}/v1/group/idm_all_persons/_attr/credential_type_minimum"
    for tag in person admin expired trashed ruled desk vip former_vip "${TAGS[@]/#/del_}" "${TAGS[@]/#/pw_}"; do
        new_person "upg_${tag}"
    done
    admin_api -X PUT -d '["Upgrade Person"]' "${ORIGIN}/v1/person/upg_person/_attr/legalname"
    admin_api -X PUT -d '["person@upgrade.test","alias@upgrade.test"]' "${ORIGIN}/v1/person/upg_person/_attr/mail"
    admin_api -d '{"gidnumber":12345,"shell":"/bin/zsh"}' "${ORIGIN}/v1/person/upg_person/_unix"
    admin_api -X PUT -d "$(jq -cn --arg p "${UNIX_PW}" '{value: $p}')" "${ORIGIN}/v1/person/upg_person/_unix/_credential"
    for key in "${SSH_KEYS[@]}"; do
        admin_api -d "$(jq -cn --arg k "${key}" '[($k | split(" ")[2]), $k]')" "${ORIGIN}/v1/person/upg_person/_ssh_pubkeys"
    done
    admin_api -X POST "${ORIGIN}/v1/person/upg_person/_radius" >/dev/null
    admin_api -X PUT -d '["2020-01-01T00:00:00Z"]' "${ORIGIN}/v1/person/upg_expired/_attr/account_expire"
    get_entry person upg_trashed | jq -er '.attrs.uuid[0]' >"${STATE}/trashed-id"
    admin_api -X DELETE "${ORIGIN}/v1/person/upg_trashed"
    get_entry person upg_person | jq -e '{uuid: .attrs.uuid[0]}' >"${BASE}/upg_person.json"
    set_credentials "${ADMIN_FILE}" upg_admin totp '"backupcodegenerate"' |
        jq -e '.mfaregstate.BackupCodes' >"${STATE}/backup-codes.json"
}

s_seed_groups() {
    local tag
    node a
    admin_login
    new_group upg_team upg_person
    admin_api -d '{"gidnumber":23456}' "${ORIGIN}/v1/group/upg_team/_unix"
    new_group upg_company upg_team
    admin_api -d '["account_policy"]' "${ORIGIN}/v1/group/upg_company/_attr/class"
    admin_api -X PUT -d '["7200"]' "${ORIGIN}/v1/group/upg_company/_attr/authsession_expiry"
    new_group upg_helpdesk upg_admin
    new_group upg_former_admins upg_expired
    new_group upg_new_admins upg_expired
    member_added a upg_former_admins
    for tag in idm_people_admins idm_group_admins; do
        admin_api -d '["upg_helpdesk"]' "${ORIGIN}/v1/group/${tag}/_attr/member"
    done
    # Persons may change their own names, unless this group has no members.
    admin_api -X DELETE -d '["idm_all_persons"]' "${ORIGIN}/v1/group/idm_people_self_name_write/_attr/member"
    for tag in "${TAGS[@]}"; do
        new_group "upg_leave_${tag}" upg_person
    done
    new_service_account upg_svc
    admin_api -d '["upg_svc"]' "${ORIGIN}/v1/group/idm_radius_servers/_attr/member"
    admin_api -d '["upg_svc"]' "${ORIGIN}/v1/group/idm_unix_authentication_read/_attr/member"
    admin_api -d '{"attrs":{"name":["upg_ci"],"entry_managed_by":["upg_svc"]}}' "${ORIGIN}/v1/group"
    new_api_token ro false
    new_api_token rw true
    for tag in "${TAGS[@]}"; do
        new_service_account "upg_svc_${tag}"
        new_api_token "${tag}" false
    done
}

# Kanidm's API refuses a receiver and a target for an access rule, and any change of a built-in
# rule. So the own rule is created without both, and s_rules_into_database does the rest.
s_seed_rules() {
    local sysadmin="${STATE}/sysadmin-seed" rule group id
    node a
    admin_login
    system_login >"${sysadmin}"

    new_group upg_loop_a upg_ruled
    new_group upg_loop_c upg_loop_a
    new_group upg_loop_b upg_loop_c
    admin_api -d '["upg_loop_b"]' "${ORIGIN}/v1/group/upg_loop_a/_attr/member"
    new_group upg_ruled_group
    new_group upg_ruled_scope upg_ruled_group
    new_group upg_unruled_group

    rule="$(jq -cn '{class: ["access_control_profile", "access_control_search", "access_control_modify"],
        name: ["upg_rule"], description: ["Descriptions of the ruled groups"],
        acp_search_attr: ["class", "name", "uuid", "description"],
        acp_modify_presentattr: ["description"], acp_modify_removedattr: ["description"]}')"
    expect_refused "a receiver for an own rule, with the API of Kanidm" "${sysadmin}" -d "$(jq -cn --argjson r "${rule}" \
        '{entries: [{attrs: ($r | .class += ["access_control_receiver_group"] | .acp_receiver_group = ["upg_loop_b"])}]}')" \
        "${ORIGIN}/v1/raw/create"
    as "${sysadmin}" -d "$(jq -cn --argjson r "${rule}" '{entries: [{attrs: $r}]}')" "${ORIGIN}/v1/raw/create"

    # The built-in rule that gets disabled grants this.
    as "${sysadmin}" -X PUT -d '["Upgrade Test"]' "${ORIGIN}/v1/domain/_attr/domain_display_name"
    expect_refused "disabling a built-in rule, with the API of Kanidm" "${sysadmin}" -d \
        '{"filter":{"eq":["name","idm_acp_domain_admin"]},"modlist":{"mods":[{"present":["acp_enable","false"]}]}}' \
        "${ORIGIN}/v1/raw/modify"

    new_group upg_vips upg_vip
    new_group upg_former_vips upg_former_vip
    admin_api -d '["upg_desk"]' "${ORIGIN}/v1/group/idm_service_desk/_attr/member"
    as "${sysadmin}" -d '["upg_vips","upg_former_vips"]' "${ORIGIN}/v1/group/idm_high_privilege/_attr/member"
    as "${sysadmin}" -X DELETE -d '["upg_former_vips"]' "${ORIGIN}/v1/group/idm_high_privilege/_attr/member"
    # A default member, see remove_default_member.
    member_removed a idm_admins

    for group in upg_gone upg_back; do
        new_group "${group}" upg_ruled
        new_group "${group}_holder" "${group}"
    done
    get_entry group upg_gone | jq -er '.attrs.uuid[0]' >"${STATE}/gone-id"
    id="$(get_entry group upg_back | jq -er '.attrs.uuid[0]')"
    admin_api -X DELETE "${ORIGIN}/v1/group/upg_gone"
    admin_api -X DELETE "${ORIGIN}/v1/group/upg_back"
    as "${sysadmin}" -X POST "${ORIGIN}/v1/recycle_bin/${id}/_revive"
}

# Gives upg_rule its receiver and scope, and disables idm_acp_domain_admin, in a backup.
edit_backup() {
    # edit_backup <backup> <uuid of the receiver group> <uuid of the group of the scope>
    python3 - "$@" <<'PY'
import json, sys

path, receiver, scope = sys.argv[1:]
with open(path) as f:
    backup = json.load(f)


def change(name, attributes):
    for entry in backup["entries"]:
        stored = entry["ent"]["V3"]
        named = stored["attrs"].get("name", {})
        if any(name == value or (isinstance(value, list) and name in value) for value in named.values()):
            changes = stored["changestate"]["V1Live"]["changes"]
            for attr, content in attributes(stored["attrs"]).items():
                stored["attrs"][attr] = content
                # An attribute replicates with its change ID: that of the classes will do.
                changes[attr] = changes["class"]
            return
    sys.exit(f"no entry {name} in the backup")


def rule(attrs):
    ((syntax, classes),) = attrs["class"].items()
    target = {"and": [{"eq": ["class", "group"]}, {"eq": ["memberof", scope]}]}
    # As the server writes them, sorted and without spaces: a server that gets the entry from
    # another one stores it so, and both are compared.
    return {
        "class": {syntax: sorted(classes + ["access_control_receiver_group", "access_control_target_scope"])},
        "acp_receiver_group": {"RF": [receiver]},
        "acp_targetscope": {"JF": [json.dumps(target, separators=(",", ":"))]},
    }


change("upg_rule", rule)
change("idm_acp_domain_admin", lambda attrs: {"acp_enable": {"BO": [False]}})
with open(path, "w") as f:
    json.dump(backup, f)
PY
}

# Both nodes get the same change, each in its own backup, so that they stay the same.
s_rules_into_database() {
    local n receiver scope
    node a
    admin_login
    receiver="$(get_entry group upg_loop_b | jq -er '.attrs.uuid[0]')"
    scope="$(get_entry group upg_ruled_scope | jq -er '.attrs.uuid[0]')"
    stop_node a
    stop_node b
    for n in a b; do
        node "${n}"
        dump "${OLD_SERVER_IMAGE}" "rules-${n}"
        edit_backup "${STATE}/rules-${n}.json" "${receiver}" "${scope}"
        chmod 644 "${STATE}/rules-${n}.json"
        put_file "${STATE}/rules-${n}.json" /data/rules.json
        offline "${OLD_SERVER_IMAGE}" database restore /data/rules.json 2>&1 | tee "${STATE}/restore.log"
        grep -q 'Restore Success' "${STATE}/restore.log"
    done
    for n in a b; do
        start_node "${n}" old-rules "${OLD_SERVER_IMAGE}"
    done
}

new_client() {
    # new_client <name> <_basic or _public>
    admin_api -d "$(jq -cn --arg n "$1" '{attrs: {name: [$n], displayname: ["Client " + $n],
        oauth2_rs_origin_landing: ["https://app.upgrade.test/"]}}')" "${ORIGIN}/v1/oauth2/$2"
}

s_seed_oauth2() {
    local client
    node a
    admin_login
    new_client upg_app _basic
    new_client upg_spa _public
    for client in upg_app upg_spa; do
        admin_api -d "[\"${REDIRECT}\"]" "${ORIGIN}/v1/oauth2/${client}/_attr/oauth2_rs_origin"
        admin_api -d '["openid","profile","email","groups"]' "${ORIGIN}/v1/oauth2/${client}/_scopemap/upg_company"
    done
    admin_api -d '["editor","viewer"]' "${ORIGIN}/v1/oauth2/upg_app/_claimmap/role/upg_team"
    new_group upg_clients upg_app
    admin_api -d '["app.read"]' "${ORIGIN}/v1/oauth2/upg_app/_scopemap/upg_clients"
    admin_api "${ORIGIN}/v1/oauth2/upg_app/_basic_secret" | jq -er . >"${STATE}/oauth2-secret"
    api "${ORIGIN}/oauth2/openid/upg_app/public_key.jwk" | jq -S '.keys | sort_by(.kid)' >"${BASE}/jwks.json"
    jq -e 'length > 0' "${BASE}/jwks.json"
}

s_seed_sessions() {
    local tag
    node a
    for tag in keep "${TAGS[@]}"; do
        http_password_auth upg_person "${PW}" >"${STATE}/session-${tag}"
        [[ -s "${STATE}/session-${tag}" ]]
    done
    for tag in "${RUNS[@]}"; do
        oauth2_sign_in upg_app "$(cat "${STATE}/oauth2-secret")" >"${STATE}/oauth2-${tag}.json"
        jq -e .refresh_token "${STATE}/oauth2-${tag}.json" >/dev/null
    done
    [[ -n "$(backup_code_login 0)" ]]
}

s_seed_arrives() {
    local tag
    for tag in "${TAGS[@]}"; do
        wait_until "${ARRIVE_TIMEOUT}" before_change b "${tag}"
        wait_until "${ARRIVE_TIMEOUT}" before_change a "${tag}"
    done
}

s_baseline_replicates() {
    change_arrives a kanidm-a
    change_arrives b kanidm-b
    all_changes "a b"
}

s_baseline_access() {
    access a baseline-a
    access b baseline-b
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
CHANGED="${STATE}/changed"
: >"${CHANGED}"

phase "Migration of two replicating servers from Kanidm ${OLD_VERSION} (${RUN_ID})"
log "old: ${OLD_SERVER_IMAGE} | new: ${NEW_SERVER_IMAGE}"
log "work dir: ${WORK_DIR}"
log "artifacts: ${ARTIFACT_DIR}"

phase "1. Baseline: servers A and B on Kanidm ${OLD_VERSION} (fatal on failure)"
step "preflight: tools and images" s_preflight
step "create volumes, network, configuration and certificates" s_create_nodes
step "start both servers, B refreshes itself from A" start_replicating
step "seed persons and credentials on A" s_seed_people
step "seed groups, policies, service account and API tokens on A" s_seed_groups
step "seed own access rule, built-in groups and groups of groups on A" s_seed_rules
step "seed OAuth2 clients on A" s_seed_oauth2
step "seed sessions and signed-in users on A" s_seed_sessions
step "the seed is on both servers" s_seed_arrives
step "restore both with the receiver and scope of the own rule, and a disabled built-in rule" s_rules_into_database
step "a removed default member stays removed with Kanidm, also after a restart" members_are idm_admins false
step "changes replicate in both directions" s_baseline_replicates
step "every login, token and right works on both servers, and the refused ones are refused" s_baseline_access

phase "2. The documented migration: stop both, B first, then A"
stop_node a
stop_node b
check "back up A with Kanidm" v_backup a
check "back up B with Kanidm" v_backup b
for n in a b; do
    copy_volume "${RUN_ID}-data-${n}" "${RUN_ID}-copy-${n}"
done
start_node_checked "B: Kubidm starts on the data of Kanidm" b kubidm "${NEW_SERVER_IMAGE}"
check_up b "B: every entry and value of the Kanidm backup is there" v_nothing_lost b
check_up b "B: every login, token and right works, and the refused ones are refused" access b first
check_up b "B: the changes made with Kanidm are there" all_changes b
check_up b "B: the removed default member of idm_unix_admins is back" \
    wait_until "${ARRIVE_TIMEOUT}" is_member b idm_admins true
check_up b "between: changes on B while A is down" change b between
check_up b "between: a group leaves the built-in idm_unix_admins on B" member_removed b upg_former_admins
start_node_checked "A: Kubidm starts on the data of Kanidm" a kubidm "${NEW_SERVER_IMAGE}"
check_up "a b" "both: every change, also the ones in between, is on both servers" all_changes "a b"
check_up "a b" "both: the group that left idm_unix_admins did not come back" members_are upg_former_admins false
check_up "a b" "both: the default member of idm_unix_admins is back" members_are idm_admins true
check_up a "A: every login, token and right works, and the refused ones are refused" access a second-a
check_up b "B: they still do" access b second-b
check_up "a b" "both: a change on A arrives on B" change_arrives a new-a
check_up "a b" "both: a change on B arrives on A" change_arrives b new-b
check_up "a b" "both: ready, replication is healthy" healthy "a b"
check_up "a b" "both: the same content" v_same_content
check_up "a b" "both: the default member can be removed again" remove_default_member
stop_node a
stop_node b
start_node_checked "restart: A with Kubidm again" a kubidm-again "${NEW_SERVER_IMAGE}"
start_node_checked "restart: B with Kubidm again" b kubidm-again "${NEW_SERVER_IMAGE}"
check_up "a b" "restarted: the removed default member, as the guide says for this version" default_member_after_restart
check_up "a b" "restarted: the disabled rule is still disabled" v_disabled_rules
check_up "a b" "restarted: ready, replication is healthy" healthy "a b"
check_up "a b" "restarted: the same content" v_same_content

phase "3. The documented way out: refresh A from B"
check_up "a b" "A refreshes itself" v_refresh_documented a
check_up "a b" "after it: no change is lost or undone" all_changes "a b"
check_up "a b" "after it: every login, token and right works on A" access a refreshed
check_up "a b" "after it: a change on A arrives on B" change_arrives a refreshed-a
check_up "a b" "after it: a change on B arrives on A" change_arrives b refreshed-b
check_up "a b" "a person deleted with Kanidm can be restored" v_revive b
check_up "a b" "a group deleted with Kanidm can be restored, with its members" v_revive_group b
check_up "a b" "after it: the same content" v_same_content
stop_node a
stop_node b
check "the database of A verifies" v_verify_node a
check "the database of B verifies" v_verify_node b

phase "4. Not as documented, on copies: Kanidm A goes on serving while B runs Kubidm"
VOLUMES=copy
rm -f "${STATE}"/*.admin "${STATE}"/*.delegate
printf 'kanidm-a\nkanidm-b\n' >"${CHANGED}"
start_node_checked "mixed: A starts, still with Kanidm" a kanidm-copy "${OLD_SERVER_IMAGE}"
start_node_checked "mixed: B starts with Kubidm" b kubidm-copy "${NEW_SERVER_IMAGE}"
check_up "a b" "mixed: a change on A" change a mixed-a
check_up "a b" "mixed: a group joins the built-in idm_unix_admins on A" member_added a upg_new_admins
check_up "a b" "mixed: a change on B" change b mixed-b
check_up "a b" "mixed: B refuses the changes of A" wait_until "${ARRIVE_TIMEOUT}" pull_refused b
check_up "a b" "mixed: A refuses the changes of B" wait_until "${ARRIVE_TIMEOUT}" pull_refused a
check_up "a b" "mixed: A still has its change" has_change a mixed-a
check_up "a b" "mixed: B still has its change" has_change b mixed-b
stop_node a
start_node_checked "then: A starts with Kubidm" a kubidm-copy "${NEW_SERVER_IMAGE}"
check_up "a b" "then: the changes of both are on both servers" all_changes "a b"
check_up "a b" "then: the group that joined idm_unix_admins is on both servers" members_are upg_new_admins true
check_up "a b" "then: every login, token and right works on A" access a both-a
check_up "a b" "then: every login, token and right works on B" access b both-b
check_up "a b" "then: a change on A arrives on B" change_arrives a both-a
check_up "a b" "then: a change on B arrives on A" change_arrives b both-b
check_up "a b" "then: the same content" v_same_content
stop_node a
stop_node b
check "then: the database of A verifies" v_verify_node a
check "then: the database of B verifies" v_verify_node b

finish "Migration of two replicating servers from Kanidm ${OLD_VERSION}"
