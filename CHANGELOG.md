# Changelog

All notable changes to Kubidm will be documented in this file. Changes inherited from upstream Kanidm are documented in
the [Kanidm release notes](https://github.com/kanidm/kanidm/blob/master/RELEASE_NOTES.md); see also
[RELEASE_NOTES.md](RELEASE_NOTES.md).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/). Kubidm `MAJOR.MINOR` follows the
storage-compatible upstream Kanidm series and `PATCH` is Kubidm's own.

## [Unreleased]

Target: Kubidm 1.13.0 (Cargo version `1.13.0-dev`).

**Behaviour changes operators must know:**

- Dynamic group rules: creating or changing a rule needs read access to every attribute it refers to, on every entry it
  matches and on every account and group you can look up that holds one of those attributes. Otherwise the write fails
  and names the attributes. A rule on `mail`, for example, now needs `idm_people_pii_read`. Stored rules keep working,
  with no migration, and internal writes (migrations, replication) are not checked
- High privilege accounts (members of `idm_high_privilege`, directly or nested) can't sign in through an OAuth2
  federation, and can't be linked to one: administrators who signed in through an external IdP must now use local
  credentials. An account that becomes high privilege loses federation login at once, also in the middle of a login.
  Existing links are kept, and can still be removed
- Approvals: the parties of a request can't decide on it or fill one of its slots, whatever group they are in, including
  as a backup approver after escalation. The parties are the requester and, for a `group_membership_high_privilege`
  request, the member it adds and that member's recorded nested members. An approver whose account a party manages can't
  decide either, and decisions by a party are ignored. A request that only a party could approve is refused when it is
  created (`AP0001ApprovalQuorumUnreachable`)
- Approvals: an approver who controls the account of a party, for example because they may reset its credentials, can't
  decide on the request, and their approval does not count when the request is used. **File open requests again after
  the upgrade**: those from before it can't be decided or executed (`AP0004ApprovalRequestOutdated`), only read and
  cancelled. Members of `idm_admins`, `idm_unix_admins` and `idm_radius_service_admins` control all people and service
  accounts in this sense, `idm_people_admins` all people, and `idm_access_control_admins` (so also `system_admins`) high
  privilege service accounts. On a new installation nobody can approve until you name a high privilege person without
  account administration rights. The approvers of a policy can't be changed: if they are all in `idm_admins`, replace
  the policy. See [Approval Workflows](book/src/access_control/approvals.md#naming-independent-approvers)
- Approvals: control over the account of a party is followed for one step, through an account that controls it or a
  group whose members do, and access through a temporary membership counts for 7 days after it ended. Who may decide on
  a request is settled when it is created: after adding someone to a group of approvers, file open requests again
- Approvals: reading the mails that the server queues, which include credential reset links, counts as control over all
  accounts, also through a custom access control profile. Members of `idm_message_admins` and `idm_message_senders`, and
  whoever controls such an account, can't approve any more, and their approvals of open requests do not count. The same
  holds for just-in-time access, where nobody can approve a request made by one of them. Name other approvers
- Approvals: a `group_membership_high_privilege` request can only be created by someone who may add members to the group
  at that time (HTTP 403 otherwise), and a group it adds can have at most 500 nested members (HTTP 400)
- Delegated administration: while a delegation exists, its receiver group, its scope group and the groups nested in them
  can't be given an entry manager that is not high privilege (`DG0009DelegationEntryManaged`), nor a dynamic group or a
  group with such an entry manager as a member (`DG0010DelegationDynamicGroup`, `DG0009DelegationEntryManaged`).
  Previously this was only reported as drift. Replicated changes and SCIM synchronisations are still applied, and
  reported as drift
- A node drained for maintenance refuses changes with HTTP 503 and `MT0001NodeInMaintenance`, and an overloaded one
  answers HTTP 503. Both were HTTP 500, and the first one `InvalidState`
- A node drained for maintenance also refuses logins and re-authentication, with the same error: it can't record the
  session. Existing sessions keep reading, and anonymous logins, LDAP binds, RADIUS and Unix logins still work, because
  they record no session. Maintenance is ended with `kubidmd maintenance resume`, which needs no login. With a single
  node, nobody can log in to the web interface or the CLI while it is drained
- Dynamic groups: temporary memberships of a dynamic group are refused, and those already stored no longer make anyone a
  member (they are listed as `suppressed`, and can be revoked). **Check for them before the upgrade** if you used them
- Dynamic groups: a rule can have at most 128 terms, and can't depend on the membership it produces, directly or through
  other groups, nor test only whether `memberof` is present. Stored rules keep working and are logged. A stored rule
  that can't be evaluated, or a stored membership of a dynamic group in a built-in group, no longer blocks unrelated
  changes
- Approvals: a policy needs a timeout between 1 second and 366 days. Requests under a stored policy with a timeout of 0,
  which never expired, now expire 30 days after they were created: **those older than that expire with the upgrade**,
  and just-in-time access that was approved later than that ends. A requester can have at most 100 undecided requests
  (HTTP 400)
- OAuth2 federation: the client secret can be written but not read or searched for, not even by
  `idm_oauth2_client_admins` or a custom access control profile. Keep your own copy if a tool compares it
- OAuth2 federation: an `id_token` that the IdP issued more than 15 minutes ago is refused, even if it has not expired
- `/v1/authorize` refuses a request that names more than 256 attributes, and `/v1/authorize/batch` a batch with such a
  request
- `kubidm-scim-openfga`: a full sync refuses users and groups whose `externalId` and `id` are both not UUIDs (HTTP 400),
  and such entries in the state file are dropped with a warning. Kubidm always sends UUIDs
- Sign-in policies: `::/0` and other IPv6 source networks wider than `/96` no longer match IPv4 clients of a dual-stack
  listener, which are now seen with their IPv4 address. **If a policy uses `::/0` to allow every client, add
  `0.0.0.0/0`, or IPv4 clients are denied.** Networks of IPv4-mapped addresses, such as `::ffff:10.0.0.0/104`, are read
  as the IPv4 network and keep working
- Point-in-time recovery with backup encryption: the archive manifest is sealed with the backup key. The first start
  seals the existing manifest and logs one warning. `recover` refuses a manifest without a valid seal, such as the one
  of a server that was not upgraded, unless you pass `--allow-unencrypted`. After going back to 1.13.0-rc.1 and
  upgrading again, delete `pitr-manifest.sealed.json` from the WAL directory. See
  [The Sealed Manifest](book/src/backup_and_restore.md#the-sealed-manifest)
- `database backup` and `scripting backup` exit 1 while an offline `restore`, `restore-s3` or `recover` of the same
  database runs, and those exit 1 while a backup runs. Backups still run next to the server
- Backup retention no longer counts or deletes backups dated more than 5 minutes in the future, and warns about them
- Helm chart: `ingress.enabled` with `config.onlineBackup.metrics.enabled` and no `metrics.tokenSecret.name` is refused,
  because the Ingress would serve `/metrics` to everyone. Set a token, or
  `config.onlineBackup.metrics.allowUnauthenticatedIngress: true` to keep it as it was
- `kubidmd domain rename`, `database reindex` and every `db-scan` command exit 1 when they fail. Some failures exited 0
- The `uri` of a request in the log and in OpenTelemetry traces is now the path and the names of the query parameters,
  such as `/ui/reset?token=<hidden>`. The values, and the host that HTTP/2 requests showed, are gone. Adapt anything
  that reads them from the log
- The web interface has new colours, sizes and a new font (`/pkg/theme.css`). A custom `/hpkg/override.css` is still
  loaded last and still wins, but check how it looks: it was written against the old styles

### Fixed

- Backups: a gzip backup that expands without bound is refused (over 256 MiB and over 200 times its compressed size)
- Backups: errors and logs show only the scheme, host and port of the key endpoint, never the rest of its URL. The
  warning about a plain `http://` S3 endpoint no longer depends on static credentials
- `kubidmd database recover`: a base backup that the configured key does not open is reported as an encryption error
  with the name of the backup and of its key, not as a database error (`FsError`)
- Web interface: when the server refuses a change, the message about it is shown. Before, nothing happened
- Web interface: a group can be deleted (the button did nothing), and deleting a person that the server refuses no
  longer looks as if it worked. The entry manager of a group can save its description. Someone who can change a group
  but not read people can add members without an error
- Web interface: the group links of a person led members of `idm_people_admins` to "not found". Only groups that you may
  open have a link, and the page of any other group or person says that you may lack the right to see it
- Web interface: the OAuth2 page no longer has links and buttons that lead nowhere
- Web interface: "Admin" stays in the navigation while you change your credentials
- The experimental guide (`KUBIDM_GUIDED_UI`) no longer freezes the page when part of it changes, such as after saving
  the profile
- Web interface: signing in with a password and a security key works again. After the key confirmed, the page failed
  with HTTP 415
- Signing in with a passkey or security key that counts its uses no longer ends other sessions of the account that
  started with its password, and a sign-in with password and security key no longer ends its own session. Changing a
  credential still ends the sessions that started with it
- The credential reset page no longer asks for a script that does not exist (`cred_update.js`)
- IPv4 clients of a dual-stack listener are seen with their IPv4 address, not `::ffff:a.b.c.d`: the source networks of a
  sign-in policy now match them, and audit events show the same address for HTTPS and LDAP
- Outbound SCIM: responses over 64 MiB are refused, and the operations of a run over one target stop after 10 minutes so
  that the other targets are served. The next run goes on where it stopped
- Audit: a full queue is logged once a minute with the number of dropped events, not once per event; at most 8 MiB of an
  Elasticsearch bulk response is read
- The trace logs of attribute values redact OAuth2 client secrets and SCIM bearer tokens
- `kubidmd database verify` reports an entry that can not be loaded with its UUID, name and attribute (`EntryCorrupt`)
  instead of `Unknown`
- Replication: a node no longer stays in `refresh_required` when a peer that asked for a refresh turns out to be in
  another domain

**Security:**

- **Lost revocations in replication.** When the same account or key object changed on two replicas before they
  replicated, one replica could permanently miss part of the merged result, while replication reported being in sync. A
  logged-out session or a revoked key then stayed valid on that replica. A login could be lost the same way: OAuth2
  `userinfo` returned 401 once the grace window had passed. Merged content now always reaches every replica
  ([#708](https://github.com/pando85/kubidm/issues/708))
  - Severity: high with two or more write replicas. Single servers are not affected
  - Affected: Kubidm versions up to and including v1.13.0-rc.1
  - What to do: upgrade every replica, because one that is not upgraded can still lose a change. Then check past
    revocations on every replica, and revoke again on a replica where the session or key is still live. Revoking a key
    on a replica that already trimmed it fails with `KP0026KeyObjectNoSuchKey`
  - The upgrade does not repair replicas that already differ, and there it can undo an old revocation: once a replica
    has trimmed the revoked session or key, the copy that is still live on another replica can spread back to it
  - Emergency measure for an account: expire it with `kubidm person validity expire-at <account> now`. The expiry
    replicates reliably also on affected versions, and blocks existing sessions and new logins. Revoke the sessions
    before you clear the expiry. It does not help with a revoked key: revoke the key again
- **Approvals without an independent approver.** An approver could be less independent of a request than its approval
  implied, so a high privilege group membership could be granted without a real second person. The check on who may
  approve is now stricter, see the behaviour changes on approvals above
  - Severity: medium. The result is a high privilege membership, but it takes a named approver, who already has to be
    high privilege, and a request from an account that may add members to the group. Servers with no enabled approval
    policy for `group_membership_high_privilege` don't rely on this check
  - Affected: v1.13.0-rc.1
  - What to do: upgrade all replicas, because one that is not upgraded still accepts and uses such approvals. Until
    then, pause approvals: nobody approves or executes a request. Don't disable the approval policies for this, because
    members can then be added with no approval at all. File open requests again after the upgrade. Then review the high
    privilege memberships that were added through approvals (`kubidm system approval request list --state consumed`),
    and remove those that a second, independent person does not confirm. The upgrade does not change existing
    memberships
- **Secrets in the request log.** The server log and OpenTelemetry traces contained the full URL of every request,
  including the token of a credential reset link. The values of query parameters are no longer logged. With the log
  level `debug` or `trace`, the passwords, reset tokens and stored credentials of a credential change, OAuth2 tokens and
  codes, client secrets and session cookies are no longer logged either
  - What to do: older logs and traces may hold reset links, which work until they expire or are used. Limit who can read
    those logs, and delete the ones you don't need

**Fixed:**

- Web interface: the page that sets up an authenticator app was kept, with its secret, in the storage of the browser
  (htmx history), where it stayed after signing out. These pages are no longer stored
- Web interface: browsers are told not to store pages that show secrets or personal data (`Cache-Control: no-store`), as
  for the API
- Web interface: credentials whose name has a quotation mark could not be removed
- Web interface: a credentials page whose time was up did nothing, or showed the apps page inside itself
- Web interface: `/ui/revoke` without a token was an empty page
- Web interface: the server refuses changes of credentials, the profile and the Wi-Fi password that do not come from its
  own pages before it makes them. Before, it made the change and refused afterwards
- The experimental guide (`KUBIDM_GUIDED_UI`) explains the steps for a passkey, a password and an authenticator app. The
  texts were hidden again as soon as they appeared
- Replication: when two replicas created the same system entry, the conflict entry kept for it could be missing on the
  other replicas if the server that recorded it restarted before they replicated

### Added

- Access reviews (`kubidm access-review`): reviewers decide, once or periodically, who stays a member of a group, and
  the server removes the others after the deadline. Reviews are defined by the new built-in group
  `idm_access_review_admins` (by default the members of `idm_admins`). Installed by Kubidm extension level 6

**Added:**

- [Just-in-time access](https://pando85.github.io/kubidm/master/access_control/just_in_time_access.html): temporary
  membership of a high privilege group through an approved request, with `kubidm jit` and `/v1/jit_access`. It needs an
  approval policy that covers the new `group_membership_just_in_time` operation and a `max_grant_duration` on the group,
  which its entry managers can now set (Kubidm extension level 7, applied at the first start). Approvers must be
  independent of the requester, and a policy can name the groups it decides on. Upgrade every replica before using it.
  Direct time-bounded grants on these groups stay refused. Approval audit events now carry the decision and the
  operation type
- Web interface: first step of the redesign. Colours with readable contrast in light and dark, larger controls, a
  visible keyboard focus, no white flash before a dark page, no animation for people who asked their system for reduced
  motion, and the font Atkinson Hyperlegible, in which `I`, `l`, `1`, `O` and `0` differ. It is served by Kubidm itself
  (SIL Open Font License 1.1). Page layout is unchanged for now
- Web interface: the error and denied pages say in one sentence what happened and what to do next. A browser that opens
  an address that does not exist, or that it may not open, now gets a page instead of an error code or a blank page. The
  status codes stay the same. Error pages show the operation ID as an ID for support, and no longer the error code,
  which is in the server log with the same ID
- Web interface: new sign-in pages. Each step says in one sentence what is going on. When a passkey prompt is closed or
  fails, "Try again" opens it again and "Use another method" goes back to the list. The strongest method is marked as
  recommended, passwords can be shown, and a pending sign-in that the server no longer has, usually because it took too
  long, starts again with a notice and no longer with an error page. The experimental guide (`KUBIDM_GUIDED_UI`) no
  longer appears on these pages
- Web interface: new consent page. It shows the image of the application, where the browser goes next, who is signed in,
  and everything the application receives, with the current values. The old page listed the email address and SSH keys
  at most, and said that an application without them has no access to personal information, although it always receives
  the name, the username and the account ID. A new Cancel button goes back to the application with
  `error=access_denied`. Allow works as before. See [Consent page](book/src/integrations/oauth2.md#consent-page)
- OAuth2: when the server sends an error back to an application, for example for `prompt=none`, it returns the `state`
  of the request, as RFC 6749 requires, and keeps the query of the redirect URI. Both were lost
- Web interface: [branding](https://pando85.github.io/kubidm/master/customising.html#branding) from the configuration.
  The `[branding]` section of `server.toml`, `KUBIDM_BRANDING_*` or the `branding` values of the Helm chart set the
  name, logo, icon, colours, colour mode, sign-in texts and footer links. They win over the display name and image that
  are stored in the domain, which keep working without them. `kubidmd configtest` checks the values
- Web interface: new pages for people and groups, with search, pages of 50, a link to the next and previous record, and
  dialogs before deleting or removing. A list shows only what you may see, counts included, and a control that you may
  not use is absent or says why. Deleting and UUIDs moved from the lists to the page of the person or group
- Web interface: adding a member to a high privilege group that needs approval explains how to request it, instead of
  "something went wrong"
- Web interface: the pages for people and groups show until when each membership lasts, and a member can be added with
  an end date if the [group allows it](book/src/accounts/time_bounded_membership.md). The page of a person has "Add to a
  group" and "Create reset link", for those with the rights. A reset link is shown once, with a warning and a copy
  button, and works once, for 1 hour. The number of members of a group now includes those with an end date
- Web interface: new navigation and apps page. Apps are grouped by their tags (`kubidm system oauth2 set-tags`), and an
  app without an image shows its first letter. "Decisions" appears while access requests or access reviews wait for you,
  with their number, and lists them. "Persons" is now "People", "RADIUS" is "Wi-Fi" and "Enrol Device" is "Add a
  device". All addresses stay the same. The page works without scripts, signing out included. The experimental guide
  (`KUBIDM_GUIDED_UI`) no longer appears on the apps page and when signing out
- Web interface: approve or reject access requests in the browser, under "Decisions". The page of a request shows who
  asks, for whom, the group, the time, the reason, the policy, the decisions so far and what is still needed. The same
  rules apply as on the command line, a privileged session included. "Decisions" also lists your own requests and those
  that are over. See [Approval workflows](book/src/access_control/approvals.md#in-the-web-interface)
- Web interface: decide in access reviews in the browser, under "Decisions" and "Reviews". Choose who stays and who is
  removed for several members, and save them together. If another reviewer decided on one of them in the meantime,
  nothing is saved, and the page shows what they decided. Reviews that are over show what became of each member. See
  [Access reviews](book/src/access_control/access_reviews.md#in-the-web-interface)
- Helm chart: `config.onlineBackup.encryption` encrypts the backups with a passphrase or key from a Secret, and
  `networkPolicy` limits who can connect to the server. Both are off by default. The pod of `helm test` no longer gets a
  service account token
- Web interface: new pages for credentials, profile, "Add a device" and Wi-Fi, for reset links, and for account recovery
  and sign-up. The credentials page says how you can sign in, and names the changes that are not saved. Every removal
  asks first, and says so when it is the last way to sign in. After 13 minutes the page warns that unsaved changes are
  lost after 15, and when the time is up it says that they are gone. As before, saving a change of the password or of
  the authenticator apps signs out the sessions that began with them, and the page now says so first. The UNIX password
  can now be changed there without removing it first. Saving leads back to the credentials and no longer to the profile.
  The experimental guide (`KUBIDM_GUIDED_UI`) works on the new pages, and stays off by default
- Web interface: when the server answers a button with an error, or not at all, a message says so, with an ID for
  support. Before, nothing happened on most pages
- Uploaded images, of the domain and of OAuth2 applications, are served with a sandbox content security policy
- `max_grant_duration` has a ceiling: 24 hours on a high privilege group, 366 days on any other
- An indexed attribute added by a new version gets its index at the first start, without a manual reindex

## [v1.13.0-rc.1] - 2026-12-20

First Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.1` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Migrating from Kanidm 1.12:** change only the container images and keep the `/data` volume, `kanidm.db`,
`/data/server.toml`, `KANIDM_*` variables, the `kanidmd` command and the healthcheck. Back up first: the migration is
one-way. See [Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Behaviour changes operators must know:**

- `kubidmd configtest` and the offline database commands (`database restore`, `restore-s3`, `recover`, `vacuum`,
  `reindex`, `verify`, `domain rename`, `db-scan`) refuse to run, exit 1, while a server holds the database lock
  (`kanidm.klock`): stop the server first. Backups, `pitr-list`, `recover --dry-run` and the admin socket commands still
  run next to it
- The `kubidm` CLI exits 1 when a command fails or a `get` finds nothing, and `kubidmd scripting healthcheck` (the image
  `HEALTHCHECK`) requires a 2xx answer: scripts that relied on exit 0 see failures they used to miss
- With backup encryption enabled, restoring plain (unencrypted) base backups or WAL segments needs `--allow-unencrypted`
- Approval policy approvers and backup approvers must be high privilege (members of `idm_high_privilege`); policies
  whose approvers are not accept no new requests until they are
- Release candidates are development builds, like `devel` images: the database carries the development taint and each
  start re-runs the 1.13 domain migration, so stable 1.13.0 still applies upstream's final 1.13 migrations. Replication
  needs every node on the same kind of build: upgrade all nodes together

### Added

- Drop-in migration from Kanidm 1.12: change the container image and keep the `/data` volume, `kanidm.db`,
  `server.toml`, `KANIDM_*` environment variables, `kanidmd` command and healthcheck, ports and user
- Compatibility for upstream clients: `kanidm` CLI, sync tools, RADIUS, `pykanidm` (`import kanidm` shim), legacy HTTP
  headers, the SCIM sync URN and the `/etc/kanidm` and `~/.config/kanidm` client configuration paths
- Unix integration compatibility: `/etc/kanidm/unixd` `[kanidm]` section, `passwd: kanidm`, `pam_kanidm.so`,
  `kanidm_ssh_authorizedkeys`, `kanidm-unixd` unit aliases and the existing offline cache
- Required CI checks `compatibility-required` (upstream-generated database matrix) and `kanidm-image-swap-required`
  (container image swap end to end)
- Migration guide `book/src/migrating-from-kanidm.md`
- `linux/arm64` container images: `kubidmd`, `kubidm`, `kubidm-tools` and `radius` are published for `linux/amd64` and
  `linux/arm64` under the same tags, built and smoke tested on native runners of each architecture, so arm64 Kanidm
  deployments can swap images too
- Helm chart `charts/kubidm` and the `helm-lint` CI job
- Helm chart: `config.onlineBackup.s3` (S3 backups, credentials from a Secret) and `config.onlineBackup.metrics`
  (`/metrics` with a bearer token from a Secret); `helm-unittest` suites, `kubidmd configtest` of every rendered
  `server.toml` in `helm-lint`, and a `helm-kind` CI job that installs the chart on kind and migrates a Kanidm 1.12 PVC
- Backups: S3-compatible storage, cross-region replication, encryption with customer-managed keys, point-in-time
  recovery from a WAL archive, backup verification and metrics
- Temporary (time-bounded) group membership
- Delegated administration with scope-based permissions
- Approval workflows and an opt-in approval gate for high-privilege membership
- Outbound SCIM 2.0 provisioning targets: the `scim_provisioning_target` class, the `idm_scim_provisioning_admins`
  group, `/v1/scim_target` and `kubidm system scim-target` (Kubidm extension level 3)
- Outbound SCIM 2.0 provisioning engine: pushes people and groups (nested groups as group members) to the enabled
  targets from the node with `scim_provisioning_node` (`KUBIDM_SCIM_PROVISIONING_NODE`), following writes, dynamic
  groups, temporary memberships and account validity, with periodic full reconciles, retries with backoff, status on the
  target, `kubidm_scim_target_*` metrics and `scim.provisioning_completed` audit events
- SCIM to OpenFGA adapter `kubidm-scim-openfga` (`tools/scim_openfga`): turns outbound SCIM pushes into OpenFGA group
  membership tuples, with an idempotent full sync, a sample model and a Dockerfile. It only writes and deletes the
  `member` tuples on `group:` objects: deactivating or deleting a user, deleting a group and a full sync keep the tuples
  written by applications
- OAuth2 / OpenID Connect federation with upstream identity providers
- Policy Decision Point API (`/v1/authorize`): ACP-level decisions for the caller about directory operations
- Kubernetes probes (`/healthz`, replication-aware `/readyz`), node drain, replication fences and a maintenance control
  plane
- Access control profiles enforce `acp_reauth_max_age`: a profile only applies to a privileged session that
  authenticated at most that many seconds ago. It was rejected when the profile was loaded
- Access control admins can manage the step-up (`acp_require_reauth`, `acp_reauth_max_age`) and time restriction
  attributes of access control profiles (Kubidm extension level 2), and set them on the built-in profiles except
  `idm_acp_acp_manage`
- Structured audit events (`[audit]` in `server.toml`): authentication, session and credential events as versioned JSON,
  sent to the server log, a rotating JSON lines file or stdout, OpenTelemetry logs and an HTTP webhook (NDJSON, Splunk
  HEC, Loki, Elasticsearch bulk), with `kubidm_audit_events_{emitted,dropped,failed}_total` metrics
- Audit events for account enable, disable and validity changes, entry create, modify and delete, group membership,
  OAuth2 tokens and consent, LDAP binds, RADIUS, access control denials, approvals, delegation, time-bounded grants,
  admin socket recovery and maintenance, backups and restores
- Per-OAuth2-client sign-in policies (`kubidm system oauth2 sign-in-policy`): required credential strength, maximum
  authentication age, source networks and UTC time windows, per group, with report-only mode and per-decision logging.
  RFC 9470 `acr_values` (`urn:kubidm:acr:*`) are honoured at authorise. Kubidm extension level 4 installs the
  `idm_acp_sign_in_policy_manage` access control profile for `idm_oauth2_admins`. See
  `book/src/integrations/oauth2/sign_in_policies.md`
- Rule-based (dynamic) groups managed by administrators (`kubidm group create-dynamic`, `kubidm group set-rule`), on the
  upstream `dyngroup` class: members of `idm_dyngroup_admins` set the rule. Rules can't use secret attributes, and a
  dynamic group can't be nested into a built-in group. Kubidm extension level 5 installs `idm_dyngroup_admins` and
  `idm_acp_dyngroup_manage`. See `book/src/accounts/groups.md`
- Approvers can list and read the approval requests they are an approver of (`kubidm approval request list` and `get`,
  `GET /v1/approval/request`), including backup approvers once the request has escalated, with the member they decide
  on. They see no other request. Other persons now get an empty list instead of HTTP 403. See
  `book/src/access_control/approvals.md`

### Changed

- The `AuthenticationDenied` audit warning is replaced by the structured `auth.failed` event, written to the server log
  by default under the `kubidm::audit` target
- Preserve upstream Kanidm UUIDs, syntax IDs, domain and patch levels and serialised storage formats; fork identifiers
  are allocated from a project registry
- Book, README and release images point to `pando85/kubidm`, `https://pando85.github.io/kubidm/` and
  `ghcr.io/pando85/{kubidmd,kubidm-tools,radius}`
- Release notes now cover Kubidm only and refer to upstream for Kanidm history
- `kubidmd database restore`, `restore-s3` and `recover` exit with code 4, not 2, when they restored the database but
  the server records the abandoned history (the WAL archive could not be updated). Code 2 stays clap's usage error, as
  in `kanidmd`, so automation can tell a restored database from a command line that changed nothing
- With backup encryption enabled, `kubidmd database restore`, `restore-s3` and `recover` refuse plain (unencrypted) base
  backups and WAL segments, which the encryption key does not authenticate. Pass `--allow-unencrypted` to restore one
  taken before encryption was enabled
- `kubidmd scripting healthcheck` (the container `HEALTHCHECK`) requires a 2xx answer from `/healthz`; it passed on any
  HTTP status the listener returned
- `kubidmd database recover --dry-run` prints the `Result CID`, and `pitr-list` the recoverable window, in the
  `<nanoseconds>-<server uuid>` form `--target-cid` accepts

### Removed

- The Policy Information Point (PIP) framework: `acp_receiver_pip_condition`, `pip_config` and the external HTTP/LDAP
  attribute sources. A server configuration that still has a `[pip_config]` section now fails to start. Kubidm extension
  level 2 disables every access control profile that still has a PIP condition (it is logged at startup), and removes
  the attribute's grants from all profiles. See `book/src/developers/designs/policy_engine.md`
- Support for databases created by Kubidm pre-releases before the storage namespace reset

### Fixed

- The database lock (upstream bug): the server now holds an exclusive lock on the `.klock` file next to the database
  (`kanidm.klock`) for as long as it runs. It used to release it at once, so offline commands could run against the
  database of a running server. `configtest`, `database restore`, `restore-s3`, `recover` (without `--dry-run`),
  `vacuum`, `reindex`, `verify`, `domain rename` and the `db-scan` commands take the same lock and refuse to run, exit
  1, while a server holds it: stop the server before `configtest`. The lock file is no longer removed at exit, so a
  command can not unlink a lock another process holds
- The `kubidm` CLI exits 1 when a command fails, including a `get` that finds nothing (upstream bug: most failures
  exited 0). Any error the command logs fails it, also with `RUST_LOG=off`
- `kubidmd recover-account` logs the server's refusal at error level, and `refresh-replication-consumer` without its
  confirmation flag exits 1 instead of 0
- HTTPS client address behind a reverse proxy: `X-Forwarded-For` from a trusted proxy is now read from the right,
  skipping the configured proxies, so addresses the client prepends are ignored. Sign-in policy `source-cidr` relies on
  this address. List every proxy of a chain in `x-forward-for`
- Helm chart: top-level keys in `config.extra` were rendered inside the `[online_backup]` table, where the server
  ignored them; `config.extra` now comes before `[online_backup]`
- Regenerated Cargo.lock to resolve transient CI artifact update failures
- Replication: an automatic refresh is only taken from the supplier configured with `automatic_refresh` that required
  it. A fresh replica could be refreshed from another fresh replica, in another domain, and the domain mismatch guard
  then kept it from ever converging with the configured supplier
- `kubidmd database recover`: a target after a backup encryption key rotation that needs both keys (the base backup
  sealed with the previous key, segments with the new one) is refused before anything changes, naming both keys and the
  targets each can recover, instead of failing with an opaque `FsError`; a dry run with local base backups reports it
  too
- Online backup: a backup that fails because an entry in the database can not be loaded reports
  `DB0005BackupEntrySemanticInvalid` with the entry id instead of `InvalidState`
- `kubidmd database recover`: a malformed `--target-cid` is refused as a usage error (exit code 2) before anything runs
- Temporary group membership: an expired grant stops applying within about a second. It kept working until the next
  purge, up to 10 minutes later
- `acp_scope_filter` is documented as reserved: it has no effect and can not be set
- Approvals: `GET /v1/approval/request?state=` filters by state again (it listed every request), and an unknown state is
  refused with 400
- `kubidm system approval`: failures exit non-zero; `policy create` refuses an invalid approver, backup approver or
  operation type instead of dropping it (which changed the quorum); `request list --state` refuses an unknown state
  instead of listing every request; listing and reading no longer need a privileged session
- OAuth2 federation: a login in progress is denied when, while the user is at the IdP, the federation is deleted, or the
  account expires, is deleted or is relinked to another subject. The login used to complete with the state captured when
  it began
- OAuth2 federation: the schema descriptions of the reserved attributes (`oauth2_userinfo_endpoint`,
  `oauth2_email_domain`, `oauth2_display_name`, `oauth2_federation_id`, `oauth2_link_local_account`,
  `oauth2_auto_discovery`, `oauth2_idp_initiated_enabled`) no longer describe them as working features
- `kubidm person credential status` (and the service account equivalent) lists passkeys and attested passkeys, and says
  `no credentials` when there are none. It printed only passwords, so a passkey only account looked empty
- Approval workflows: approvers and backup approvers must be high privilege (members of `idm_high_privilege`), and a
  decision is refused from an approver who is not. A lower admin could otherwise take over an approver account or
  approver group and approve on its behalf. Existing policies with approvers that are not high privilege accept no new
  requests until their approvers are made high privilege or replaced

## [v1.10.0-alpha.3] - 2026-04-02

### Added

- Kubidm-compatible CI/maintainability setup with Renovate, git-cliff, DCO, and pre-commit hooks
- AGENTS.md for AI agent guidance
- GitHub Copilot instructions
- Auto-tag workflow from CHANGELOG version

### Changed

- Migrated from Dependabot to Renovate for dependency automation
- Updated PR template with AI disclosure checkbox
