# Authentication and Credentials

A primary job of a system like Kubidm is to manage credentials for persons. This can involve a range of operations from
new user onboarding, credential resets, and self service.

## Types of Credentials

### Passkeys

This is the preferred method of authentication in Kubidm. Passkeys represent "all possible cryptographic" authenticators
that support Webauthn. Examples of this include Yubikeys, TouchID, Windows Hello, TPM's and more.

These devices are unphishable, self contained multifactor authenticators and are considered the most secure method of
authentication in Kubidm.

> [!WARNING]
>
> Kubidm's definition of Passkeys may differ from that of other systems. This is because we adopted the term very early,
> before it has changed and evolved.

### Attested Passkeys

These are the same as Passkeys, except that the device must present a cryptographic certificate or origin during
registration. This allows [account policy](account_policy.md) to be defined to only allow the use of certain models of
authenticator. In general only FIDO2 keys or TPM's are capable of meeting attestation requirements.

### Password + TOTP

This is a classic Time-based One Time Password combined with a password. Different to other systems Kubidm will prompt
for the TOTP _first_ before the password. This is to prevent drive by bruteforce against the password of the account and
testing if the password is vulnerable.

While this authentication method is mostly secure, we do not advise it for high security environments due to the fact it
is still possible to perform realtime phishing attacks.

## Resetting Person Account Credentials

Members of the groups `idm_people_admins`, `idm_people_on_boarding` and `idm_service_desk` have the rights to initiate a
credential reset for a person.

> [!NOTE]
>
> If the person is a member of `idm_high_privilege` then these resets are not allowed. This is to prevent
> `idm_service_desk` and similar roles from privilege escalation by resetting the credentials of a higher privileged
> account. If a person who is a member of `idm_high_privilege` requires a credential reset, this must be initiated by a
> member of `idm_people_admins`.

### Onboarding a New Person / Resetting Credentials

These processes are very similar. You can send a credential reset link to a user so that they can directly enroll their
own credentials. To generate this link or qrcode:

```bash
kubidm person credential create-reset-token <account_id> [<time to live in seconds>]
kubidm person credential create-reset-token demo_user --name idm_admin
kubidm person credential create-reset-token demo_user 86400 --name idm_admin
# The person can use one of the following to allow the credential reset
#
# Scan this QR Code:
#
# █████████████████████████████████████████████
# █████████████████████████████████████████████
# ████ ▄▄▄▄▄ █▄██ ▀▀▀▄▀▀█ ▄▀▀▀▀▄▀▀▄█ ▄▄▄▄▄ ████
# ████ █   █ █▀   ▄▄▄▀█  █▀ ██ ▀ ▀▄█ █   █ ████
# ████ █▄▄▄█ █ █▄█  ▀   ▄███▄ ▀▄▀▄ █ █▄▄▄█ ████
# ████▄▄▄▄▄▄▄█ █▄▀▄█▄█ █▄▀▄▀▄█▄█ █▄█▄▄▄▄▄▄▄████
# ████ ▀█▀ ▀▄▄▄ ▄▄▄▄▄▄▄█▀ ▄█▀█▀  ▄▀ ▄   █▀▄████
# ████▄ █ ▀ ▄█▀█ ▀█   ▀█▄ ▀█▀ ▄█▄ █▀▄▀██▄▀█████
# ████ ▀▀▀█▀▄██▄▀█ ▄▀█▄▄█▀▄▀▀▀▀▀▄▀▀▄▄▄▀ ▄▄ ████
# ████ █▄▀ ▄▄ ▄▀▀ ▀ █▄█ ▀▀ █▀▄▄█▄   ▀  ▄ ▀▀████
# ████ █▀▄ █▄▄  █ █▀▀█▀█▄ ▀█▄█▄█▀▄▄ ▀▀ ▄▄ ▄████
# █████ ▀█▄▀▄▄▀▀ ██▀▀█▄█▄█▄█ █▀▄█ ▄█  ▄▄▀▀█████
# ████▄▄▀  ▄▄ ▀▀▄▀▀ ▄▄█ ▄ █▄ ▄▄ ▀▀▀▄▄ ▀▄▄██████
# ████▄▄▀ ▀▀▄▀▄  ▀▀▀▀█▀█▄▀▀ ▄▄▄ ▄ ▄█▀  ▄ ▄ ████
# ████▀▄  ▀▄▄█▀█▀▄ ▄██▄█▀ ▄█▀█ ▀▄ ███▄█ ▄█▄████
# ██████ ▀▄█▄██▀ ▀█▄▀ ▀▀▄ ▀▀█ ██▀█▄▄▀██  ▀▀████
# ████▄▄██▄▄▄▄  ▀▄██▀█ ███▀ ██▄▀▀█ ▄▄▄ ███ ████
# ████ ▄▄▄▄▄ █▄ ▄▄  ▀█▀ ▀▀ █▀▄▄▄▄█ █▄█ ▀▀ ▀████
# ████ █   █ █▄█▄▀  ██▀█▄ ▀█▄▀▄ ▀▀▄   ▄▄▄▀ ████
# ████ █▄▄▄█ ██▀█ ▀▄▀█▄█▄█▄▀▀▄▄ ▀ ▄▄▄█▀█  █████
# ████▄▄▄▄▄▄▄█▄█▄▄▄▄▄▄█▄█▄██▄█▄▄▄█▄██▄███▄▄████
# █████████████████████████████████████████████
# ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
#
# This link: https://localhost:8443/ui/reset?token=8qDRG-AE1qC-zjjAT-0Fkd6
# Or run this command: kubidm person credential use-reset-token 8qDRG-AE1qC-zjjAT-0Fkd6
```

If the user wishes you can direct them to `https://idm.mydomain.name/ui/reset` where they can manually enter their token
value.

The page keeps changes for 15 minutes. Nothing is saved until the person selects **Save changes**: after that time, or
when they leave the page, unsaved changes are gone, and they can open the link again while it is valid. A link that was
used, that expired or that is wrong shows the same message.

If you have [configured outbound email](/email_setup.md) you can send the reset link directly to the user's email with:

```bash
kubidm person credential send-reset-token [OPTIONS] <account_id> [ALTERNATE_EMAIL]
kubidm person credential send-reset-token demo_user
kubidm person credential send-reset-token --ttl 86400 demo_user secondary.address@example.com
```

Once the credential reset has been committed the token is immediately invalidated and can never be used again. By
default the token is valid for 1 hour. You can request a longer token validity time when creating the token. Tokens are
only allowed to be valid for a maximum of 24 hours.

A link works only while whoever made it may still reset the credentials of this person. The server checks this when the
link is opened and again when the changes are saved. A link stops working before its time when:

- whoever made it loses that right, for example because they leave `idm_service_desk` or because their
  [temporary access](../access_control/just_in_time_access.md) ends;
- the account that made it expires or is deleted;
- the person becomes a member of `idm_high_privilege`, unless a member of `idm_people_admins` made the link, or it comes
  from [account recovery](#account-recovery).

The page then says that the link no longer works and to ask for a new one. The server log has the reason. If you have
temporary access, make links that are used before it ends, or let someone with a permanent role make them.

If a service account makes the links, its own rights count, not its API token: you can replace the token at any time.

### Resetting Credentials Directly

You can perform a password reset on the `demo_user`, for example, as the `idm_admin` user, who is a default member of
this group. The lines below prefixed with `#` are the interactive credential update interface. This allows the user to
directly manage the credentials of another account.

> [!WARNING]
>
> Don't use the direct credential reset to lock or invalidate an account. You should expire the account instead.

```bash
kubidm person credential update demo_user --name idm_admin
# spn: demo_user@idm.example.com
# Name: Demonstration User
# Primary Credential:
# uuid: 0e19cd08-f943-489e-8ff2-69f9eacb1f31
# generated password: set
# Can Commit: true
#
# cred update (? for help) # : pass
# New password:
# New password: [hidden]
# Confirm password:
# Confirm password: [hidden]
# success
#
# cred update (? for help) # : commit
# Do you want to commit your changes? yes
# success
kubidm login --name demo_user
kubidm self whoami --name demo_user
```

### Account Recovery

You can allow users to perform account recovery without support. This is disabled by default.

```
kubidm system domain set-allow-account-recovery true
```

When enabled, users will be able to follow the account recovery link from the login page and have a credential reset
link sent to their email. Users must prove knowledge of one of their account email addresses to proceed.

> [!NOTE]
>
> The account recovery form requires a proof-of-work challenge to be completed by the clients browser as a minimal
> anti-spam mechanism. Other anti-spam protections may be added in the future.

## Credential Deletion

When a person deletes a credential, all sessions that were created by that credential are immediately logged out and
invalidated.

## Ending the Sessions of a Person

Everyone can see and end their own sessions. Whoever may [reset the credentials](#resetting-person-account-credentials)
of a person can also do it for them, for example after a laptop was stolen: members of `idm_people_admins`,
`idm_people_on_boarding` and `idm_service_desk`. The person has to sign in again there. Other sessions, and the
credentials, stay as they are:

```bash
kubidm person session status demo_user --name idm_admin
kubidm person session destroy demo_user <session-id> --name idm_admin
```

- The first command lists the ID of each session, when it was issued and until when it is valid. It does not say which
  device it belongs to. A session that was ended stays on the list as `revoked` for some time.
- These administrators also see the sessions when they read the person, for example with `kubidm person get`: when each
  was issued and expires, who issued it, the ID of the credential and the scope of the session. SCIM also returns the
  authentication type. None of it is a secret.
- To end a session of somebody else, you confirm that it is you first, as for other administrative changes. To end your
  own, you don't.
- The OAuth2 sessions that were started from it end too: their tokens are no longer valid and can't be renewed. An
  application that keeps a session of its own may still hold on to that one.
- Ending a session does not keep out somebody who knows the password. In that case
  [reset the credentials](#resetting-person-account-credentials) too, which ends the sessions made with the old ones.
- With replicas, the others learn about it with the next replication.
- The [audit event](../audit_events.md) `session.revoked` says who ended which session of whom.

To end all sessions of a person at once, use the API with the token of a privileged session. The same groups may do it.
If the account was stolen, [reset the credentials](#resetting-person-account-credentials) first, so that nobody can sign
in with the old ones in between:

```bash
curl -X DELETE https://idm.example.com/v1/person/demo_user/_attr/user_auth_token_session \
  -H "Authorization: Bearer $TOKEN"
```

This ends the sessions that this server knows at that moment. One that was just started, or that was started on another
server and has not replicated yet, goes on. List the sessions again after the next replication, and end those that are
left.

> [!NOTE]
>
> The sessions of members of `idm_high_privilege` can't be seen or ended by others: the first command fails with
> `403 Forbidden`, the second one with `Item not found`. This keeps the service desk from locking out higher privileged
> accounts. If such an account is compromised, a member of `idm_people_admins` can reset its credentials, which ends the
> sessions made with the old ones, or [expire the account](people_accounts.md#account-validity).

The built-in rule `idm_acp_people_credential_reset` grants this, together with the credential reset. A
[condition](../access_control/intro.md#step-up-and-time-restrictions-on-access-control-profiles) on it narrows both. If
the condition asks for a re-authentication, `kubidm person session status` answers `403 Forbidden` without one.

For service accounts, `kubidm service-account session` has the same commands, for members of
`idm_service_account_admins` and those who manage the account.

## Reauthentication / Privilege Access Mode

To allow for longer lived sessions in Kubidm, by default sessions are issued in a "privilege capable" but read-only
mode. In order to access privileges for a short time, you must re-authenticate. This re-issues your session with a small
time limited read-write session internally. You can consider this to be like `sudo` on a unix system or `UAC` on windows
where you reauthenticate for short periods to access higher levels of privilege.

When using a user command that requires these privileges you will be warned:

```shell
kubidm person credential update william
# Privileges have expired for william@idm.example.com - you need to re-authenticate again.
```

To reauthenticate

```shell
kubidm reauth -D william
```

> [!NOTE]
>
> During reauthentication an account must use the same credential that was used to initially authenticate to the
> session. The reauth flow will not allow any other credentials to be used!

## Password Changed Time

kubidm keeps track of the last time a password (relevant to logging in via LDAP/POSIX) was changed. This follows the
[PrimaryCredFallback](../account_policy#setting-primary-credential-fallback) Policy, so if no Unix Credential is
present, the last changed time of the Primary Credential will be used (if applicable).

This is credential will also be provided through LDAP via the `pwdChangedTime` attribute and is required for external
applications to be informed on when a user has changed their credentials and needs to be re-authenticated.
