# OAuth2 Federation (Upstream Identity Providers)

Kubidm can let an account log in through an upstream OAuth2 / OpenID Connect identity provider (IdP). Kubidm acts as a
confidential OAuth2 client of the IdP: it runs the authorisation code flow with PKCE and `state`, exchanges the code for
tokens, and then verifies the login in one of two ways:

- **OpenID Connect `id_token`**: the signed `id_token` of the token response is verified with the IdP's published keys
  (JWKS). This works with most IdPs (Google, Microsoft Entra ID, Okta, Keycloak, Kubidm).
- **[RFC 7662 token introspection](https://www.rfc-editor.org/rfc/rfc7662)** of the access token. Most public IdPs do
  not offer introspection to relying parties, but Keycloak and Kubidm do.

## The model

- **Admin linked accounts only.** Federation never creates or links accounts by itself. An administrator links an
  existing person to the IdP by recording which IdP subject it belongs to. An account that is not linked can not use the
  federation.
- **A verifier is required.** A federation must set `oauth2_jwks_uri` (to verify the `id_token`, see below), or
  `oauth2_token_introspect_endpoint` (to introspect the access token), or both. A federation with neither is rejected.
- **Explicit endpoints.** The authorisation and token endpoints (and the JWKS and introspection endpoints) must be
  configured explicitly. They are never derived from the issuer or discovered.
- **https.** The token and introspection endpoints receive the client secret and the access token, the JWKS decides
  which tokens are trusted, and users type their IdP password at the authorisation endpoint, so all of them must use
  `https`. Plain `http` is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`), for development and
  tests. Endpoint URLs must not contain credentials (`user:password@`).
- **Outbound requests.** Kubidm calls the token, introspection and JWKS endpoints itself. The system proxy settings
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) apply, except to loopback endpoints, which are always called
  directly. Redirects are never followed, requests time out after 10 seconds (5 seconds to connect), and responses
  larger than 64 KiB (after decompression) are rejected.
- **`oauth2_link_policy` is `manual` only.** It may be unset (meaning `manual`) or `manual`. The values `auto` and
  `admin_approval` are reserved and rejected, as is any other value.
- **Not implemented.** `oauth2_auto_discovery` and `oauth2_idp_initiated_enabled` must be unset or `false`. Setting
  either to `true` is rejected.

### Verifying the `id_token`

When `oauth2_jwks_uri` is set, the federation verifies the OpenID Connect `id_token`:

- Kubidm always requests the `openid` scope (in addition to `oauth2_request_scopes`) and sends a random `nonce`, bound
  to the login session.
- The token response must contain an `id_token`. Without one the login is denied.
- The signature is verified with a key from the JWKS at `oauth2_jwks_uri`. Only `RS256` (RSA keys of at least 2048 bits)
  and `ES256` (P-256) are accepted. `none`, `HS256` and every other algorithm are rejected. When the token header names
  a key (`kid`), only that key is used. Keys marked for encryption (`"use": "enc"`) or for another algorithm are never
  used, and keys or key URLs embedded in the token header are ignored. Keys of kinds Kubidm can not use (for example
  `OKP` or `P-384`) are skipped, but a JWKS with no usable key fails the login.
- The claims must all be valid: `iss` must be the configured `oauth2_issuer` (one trailing `/` is ignored), `aud` must
  contain the federation's client id (and with several audiences, `azp` must be the client id; `azp` is checked whenever
  it is present), `exp` must be in the future, `iat` (which is required) not in the future and at most 15 minutes ago,
  `nbf` (if present) must have passed, `nonce` must be the nonce of the login session, and `sub` must be the subject
  linked to the account. A clock difference with the IdP of up to 60 seconds is allowed for `exp`, `iat` and `nbf`.
- Extra values in `aud` are accepted when `azp` is the federation's client id: the token was issued to Kubidm, and is
  also meant for other audiences.

The JWKS of each federation is cached for 10 minutes. If a token names a key that the cached JWKS does not have (the IdP
rotated its keys), the JWKS is fetched again once. If the key is still unknown, the login is denied. The JWKS of a
federation is never fetched more than once every 30 seconds, counting failed attempts, and logins at the same time share
one fetch, which completes even if the login that started it is abandoned.

If the cache has expired and the IdP is unavailable (it can not be reached, the request times out, or it answers with a
`5xx` status), the last JWKS is used (and a warning logged) for up to 1 hour. Any other answer of the IdP replaces the
cached JWKS and is never bridged: a JWKS that is empty or has no usable key, a `4xx` status, a redirect, or a body that
is not a JWKS denies every login until the IdP publishes a usable JWKS again. So when an IdP withdraws a key (for
example after a compromise), Kubidm stops accepting it as soon as its cached JWKS expires. Any other error (a bad
signature, an invalid claim) denies the login.

### Introspecting the access token

When `oauth2_token_introspect_endpoint` is set, Kubidm introspects the access token at the IdP. The login succeeds only
if the token is `active` and its `sub` is the subject linked to the account. When the response also carries these
fields, they must agree: `client_id` must be the federation's client id, `iss` must be the configured `oauth2_issuer` (a
trailing `/` is ignored), and `exp` must be in the future.

### Both

When both `oauth2_jwks_uri` and `oauth2_token_introspect_endpoint` are set, the `id_token` is verified first, and then
the access token is introspected. Both must pass. A federation that only had an introspection endpoint and gains a
`oauth2_jwks_uri` therefore also requires a valid `id_token` from then on.

### Changes during a login

A federation login takes a round trip through the IdP, which can last minutes. When the user comes back to the landing
page, and at every following step, Kubidm checks again that the login is still allowed. The login is denied if, since it
began:

- the federation was deleted (or became invalid),
- the account was deleted, or is no longer within its valid time (it expired or was disabled), or
- the account's link to the federation was removed, or changed to another subject or federation, or
- the account became high privilege (see below).

The `state` returned by the IdP must be the one Kubidm sent, and the `id_token` must carry the `nonce` of the login
session and the federation's client id as audience. If the IdP also returns its issuer (`iss`,
[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), it must be the configured `oauth2_issuer` (a trailing `/` is
ignored). Otherwise the login is denied. Many IdPs don't return their issuer, see
[Security considerations](#security-considerations).

A federation always has an `oauth2_issuer`. An upstream `OAuth2Client` provider can't have one. Its login is denied only
if the returned issuer belongs to another one of your IdPs:

- It is the `oauth2_issuer` of that IdP (one trailing `/` is ignored). If that IdP has none, the scheme, host and port
  of its authorisation endpoint count.
- The scheme, host and port of the provider's own authorisation endpoint differ from those of the returned issuer, and
  from those of the other IdP's authorisation endpoint.

Any other issuer is accepted, with a warning in the log. Add the IdP as a federation to have its issuer checked exactly.
Until you link the accounts to the federation, they go on signing in through the old provider.

### Invalid federations

An invalid federation is rejected when it is created or modified. A stored federation that is invalid (for example
written by an older version, or received through replication) is skipped and logged, and does not block other changes.

The same https and no credentials rules apply to the token and introspection endpoints of upstream `OAuth2Client`
providers. Such a provider that uses plain `http` on a host that is not loopback is now skipped at startup (and logged),
and changing one to such an endpoint is rejected. Use `https`, or a loopback address.

### `localhost`

`localhost` is accepted as a loopback host so that a development IdP on the same machine works. Kubidm's own requests
never resolve it through DNS: it is always `127.0.0.1` or `::1`. The authorisation endpoint, however, is opened by the
user's browser, which resolves `localhost` itself (on the user's machine). Prefer an IP literal (`127.0.0.1`, `[::1]`)
when testing, and `https` everywhere else.

### High privilege accounts

High privilege accounts can't sign in through a federation. An account is high privilege when it is a member of
`idm_high_privilege`, directly or through nested groups, the same rule as for approval policy approvers. Such accounts
must use their local credentials, so a compromised IdP can't hand out an administrator session.

- A federation login for a high privilege account is denied, with the reason logged. If the account has local
  credentials, the login offers those instead.
- An account that becomes high privilege after it was linked loses federation login at once, also in the middle of a
  login.
- A high privilege account can't be linked to a federation, and an existing link can't be changed to another subject or
  federation. A link can still be removed. The built-in `idm_oauth2_account_admins` can't modify high privilege accounts
  anyway; this also holds for custom access controls. Internal writes (migrations, replication) are not checked.

An administrator who signed in through an external IdP must sign in with local credentials (password, passkey) from now
on. Give them a credential before they are elevated, or remove them from the high privilege groups and use a separate
administrator account.

## Security considerations

- **Federation administrators can log in as linked accounts.** Members of `idm_oauth2_client_admins` can change a
  federation's endpoints. Pointing them at an IdP they control lets them answer introspection with any subject, and so
  log in as any account linked to that federation. A federation session is read-only, but it can read everything the
  account can read. Treat `idm_oauth2_client_admins` as at least as trusted as the accounts linked to its federations.
- **Federation administrators can also replace the JWKS.** Pointing `oauth2_jwks_uri` at keys they control lets them
  sign an `id_token` for any subject, with the same effect.
- **The IdP is trusted for the linked accounts.** Anyone who can obtain an access token (or an `id_token` for this
  client) for a linked subject from the IdP can log in as the linked account.
- **A bad IdP also endangers the accounts of your other IdPs.** All IdPs send people back to the same redirect URL. So
  an IdP can send somebody who wants to log in with it on to another one of your IdPs, where they may be logged in
  already, and get hold of the answer that was meant for Kubidm. With it, it can log in as the account that is linked
  there. Kubidm notices this if that other IdP returns its issuer (`iss`, see
  [Changes during a login](#changes-during-a-login)). If it doesn't, nothing stops it. If the bad IdP is an upstream
  `OAuth2Client` provider, two more cases are not noticed: the returned issuer is not one that Kubidm knows from your
  other IdPs, or both IdPs have their authorisation endpoint on the same host. Only add IdPs that you trust with all
  linked accounts.

## Managing federations

Federations are managed by members of `idm_oauth2_client_admins` (`admin` is one). The issuer and endpoints of an IdP
are listed in its discovery document, at `<issuer>/.well-known/openid-configuration`. Kubidm does not read it, so copy
`issuer`, `authorization_endpoint`, `token_endpoint` and `jwks_uri` from it.

The redirect URL to register at the IdP is `https://<your kubidm origin>/ui/login/oauth2_landing`.

Create a federation that verifies the `id_token` (Google). The command asks for the client secret:

```bash
kubidm system federation create google --name admin \
  --client-id "....apps.googleusercontent.com" \
  --issuer https://accounts.google.com \
  --authorisation-endpoint https://accounts.google.com/o/oauth2/v2/auth \
  --token-endpoint https://oauth2.googleapis.com/token \
  --jwks-uri https://www.googleapis.com/oauth2/v3/certs
```

Or one that uses introspection (Keycloak), with the client secret read from a file:

```bash
kubidm system federation create corporate_idp --name admin \
  --client-id kubidm \
  --client-secret-file /run/secrets/idp_client_secret \
  --issuer https://idp.example.com/realms/main \
  --authorisation-endpoint https://idp.example.com/realms/main/protocol/openid-connect/auth \
  --token-endpoint https://idp.example.com/realms/main/protocol/openid-connect/token \
  --token-introspect-endpoint https://idp.example.com/realms/main/protocol/openid-connect/token/introspect \
  --scope openid
```

The client secret can't be given as an argument, so it stays out of your shell history. The command asks for it, or
reads it from `--client-secret-file`. It can be replaced, but not read back: it is never part of a response, whatever
the access control profiles allow, and can't be used in a search filter. Keep your own copy if you need one, or create a
new secret at the IdP.

List, read, change and delete federations:

```bash
kubidm system federation list --name admin
kubidm system federation get google --name admin
kubidm system federation set google scope openid email --name admin
kubidm system federation set google description "Staff accounts" --name admin
kubidm system federation set google display-name "Google" --name admin
kubidm system federation set-client-secret google --name admin
kubidm system federation delete google --name admin
```

`set` replaces every value of one setting: `client-id`, `issuer`, `authorisation-endpoint`, `token-endpoint`,
`jwks-uri`, `token-introspect-endpoint`, `scope`, `display-name` or `description`. With no value it clears the setting.
A change that would leave the federation invalid is refused, so to move from introspection to the `id_token`, set
`jwks-uri` first and then clear `token-introspect-endpoint`.

`delete` asks for confirmation. A federation can't be deleted while accounts are linked to it: unlink them first.

### In the web interface

The same can be done under **Admin > Identity providers**, which shows for members of `idm_oauth2_client_admins`. The
page of a provider also has the redirect URL to register there, and says how many people are linked. It doesn't say who,
because these administrators may not see that. The client secret can be replaced there, but is never shown.

If somebody else changed the provider while you had the form open, nothing is saved. Open it again to see the current
values.

## Sign-in buttons

A federation with a display name has the button **Sign in with ...** on the login page:

```bash
kubidm system federation set google display-name "Google" --name admin
```

Everybody who can open the login page sees this name. Without a display name there is no button, and the accounts that
are linked sign in by typing their username first, as before. That way works with a button as well. To remove the
button, clear the name: `kubidm system federation set google display-name`.

Who uses the button types no username. Kubidm asks the IdP first, verifies the answer as in every other federation
login, and only then looks for the account:

- **Exactly one account must be linked** with this federation and this subject. Otherwise the login is denied. Nobody is
  created or linked by signing in.
- **The same rules apply as for every login**: the valid time of the account, its account policy, the sign-in policies,
  and [no high privilege accounts](#high-privilege-accounts).
- **The page doesn't say why it refused** somebody whom the IdP knows: not linked, linked twice, expired and high
  privilege look the same. The [audit event](../audit_events.md) `auth.failed` has the reason. If no single account is
  linked, it also has the subject, which you need to link the person.

A login with a button must be finished within 5 minutes, in the same browser, and on the same server. Kubidm keeps it
only in memory, so with several servers the load balancer must send a browser always to the same one, and a restart ends
it. The person then sees that the sign-in is gone, and can start again.

One server keeps up to 4096 of these logins that are not finished. If there are more, the oldest one of the client
address with the most is dropped. All IPv6 addresses of a /48 network count as one. So a client can't keep the others
out from one network. Behind a reverse proxy this needs the address of the client: set
[`http_client_address_info`](../server_configuration.md). Without it all clients count as one network, and one of them
can disturb the logins with a button of everybody else. Logging in with a username is not affected.

There are no buttons where a page asks for a stronger sign-in, or for a confirmation that it is you.

## Linking an account

Members of `idm_oauth2_account_admins` (`idm_admin` is one) link persons:

```bash
kubidm person federation link alice google --name idm_admin \
  --subject 114823000000000000000 \
  --login-name alice@example.com
kubidm person federation show alice --name idm_admin
kubidm person federation unlink alice --name idm_admin
```

- `--subject` is the user's subject at the IdP (`sub` of the id_token or introspection).
- `--login-name` is the user's login name at the IdP. It is sent to the IdP as `login_hint`.

An existing link is never replaced. To change the federation or the subject, unlink first. `--subject` and
`--login-name` are kept as typed, and may not start or end with whitespace or contain control characters.

The same can be done in the web interface, on the page of a person under **Admin > People**, in the part **Signs in
through**. Opening that page needs the right to read people, so `idm_oauth2_account_admins` alone isn't enough. The
members of `idm_admins` have both. The web page also refuses a subject that another person is already linked with.

`unlink` asks for confirmation, and also ends the sessions that were started through the link. It knows the link it
showed by its credential ID (`oauth2_account_credential_uuid`), which `link` makes new each time: if the person was
unlinked, or linked again, in the meantime, nothing is changed and the command fails. A raw modify that changes the
federation or the subject but keeps the credential ID is not noticed.

`delete` and `unlink` need a terminal for the confirmation. Without one they change nothing and fail.

Reading federations needs `idm_oauth2_client_admins`. `link` refuses a name that is not one of the federations you can
read. If you only link accounts, you can read none: `link` warns that it could not check the name, and the server
resolves it. A name that does not exist is refused, but check it with a federation administrator: a link to another kind
of entry can't be used to sign in.

The link is required with both verifiers: Kubidm never links an account from the claims of an `id_token` (for example
its `email`). A valid `id_token` for a subject that is not the one linked to the account logging in is denied.

High privilege accounts can't be linked, see [High privilege accounts](#high-privilege-accounts).

## Attributes

| Attribute                          | Required | Meaning                                          |
| ---------------------------------- | -------- | ------------------------------------------------ |
| `name`                             | yes      | Name of the federation                           |
| `oauth2_client_id`                 | yes      | Client id registered at the IdP                  |
| `oauth2_client_secret`             | yes      | Client secret registered at the IdP              |
| `oauth2_issuer`                    | yes      | Issuer of the IdP                                |
| `oauth2_authorisation_endpoint`    | yes      | Authorisation endpoint (https, or loopback http) |
| `oauth2_token_endpoint`            | yes      | Token endpoint (https, or loopback http)         |
| `oauth2_jwks_uri`                  | see (1)  | JWKS of the IdP (https, or loopback http)        |
| `oauth2_token_introspect_endpoint` | see (1)  | Introspection endpoint (https, or loopback http) |
| `oauth2_request_scopes`            | no       | Scopes requested from the IdP                    |
| `oauth2_display_name`              | no       | Name on the [sign-in button](#sign-in-buttons)   |
| `oauth2_link_policy`               | no       | `manual` only                                    |
| `description`                      | no       | Free text                                        |

(1) At least one of `oauth2_jwks_uri` and `oauth2_token_introspect_endpoint` is required. See [The model](#the-model).

### Reserved attributes

These attributes are accepted and stored, but nothing uses them: they are not shown to users and have no effect on the
login. They are reserved for future features. Setting them changes nothing, so do not rely on them (for example, an
`oauth2_email_domain` does not route users of that domain to the federation, and an `oauth2_userinfo_endpoint` is never
called):

- `oauth2_email_domain`
- `oauth2_userinfo_endpoint`
- `oauth2_federation_id`
- `oauth2_link_local_account` (on the `oauth2_linked_account` class)

These are reserved too, but setting them to a value that would enable an unimplemented feature is rejected (see
[The model](#the-model)):

| Attribute                      | Accepted values | Rejected                                         |
| ------------------------------ | --------------- | ------------------------------------------------ |
| `oauth2_link_policy`           | unset, `manual` | `auto`, `admin_approval`, any other value        |
| `oauth2_auto_discovery`        | unset, `false`  | `true` (the discovery document is never fetched) |
| `oauth2_idp_initiated_enabled` | unset, `false`  | `true` (every login starts at Kubidm)            |

## API

Federations are managed under `/v1/federation/oauth2`:

| Method   | Path                           | Action              |
| -------- | ------------------------------ | ------------------- |
| `GET`    | `/v1/federation/oauth2`        | List federations    |
| `POST`   | `/v1/federation/oauth2`        | Create a federation |
| `GET`    | `/v1/federation/oauth2/{name}` | Get a federation    |
| `PATCH`  | `/v1/federation/oauth2/{name}` | Modify a federation |
| `DELETE` | `/v1/federation/oauth2/{name}` | Delete a federation |

`/v1/oauth2/{name}` always refers to an OAuth2 resource server, including one named `federation`.

The link of a person is a set of attributes of the person entry (`oauth2_account_provider`,
`oauth2_account_unique_user_id`, `oauth2_account_unique_user_sub`, `oauth2_account_credential_uuid` and the
`oauth2_account` class), so it has no route of its own.

## IdP compatibility

The `id_token` claims are parsed leniently too: `aud` may be a string or an array, and unknown claims are ignored.

The introspection response is parsed as [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) describes it: only `active`
is required, and an inactive token may be just `{"active": false}`. `sub` is required for a login to succeed. `aud` may
be a string or an array, `jti` may be any string, `scope` may be absent, and unknown fields are ignored. This works with
Keycloak (which returns `aud` as an array and many extra fields) and with Kubidm itself as the IdP.
