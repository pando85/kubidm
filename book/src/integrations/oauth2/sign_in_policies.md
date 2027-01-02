# Sign-in Policies

A sign-in policy adds requirements that a person must meet to sign in to one or more OAuth2 clients: how strong their
credential is, how recently they authenticated, which network they come from and at what time. Sign-in policies are a
Kubidm feature; upstream Kanidm has no equivalent.

Members of `idm_oauth2_admins` manage sign-in policies.

## Requirements

| Setting                   | Meaning                                                                                                    |
| ------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `client`                  | The OAuth2 clients the policy applies to. A policy without clients does nothing.                           |
| `group`                   | Apply only to members (direct or nested) of these groups. Unset: every account.                            |
| `credential-type-minimum` | The weakest credential the session may have signed in with: `any`, `mfa`, `passkey` or `attested_passkey`. |
| `max-auth-age`            | The maximum age, in seconds, of the session's authentication.                                              |
| `source-cidr`             | The networks the request must come from, for example `10.0.0.0/8` or `2001:db8::/32`.                      |
| `time-window`             | The UTC times the request must fall into, as `[days ]HH:MM-HH:MM`.                                         |
| `report-only`             | `true` to log the policy's result without enforcing it.                                                    |

The credential strengths are, from weakest to strongest:

- `any`: a password;
- `mfa`: a password with TOTP or a backup code, or a security key;
- `passkey`;
- `attested_passkey`: a passkey from an authenticator allowed by the account policy's attestation list.

A session that signed in through an upstream identity provider (OAuth2 federation) only meets `any`: Kubidm can not know
which credential was used there.

Time windows list days (`mon`, `tue`, ..., `sun`, ranges such as `mon-fri`, or lists such as `mon,wed,fri`) followed by
a range of times; without days, the window applies every day. A window that ends before it starts runs overnight, and
belongs to the day it starts on: `fri 22:00-06:00` covers Friday 22:00 until Saturday 06:00. `24:00` may be used as an
end time.

## How policies are applied

Every policy that applies to the client and the person must pass, so the strictest requirement wins and a deny from any
policy wins over everything else.

- **Credential too weak**: the person is asked to sign in again. The page says that the app needs a stronger sign-in,
  and if it has to be a passkey, the button leads straight to it. Someone without a passkey can sign in as usual there,
  and is then told how to add one.
- **Authentication too old**: the person is asked to re-authenticate.
- **Wrong network or time**: the sign-in is denied.

If the person comes back from signing in again and the requirement still fails, the sign-in is denied.

### What the person sees

A denied sign-in shows a page with the cause in general words, what to do next and an operation ID for support:

| The page says                                   | Cause                                                               | What helps                                                |
| ----------------------------------------------- | ------------------------------------------------------------------- | --------------------------------------------------------- |
| This app can't let anyone in right now          | `invalid_policy`: the policy has a value that the server can't read | Correct the policy                                        |
| You can't open this app right now               | `account_state`                                                     | Sign in again, or correct the validity of the account     |
| You can't open this app at this time            | `time_window`                                                       | Wait                                                      |
| You can't open this app from this network       | `source_cidr`                                                       | Connect to the network or VPN of the organisation         |
| This app needs a passkey, or a stronger sign-in | `credential_type_minimum`, or the `acr_values` of the client        | Sign in with such a credential, or add one to the account |
| This app needs a recent sign-in                 | `max_auth_age`                                                      | Sign in again                                             |

- With several causes, or several policies, the page tells the one that is highest in this table: the one that the
  person can do least about. The order of the policies does not matter, and `report-only` policies are never the cause.
- The page never shows the allowed networks or times, the name of a policy or how many there are. The only requirement
  it names is the credential, because the person has to know what to sign in with.
- Only the person who is signed in sees it. The client is not told: the browser is not sent back to it, and the JSON
  authorise API answers with HTTP 403 and no cause, or with 401 if signing in again would help.
- For a moment after signing in, the server may not have recorded the new session yet, and can't tell how strong it is.
  The page then says "We are still finishing your sign-in" and offers to try again.
- Someone whose session has ended, or whose account is not valid, normally gets the sign-in page before any policy is
  checked.
- Someone without the scopes for the client still sees "Your account may not use this app". That is not a policy.

### When a client gets or renews tokens

Policies are evaluated when the person authorises the client, and again each time the client asks for tokens: when it
exchanges the authorisation code, and when it uses a refresh token. The policy, the group memberships and the account
are those of that moment, so a stricter policy takes effect at the next renewal.

| Requirement               | Exchange of the code and use of a refresh token                                                                               |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `client`, `group`         | Checked, with the current memberships.                                                                                        |
| Account and session       | Checked: the account must be within its validity window, and the session or API token used to sign in not expired or revoked. |
| `credential-type-minimum` | Checked against the credential that the person's session signed in with.                                                      |
| `time-window`             | Checked: outside the window the client gets no new tokens.                                                                    |
| `source-cidr`             | Checked for public clients only, see below.                                                                                   |
| `max-auth-age`            | Not checked: it says how recent the authentication must be to sign in, and a renewal is not a sign-in.                        |

- **Networks.** A public client, such as a mobile, desktop or browser application, runs on the person's device, so its
  requests come from the person's address. A confidential client asks for tokens from its own server. That address says
  nothing about the person, so it is not checked, and `source-cidr` applies only to the sign-in. If an application with
  a server of its own is registered as a public client, that server's address is checked: register it as a confidential
  client instead.
- **Maximum age.** To limit how long a person can go without signing in, use the
  [session expiry of the account policy](../../accounts/account_policy.md#auth-expiry). See the next point.
- **End of the session.** With any enforced policy, whatever it requires, renewals end when the session used to sign in
  expires or is revoked. The same goes for a service account that signed in to the client with an API token: once that
  token expires or is deleted, the client gets `invalid_grant`, and the service account has to sign in again with a new
  API token. For an API token, this is the same without a policy.
- **`acr_values`** that the client asked for are checked at the sign-in only.

When a policy denies a renewal, the client receives the OAuth2 error `invalid_grant`, without the reason. The person is
not signed out and the refresh token is not used up: until it expires, the client can try again with the same one, for
example when the time window opens. Many applications discard a refused refresh token and ask the person to sign in
again, and that sign-in is evaluated as usual.

**Access tokens that were already issued stay valid until they expire**, 15 minutes after they were issued. A stricter
policy, or the end of a time window, therefore takes up to 15 minutes to reach a client. To cut a person off at once,
end their session or expire their account; a client only notices before its access token expires if it asks Kubidm
(introspection or userinfo).

### Finding the reason

The person only sees a [general cause](#what-the-person-sees). Which policy denied the sign-in, and all of its unmet
requirements, are only in the server log and the audit events. They are never sent to the client:

- The server log has an event `sign-in policy decision` for each policy, with the fields `sign_in_policy`,
  `policy_uuid`, `client`, `client_uuid`, `account_uuid`, `request` (`authorise`, `authorization_code` or
  `refresh_token`), `outcome`, `report_only`, `reasons` and `not_checked`. Each request's overall result is logged once
  more with `enforced_outcome`.
- The [audit events](../../audit_events.md) have a `policy.decision` for each policy that denied a request.

The reasons are `credential_type_minimum`, `max_auth_age`, `source_cidr`, `time_window`, `account_state` (the account is
outside its validity window, or the session or API token used to sign in has ended) and `invalid_policy` (the policy has
a value that the server can't read; such a policy denies everything it applies to).

### Report-only

Set `report-only` to `true` to try a policy out: it is evaluated and logged with `report_only=true`, but never changes
the result. Remove the setting to enforce it.

## Requested authentication context (`acr_values`)

A client can ask for a credential strength itself, with the OpenID Connect `acr_values` parameter on the authorisation
request. The values are:

| `acr` value                       | Credential strength |
| --------------------------------- | ------------------- |
| `urn:kubidm:acr:any`              | `any`               |
| `urn:kubidm:acr:mfa`              | `mfa`               |
| `urn:kubidm:acr:passkey`          | `passkey`           |
| `urn:kubidm:acr:attested_passkey` | `attested_passkey`  |

When several values are requested, the weakest one is required. Unknown values are ignored. A requested strength is
enforced like a policy's `credential-type-minimum`. The discovery document lists the values in `acr_values_supported`.

## How the person signed in (`acr` and `amr`)

The ID token tells the client how strong the sign-in was. Each claim is left out when Kubidm doesn't know its value.

- `acr` is one of the values in the table above: the strongest one that the session meets.
- `amr` is a list of the methods that were used. The names are from
  [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html#section-2), except `pop`, which is from
  [OpenID Connect EAP ACR Values 1.0](https://openid.net/specs/openid-connect-eap-acr-values-1_0.html). All of them are
  in the
  [IANA registry](https://www.iana.org/assignments/authentication-method-reference-values/authentication-method-reference-values.xhtml).

| Sign-in                                          | `acr`                             | `amr`                       |
| ------------------------------------------------ | --------------------------------- | --------------------------- |
| Password                                         | `urn:kubidm:acr:any`              | `pwd`                       |
| Password and TOTP                                | `urn:kubidm:acr:mfa`              | `pwd`, `otp`, `mfa`         |
| Password and backup code                         | `urn:kubidm:acr:mfa`              | `pwd`, `mfa`                |
| Password and security key                        | `urn:kubidm:acr:mfa`              | `pwd`, `pop`, `user`, `mfa` |
| Passkey                                          | `urn:kubidm:acr:passkey`          | `pop`, `user`, `mfa`        |
| Attested passkey                                 | `urn:kubidm:acr:attested_passkey` | `hwk`, `user`, `mfa`        |
| Another identity provider (OAuth2 federation)    | `urn:kubidm:acr:any`              | left out                    |
| Service account, API token or client certificate | left out                          | left out                    |

`pwd` is a password, `otp` a one-time password and `mfa` more than one factor. `user` means that the person had to touch
or unlock the authenticator. `pop` is a key that may be in hardware or in software, and `hwk` is a key in hardware.
Kubidm says `hwk` only for attested passkeys, because it has no proof for other keys.

To configure an application:

- **Ask for the strength, or set a policy.** Add `acr_values` to the authorisation request, or require the strength with
  a sign-in policy. The claims alone don't make anybody sign in with a stronger credential.
- **Accept every stronger value too.** `acr` is the strongest value that the session meets, not the one that was asked
  for. An application that asks for `urn:kubidm:acr:mfa` and only accepts exactly that would refuse a passkey. List
  `urn:kubidm:acr:mfa`, `urn:kubidm:acr:passkey` and `urn:kubidm:acr:attested_passkey`. If it can only compare with one
  value, check that `amr` contains `mfa`.
- **Treat a missing claim as unknown, never as strong.** A replica may not have received the session yet when it issues
  the token. The claims are then missing, and are there again in a later token.
- **Ignore values you don't know.** More may be added.

The claims describe the session that the client was authorised with. They stay the same when the client renews its
tokens, and when the person confirms who they are, which needs the same credential again. Signing in with a stronger
credential starts a new session: the client gets the new values when it sends the person to Kubidm again, and tokens
from the old session keep the old ones.

Only ID tokens have these claims. Access tokens, userinfo and introspection don't.

If you defined a [custom claim](custom_claims.md) with the name `acr` or `amr` for a client, that client gets only your
claim, and accounts without a value for it get none.

## Managing policies

### In the web interface

**Admin > Sign-in policies** lists the policies, and each has a page that says in one sentence what it does. The page of
an OAuth2 client lists those of the client.

- A new policy only reports. Let people sign in for some days, look at [what it logs](#finding-the-reason), and then
  choose **Enforce** on its page. Before you confirm, the page says who or what can't sign in any more, as far as the
  server can know, for example if your own address is in none of the networks.
- A change shows what it does before you save it. If the policy is enforced, this includes the same warnings.
- If somebody changed the policy after you opened the page, nothing is saved. Look at it again, and then decide. This
  only covers the server that you are connected to: change policies on one server, or wait until the servers have
  replicated.
- Without a group, a policy is for everyone. If you delete the only group of a policy, the policy is for everyone from
  then on.

A policy that refuses too much never keeps you out of Kubidm itself. Sign in to Kubidm and choose **Only report** on the
page of the policy.

Changes need an unlocked session. The page only shows policies that your account may read completely.

### With the command line tool

The command line tool has no such steps: a new policy is enforced as soon as it has a requirement, unless you set
`report-only` first.

Create a policy for a client, then set its requirements:

```bash
kubidm system oauth2 sign-in-policy create <name> --client <client name> [--client <client name>] [--description <text>]
kubidm system oauth2 sign-in-policy set <name> <setting> [<value> ...]
```

`set` replaces the values of the setting; without values it clears the setting. For example, to require MFA for members
of `finance` signing in to `payroll`, only from the office network on working days:

```bash
kubidm system oauth2 sign-in-policy create payroll_mfa --client payroll
kubidm system oauth2 sign-in-policy set payroll_mfa group finance
kubidm system oauth2 sign-in-policy set payroll_mfa credential-type-minimum mfa
kubidm system oauth2 sign-in-policy set payroll_mfa source-cidr 192.0.2.0/24 2001:db8::/32
kubidm system oauth2 sign-in-policy set payroll_mfa time-window "mon-fri 07:00-19:00"
```

To list, show or delete policies:

```bash
kubidm system oauth2 sign-in-policy list
kubidm system oauth2 sign-in-policy get <name>
kubidm system oauth2 sign-in-policy delete <name>
```

Invalid values (an unparseable network or time window, a `max-auth-age` of 0, a client that is not an OAuth2 client) are
refused.

## Limitations

- Only OAuth2 / OpenID Connect sign-ins are covered. LDAP binds and RADIUS are not, yet.
- The device authorisation grant is not available in Kubidm builds; sign-in policies will deny it by default when it is.
- Requiring specific authenticators is done through the account policy's attestation list together with
  `attested_passkey`, not per sign-in policy.
- Service account tokens obtained through the RFC 8693 token exchange grant are not evaluated against sign-in policies,
  neither when they are issued nor when they are refreshed.

## Source networks behind a reverse proxy

`source-cidr` is checked against the client address the server trusts. Behind a reverse proxy, list every proxy in
`http_client_address_info` (`x-forward-for`): the server reads `X-Forwarded-For` from the right, skips the listed
proxies, and uses the first address that is not one of them. Addresses further left were sent by the client and are
ignored. A proxy chain with an unlisted hop makes that hop the client address. The legacy `trust_x_forward_for = true`
setting trusts `X-Forwarded-For` from every source, so any client that reaches the server directly can choose its
address; do not combine it with `source-cidr`.
