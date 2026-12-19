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

- **Credential too weak**: the person is asked to sign in again, and may choose a stronger credential.
- **Authentication too old**: the person is asked to re-authenticate.
- **Wrong network or time**: the sign-in is denied.

If the person comes back from signing in again and the requirement still fails, the sign-in is denied. A denied sign-in
shows the access denied page with an operation ID, and the client receives an `access_denied` error. The reason is in
the server log, as an event `sign-in policy decision` with the fields `sign_in_policy`, `policy_uuid`, `client`,
`client_uuid`, `account_uuid`, `outcome`, `report_only` and `reasons`. Each request's overall result is logged once more
with `enforced_outcome`.

Policies are evaluated when the person authorises the client. A session that was already granted tokens keeps them until
they expire; re-evaluation when tokens are refreshed is planned.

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
enforced like a policy's `credential-type-minimum`. The ID token does not contain an `acr` claim yet.

## Managing policies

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
- Service account tokens obtained through the RFC 8693 token exchange grant are not evaluated against sign-in policies.

## Source networks behind a reverse proxy

`source-cidr` is checked against the client address the server trusts. Behind a reverse proxy, list every proxy in
`http_client_address_info` (`x-forward-for`): the server reads `X-Forwarded-For` from the right, skips the listed
proxies, and uses the first address that is not one of them. Addresses further left were sent by the client and are
ignored. A proxy chain with an unlisted hop makes that hop the client address. The legacy `trust_x_forward_for = true`
setting trusts `X-Forwarded-For` from every source, so any client that reaches the server directly can choose its
address; do not combine it with `source-cidr`.
