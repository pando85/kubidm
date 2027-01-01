# Account Policy

Account Policy defines the security requirements that accounts must meet and influences users sessions.

Policy is defined on groups so that membership of a group influences the security of its members. This allows you to
express that if you can access a system or resource, then the account must also meet the policy requirements.

All account policy settings may be managed by members of `idm_account_policy_admins`. This is assigned to `idm_admin` by
default.

## Default Account Policy

A default Account Policy is applied to `idm_all_persons`. This provides the defaults that influence all people in
Kubidm. This policy can be modified the same as any other group's policy.

## Enforced Attributes

### Auth Expiry

The maximum length in seconds that an authentication session may exist for.

### Credential Type Minimum

The minimum security strength of credentials that may be assigned to this account. In order from weakest to strongest:

- `any`
- `mfa`
- `passkey`
- `attested_passkey`

`attested_passkey` requires
[configuring an allowlist of trusted authenticators](#setting-webauthn-attestation-ca-lists).

### Password Minimum Length

The minimum length for new passwords (if they are allowed), from 8 to 128 characters. It counts for the password of the
account and for the [UNIX password](posix_accounts_and_groups.md#setting-a-unix-password). See
[Setting Minimum Password Length](#setting-minimum-password-length) for the defaults.

### Privilege Expiry

The maximum length in seconds (<= 3600) that privileges will exist after reauthentication for to a read/write session.

### Webauthn Attestation

The list of certificate authorities and device aaguids that must be used by members of this policy. This allows limiting
devices to specific models.

To generate this list you should [use `fido-mds-tool`](#setting-webauthn-attestation-ca-lists).

## Policy Resolution

When an account is affected by multiple policies, the strictest component from each policy is applied. This can mean
that two policies interact and make their combination stricter than their parts. A policy that doesn't set a value
doesn't take part in it.

| value                        | ordering                     |
| ---------------------------- | ---------------------------- |
| auth-expiry                  | smallest value               |
| credential-type-minimum      | largest value                |
| password-minimum-length      | largest value that is set    |
| privilege-expiry             | smallest value               |
| webauthn-attestation-ca-list | intersection of equal values |

### Example Resolution

If we had two policies where the first defined:

```text
auth-session: 86400
password-minimum-length: 10
privilege-expiry: 600
webauthn-attestation-ca-list: [ "yubikey 5ci", "yubikey 5fips" ]
```

And the second

```text
auth-session: 3600
password-minimum-length: 15
privilege-expiry: 3600
webauthn-attestation-ca-list: [ "yubikey 5fips", "feitian epass" ]
```

As the value of auth-session from the second is smaller we would take that. We would take the smallest value of
privilege-expiry from the first. We would take the largest value of password-minimum-length. From the intersection of
the webauthn attestation CA lists we would take only the elements that are in both. This leaves:

```text
auth-session: 3600
password-minimum-length: 15
privilege-expiry: 600
webauthn-attestation-ca-list: [ "yubikey 5fips" ]
```

## Enabling Account Policy

Account Policy is enabled on a group with the command:

```shell
kubidm group account-policy enable <group name>
kubidm group account-policy enable my_admin_group
```

Note that the Account Policy is already enabled for `idm_all_persons`.

### Setting Maximum Session Time

The auth-session value influences the maximum time in seconds that an authenticated session can exist. After this time,
the user must reauthenticate.

This value provides a difficult balance - forcing frequent re-authentications can frustrate and annoy users. However
extremely long sessions allow a stolen or disclosed session token/device to read data for an extended period. Due to
Kubidm's read/write separation this mitigates the risk of disclosed sessions as they can only _read_ data, not write it.

To set the maximum authentication session time

```shell
kubidm group account-policy auth-expiry <group name> <seconds>
kubidm group account-policy auth-expiry my_admin_group 86400
```

### Setting Minimum Password Length

The password-minimum-length value defines the character length of passwords that are acceptable. There are no other
tunables for passwords in account policy. Other settings such as complexity, symbols, numbers and so on, have been
proven to not matter in any real world attacks.

If no group of the account sets a value, the minimum depends on `credential-type-minimum`. It is the same for the
password of the account and for its UNIX password:

| `credential-type-minimum`                    | default minimum |
| -------------------------------------------- | --------------- |
| `any`: a password alone is enough to sign in | 15              |
| `mfa` or stronger                            | 10              |

[NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) asks for 15 characters if a password alone is enough,
and for at least 8 with a second factor.

To set another value for all people, or for the members of a group:

```shell
kubidm group account-policy password-minimum-length <group name> <length>
kubidm group account-policy password-minimum-length idm_all_persons 12
```

- The value replaces both defaults, also if it is lower. To go back to them, use
  `kubidm group account-policy reset-password-minimum-length <group name>`.
- If several groups of an account set a value, the largest one counts. A group that sets none doesn't take part, so to
  lower the minimum for some people, no other group of theirs may set a higher one.
- Whoever may add members to a group with a value can change the minimum of any person, administrators included. These
  are the members of `idm_group_admins` and the entry manager of the group. A low value goes below the default if no
  other group of the person sets a higher one. A [lower limit for all people](#set-a-lower-limit-for-all-people)
  prevents that.
- The value can be from 8 to 128. Others are refused. If one is already stored, by an older version or a migration file,
  8 counts for a lower value, and 128 for a higher one.
- Only new passwords are checked. Existing ones stay valid.
- A character is what you see as one, also if it takes several bytes, such as `ñ`.
- The [quality check](#password-quality) always applies too, and by default it refuses practically every password with
  fewer than 11 characters. So a value below 11, and the default of 10, are 11 in practice, unless you also
  [ask for less strength](#ask-for-less-strength).

We recommend to require a second factor or passkeys (`credential-type-minimum`), and to keep the defaults. **Set 15
where a password alone lets somebody in, although the default is 10:**

- for people who use a UNIX password on machines that can be reached from the internet, because it has no second factor,
- where the [primary credential fallback](#setting-primary-credential-fallback) is enabled, because the password of the
  account is then enough to log in to LDAP and to servers.

If 15 is too much, 12 is a compromise. We advise against less, because the password is then all that an attacker has to
guess.

#### Set a Lower Limit for All People

A value on `idm_all_persons` is a lower limit for all people, administrators included. Nobody can be taken out of this
group, and the largest value counts, so any other group can then only raise the minimum. By default, only members of
`idm_account_policy_admins` can change the value.

The value replaces both defaults, so set the one that is in force now. That is 10 if `idm_all_persons` asks for `mfa` or
stronger, as it does by default, and 15 if you changed that to `any`:

```shell
kubidm group account-policy password-minimum-length idm_all_persons 10
```

- To ask more of some people, set a higher value on a group of theirs. This is not a lower limit: whoever may change the
  members of that group can take them out again.
- `idm_high_privilege` can't have an account policy.
- Service accounts are not in `idm_all_persons`, so this doesn't cover their UNIX passwords.

#### List the Groups That Set a Value

To see which groups set a value (this needs [jq](https://jqlang.org/)):

```bash
kubidm group list -D idm_admin -o json | jq -r '
    .[] | select(.auth_password_minimum_length)
    | "\(.spn[0]): \(.auth_password_minimum_length[0])"'
```

### Setting Maximum Privilege Time

The privilege-expiry time defines how long a session retains its write privileges after a reauthentication. After this
time (maximum 1 hour), the session returns to read-only mode.

To set the maximum privilege time

```shell
kubidm group account-policy privilege-expiry <group name> <seconds>
kubidm group account-policy privilege-expiry my_admin_group 900
kubidm group account-policy privilege-expiry my_admin_group 86400 # NB: will be limited to 3600
```

### Setting Webauthn Attestation CA Lists

To verify Webauthn authenticators with attestation, Kubidm needs an allowlist of authenticators to trust. Generate this
list with the `fido-mds-tool` from the [webauthn-rs project](https://github.com/kanidm/webauthn-rs). If you have a Rust
toolchain installed, it can built and installed from source with

```bash
cargo install fido-mds-tool
```

Alternatively, `fido-mds-tool` is available in the [tools container](../installing_client_tools.md#tools-container).

First, fetch the MDS data provided by the FIDO Alliance:

```bash
fido-mds-tool fetch
```

Then, query the MDS data to generate your allowlist of authenticators. For example, to trust all authenticators made by
Yubico, run

```bash
fido-mds-tool query --output-cert-roots "desc cnt yubikey" > trusted-authenticators
```

For details of how to query the MDS data, run

```bash
fido-mds-tool query --help
```

Once you have generated the authenticator allowlist, use it to configure Kubidm's account policy for a group. For
example, to set the allowlist for all persons, run

```bash
kubidm group account-policy webauthn-attestation-ca-list idm_all_persons trusted-authenticators
```

### Setting Primary Credential Fallback

The primary credential fallback enables behavior which allows authenticating using the primary account password when
logging in via LDAP.

If both an LDAP and primary password are specified, Kubidm will only accept the LDAP password.

```bash
kubidm group account-policy allow-primary-cred-fallback <group name> <enabled>
```

to disable it for a group you would run:

```bash
kubidm group account-policy allow-primary-cred-fallback <group name> false
```

## Global Settings

There are a small number of account policy settings that are set globally rather than on a per group basis.

### Denied Names

Users of Kubidm can change their name at any time. However, there are some cases where you may wish to deny some name
values from being usable. This can be due to conflicting system account names or to exclude insulting or other abusive
terms.

To achieve this you can set names to be in the denied-name list:

```bash
kubidm system denied-names append <name> [<name> ...]
```

You can display the currently denied names with:

```bash
kubidm system denied-names show
```

To allow a name to be used again it can be removed from the list:

```shell
kubidm system denied-names remove <name> [<name> ...]
```

### Password Quality

Kubidm enforces that all passwords are checked by the library "[zxcvbn](https://github.com/dropbox/zxcvbn)". This has a
large number of checks for password quality. It also provides constructive feedback to users on how to improve their
passwords if they are rejected.

Some things that zxcvbn looks for is use of the account name or email in the password, common passwords, low entropy
passwords, dates, reverse words and more.

This library can not be disabled - all passwords in Kubidm must pass this check.

zxcvbn estimates how many guesses a password takes, and gives it a score from 0 to 4. Kubidm asks for a score of 4,
unless the [server configuration](#ask-for-less-strength) says 2 or 3. For a random password zxcvbn counts a factor of
ten per character, which is on the low side. So the length decides which score a password can reach at best:

| score       | guesses         | shortest random password | time to guess it, at 10,000 guesses a second |
| ----------- | --------------- | ------------------------ | -------------------------------------------- |
| 4 (default) | more than 10^10 | 11 characters            | about 12 days                                |
| 3           | more than 10^8  | 9 characters             | about 3 hours                                |
| 2           | more than 10^6  | 7 characters             | about 2 minutes                              |

A password with words, names, dates or patterns needs to be longer for the same score.

The time counts for somebody who has a copy of the database, for example a stolen backup. The passwords in it are stored
as slow hashes, for which zxcvbn assumes 10,000 guesses a second. The time is for the weakest password that is accepted:
better ones take longer, and somebody with a lot of hardware is faster. On the sign-in page nobody can guess that fast,
because the server locks an account for a while after wrong passwords.

#### Ask for Less Strength

A password with a score of 4 can be too much to ask on a home server. `password_minimum_strength` in `server.toml`, or
the environment variable `KUBIDM_PASSWORD_MINIMUM_STRENGTH`, sets the score that a new password needs at least:

- **4** is the default, and right for every server that more than a few people use. A password also holds for some time
  if a backup is stolen, long enough to notice it and change the passwords.
- **3** is enough against guessing on the sign-in page. If a backup is stolen, expect that weak passwords are found on
  the same day.
- **2** only stops the passwords that are tried first. `Summer2026!` is accepted, and the built-in
  [bad list](#password-badlisting) doesn't stop it. If a backup is stolen, consider all passwords as known. Use it only
  for a server that can't be reached from the internet.

**Use 3 or 4 if the server can be reached from the internet**, and encrypt the backups if you use less than 4. See
[Client-side backup encryption](../backup_and_restore.md#client-side-backup-encryption).

- The value counts for the password of the account and for the UNIX password, for everybody on this server.
- It can be 2, 3 or 4. With another value the server doesn't start.
- The minimum length, the refusal of names and the [bad list](#password-badlisting) don't change.
- Only new passwords are checked. Existing ones stay valid, also if you raise the value later.
- It is not replicated. If you have several servers, set it to the same value on all of them: the server that sets a
  password decides.

##### Example for a Home Server

This accepts passwords with 9 characters or more and a score of 3, and asks for a second factor. In `server.toml`,
before the first line with a `[section]`:

```toml
password_minimum_strength = 3
```

Restart the server. Then set the account policy for all people:

```bash
kubidm group account-policy credential-type-minimum idm_all_persons mfa
kubidm group account-policy password-minimum-length idm_all_persons 9
```

A UNIX password never has a second factor. If people use one to log in to machines that can be reached from the
internet, keep a [larger minimum length](#setting-minimum-password-length) for them.

### Password Badlisting

This is the process of configuring a list of passwords to exclude from being able to be used. This is especially useful
if a specific business has been notified of compromised accounts, allowing you to maintain a list of customised excluded
passwords.

The other value to this feature is being able to badlist common passwords that zxcvbn does not detect, or from other
large scale password compromises.

By default we ship with a preconfigured badlist that is updated over time as new password breach lists are made
available.

The password badlist by default is append only, meaning it can only grow, but will never remove passwords previously
considered breached.

You can display the current badlist with:

```bash
kubidm system pw-badlist show
```

You can update your own badlist with:

```bash
kubidm system pw-badlist upload "path/to/badlist" [...]
```

Multiple bad lists can be listed and uploaded at once. These are preprocessed to identify and remove passwords that
zxcvbn and our password rules would already have eliminated. That helps to make the bad list more efficient to operate
over at run time.

If your servers [ask for less strength](#ask-for-less-strength), say so, or passwords that they accept are left out of
the upload. Upload lists again that you uploaded before you changed the value:

```bash
kubidm system pw-badlist upload --minimum-strength 2 "path/to/badlist"
```

The preconfigured bad list was made for higher values and is no help with 2: it has none of the passwords that 2 lets
through and 3 refuses, such as `Summer2026!`. So with this value we recommend to upload a list of your own. Keep it
short, for example the most common passwords and the name of your company with a year. The upload is one request, and
the whole list is stored in one entry that is replicated to every server.

**The bad list also counts at sign-in.** Somebody whose password is on it can't sign in with it any more, although it is
the right one, and needs a [credential reset](authentication_and_credentials.md#resetting-person-account-credentials)
for a new one.

### Password Rotation

Kubidm will never support this "anti-feature". Password rotation encourages poor password hygiene and is not shown to
prevent any attacks - rather it _significantly weakens password security_.
