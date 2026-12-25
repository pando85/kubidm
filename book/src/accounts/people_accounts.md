# People Accounts

A person represents a human's account in Kubidm. The majority of your users will be a person who will use this account
in their daily activities. These entries may contain personally identifying information that _is_ considered by Kubidm
to be sensitive. Because of this, there are default limits to who may access these data.

## Creating Person Accounts

Members of the `idm_people_admins` group have the privileges to create new persons in the system. By default `idm_admin`
has this permission.

```bash
kubidm login --name idm_admin
kubidm person create demo_user "Demonstration User" --name idm_admin
kubidm person get demo_user --name idm_admin
```

In the web interface, **Admin > People** lists the people that you may see and has **Add person**. **Admin** appears for
people who may manage people, groups or OAuth2 clients, see
[Who Sees the Administration](groups.md#who-sees-the-administration). To change something there, you confirm that it is
you first. The new person has no way to sign in yet: use **Create reset link** on their page and send them the link. It
can be opened for 1 hour, or until somebody saves a change with it. The page shows it only once, and anyone who has it
can take over the account, so send it in a way that only this person can read. Members of `idm_people_admins` and
`idm_service_desk` can create these links. A link stops working if you may no longer reset this person, see
[Resetting Credentials](authentication_and_credentials.md#resetting-person-account-credentials). This command does the
same:

```bash
kubidm person credential create-reset-token <username> --name idm_admin
```

**Add to a group** on the page of a person appears if you may change the members of at least one group. The list of
groups shows until when each membership lasts, for the groups whose members you may read.

If you may see more people than the search limits of your session allow (1024 by default), the page asks you to search
for a part of a name instead of listing everyone. With more than 2048 people, the search looks at usernames and email
addresses, but not at display names. To raise the limits for some people, put them into a group with an
[account policy](account_policy.md):

```bash
kubidm group create large_lists
kubidm group account-policy enable large_lists
kubidm group account-policy limit-search-max-results large_lists 10000
kubidm group account-policy limit-search-max-filter-test large_lists 20000
kubidm group add-members large_lists alice
```

They apply from the next sign-in.

Kubidm allows person accounts to include personally identifying attributes, such as their legal name and email address.

Initially, a person does not have these attributes. If desired, a person may be modified to have these attributes.

```bash
# Note, both the --legalname and --mail flags may be omitted
kubidm person update demo_user --legalname "initial name" --mail "initial@email.address"
```

> [!NOTE]
>
> Specify the mail attribute multiple times to associate multiple addresses (read: email aliases) with a person account.
> The first mail attribute set will be the primary mail address and all subsequent addresses will be aliases.

You can also use anonymous to view accounts - note that you won't see certain fields due to the limits of the anonymous
access control profile.

```bash
kubidm login --name anonymous
kubidm person get demo_user --name anonymous
```

> [!NOTE]
>
> Only members of `idm_people_pii_read` and `idm_people_admins` may read personal information by default.

Also

> [!WARNING]
>
> Persons may change their own displayname, name and legal name at any time. You MUST NOT use these values as primary
> keys in external systems. You MUST use the `uuid` attribute present on all entries as an external primary key.

## Account Validity

Kubidm supports accounts that are only able to authenticate between a pair of dates and times; the "valid from" and
"expires" timestamps define these points in time. By default members of `idm_people_admins` and `idm_service_desk` may
change these values.

> NOTE: If the person is a member of `idm_high_privilege` then these changes are not allowed. This is to prevent
> `idm_service_desk` and similar roles from denial-of-service attack by resetting the credentials of higher privileged
> accounts. If a person who is a member of `idm_high_privilege` requires a validity change, this must be initiated by a
> member of `idm_people_admins`.

The account validity can be displayed with:

```bash
kubidm person validity show demo_user --name idm_admin
user: demo_user
valid after: any time
expire: never
```

```bash
kubidm person validity show demo_user --name idm_admin
valid after: 2020-09-25T21:22:04+10:00
expire: 2020-09-25T01:22:04+10:00
```

These datetimes are stored in the server as UTC, but presented according to your local system time to aid correct
understanding of when the events will occur.

You may set these time and date values in any timezone you wish (such as your local timezone), and the server will
transform these to UTC. These time values are in ISO8601 format, and you should specify this as:

```shell
YYYY-MM-DDThh:mm:ssZ+-hh:mm
Year-Month-Day T hour:minutes:seconds Z +- timezone offset
```

Set the earliest time the account can start authenticating:

```bash
kubidm person validity begin-from demo_user '2020-09-25T11:22:04+00:00' --name idm_admin
```

Set the expiry or end date of the account:

```bash
kubidm person validity expire-at demo_user '2020-09-25T11:22:04+00:00' --name idm_admin
```

To unset or remove these values the following can be used, where `any|clear` means you may use either `any` or `clear`.

```bash
kubidm person validity begin-from demo_user any|clear --name idm_admin
kubidm person validity expire-at demo_user clear|epoch|now --name idm_admin
```

To "lock" an account, you can set the `expire_at` value to `now` or `epoch`. Even in the situation where the "valid
from" is _after_ the `expire_at`, the `expire_at` will be respected.

These validity settings impact all authentication functions of the account (kubidm, ldap, radius).

### Allowing people accounts to change their mail attribute

By default, Kubidm allows an account to change some attributes, but not their mail address.

Adding the user to the `idm_people_self_mail_write` group, as shown below, allows the user to edit their own mail.

```bash
kubidm group add-members idm_people_self_mail_write demo_user --name idm_admin
```
