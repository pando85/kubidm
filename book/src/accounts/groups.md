# Groups

Groups are a collection of other entities that exist within Kubidm.

## Creating Groups

Members of `idm_group_admins` can create new groups. `idm_admin` by default has these privileges.

```bash
kubidm group create demo_group --name idm_admin
kubidm group add-members demo_group demo_user --name idm_admin
kubidm group list-members demo_group --name idm_admin
```

After addition, you will see a reverse link from our `demo_user` showing that it is now a _member of_ the group
`demo_group`. Kubidm makes all group membership determinations by inspecting an entry's "memberof" attribute.

```bash
kubidm person get demo_user --name idm_admin
```

In the web interface, **Admin > Groups** lists the groups that you may see. The page of a group shows its direct
members, and lets you change them if you may. It says why if the members are fixed: a rule decides who is in the group,
or it comes from an external sync. Built-in groups can't be deleted. The list shows until when each membership lasts. If
the group allows [temporary memberships](time_bounded_membership.md), you can choose the last day when you add someone.

The right to manage people does not include the right to read groups: a member of `idm_people_admins` alone sees the
names of the groups of a person, but can't open them. Add them to `idm_group_admins` too if they should.

### Who Sees the Administration

**Admin** appears in the web interface for everyone who can manage something there besides their own account. It has
only the pages that are of use to them:

| Page        | Appears for people who may                                      | For example members of                                              |
| ----------- | --------------------------------------------------------------- | ------------------------------------------------------------------- |
| People      | add people, or see and change others                            | `idm_people_admins`, `idm_people_on_boarding`, `idm_service_desk`   |
| Groups      | add groups, or see and change some, also as their entry manager | `idm_group_admins`, `idm_access_control_admins`, and entry managers |
| OAuth2      | add OAuth2 clients, or see and change some                      | `idm_oauth2_admins`                                                 |
| Delegations | see, add and end delegations                                    | `idm_access_control_admins`                                         |
| This server | see the state of the server                                     | `domain_admins`                                                     |

Your own access control profiles count too. The right to only read others is not enough, except for the state of the
server, where nothing can be changed. The pages appear and go away with the rights, without signing in again.

This decides only what the navigation offers. Anyone who is signed in can open the address of a page. It shows what
their rights let them read, and the server checks every change.

The group `idm_ui_enable_experimental_features` decided this before. It still exists, but membership has no effect on
the web interface any more.

## Nested Groups

Kubidm supports groups being members of groups, allowing nested groups. These nesting relationships are shown through
the "memberof" attribute on groups and accounts. This allows nested groups to reflect on accounts.

An example can be easily shown with:

```bash
kubidm group create group_1 --name idm_admin
kubidm group create group_2 --name idm_admin
kubidm person create nest_example "Nesting Account Example" --name idm_admin
kubidm group add-members group_1 group_2 --name idm_admin
kubidm group add-members group_2 nest_example --name idm_admin
kubidm person get nest_example --name anonymous
```

This should result in output similar to:

```text
memberof: idm_all_persons@localhost
memberof: idm_all_accounts@localhost
memberof: group_2@localhost
memberof: group_1@localhost
name: nest_example
```

## Rule-Based (Dynamic) Groups

A dynamic group gets its members from a rule instead of a member list. Every entry that matches the rule is a member,
and membership follows changes to the directory as they are written. A dynamic group can be used everywhere a group can:
access control receivers, OAuth2 scope and claim maps, account policy, and `memberof` in LDAP and in tokens.

Members of `idm_dyngroup_admins` can create, change and delete dynamic groups. `idm_admins` is a member by default. The
group is high privilege, because a rule decides who is in a group.

The rule is a JSON filter. A filter is one of `{"eq":["attr","value"]}`, `{"cnt":["attr","value"]}` (contains),
`{"pres":"attr"}` (present), `{"and":[...]}`, `{"or":[...]}` or `{"andnot":{...}}`.

```bash
kubidm group create-dynamic engineering '{"and":[{"eq":["class","person"]},{"cnt":["mail","@engineering.example.com"]}]}' --name idm_admin
kubidm group set-rule engineering '{"and":[{"eq":["class","person"]},{"pres":"mail"}]}' --name idm_admin
kubidm group get engineering --name idm_admin
kubidm group delete engineering --name idm_admin
```

The members are listed in the `dynmember` attribute of the group. Whoever can change an attribute that a rule uses, such
as `mail`, also decides who is in the group.

In the web interface, **Admin > Groups > Add group > Add a group with a rule** makes a dynamic group from a list of
conditions: who is in a group or not, and what an email address or a name contains. The conditions refer to groups by
UUID, so these can be renamed later. Write any other rule as JSON there. The page of a dynamic group shows its rule in
words to everyone who may read it, and **Change** next to it changes the rule. If the server refuses a rule, the page
says why.

By default `idm_admin` can't write a rule that tests `memberof`, so the server refuses the conditions about who is in a
group or not. The safety rules below say why.

An older version may have accepted a dynamic group in a built-in group, or a rule that depends on itself. The server
keeps such a group empty, and also a group whose rule excludes a group that lacks members because of this. The page of
the group says so, and what to change, to everyone who may read the rule. See
[Dynamic Groups Without Members](#dynamic-groups-without-members).

A rule on `memberof` or `directmemberof` follows the membership it names, whatever changes it: someone is added or
removed, a nested group moves, a [temporary membership](time_bounded_membership.md) or
[just-in-time access](../access_control/just_in_time_access.md) starts, ends or is revoked, or the change arrives from
another server. The person joins or leaves the dynamic group at the same moment. So whoever can change the members of a
group also decides who is in the dynamic groups whose rule names it.

A rule can name a group by its name or by its UUID. To refer to anything that is not a group, for example a person in
`entry_managed_by`, use the UUID: people can rename themselves, and someone else could then take the name. What a rule
refers to has to exist when you write the rule, so create the group first. Rules from earlier versions that have the
name of a person keep working, but replace that name with the UUID.

A group can still disappear later, for example when a sync connector deletes it. A rule that refers to something that
does not exist matches nobody, wherever the reference stands in the rule, and the server logs an error with the rule and
the missing name. Without this, "persons who are not in `contractors`" would match every contractor once `contractors`
is gone. The rule works again when the name exists.

So that nobody can take over a name that a rule uses, a group can't be renamed while a rule names it, and can't be
deleted while a rule refers to it. The error says which dynamic group to change first, if you can read its rule. If the
rule has the UUID of the group, you can rename the group.

Versions up to 1.13.0-rc.3 evaluated such a rule only when the dynamic group itself was changed: people who joined the
named group later were missing, and people who left it stayed. Every server corrects this when it starts, and logs
`Corrected the members of a dynamic group that did not follow its rule` for each group it changed, with the names and
UUIDs of who joined and who left (at most 50 for each).

These versions could also find the wrong members for a rule with a "not", for example a "not" in another "not" or in an
"or". They used a search when a rule was written, and that search was wrong. Every start corrects this too, with the
same line in the log.

Safety rules:

- A rule may only use these attributes: `class`, `name`, `spn`, `uuid`, `displayname`, `description`, `mail`,
  `memberof`, `directmemberof`, `gidnumber`, `loginshell`, `account_expire`, `account_valid_from` and
  `entry_managed_by`, plus attributes from schema you added. Credentials, sessions and secrets can't be used.
- You can only write a rule whose attributes you can read. When you create a rule or change it, the server checks with
  your search access controls that you can read every attribute the rule refers to on every entry it matches, and on
  every account and group you can look up that holds one of those attributes. Otherwise the write fails and names the
  attributes you can't read. Without this a rule could reveal an attribute you can't read: the members of the group
  would show who has which value. For example a rule on `mail` needs `idm_people_pii_read`, and a rule on `name` needs
  read access to the persons it matches. Rules are checked only when they are written: a stored rule keeps working when
  its author later loses read access, and internal writes (migrations, replication) are not checked.
- For this reason `idm_admin` can't write a rule on `memberof` or `directmemberof` with the default access controls:
  `idm_admin` can't read these attributes of some built-in accounts, such as `admin`. The server answers that you can't
  read `memberof`. A [migration file](../entry_management.md) can write such a rule.
- Members come only from the rule: `member` can't be set on a dynamic group.
- A dynamic group can't be a member of a built-in group, directly or through nested groups. A rule can never grant a
  built-in privilege such as `idm_admins`. Nest it into groups you created, and use those groups in your own access
  controls.
- A rule can't depend on the membership that it produces. It can't refer, with `memberof` or `directmemberof`, to its
  own group, to a group that contains it, or to another dynamic group whose rule depends on it. A change that would
  create such a loop is refused, also when you add a member to a group or rename one, or when a group comes to match a
  rule because you edit it, for example its description. The error says how the groups and rules form the loop, as far
  as you can read them. A dynamic group is never a member of itself through its own rule. For the same reason a rule
  can't test only whether `memberof` or `directmemberof` is present: name the group.
- A domain can hold at most 100 dynamic groups, and a rule can have at most 128 terms (each comparison, `and`, `or` and
  `andnot` counts as one). Every write re-evaluates the rules, so prefer indexed attributes such as `class`, `name` and
  `memberof`.
- Dynamic groups can't have [temporary members](time_bounded_membership.md).
- Built-in dynamic groups such as `idm_all_persons` can't be changed or deleted.
- A group can't change between ordinary and dynamic. Create a new group instead.

Rules and memberships that an older version accepted block no other change. The server logs a warning about each one
that these rules would refuse now, whenever someone changes a group. The rule of such a group can only be changed to one
that is allowed.

### Dynamic Groups Without Members

A dynamic group can still end up in a built-in group, or with a rule that depends on itself: an older version accepted
it, a [migration file](../entry_management.md) or the server itself wrote it, or two servers each accepted one half of
it before they had heard of each other. **Such a dynamic group has no members until you correct it.** Otherwise whoever
comes to match the rule would get the privileges of the built-in group, and the members of a rule that depends on itself
could differ between servers.

The people who were in it lose everything that the group gave them: the built-in privileges, the other groups that it is
in, such as a VPN group, and the [account policy](account_policy.md) of these groups, which can be stricter than the one
that applies then.

A dynamic group whose rule is about people who are **not** in such a group has no members either. Otherwise it would let
in those that the group was meant to shut out. The same goes for a group that the emptied one is in, or that follows it.

Every server decides this in the same way, and logs an error that begins with
`A dynamic group has no members until this is corrected` when it happens and at every start. It has the name of the
group, the reason and the command to correct it. When it happens, the log also names everyone who lost their membership.

- **In a built-in group:** take the group that leads there out of the built-in group. This is the dynamic group itself
  or one that it is in, for example `team`:

  ```bash
  kubidm group remove-members idm_people_admins team -D idm_admin
  ```

  Taking the dynamic group out of `team` instead is refused, because `team` is high privilege itself now. A few built-in
  groups, such as `idm_access_control_admins` and `domain_admins`, can only be changed by `admin`. Someone who should
  have the privilege needs a membership of their own: add them to a group with a list of members.
- **The rule depends on itself:** whoever is in the group would stay in it, also after they no longer match for any
  other reason. The log says how the rule leads back to its own group. For example, the rule of `dynamic` names `last`,
  `dynamic` is a member of `team`, and `team` matches the rule of `last`, because of its description. Correct one of
  these. Take a group out of another one, change what makes it match, or correct a rule:

  ```bash
  kubidm group remove-members team dynamic -D idm_admin
  kubidm group set-rule <dynamic group> <rule> -D idm_admin
  ```

- **The rule excludes a group that lacks members:** correct the other dynamic group, which the log names too.

The group has the members of its rule again at once, and the log says so. Dynamic groups in groups that you have created
are not affected, and neither are built-in dynamic groups.

This also happens if nobody else could sign in with a high privilege. Then get access to `idm_admin` on the server, and
correct it with that account:

```bash
kubidmd recover-account idm_admin
```

If `idm_admin` can sign in but may not change the group, it was taken out of `idm_admins`. `admin` can't put it back.
Run this on the server, sign in again as `idm_admin`, and then correct the group:

```bash
kubidmd domain remigrate
```

This also updates the other built-in groups and access controls: default members that you took out can come back, and
changes to built-in access controls can be lost.

To find these groups before an upgrade, list the dynamic groups that administrators created, with the groups that they
are in and their rules. This needs [jq](https://jqlang.org/):

```bash
kubidm group list -D idm_admin -o json | jq -r '
    def builtin: .uuid[0] | startswith("00000000-0000-0000-0000-");
    [.[] | select(builtin) | .spn[0]] as $builtin
    | .[] | select((.class | index("dyngroup")) and (builtin | not))
    | "\(.spn[0])",
      "  built-in groups: \([(.memberof // [])[] | select(IN($builtin[]))] | join(", "))",
      "  other groups: \([(.memberof // [])[] | select(IN($builtin[]) | not)] | join(", "))",
      "  rule: \((.dyngroup_filter // ["not visible"])[0])"'
```

A group with a name after `built-in groups` is affected. You may not see the rule of such a group, because it is high
privilege. Check the rules of the others: a rule may not name, with `memberof` or `directmemberof`, its own group, one
of the `other groups` that its group is in, or a dynamic group whose rule leads back to it. These groups also include
those that it is only in because of the rule of another dynamic group. A rule can have the UUID of a group instead of
its name.

If the server finds a stored rule that it can't evaluate, for example because an upgrade removed an attribute that the
rule refers to, it logs `The rule of a dynamic group can't be evaluated`. The group then keeps the members it has, and
gains and loses none, until you set its rule again.

Group administrators and the entry manager of a dynamic group can rename, describe or delete it like any other group,
but only `idm_dyngroup_admins` can set its rule.

## Delegated Administration

Kubidm supports delegated administration though the "entry managed by" field. This allows specifying a group or user
account that is the "entry manager" of a group. This allows the entry manager to modify the group without the need to
define new access controls.

The `entry_managed_by` attribute of a group may only be modified by members of `idm_access_control_admins`. During entry
creation `idm_group_admins` may set `entry_managed_by`, but may not change it post creation.

```bash
kubidm group create <NAME> [ENTRY_MANAGED_BY]
kubidm group create delegated_access_group demo_group --name idm_admin
kubidm group get delegated_access_group --name idm_admin
```

Now, as our `demo_user` is a member of `demo_group` they have delegated administration of `delegated_access_group`.

```bash
kubidm login --name demo_user

                                note the use of demo_user --\
                                                            v
kubidm group add-members delegated_access_group admin --name demo_user
kubidm group get delegated_access_group --name demo_user
```
