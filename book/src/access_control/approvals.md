# Approval Workflows

Approval workflows let a group of approvers authorise a sensitive operation before it is carried out. An approval policy
says who may approve and how many of them must agree; a request asks for approval of one operation on one entry;
approvers then approve or reject the request.

Approvals are opt-in. One operation can be gated today: adding a member to a high privilege group (see
[Gated operations](#gated-operations)). It is only gated while an enabled policy covers it; for every other operation
type a request records intent and collects decisions, but does not cause or block anything.

## Policies

Policies are managed by members of `idm_approval_admins` (by default the members of `idm_admins`), using a privileged
session.

```bash
kubidm system approval policy create high_priv_grants \
  --operation-type privilege_grant \
  --approver <person uuid> --approver <group uuid> \
  --backup-approver <person uuid> --escalation-timeout 1800 \
  --pattern majority --timeout 3600
kubidm system approval policy list
kubidm system approval policy get high_priv_grants
kubidm system approval policy disable high_priv_grants
kubidm system approval policy enable high_priv_grants
kubidm system approval policy delete high_priv_grants
```

- Every approver is one approver slot, naming a person or a group. A member of a group may fill that group's slot.
- Every approver and backup approver must be high privilege: `idm_high_privilege` itself, or a person or group that is a
  member of it, directly or through nested groups. Otherwise people, group or service desk admins could take over an
  approver, by resetting their credentials or adding an account to an approver group, and defeat the four eyes
  principle. High privilege accounts are protected from those admins.
- `--pattern` is `any_one` (one slot), `majority` (more than half of the slots) or `all`.
- After the escalation timeout, backup approvers may fill slots that are still open.
- `--timeout` is the number of seconds before a request expires, from 1 to 31622400 (366 days). Older versions accepted
  0, which meant never: requests under such a policy now expire after 30 days, including those filed before the upgrade.
  To choose another time, create the policy again.
- A requester can have at most 100 undecided requests at a time. Further ones are refused (HTTP 400) until some are
  decided, cancelled or expired.
- The parties of a request never count as approvers of it, whatever slot or group they would fill it through, including
  as a backup approver after the escalation timeout. The parties are the requester and, for a
  `group_membership_high_privilege` request, the member it adds and, when that member is a group, the nested members it
  had when the request was created. An approver whose account a party manages can't decide either: here that means only
  that the party, or a group the party is in, is the entry manager (`entry_managed_by`) of the approver's account.
  Another approver must decide, and decisions by a party that reach the server anyway (for example through replication)
  are ignored.
- An approver who controls the account of a party can't decide either: one who is its entry manager (directly or through
  a group), who may write its credentials, SSH keys, mail address or entry manager, who may read the mails that the
  server queues for it (credential reset links are among them), or who may issue a token for the sync account it comes
  from. This is followed for one step: an approver who controls an account that controls the party, or who may change
  the members of a group that does, or who may issue a token for the sync account that such an account or group comes
  from, can't decide either. It follows from the access an approver has, not from particular groups, and access through
  a just-in-time or time-bounded membership still counts for 7 days after it ended. It is checked when the request is
  created, when the approver decides and when the approval is used, so an approval stops counting if its approver gains
  such access.
- Who can approve a request is settled when it is created. An approver who controlled a party then, or who was not an
  approver yet, can't decide on that request later. After adding someone to a group of approvers, file the request
  again.

Members of these built-in groups control accounts in this sense, so they can't approve requests that such an account
makes, or that add it:

| Group                                                                     | Accounts                                                              |
| ------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `idm_admins`, `idm_unix_admins`, `idm_radius_service_admins`              | all people and service accounts                                       |
| `idm_message_admins`, `idm_message_senders`                               | all people and service accounts, whose mails they can read            |
| `idm_people_admins`                                                       | all people                                                            |
| `idm_service_desk`, `idm_people_on_boarding`, `idm_oauth2_account_admins` | people who are not high privilege                                     |
| `idm_service_account_admins`                                              | service accounts that are not high privilege                          |
| `idm_access_control_admins`, and so `system_admins`                       | high privilege service accounts, whose entry manager they can change  |
| `domain_admins`, and so `system_admins`                                   | accounts synchronised from a sync account, whose token they can issue |

By the one step, an approver who can change the members of one of these groups, or who controls a member of it, is
refused too. For example, `idm_access_control_admins` control the service accounts of your own that you add to
`idm_people_admins`, but not the built-in `idm_admin`. One case is left out: being able to choose the entry manager of
an account that only reads mails, such as the [mail sender](../email_setup.md), does not count. Otherwise setting up
mail would rule out every member of `idm_access_control_admins` and `system_admins`. Do not name them as approvers if
this matters to you.

Name approvers who do not administer accounts, see [Naming independent approvers](#naming-independent-approvers).

**Limits:** the 7 days do not cover a time-bounded membership that was removed or replaced early, nor an ended temporary
membership of an account that the approver controls.

The reverse is not refused in general, only for [just-in-time access](just_in_time_access.md). A requester who may reset
the credentials of an approver, without being the entry manager of the approver's account, can still have that approver
decide on their request. Name approvers whose accounts the requesters do not administer.

### Naming independent approvers

On a new installation nobody can approve such requests. Only people may decide, and the first people you make high
privilege are usually members of `idm_admins`. Name at least one high privilege person without account administration
rights, before you create the policy that turns the gate on:

```bash
# as a member of idm_access_control_admins, for example admin
kubidm group add-members idm_high_privilege <person>
```

Direct membership of `idm_high_privilege` protects the account and lets the person be an approver. It grants no
administration rights.

### Replacing a policy without independent approvers

The approvers of an existing policy can't be changed. If all of them administer accounts, for example because the policy
names only members of `idm_admins`, every request is refused with `AP0001ApprovalQuorumUnreachable`. Replace the policy.

**If an independent high privilege person already exists**, create the new policy before you disable the old one. The
gate then stays on throughout:

1. As an approval admin, create a second policy that names the independent person:

   ```bash
   kubidm system approval policy create high_priv_members_2 \
     --operation-type group_membership_high_privilege \
     --approver <person uuid> --pattern any_one --timeout 86400
   ```

   It prints a warning that both policies cover the operation. That is expected until step 3.

2. Check that it works: file a request for a member you want to add under the new policy, have it approved and execute
   it.

3. As an approval admin, delete the old policy:

   ```bash
   kubidm system approval policy delete high_priv_members
   ```

**If no such person exists yet**, there is a short gap without a gate. Nobody can be made high privilege while the old
policy is enabled: the direct addition needs an approval, and nobody can give it. Log in both accounts below with a
privileged session first, then run the three commands directly after each other:

```bash
# as an approval admin: the gate is OFF from here, and open requests are cancelled
kubidm system approval policy disable high_priv_members --name idm_admin
# as a member of idm_access_control_admins
kubidm group add-members idm_high_privilege <person> --name admin
# as an approval admin: the gate is on again
kubidm system approval policy enable high_priv_members --name idm_admin
```

Until the last command, whoever may add members to a high privilege group can do so without any approval. Check the
members of your high privilege groups afterwards, then continue with step 1 above.

### Upgrading from 1.13.0-rc.1

- The rules on independent approvers only protect you once **all** replicas are upgraded: a replica that is not still
  accepts decisions and executes requests without them. Pause approvals until then: nobody approves or executes a
  request.
- **Don't disable the policies for this.** That turns the gate off, and members can then be added to high privilege
  groups with no approval at all.
- Requests that were open before the upgrade can't be decided or executed: this fails with HTTP 409 and
  `AP0004ApprovalRequestOutdated`. File them again. They can still be read and cancelled, and pending ones expire.

## Requests

Any account with a read-write session may create a request. A `group_membership_high_privilege` request also needs the
right to add members to the group, see [below](#group_membership_high_privilege). The requester is the logged in
account.

```bash
kubidm system approval request create --policy high_priv_grants --operation privilege_grant \
  --target <name or uuid> --details '{"group": "idm_admins"}'
```

- `--policy` is the policy the request is filed under. It must be enabled and cover the operation type.
- `--operation` is one of the operation types of the policy, such as `privilege_grant`.
- `--target` is the entry the operation applies to, as a name, spn or uuid. It must be an entry the requester may read:
  an entry they may not read is reported exactly like one that does not exist.
- `--details` is optional, a JSON object whose values are all strings.

The command prints the uuid of the new request. It fails with HTTP 404 if the policy or target does not exist, and with
HTTP 422 if the policy can never be satisfied for this requester, for example because there are too few approvers who
are independent of the requester and of the members the request adds.

The approvers and pattern of the policy are copied onto the request when it is created, so later changes to the policy
do not alter a request that already exists.

## Decisions

Only people may decide, using a privileged session; service accounts and API tokens may not. A person may decide on a
request if they fill an approver slot of it and are high privilege when they decide. A member of an approver group that
is no longer high privilege can not fill its slot, and a request whose quorum can then no longer be reached is refused.

```bash
kubidm system approval request list --state pending
kubidm system approval request get <request uuid>
kubidm system approval request approve <request uuid> --comment "ok"
kubidm system approval request reject <request uuid> --comment "no"
kubidm system approval request cancel <request uuid>
```

#### In the web interface

**Decisions** appears in the navigation while a request waits for you, with the number of them. The page,
`/ui/decisions`, lists what waits for you, your own requests, and up to 20 others that you may read. Open a request to
approve or reject it.

- The page shows who asks, for whom, the group, the time, the policy, the approvals so far and how many are still
  needed. What the requester wrote is in a box of its own. Hidden characters in it, such as those that reverse the
  direction of text, appear as `�`.
- To decide, you confirm first that it is you, unless your session is still privileged. You come back to the same
  request, and nothing is decided until you choose.
- If the request changed while you had the page open, for example because it expired or was cancelled, your decision is
  not recorded. The page says why and shows the current state. A decision that is sent twice counts once.
- A decision is final. It applies to the request as it was made: the group, the person and the time asked for can't
  change. The server doesn't notice if the group was renamed or got more rights after you opened the page.
- Creating, cancelling and executing requests needs the command line tool.

#### Who can read requests

- Approval admins can list and read every request.
- An approver can list and read the requests they are an approver of, in any state, and no others. This covers a person
  named in an approver slot, a member of a group named in one, and, once the escalation timeout has passed, a backup
  approver. It excludes the parties of the request (the requester, and the members it adds), an approver whose account a
  party manages and an approver who controls the account of a party, as none of them may decide.
  `kubidm system approval request list` shows an approver their own requests, and `--state` filters them as usual.
  Reading works with a read-only session.
- A requester can read their own request with `kubidm system approval request get`, for example to see whether it was
  approved.

An approver sees what they decide on: the requester, the target, the operation details (for a
`group_membership_high_privilege` request, the member to add), the state, the decisions already made with their
comments, the required number of approvals and the expiry. Requests carry no separate reason field: put one in the
`--details` of a request whose operation type allows it, or in a decision comment.

For a `group_membership_high_privilege` request, approval admins and approvers also see the member it would add: its
name, its classes and, for a group, its number of direct members, the nested members (direct and indirect) it had when
the request was created (`approved_members`), and whether those have changed since (`members_changed`). The requester
does not get this description.

A request moves from `pending` to `approved` once enough slots have approved, to `rejected` once the open slots can no
longer reach that, to `expired` once its timeout passes, or to `cancelled` when the requester (or an approval admin)
cancels it. An approved request that has been used to authorise an operation becomes `consumed` and can not be used
again.

Disabling a policy, with `kubidm system approval policy disable` or the [break-glass](#break-glass), cancels its
`pending` and `approved` requests, and ends the [just-in-time memberships](just_in_time_access.md) granted under it.
Enabling it again does not bring them back: file new requests.

Operations on a request or policy in the wrong state (creating a request under a disabled policy or one that does not
cover the operation, deciding a request that is no longer pending or whose policy is disabled, filling a slot that has
already decided, cancelling a request that is no longer pending) fail with HTTP 409 and `AP0003ApprovalNotUsable`. An
approved request can be cancelled if it adds a member to a high privilege group (it [holds groups](#held-groups) until
then). Any other one only if its approval no longer counts, for example because an approver has gained control of the
account of a party, or if it is [from before an upgrade](#upgrading-from-1130-rc1).

## Gated operations

### `group_membership_high_privilege`

A high privilege group is `idm_high_privilege` itself, or any group that is a direct or nested member of it (such as
`idm_admins`, `idm_people_admins` or `idm_approval_admins`, or a group of your own nested into one of them).

While at least one **enabled** policy covers `group_membership_high_privilege`, adding a member to a high privilege
group is refused, even to someone the access controls allow to add it, with HTTP 403 and the error
`AP0002ApprovalRequired`. This applies to every write path (`kubidm group add-members`, `group set-members`, SCIM, and
the raw modify API). Without such a policy nothing changes.

Also gated, because they add members too:

- reviving an entry from the recycle bin, which restores its direct memberships: it is refused if one of them is a high
  privilege group;
- a SCIM sync (for example from FreeIPA or LDAP) that adds a member to a synced group nested in a high privilege group:
  the whole sync is refused with `AP0002ApprovalRequired` until the group is no longer nested or the gate is turned off.

Not gated:

- removing members;
- writes made internally by the server (migrations, referential integrity, `memberof`);
- changes arriving by replication; the gate applies on the server where the change is made. See
  [more than one server](#more-than-one-server);
- members that a dynamic group gains because entries come to match its filter. A dynamic group that is already nested in
  a high privilege group (from before the gate was enabled) is therefore outside the gate: remove such nesting before
  relying on it. Creating or enabling a policy that covers `group_membership_high_privilege` logs a warning on the
  server for each dynamic group, or group owned by a sync agreement, that is nested in a high privilege group.

Time-bounded grants are refused on high privilege groups whether or not the gate is enabled. Temporary membership of
these groups goes through [`group_membership_just_in_time`](#group_membership_just_in_time).

The flow:

1. An approval admin enables the gate by creating a policy that covers the operation:

   ```bash
   kubidm system approval policy create high_priv_members \
     --operation-type group_membership_high_privilege \
     --approver <person or group uuid> --pattern any_one --timeout 86400
   ```

2. A direct add is now refused:

   ```bash
   kubidm group add-members idm_admins alice
   # refused: HTTP 403, AP0002ApprovalRequired
   ```

   The web interface refuses it too, and shows the commands of the next steps.

3. The person who wants to make the change files a request. The target is the group, and the details are exactly
   `{"member": "<uuid>"}`, the uuid of the entry to add:

   ```bash
   kubidm system approval request create --policy high_priv_members \
     --operation group_membership_high_privilege \
     --target idm_admins --details '{"member": "<uuid of alice>"}'
   ```

   The target must be a high privilege group, and the details must have exactly that form, or the request is refused
   with HTTP 400. The member must exist, and must not be a dynamic group, an entry owned by a sync agreement, or a group
   containing either: their members are decided by a filter or by the sync connector, so approving them would hand
   control over high privilege membership to that filter or connector.

   The requester must be allowed to add members to the group by the access controls when they create the request, or it
   is refused with HTTP 403: nobody else could execute it. A group they may not read is reported as missing, with
   HTTP 404.

   When the member is a group, it can have at most 500 nested members (direct and indirect), or the request is refused
   with HTTP 400. The server records them on the request, in the operation details as `member_contents`, and shows them
   to the approvers. That is what is approved: the request can only be executed while the group still contains exactly
   these entries. Temporary members are not among them, because their membership doesn't count in a high privilege
   group. Until the request ends, nobody new can be added to the group, see [Held groups](#held-groups).

4. The approvers decide, as for any request (`kubidm system approval request approve <request uuid>`).

5. Once the request is approved, the requester executes it:

   ```bash
   kubidm system approval request execute <request uuid>
   ```

   This adds the member and consumes the approval in a single transaction, so a request adds its member once; executing
   it again fails.

Execution rules:

- Only the requester may execute their request, with a privileged session.
- The requester must still be allowed to add members to the group by the access controls at the time of execution. An
  approval lifts the gate, it does not grant any rights.
- The server chooses the policy, not the requester: the request must have been filed under an enabled policy that covers
  `group_membership_high_privilege`. If several enabled policies cover it, a request under any one of them is accepted,
  so each of them is enough on its own: keep a single covering policy unless that is what you want. A request whose
  policy has since been disabled or deleted, or no longer covers the operation, can not be executed.
- The request must not have expired, and the approval is recounted when it is executed (see [Decisions](#decisions)).
- The target must still be a high privilege group, and the member must still exist and still meet the conditions above.
  A group member must still have exactly the nested members recorded when the request was created. While someone has
  [just-in-time access](just_in_time_access.md) to it, or to a group in it, the request can't be executed, because that
  access would count in the target too: wait until it ends, or end it.

An execute that is refused because of the state of the request (not approved yet, already executed, expired, cancelled,
its policy disabled, its target or member changed, or the nested members of a group member changed) fails with HTTP 409
and `AP0003ApprovalNotUsable`; one made by someone other than the requester fails with HTTP 403.

If an enabled policy covering `group_membership_high_privilege` is malformed (for example edited by hand into an invalid
state), the gate stays on, but requests filed under it can not be executed: disable or delete it.

Creating or enabling a policy that covers an operation type another enabled policy already covers logs a warning on the
server, and `kubidm system approval policy create` and `enable` print it.

#### Held groups

While a request to add a group to a high privilege group is open, **nobody new can be added to that group, or to a group
nested in it**. The approval is for the members that the group had when the request was filed. What you will notice:

- Adding a member to such a group is refused with HTTP 409 and `AP0005GroupMembersHeld`, on the command line, in the web
  interface and through SCIM. This also applies to whoever filed the request, and to reviving someone who was in the
  group before that. The answer names the request.
- Removing members still works. The request can then no longer be executed. Either put the same members back, which is
  allowed because the approval is for them, or cancel the request and file a new one. The group stays held meanwhile.
- The group can't be turned into a dynamic group either.
- To go on, wait until the request is executed, rejected or past its time, or cancel it. Whoever filed it can do that,
  and so can an approval admin, also when it is approved already:

  ```bash
  kubidm system approval request cancel <request uuid>
  ```

- If the group that the request is for, or whoever filed it, is deleted, the request holds nothing any more.
- An approved request holds the group until it is executed or its time is up. Choose the `--timeout` of the policy with
  that in mind.

Filing a request only holds the groups to which the requester may add members themselves. If the request is about
another group, or another one is nested in it, that group is held once the request is approved. So nobody can block a
group that they don't manage without an approver.

Migration files, and [temporary memberships](../accounts/time_bounded_membership.md) (which don't count in a high
privilege group), are not held. A temporary member is not on the list of the request, so it doesn't matter when such a
membership starts or ends, and they can't be made a permanent member while the group is held. If they should come along,
make them a permanent member before you file the request. A SCIM sync is never stopped by this, because a request can't
be about a group that a sync agreement owns, or that contains an entry of one.

A server holds the group once the request has been replicated to it.

#### More than one server

Each server applies the gate to what it knows. Changes that servers make before they have heard of each other can
together leave a member in a high privilege group that nobody approved. **The servers report this, and don't remove the
member**, because they can't tell for certain whether it was meant to be there.

Send the [audit events](../audit_events.md) of every server to a place where someone sees them, and look for
`approval.action` with the action `member_unapproved`. The log has the same as an error that begins with
`this server knows of no approval for a member of a high privilege group`. Both have the group, the member, the server
that last changed the members of the group (which is not always the one where this member was added), the request that
put the group in a high privilege group, if any, and what to do. Every server reports a member when it first has both
changes. A member of a group that a request put in a high privilege group is reported again at each start and each
refresh, until it is removed or approved.

A report also says what the server can tell about how it happened, as `knowledge` in the audit event:

- `unaware_of_each_other`: the approval of the group and the last change of its members were made on servers that had
  not heard of each other. Look at these first. A migration file can still have made that change, or an earlier change
  can have added the member. Only the first server that has both changes can tell this, so look at the reports of all
  servers;
- `unknown`: the server can't tell. This is always so at a start or a refresh, when another server had both changes
  before, when one of the two was changed again since, when a change is older than about 6 days, and when the other
  server runs a version that does not tell what it has (1.13.0-rc.4 and older).

For each report, check whether the member should be in the group. If not, remove it:

```bash
kubidm group remove-members <group> <member>
```

If it should, someone who may manage the group files a request for it, and executes it once it is approved. The member
stays in the group meanwhile:

```bash
kubidm system approval request create --policy high_priv_members \
  --operation group_membership_high_privilege --target <group> \
  --details '{"member": "<member uuid>"}'
```

A report can be about a member that is meant to be there:

- a [migration file](../entry_management.md) added it, which needs no approval;
- it was in the group before the upgrade to a version that reports;
- it joined while the policy was off, and the policy was enabled again before the upgrade, or on a server that was not
  upgraded yet: such a version doesn't record when the policy was off. This is reported at every start until you remove
  the member, or approve it with a request as above. Don't disable and enable the policy to end the report: that cancels
  the open requests, and members from before that are never reported again;
- an older member came back because two servers changed the members of the same group at once: the newest list of
  members wins as a whole;
- this server does not have the approval yet, because the request ran out or was cancelled here before it heard that it
  was executed elsewhere. This is not repeated once the servers are in sync, except for a request that ran out in this
  way before all servers ran a version that reports: file a new request for it;
- it was in the group before the policy was enabled, and this server heard of the policy and of a later change of the
  group at once. This is not repeated.

And some members without an approval are not reported:

- those added to a group whose request was filed before the policy was last enabled. While a policy is disabled, by an
  approval admin or with the [break-glass](#break-glass), members need no approval, and nothing tells later who was
  added then. Enabling a policy that is enabled already doesn't count as this;
- a member that was approved once, was removed, and came back with an older list of members from another server;
- those that were in a high privilege group before the gate was on;
- built-in entries.

If a policy is enabled on one server and disabled on another before they have heard of each other, the newest change
wins on both. This is also so if the policy was enabled already where it was enabled. So to make sure that a policy is
on, enable it, and check it again once the servers are in sync:

```bash
kubidm system approval policy enable high_priv_members
```

A request that was executed stays `consumed`, even if a server that had not heard of it ended it later in another way.

### `group_membership_just_in_time`

An approved request makes its requester a member of a high privilege group for a limited time. There is nothing to
execute: the approval starts the membership. Approvers must also be independent of the requester, and a policy that
covers only this operation can name the groups it decides on. See [Just-in-Time Access](just_in_time_access.md).

### Break-glass

An approval admin can always turn the gate off, since managing approval policies is never gated:

```bash
kubidm system approval policy disable high_priv_members
```

Direct adds work again as soon as no enabled policy covers the operation. Re-enable the policy afterwards.

This is not enough on its own. `idm_approval_admins` is itself a high privilege group, and so is `idm_admins`, which it
contains by default. Removing members is not gated, so the last approval admin can remove themselves (for example
`idm_admin` leaving `idm_admins`), after which no one may disable the policy and adding anyone back is gated.
`kubidmd recover-account` only resets credentials, so it does not help.

The break-glass is on the server: it disables policies through the admin socket of the running server, as the server
itself, with no approval admin needed:

```bash
# disable one policy
kubidmd approval-policy disable high_priv_members
# or every enabled policy
kubidmd approval-policy disable --all
```

It prints the policies it disabled, and cancels their pending and approved requests, as any disable does. Run it as a
user that can reach the admin socket (the same as for `kubidmd recover-account`); the server logs the uid of the
connecting user. With the gate off, have an approval admin re-enable the policy with
`kubidm system approval policy enable` once the situation is resolved.

The break-glass only turns the gate off; it does not add anyone to a group. In particular `idm_admins` manages its own
members, so if its last member leaves it, no one can add members to it again, with or without approvals. Keep more than
one member in `idm_admins` (and in `idm_approval_admins`).
