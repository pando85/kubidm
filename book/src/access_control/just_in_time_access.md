# Just-in-Time Access

Just-in-time access gives a person a high privilege group for a short time, only after someone else approved it. The
membership starts when the request is approved and ends by itself.

It is the only way to be a _temporary_ member of a high privilege group (`idm_high_privilege`, and the groups that are
members of it directly or through nesting). [Temporary memberships](../accounts/time_bounded_membership.md) granted
directly are refused on these groups.

## Set It Up

This example opens a group of its own, `prod_admins`, which is a member of no other group than `idm_high_privilege`.
Groups that are members of more, such as the built-in ones, need more than this: see [nested groups](#nested-groups).

1. Create the group, and one for the approvers. Their entry managers, here the members of `idm_admins`, look after them.
   Pick approvers without administration roles, see [whom to name](#rules):

   ```bash
   kubidm group create prod_admins idm_admins --name idm_admin
   kubidm group create jit_approvers idm_admins --name idm_admin
   kubidm group add-members jit_approvers alice carol --name idm_admin
   ```

   Then make both high privilege. Approvers must be, and just-in-time access is only for high privilege groups:

   ```bash
   kubidm group add-members idm_high_privilege prod_admins jit_approvers --name admin
   ```

2. Set the longest time the group may be held. A high privilege group without a maximum **can not be requested**: there
   is no default. It can not be above 24 hours. The entry managers of the group do this:

   ```bash
   kubidm group enable-temporary prod_admins --max 4h --name idm_admin
   ```

3. Create an [approval policy](approvals.md) that covers `group_membership_just_in_time`, as an approval admin. The
   approvers are given by uuid, which `kubidm group get jit_approvers` shows:

   ```bash
   kubidm system approval policy create jit_access \
     --operation-type group_membership_just_in_time \
     --operation-type group_membership_high_privilege \
     --approver <uuid of jit_approvers> --pattern any_one --timeout 3600 \
     --name idm_admin
   ```

People can now request `prod_admins`. If a group needs other approvers, create a policy that names it. It must cover
nothing but just-in-time access. Here both `alice` and `carol` must approve:

```bash
kubidm system approval policy create jit_prod_admins \
  --operation-type group_membership_just_in_time \
  --target-group <uuid of prod_admins> \
  --approver <uuid of alice> --approver <uuid of carol> --pattern all --timeout 3600 \
  --name idm_admin
```

The server picks the policy, never the requester: the one that names the group, or else the one that names no groups. If
that is not exactly one enabled policy, the group can not be requested. So have at most one policy without groups, and
name each group in at most one other.

A group that a policy names never falls back to the policy without groups. Disabling its policy closes the group, and a
policy can not be deleted while it is the only one that names a group that exists or is in the recycle bin. To replace
it, create the new policy first, naming the same groups, then delete the old one.

### Nested Groups

A membership also brings the groups that the group is a member of, its parents, directly or through nesting. Every high
privilege parent, other than `idm_high_privilege` itself, must be open to requests too:

- each needs a maximum of its own, set by its own entry managers. The shortest one applies;
- the same policy must decide on all of them. A policy that names the group must also name each of these parents, with
  one `--target-group` per group. The policy without groups covers them if no policy names any of them.

Otherwise the group can not be requested, and the server log says why. `kubidm group get <group>` lists the parents as
`memberof`. The built-in groups have many: `system_admins` is a member of `domain_admins`, `idm_access_control_admins`
and others, and `idm_admins` of even more. Opening a parent also lets people request the parent by itself. A group of
its own, as above, avoids all this.

> [!WARNING]
> Cover `group_membership_high_privilege` too, in this policy or another one. Without it, whoever may add members to the
> group can still add one permanently with no approval. That includes anyone who holds, even just in time, a group that
> manages itself, such as `system_admins` or `idm_admins`: they could make their own membership permanent. The server
> logs a warning when just-in-time access is offered without it.

## Use It

```bash
# Ask for a group, for yourself.
kubidm jit request prod_admins --duration 1h --justification "INC-42: replace the certificate"

# As an approver: see what waits for you, and decide.
kubidm jit list
kubidm jit approve <request uuid>
kubidm jit reject <request uuid> --comment "Use the runbook account"

# Before it is approved, withdraw it. Once active, end it early.
kubidm jit cancel <request uuid>
kubidm jit revoke <request uuid>
```

Approvers can also decide in the web interface, under **Decisions**. The person who asked finds the request there too,
and can follow it. See [Decisions](approvals.md#decisions). While the membership is active,
[My Access](../accounts/my_access.md) shows them when it ends.

- The request needs a justification, which the approvers see.
- The duration is capped to the maximum of the group, and to 24 hours, when the request is made, so approvers see the
  time they approve. They can not change it. If the maximum was lowered since, the lower one applies.
- The time counts from the approval that completes the quorum, not from the request.
- A person has one open request per group, and can ask again once the previous one ended. An active membership can not
  be renewed.

Requests, approvals and revocations need a privileged (recently reauthenticated) session.

## Rules

**Who may ask.** Any person, for themselves. They need no access to the group: that is what the approval is for. Service
accounts, API tokens, and people owned by a sync agreement can not. A group that is not open to requests, and that the
person can not read, is reported as missing. Dynamic and synchronised groups can not be requested.

**Who may approve.** The [rules for approvers](approvals.md) hold as for every approval request: nobody approves their
own request, and a request that is not approved within the timeout of the policy expires. An approver must also be
independent of the requester. Someone can not approve, reject or see a request as an approver when:

- they may create persons, as `idm_people_admins` and `idm_people_on_boarding` may, or may create a sync account or
  issue a token for one, as `domain_admins` may: a sync account creates persons;
- they may change the credentials of the requester, their mail address (recovery links are sent to it) or their entry
  manager, as `idm_service_desk`, a delegated help desk or the entry manager of the account may;
- they may read the mails that the server queues for the requester, as `idm_message_admins` and `idm_message_senders`
  may: credential reset links are among them;
- the requester may do the same to them.

This follows from the access they really have, also through custom access control profiles. It is followed for one step:
someone who may do this to an account that can do it to the requester or can create persons, or who may change the
members of a group that can, counts as well. Examples are the entry manager of a service account in a help desk group,
and someone who can add members to a delegated help desk group. Access through a just-in-time or time-bounded
membership, their own or one of a group they are in, still counts for 7 days after it ended.

The approvers are settled when the request is made: whoever is not independent then, or is not an approver yet, can not
approve that request later either. If too few approvers are left it fails with `AP0001ApprovalQuorumUnreachable`.
Independence is checked again when they decide, and for every earlier approval when the last one is given.

**Whom to name as approver.** Use a dedicated person who is high privilege and has no administration role: a member of
`idm_high_privilege`, directly or through a group of its own for approvers as [above](#set-it-up), and of no other
built-in high privilege group.

Members of these default groups can not approve requests of ordinary people, because they administer accounts or
synchronisation, or read the mails of the server: `idm_admins`, `idm_people_admins`, `idm_people_on_boarding`,
`idm_service_desk`, `idm_oauth2_account_admins`, `idm_unix_admins`, `idm_radius_service_admins`, `idm_message_admins`,
`idm_message_senders`, `domain_admins` and `system_admins`. Note that `idm_admins` and `system_admins` are the usual
homes of administrators.

Some other default groups are no good choice either. Their members are refused only in some cases, or not at all:

- `idm_group_admins`: for requests of people whose credentials an ordinary group may change, such as a delegated help
  desk, because they can join it;
- `idm_access_control_admins`: once a service account of your own is in a group that administers people, such as
  `idm_people_admins`, because they can set its entry manager. This does not apply to the built-in `admin` and
  `idm_admin`. They also administer the access controls, and may choose the entry manager of the
  [mail sender](../email_setup.md) account. The server does not count these two against them, so do not name them.

When too few approvers can decide, creating or enabling the policy prints a warning, and so do
`kubidm system approval policy get` and `list`.

**Who may revoke.** The requester, the approvers of the request, approval admins, and whoever may remove members from
the group.

**What ends it.** Its time, a revocation, and disabling or deleting its approval policy. Enabling the policy again does
not bring it back. Changing the maximum of the group does not change a membership that already started; revoke it.

**Who may see it.** The requester, the approvers of the request, and approval admins. The membership appears in the
person's `memberof`, but not in the `member` attribute of the group.

## Status

| Status      | Meaning                                                                        |
| ----------- | ------------------------------------------------------------------------------ |
| `pending`   | Waiting for its approvers                                                      |
| `active`    | Approved: the requester is a member of the group until `Access until`          |
| `rejected`  | Refused by its approvers                                                       |
| `cancelled` | Cancelled before it was approved, or ended because its policy was disabled     |
| `expired`   | Not approved in time                                                           |
| `ended`     | The membership reached its end                                                 |
| `revoked`   | The membership was revoked before its end                                      |
| `invalid`   | Can no longer be used, for example because its group or its policy was deleted |

## What to Know Before Relying on It

- **Tokens that were already issued keep their group claims.** Kubidm's own access decisions follow the membership
  within about a second. An OAuth2 access or ID token issued during the access lists the group until the token expires,
  and an application that keeps its own session may hold on to it longer. Keep token lifetimes short for applications
  that act on privileged groups.
- **Access reviews do not cover it.** An [access review](access_reviews.md) decides on the direct members of a group.
  Who holds the group just in time is not listed, kept or removed, and a membership that starts or ends does not change
  what a run does with the others. Someone who reviews because of a group they hold just in time must still hold it when
  the run closes, or their decisions do not count.
- **Do not open the groups that control approvals.** Someone who holds `idm_approval_admins` (or a group that manages
  it, or an approver group) can change the policies, or approve for others, while they hold it. Set no maximum on these
  groups.
- **Independence has limits.** The server looks at access that people have, or recently had through a temporary
  membership that ran its time. It does not see, from before the request: permanent access that was removed; a
  time-bounded membership that was removed or replaced early; or a temporary membership, even one that just ended, of
  another account that the approver or requester controls. Nor does it see indirect control over more than one step; or
  a second account of the same person, which is possible when people may sign up by themselves. **Require two approvals
  for sensitive groups** (two or more approvers with `--pattern all`, or three with `majority`), and confirm unexpected
  requests with the person.
- **Parent groups are checked when access is requested and approved, not while it is active.** If the group becomes a
  member of another high privilege group meanwhile, those who hold it get that one too, until their time ends. Revoke
  active memberships before nesting a group that is open to requests.
- **Federated sign-in stops during the access.** High privilege accounts can not sign in through an external identity
  provider, so people who use just-in-time access need local credentials.
- **Changes made during the access stay.** Ending a membership does not undo what was done with it, such as credentials
  created or members added to other groups. Use the [audit events](../audit_events.md).
- **Unused credential reset links end with the access.** A
  [reset link](../accounts/authentication_and_credentials.md#resetting-person-account-credentials) that someone made
  with the access stops working when it ends, also if the person has it open and has not saved yet. Make links that are
  used before that, or let someone with a permanent role make them.
- **Replication.** Every server ends a membership by its own clock, also while it can not reach the others, so keep the
  clocks synchronised. A revocation reaches the other servers by replication: until then they still honour the
  membership. A revocation always wins over an approval made at the same time on another server. When the approvals that
  complete a quorum were made on different servers, the membership starts at the next approval sweep (within 10 minutes)
  but its time still counts from the last approval. All servers must know just-in-time access, see below.
- **Upgrade every server before using it.** Pre-release and devel builds of one minor series replicate with each other
  even if their versions differ (an [unsupported](../server_updates.md#replicated-servers) mix). On a server of a build
  without just-in-time access, such as 1.13.0-rc.1, a request that was approved, or a policy that names groups, becomes
  a conflict entry when it arrives: that server does not grant the membership, and does not get the entry back when it
  is upgraded later. Replication of everything else goes on. If it happened, [refresh](../repl/administration.md) that
  server from an upgraded one.
- **Disabling an approver** does not end what they already approved. Revoke it.

## Audit

A request, its decisions and its cancellation are reported as `approval.action`; the start and end of the membership as
`grant.started`, `grant.expired` and `grant.revoked`, with the uuid of the request in `details.extra.approval_request`.
The justification is not in the audit events: read it from the request.

## HTTP API

| Method and path                              | Purpose                                        |
| -------------------------------------------- | ---------------------------------------------- |
| `POST /v1/jit_access`                        | Request access                                 |
| `GET /v1/jit_access`                         | List the requests you may see                  |
| `GET /v1/jit_access/{uuid}`                  | Read a request                                 |
| `POST /v1/jit_access/{uuid}/_revoke`         | End an active membership                       |
| `POST /v1/approval/request/{uuid}/_decision` | Approve or reject, as for any approval request |
| `DELETE /v1/approval/request/{uuid}`         | Cancel, as for any approval request            |
