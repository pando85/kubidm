# Access Reviews

An access review asks reviewers, once or periodically, who should still be a member of a group. The members a reviewer
decides to remove are removed from the group when the review closes. A review can only take access away, never give it.

## Who Can Do What

| who                                   | can                                                               |
| ------------------------------------- | ----------------------------------------------------------------- |
| members of `idm_access_review_admins` | define, list, read and delete reviews; read and cancel every run  |
| the reviewers of a review             | list and read its runs, and decide on members while a run is open |
| everyone else, including the members  | nothing: they can not see that a review exists                    |

By default the members of `idm_admins` are review administrators. Defining a review also needs the right to remove
members of the group (for example as a member of `idm_group_admins`), or to read them if the group is dynamic or
synchronised, since its members can not be removed. Review administrators do not decide unless they are reviewers too.

Defining, deleting, cancelling and deciding need a privileged (read-write) session. Only persons review, and not with an
API token.

## Define a Review

```bash
kubidm access-review create vpn_quarterly --group vpn_users \
    --reviewer alice --reviewer network_leads \
    --duration-days 14 --repeat-days 90 --undecided keep
```

- `--reviewer` is a person, or a group whose members (also nested ones) review. Repeat it for more.
- `--duration-days` is how long reviewers have to decide (14 by default).
- `--repeat-days` starts a new run that many days after the start of the previous one. Without it, the review runs once.
- `--start` is when the first run starts, for example `2027-01-01T09:00:00Z`. Without it, it starts at once.
- `--undecided` says what happens to members nobody decided on: `keep` (the default) or `remove`.

The name must be unique among all entries: it can not be the name of an account or a group. A review can not be edited:
delete it and define it again. Name at least two reviewers if reviewers are members of the group themselves, since
nobody can decide on their own membership.

```bash
kubidm access-review list
kubidm access-review get vpn_quarterly
kubidm access-review delete vpn_quarterly
```

Deleting a review cancels its open run. Finished runs are kept.

Nobody ends a review that decides on them: a review administrator who is a member of the group, or was one when the open
run started, can not delete the review or cancel that run. The same goes for a review administrator whose account such a
member manages. Another review administrator must do it.

## Review

Every occurrence of a review is a _run_. When it starts, it records the direct members of the group at that time. Kubidm
does not notify reviewers yet: tell them when a run starts.

Decide with the command line tool, or [in the web interface](#in-the-web-interface).

```bash
kubidm access-review run list
kubidm access-review run get <run>
kubidm access-review run keep <run> alice bob
kubidm access-review run remove <run> carol --reason "left the team"
```

Reviewers can change a decision until the deadline: the last one counts, whoever made it. All decisions are recorded.
How often is limited: in one run, a reviewer can decide on each member 4 times on average.

Nobody decides on their own membership. That includes:

- a group the reviewer is in;
- whoever manages the reviewer's account (`entry_managed_by`), who could sign in as the reviewer: that person or group,
  everyone in that group, and every group they are in;
- an account that the reviewer manages, also through a group, and every group such an account is in.

A decision only counts if its reviewer could still make it when the run closes: enabled, still a reviewer, and none of
the above. Otherwise the last earlier decision that does count is used, and the run shows both. If there is none, the
member is not removed, whatever `--undecided` says, and the run reports it.

A run shows each member for what it is:

- a **nested group** is one member. Removing it removes everyone who is a member only through it. Review the nested
  group itself to decide on its members one by one;
- a **time-bounded** member shows when the membership ends. Removing it revokes the grant;
- who holds the group through [just-in-time access](just_in_time_access.md) is not shown, as they leave on their own;
- a member **by rule** of a dynamic group can not be removed: change the rule. The same goes for the members of a group
  that is synchronised from another directory: remove them there;
- **also through** names the nested groups that make someone a member as well as the direct membership.

### In the Web Interface

**Decisions** appears in the navigation while a request or a run waits for you. **Reviews** below it,
`/ui/decisions/reviews`, lists the open runs that you may read and the newest 20 that are over.

- Open a run, choose **Keep** or **Remove** for as many members as you like, and save them together. Either all of them
  are recorded, or none. Nothing is recorded before you save. With more than 50 members there are several pages: save
  before you go to the next one.
- To decide, you confirm first that it is you, unless your session is still privileged. You come back to the same run.
- With **Remove** you can say why. The reason is limited to 250 characters there, and every reviewer can read it. Hidden
  characters in a reason, such as those that reverse the direction of text, appear as `�`.
- If another reviewer decided on one of these members after you opened the page, nothing is saved. The page shows their
  decision, and keeps your other choices for you to save again. This check is only in the web interface. With the
  command line tool, the last decision counts whether you saw the one before or not.
- Leaving a decision of another reviewer as it is does not make it yours.
- Defining, deleting and cancelling reviews needs the command line tool.

## When a Run Closes

The outcome is applied by the server about five minutes after the deadline, not when a reviewer decides. Each member
gets one outcome:

| outcome        | meaning                                                                                      |
| -------------- | -------------------------------------------------------------------------------------------- |
| `kept`         | decided to keep, or undecided and the review keeps undecided members                         |
| `removed`      | no longer a member                                                                           |
| `still_member` | the direct membership was removed, but a nested group, a rule or just-in-time access remains |
| `already_gone` | was no longer a direct member                                                                |
| `not_removed`  | should have been removed, but was not. The run says why                                      |

A member that should be removed is not when:

- the group is dynamic or synchronised, see above;
- a built-in account or group is a member of a built-in or high privilege group, such as `idm_admin` in `idm_admins`;
- removing them would leave a high privilege group without any account that can be signed in to, or it has none already.
  Read-only API tokens, passkeys that the account policy does not accept and links to an OAuth2 provider do not count;
- the only decisions on them are by reviewers who could not decide any more when the run closed;
- nobody decided, and no reviewer may decide on them, see above. With `--undecided remove`, a run shows these members
  when it starts, so that another reviewer can be added in time if the review names a group;
- the membership changed since the run started: the member left and was added again, or a grant was replaced by a new
  one. If the server can not tell whether that happened, it keeps the member. This is rare, see
  [Replication](#replication).

Members added after the run started were not reviewed. They stay, and the run says how many there are.

To stop a run without applying anything, cancel it before it closes:

```bash
kubidm access-review run cancel <run>
```

The server cancels a run by itself, and records why, if the review or the group was deleted, the group is no longer
dynamic or synchronised, no reviewer can review it, or it has more than 10000 direct members.

Runs and their decisions are deleted one year after their deadline. For a longer record, keep the
[audit events](../audit_events.md) `access_review.action` and `group.member_removed`.

## Limits of the Checks

- Whoever manages the group of reviewers, or a reviewer's account, can make a decision void, for example by removing the
  reviewer from the group. If a member under review can do that, they can get out of a removal, but not unseen: the run
  shows the decision that did not count. It never removes anyone, except by an earlier decision that still counts.
- Who controls an account is taken from `entry_managed_by` only. Roles that can reset credentials, such as the service
  desk, are not considered.

## High Privilege Groups

Groups that are members of `idm_high_privilege` hold the administrators, so their reviews have stricter rules:

- reviewers must be high privilege themselves. Others are ignored, even if the review names them. Otherwise the service
  desk could reset the credentials of a reviewer and remove administrators;
- `idm_high_privilege` can not be reviewed. It protects its members, so removing one would weaken an account;
- if a group becomes high privilege after its review was defined, its runs are cancelled. Define the review again.

Removing a member never needs an [approval](approvals.md): approvals cover adding members to these groups.

> [!WARNING]
>
> Being a member of a group can also restrict an account, for example through
> [account policy](../accounts/account_policy.md). Removing a member from a group that enforces a stricter policy
> relaxes it. Do not review such groups with `--undecided remove`.

## Replication

Decisions made on different replicas at the same time are all kept. One server, the one the review was defined on,
starts and closes its runs. If it does not for an hour after the due time, another server does.

A decision that reaches that server after the run has closed is not applied, and the run shows a warning with the number
of such submissions. This needs replication to be interrupted for longer than five minutes around the deadline.

If replication is interrupted:

- a change of the group on a server that does not know the open run yet is not recorded for it. The run then can not
  tell who was added again, so it removes nobody and reports the members as changed;
- two servers can end the same run differently: one closes it and removes members, another one cancels it. Only one of
  the results is kept, so a run that shows `cancelled` may have removed members on the other server. The audit events
  `group.member_removed` and `access_review.action` of both servers show what happened.

> [!WARNING]
>
> **One server that is not upgraded can erase the reviews on all servers.** This concerns pre-release and devel builds:
> those of one minor series replicate with each other even if their versions differ (an
> [unsupported](../server_updates.md#replicated-servers) mix). Upgrade every server of a topology before defining the
> first review. A server of a build without access reviews, such as 1.13.0-rc.1, can not read reviews, runs and
> decisions, and moves its copies to its recycle bin. When it empties that, after a week, they are deleted on all
> servers: open runs and future ones are lost without a notice, and nobody is removed. Upgrading that server later does
> not reliably prevent this, so check `kubidm access-review list` and define missing reviews again.
