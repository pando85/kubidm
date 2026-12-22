# Just-in-Time Access (2026)

Temporary membership of a high privilege group exists only as the outcome of an approved request with a hard maximum
duration. Direct time-bounded grants on these groups stay refused. For use, see
[Just-in-Time Access](../../access_control/just_in_time_access.md).

## The Grant Is the Request

The obvious design, writing a `time_bounded_member` value that points at its approval, has two problems. The value needs
a proof that it belongs to the approval, and replication keeps the last write of the whole attribute, so granting one
person on one server could restore a grant that was just revoked on another.

Instead nothing is written to the group. The approval request entry carries two new attributes, and `memberof` asks
`server::approval::jit` which requests make someone a member now:

| Attribute              | Written                                                        |
| ---------------------- | -------------------------------------------------------------- |
| `approval_grant_until` | Once, when the quorum is reached                               |
| `approval_grant_ended` | Once, at revocation, cancellation, policy disabling, or expiry |

A request grants membership while it has the first and not the second, its policy is enabled and covers
`group_membership_just_in_time`, its references and details are intact, and the decision records still reach the quorum.
The end is recomputed as the deciding approval plus the approved duration, and the stored end can only shorten it.

## Threat Model

- **Forging or extending a grant.** `plugins::approval` refuses every write to policies, requests and decision records
  that the approval operations do not make themselves, whatever access controls say. A stored end is not trusted alone.
- **Approving oneself.** Approver and requester must be independent: neither may write the credentials of the other, and
  the approver may not create persons, nor sync accounts or their tokens, since a sync account creates persons. Control
  is followed for one step, through an account that controls the other one or a group whose members do.
  `approval::independence` asks the access controls, so delegations and custom profiles count. The request records who
  was independent when it was made, and nobody else can approve it. Temporary access, also of their groups, counts for 7
  days after its end; access that was removed, revoked or replaced early does not, nor does ended access of an account
  in between.
- **Choosing a weak policy.** The server picks the policy from what approval admins configured
  (`approval_policy_target`), for the group and for each high privilege group it is nested in. If these are not the same
  single policy the request is refused. A disabled policy keeps its groups, and deleting it needs a successor.
- **Asking for more than allowed.** The duration is capped by the shortest `max_grant_duration` of these groups, and by
  24 hours, at request and at approval. Without a maximum the group can not be requested. Its entry managers set it, not
  the approval admins, so neither can open a group alone.
- **Making it permanent.** Reviving an entry restores its direct memberships as permanent ones, so just-in-time ones are
  left out when it is deleted. Adding oneself permanently is the job of the `group_membership_high_privilege` gate,
  which is opt-in: the server warns when it is off.
- **Learning about groups.** A group that is closed to requests and not readable is reported as missing.

## Replication

`memberof` is computed on each server. The end marker is an attribute of its own that is only ever added, so a
revocation wins over a concurrent approval in any order. The deciding approval is the first record, in their total
order, that reaches the quorum, so servers agree on the end without exchanging anything, and a partitioned server ends
the membership by its own clock. If merged decisions no longer approve a request, its membership ends.

## Alternatives Not Taken

- _Granting to someone else, or to groups and service accounts._ It would need rules for who may ask on behalf of whom.
- _Shortening tokens issued during the access._ Token formats and lifetimes are frozen until the upstream token rework.
