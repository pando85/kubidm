# Replication Design and Notes

Replication is a critical feature in an IDM system, especially when deployed at major sites and businesses. It allows
for horizontal scaling of system read and write capacity, improves fault tolerance (hardware, power, network,
environmental), and can improve client latency (by positioning replicas near clients).

## Replication Background

Replication is a directed graph model, where each node (server) and directed edge (replication agreement) form a graph
(topology). As the topology and direction can be seen, nodes of the graph can be classified based on their data transit
properties.

NOTE: Historically many replication systems used the terms "master" and "slave". This has a number of negative cultural
connotations, and is not used by this project.

### Read-Write server

This is a server that is fully writable. It accepts external client writes, and these writes are propagated to the
topology. Many read-write servers can be in a topology and written to in parallel.

### Transport Hub

This is a server that is not writeable to clients, but can accept incoming replicated writes, and then propagates these
to other servers. All servers that are directly after this server in the topology must not be a read-write, as writes
may not propagate back from the transport hub. IE the following is invalid

    RW 1 ---> HUB <--- RW 2

Note the replication direction in this, and that changes into HUB will not propagate back to RW 1 or RW 2.

### Read-Only server

Also called a read-only replica, or in AD an RODC. This is a server that only accepts incoming replicated changes, and
has no outbound replication agreements.

Replication systems are dictated by CAP theorem. This is a theory that states from "consistency, availability and
partition tolerance" you may only have two of the three at any time.

### Consistency

This is the property that a write to a server is guaranteed to be consistent and acknowledged to all servers in the
replication topology. A change happens on all nodes or it does not happen at all, and clients contacting any server will
always see the latest data.

### Availability

This is the property that every request will receive a non-error response without the guarantee that the data is "up to
date".

### Partition Tolerance

This is the property that your topology in the face of partition tolerance will continue to provide functional services
(generally reads).

Almost all systems expect partition tolerance, so the choice becomes between consistency and availability. These create
a series of tradeoffs. Choosing consistency normally comes at significantly reduced write throughput due to the need for
a majority of nodes to acknowledge changes. However, it avoids a need for complex conflict resolution systems. It also
means that clients can be in a situation where they can't write. For IDM this would mean new sessions could not be
created or accounts locked for security reasons.

Kubidm has chosen availability, as the needs of IDM dictate that we always function even in the face of partition
tolerance, and when other failures occur. This comes at the cost of needing to manage conflict resolution. This AP
selection is often called "eventually consistent" as nodes will convenge to an identical state over time.

## Replication Phases

There are two phases of replication

1. Refresh

This is when the content of a node is completely removed, and has the content of another node applied to replace it. No
conflicts or issues can occur in this, as the refreshed node is now a "perfect clone" of the source node.

2. Incremental

This is when differentials of changes are sent between nodes in the topology. By sending small diffs, it saves bandwidth
between nodes and allows changes on all nodes to be merged and combined with other nodes. It is the handling of these
incremental updates that can create conflicts in the data of the server.

## Ordering of Writes - Change Identifiers

Rather than using an external coordinator to determine consistency, time is used to determine ordering of events. This
allows any server to create a total-ordering of all events as though every write had occurred on a single server. This
is how all nodes in replication will "arrive" at the same conclusion about data state, without the need for
communication.

In order for time to be used in this fashion, it is important that the clock in use is always _advancing_ and never
stepping backwards. If a clock was to go backwards, it would cause an event on one node to be written in a different
order than the way that other servers will apply the same writes. This creates data corruption.

As an aside, there _are_ systems that do replication today and _do not_ use always advancing clocks which can allow data
corruption to seep in.

In addition it's also important that if an event happens at exactly the same moment on two nodes (down to the
nanosecond) that a way of breaking the tie exists. This is why each server has an internal uuid, where the server uuid
is used to order events if the timestamps are identical.

These points in time are represented by a changed identifier that contains the time of the event, and the server uuid
that performed the event. In addition every write transaction of the server records the current time of the transaction,
and if a subsequent transaction starts with a "time in the past", then the time is "dragged forward" to one nanosecond
after the former transaction. This means CID's always advance - and never go backwards.

## Conflict Resolution

Despite the ability to order writes by time, consistency is not a property that we can guarantee in an AP system. we
must be able to handle the possibility of inconsistent data and the correct methods to bring all nodes into a consistent
state with cross communication. These consistency errors are called conflicts. There are multiple types of conflict that
can occur in a system like Kubidm.

### Entry Conflicts

This is when the UUID of an entry is duplicated on a separate node. For example, two entries with UUID=A are created at
the same time on two separate nodes. During replication one of these two nodes will persist and the other will become
conflicted.

### Attribute Conflicts

When entries are updated on two nodes at the same time, the changes between the entries need to be merged. If the same
attribute is updated on two nodes at the same time the differences need to be reconciled. There are three common levels
of resolution used for this. Lets consider an entry such as:

    # Node A
    attr_a: 1
    attr_b: 2
    attr_c: 3

    # Node B
    attr_b: 1
    attr_c: 2
    attr_d: 3

- Object Level

In object level resolution the entry that was "last written wins". The whole content of the last written entry is used,
and the earlier write is lost.

In our example, if node B was the last write the entry would resolve as:

    # OL Resolution
    attr_b: 1
    attr_c: 2
    attr_d: 3

- Attribute Level

In attribute level resolution, the time of update for each attribute is tracked. If an attribute was written later, the
content of that attribute wins over the other entries.

For example, if attr b was written last on node B, and attr c was written last on node A then the entry would resolve
to:

    # AL Resolution
    attr_a: 1  <- from node A
    attr_b: 1  <- from node B
    attr_c: 3  <- from node A
    attr_d: 3  <- from node B

- Value Level

In value level resolution, the values of each attribute is tracked for changes. This allows values to be merged,
depending on the type of attribute. This is the most "consistent" way to create an AP system, but it's also the most
complex to implement, generally requiring a changelog of entry states and differentials for sequential reapplication.

Using this, our entries would resolve to:

    # VL Resolution
    attr_a: 1
    attr_b: 1, 2
    attr_c: 2, 3
    attr_d: 3

Each of these strategies has pros and cons. In Kubidm we have used a modified attribute level strategy where individual
attributes can internally perform value level resolution if needed in limited cases. This allows fast and simple
replication, while still allowing the best properties of value level resolution in limited cases.

### Schema Conflicts

When an entry is updated on two nodes at once, it may be possible that the updates on each node individually are valid,
but when combined create an inconsistent entry that is not valid with respect to the schema of the server.

### Plugin Conflicts

Kubidm has a number of "plugins" that can enforce logical rules in the database such as referential integrity and
attribute uniqueness. In cases that these rules are violated due to incremental updates, the plugins in some cases can
repair the data. However in cases where this can not occur, entries may become conflicts.

## Referential Integrity During Replication

Referential integrity (refint) ensures that all UUID references in the database point to valid entries. During
replication, different modes handle missing references differently based on the reference classification.

### Reference Classification

References are classified into categories that determine how they are handled during replication:

- **Always-derived references**: Attributes that are unconditionally rebuilt by the server. `MemberOf` (reverse group
  membership) is always regenerated from `Member` attributes and can be safely discarded if their target is missing.

- **Conditionally-derived references**: Attributes that are rebuilt only for specific entry classes. `DynMember`
  (dynamic group membership) is regenerated only for entries with the `DynGroup` class. For other entry classes,
  `DynMember` is treated as an authoritative reference.

- **Authoritative references**: All other reference attributes that represent intentional, user-supplied links between
  entries. These include `Member` (group membership), `EntryManagedBy`, OAuth2 scope maps, etc.

### Behavior by Operation Mode

**Normal local writes (create/modify)**:

- Missing authoritative references cause the operation to be rejected with a detailed error identifying the source entry
  UUID, entry name (if available), the attribute containing the dangling reference, and the missing target UUID.
- Derived references (always-derived and conditionally-derived for the entry's class) are ignored during validation
  since they are rebuilt by subsequent plugin passes.

**Incremental replication**:

- Missing authoritative references are silently removed from the affected entries. This allows the database to self-heal
  as nodes converge. The removal is logged at debug level.
- Derived references are skipped during validation since they are rebuilt by subsequent plugin passes.
- Conflict entries (entries that could not be merged) have their references cleaned up to prevent group membership from
  leaking to unintended recipients.
  - **Unique value conflicts** (the same name or gid number on two entries): the last value of a required reference
    stays. The entry keeps its UUID, so the reference can't resolve to another entry, and it grants nothing while the
    entry is in the recycle bin. Without this, the holder is not valid and replication fails on every pull.
  - **UUID conflicts** (two entries created with the same UUID): the reference is always removed, because it would
    resolve to the entry that won. If it was the last value of a required reference, replication fails.
- Entries that transition from live to recycled/tombstoned state have their references cleaned up.

**Full replication refresh**:

- Missing references are detected and classified by schema constraints:
  - **Optional (MAY) references**: Silently removed from the affected entries. The entry remains schema-valid after
    removal. A warning is logged identifying the source entry UUID, entry name, attribute, and missing target UUID.
  - **Required (MUST) references**: The refresh is rejected with a precise error identifying the source entry UUID,
    entry name, attribute, and missing target UUID. This prevents silently breaking security-critical or
    identity-critical references (e.g., access control target groups).
- Derived references are skipped during validation since they are rebuilt by subsequent plugin passes.

### Memberships After a Pull

`memberof`, `directmemberof` and `dynmember` are not replicated. An entry that arrives is stored without them, and the
`memberof` plugin computes them again. It starts with the entries that arrived, and goes on to the members of a group
only if the `memberof` of the group changed. Four cases need more than the stored entries show, see `post_modify_inner`
in `plugins/memberof.rs`:

- A group that arrives has lost its `memberof` already. If it is now in no other group, the result is empty too, which
  looks like no change. So the plugin compares with the entry as it was before the pull. Without this, its members keep
  what the former parents grant.
- A group that `attrunique` or `refint` moves to the recycle bin because of a conflict still looks live in the list of
  changed entries, or is not in that list. So the plugin always computes the members of all groups in a conflict.
- If two servers created a group with the same UUID, `refint` takes that UUID out of the `memberof` of all entries, also
  of the members of the group that stays. The same rule gives it back to them.
- Any other entry in a conflict also still looks live, so the dynamic groups would list it again after `refint` took it
  out, and keep it when it is revived without matching the rule. So the plugin gives them the stored entry instead.

Groups that are members of each other are a fifth case, which needs no replication. The `memberof` of a group is what
the groups above it have, plus those groups. In a loop, each group finds its own old value in the others, so a parent
that one of them lost stays in all. A group in a loop finds itself above. For such a group the plugin ignores what is
stored, and follows the members of the groups upwards. All other groups are computed as before.

Upstream has the same code and handles none of the five. The tests in `repl/tests/stale_memberof.rs` compare the stored
memberships with a full computation, also after random changes on three servers.

An upstream database can already have such memberships, and nothing would correct them. So the first start of Kubidm on
it looks at all entries once (`correct_memberships`), and computes the memberships of the wrong ones again. Then it
applies the rules of all dynamic groups again, and takes entries that are not live out of them. The log has a line for
each entry whose `memberof` is not what it was before the start, without a limit, because nothing else says who gained
or lost access. It runs if the domain level is raised, or if the database has no Kubidm extension level yet, which
covers Kanidm 1.12 and 1.13. It needs no marker of its own.

### Database Verification

The `verify` operation checks database consistency and reports refint violations. It skips derived references
(`MemberOf` always; `DynMember` only for `DynGroup` entries) since these are expected to be temporarily inconsistent and
are rebuilt by plugin passes. Only authoritative references with missing targets are reported as `RefintNotUpheld`
errors.

For memberships, `verify` compares `directmemberof` with the members of the groups, and `memberof` with what the
`directmemberof` of the entry and of the groups above leads to. Upstream only does the first, so it does not report a
membership that stayed as described above. Neither compares the members of a dynamic group with its rule.

Verification errors include structured diagnostics: the internal entry ID, the entry's UUID, the entry's name (if
available), the attribute containing the dangling reference, and the missing target UUID. This enables operators to
identify and resolve consistency issues without exposing sensitive attribute values.

## Tracking Writes - Change State

To track these writes, each entry contains a hidden internal structure called a change state. The change state tracks
when the entry was created, when any attribute was written to, and when the entry was deleted.

The change state reflects the lifecycle of the entry. It can either be:

- Live
- Tombstoned

A live entry is capable of being modified and written to. It is the "normal" state of an entry in the database. A live
entry contains an "origin time" or "created at" timestamp. This allows unique identification of the entry when combined
with the uuid of the entry itself.

A tombstoned entry is a "one way street". This represents that the entry at this uuid is _deleted_. The tombstone
propagates between all nodes of the topology, and after a tombstone window has passed, is reaped by all nodes
internally.

A live entry also contains a map of change times. This contains the maximum CID of when an attribute of the entry was
updated last. Consider an entry like:

    attr_a: 1
    attr_b: 2
    attr_c: 3
    uuid:   X

This entries changestate would show:

    Live {
      at: { server_uuid: A, cid: 1 },
      attrs: {
        attr_a: cid = 1
        attr_b: cid = 1
        attr_c: cid = 2
      }
    }

This shows us that the entry was created on server A, at cid time 1. At creation, the attributes a and b were created
since they have the same cid.

attr c was either updated or created after this - we can't tell if it existed at cid 1, we can only know that a write of
some kind occurred at cid 2.

## Resolving Conflicts

With knowledge of the change state structure we can now demonstrate how the lower level entry and attribute conflicts
are detected and managed in Kubidm.

### Entry

An entry conflict occurs when two servers create an entry with the same UUID at the same time. This would be shown as:

            Server A            Server B
    Time 0: create entry X
    Time 1:                     create entry X
    Time 2:       <-- incremental --
    Time 3:        -- incremental -->

We can add in our entry change state for liveness here.

    Time 0: create entry X cid { time: 0, server: A }
    Time 1:                     create entry X cid { time: 1, server: B }
    Time 2:       <-- incremental --
    Time 3:        -- incremental -->

When the incremental occurs at time point 2, server A would consider these on a timeline as:

    Time 0: create entry X cid { time: 0, server: A }
    Time 1: create entry X cid { time: 1, server: B }

When viewed like this, we can see that if the second create had been performed on the same server, it would have been
rejected as a duplicate entry. With replication enabled, this means that the latter entry will be moved to the conflict
state instead.

The same process occurs with the same results when the reverse incremental operation occurs to server B where it
receives the entry with the earlier creation from A. It will order the events and "conflict" its local copy of the
entry.

### Attribute

An attribute conflict occurs when two servers modify the same attribute of the same entry before an incremental
replication occurs.

            Server A            Server B
    Time 0: create entry X
    Time 1:        -- incremental -->
    Time 2: modify entry X
    Time 3:                     modify entry X
    Time 4:       <-- incremental --
    Time 5:        -- incremental -->

During an incremental operation, a modification to a live entry is allowed to apply provided the entries UUID and AT
match the servers metadata. This gives the servers assurance that an entry is not in a conflict state, and that the node
applied the change to the same entry. Were the AT values not the same, then the entry conflict process would be applied.

We can expand the metadata of the modifications to help understand the process here for the attribute.

            Server A            Server B
    Time 0: create entry X
    Time 1:        -- incremental -->
    Time 2:                     modify entry X attr A cid { time: 2, server: B }
    Time 3: modify entry X attr A cid { time: 3, server: A }
    Time 4:       <-- incremental --
    Time 5:        -- incremental -->

When the incremental is sent in time 4 from B to A, since the modification of the attribute is earlier than the content
of A, the incoming attribute state is discarded. (A future version of Kubidm may preserve the data instead).

At time 5 when the increment returns from A to B, the higher cid causes the value of attr A to be replaced with the
content from server A.

This allows all servers to correctly order and merge changes between nodes.

### Merged Attributes and Change Identifiers

> **Invariant:** a merge that adds content is a new change by the server that merged. It must never keep a change ID
> that another replica has already seen.

Most attributes take the value of the newer side. Some merge both sides instead, through `repl_merge_valueset`: user
sessions, OAuth2 sessions, internal keys and audit log strings. The merged value can be one that no other replica has.

#### What broke

Until [#708](https://github.com/pando85/kubidm/issues/708) was fixed, a merged value always kept the change ID of the
newer side. A supplier only sends attributes whose change ID the consumer has not seen. When server B merged its own
older change into a newer one from server A, the result carried the change ID of A. A had already seen that ID, so B
never sent the result to A.

Two things made this common. Any modification of an account with sessions marked the sessions as changed, even if none
was removed. And whether anything was lost depended only on which server pulled first.

The effect on A was permanent, until something wrote the attribute again on B or A was refreshed:

- a login on B was missing, so tokens of that session failed after the grace window
- a session revoked on B stayed live
- a key revoked on B stayed valid

#### Why it was dangerous

It failed open and silently. An administrator saw the revocation succeed, both servers reported being in sync, and one
of them still accepted the session or key. Keys do not expire, so a lost key revocation had no end.

#### The fix

- `merge_newer_valueset` in `server/lib/src/entry.rs` compares the merged value with the value of the newer side. If
  they differ, the result gets the change ID of the current transaction, as if the content had been written on this
  server. If they are equal, the ID of the newer side is kept. This is what ends the exchange between servers.
- Both values are trimmed before they are compared. What one server has already trimmed is not new content.
- `consumer_incremental_apply_entries` in `server/lib/src/repl/consumer.rs` records the change ID as added to the RUV.
  Otherwise it is not persisted, unless a plugin happens to record it, and a restart before the other servers pull loses
  the change again. The same is done for the conflict entries that a server creates.
- `remove_avas` in `server/lib/src/entry.rs` does nothing for an empty set, so it no longer marks sessions as changed.
- The session limit in `server/lib/src/valueset/session.rs` breaks ties by session ID, so that all servers keep the same
  sessions.

No storage or replication format changed.

#### What is tested and what is inferred

The tests are in `server/lib/src/repl/tests.rs`, unless another file is named:

- `test_repl_merge_login_token_exchange_*`, `test_repl_merge_concurrent_logins_*`,
  `test_repl_merge_session_revoke_vs_edit_*`, `test_repl_merge_session_revoke_vs_login_*` and
  `test_repl_merge_key_revoke_vs_rotate_*`: nothing is lost in either pull order. Without the fix, all `_b_first`
  variants fail
- `test_repl_merge_three_replicas`, `test_repl_merge_with_clock_skew`, `test_repl_merge_at_trim_boundary` and
  `test_repl_merge_at_session_limit`: servers reach the same state and stop exchanging changes
- `test_repl_merge_without_new_content_is_not_a_change` and `test_merge_newer_valueset_change_id` (in `entry.rs`): which
  merges are a change
- `test_repl_merge_with_new_content_survives_restart` and `test_repl_uuid_conflict_entry_survives_restart`: the change
  survives a restart
- `test_repl_account_expiry_vs_login_*`: an account expiry replicates in both pull orders
- `test_valueset_session_limit_trim_same_issued_at` (in `valueset/session.rs`): ties at the session limit

Inferred from the code, not tested:

- The session tests check the stored state. That a server accepts the tokens of a session that is live in its database
  follows from `check_user_auth_token_valid`.
- A server without the fix can still lose content that it merges, so every server must be upgraded.
- Servers that already differ are not repaired. If one has trimmed a revoked session or key and another still has the
  live copy, that copy is now new content and spreads back.
- If clocks differ and an account is at the session limit, servers can keep exchanging changes until the revocation is
  past the trim time of all of them.

#### When you change this code

When you add an attribute type with a merge strategy:

- The merge must only add content, and must give the same result whichever side is newer, except for content that is
  equal in effect. Merging the same input again must add nothing. Otherwise the servers never stop exchanging changes.
- A removal must stay visible as a state, such as "revoked", until the trim window has passed. A value that is just
  absent comes back with the next merge.
- Content that a server drops on its own belongs in `trim`, and must be the same content on every server.
- `equal` must compare everything that has to replicate. A difference it ignores is never sent.
- Add a test for both pull orders that ends when no changes are left, like the ones above.

When an upstream sync touches `merge_state`, `remove_avas`, `consumer_incremental_apply_entries` or `trim` of the
session valueset, keep the behaviour described here, also if git reports no conflict. Run
`cargo test -p kubidmd_lib test_repl_` before you merge the sync.

### Sessions Without a Credential

> **Invariant:** a server accepts a session only while the credential that issued it is on the account.

The session consistency plugin revokes the sessions of a removed credential, but only when the server itself changes the
account. If a credential is removed on server A while someone signs in with it on server B, the merged account has a
live session and no credential, on both servers. No plugin runs for that merge.

So the check is made when a session is used: `session_credential_exists` in `server/lib/src/plugins/session.rs`, called
by `check_user_auth_token_valid` and, for the session that an OAuth2 session was started from, by
`check_oauth2_account_uuid_valid`. The next change of the account revokes the session in the database. Until then a list
of sessions can still show it as active.

Revoking it during the pull instead would be a new change on every server that merges, and it would not cover databases
that already have such sessions. The tests are in `server/lib/src/repl/tests/credential_sessions.rs`.

An OAuth2 session names its parent, and lasts only as long as that parent. `oauth2_parent_session` in
`server/lib/src/idm/server.rs` looks for it in three places:

| Parent                 | Where it is                                    | Ends when                                                       |
| ---------------------- | ---------------------------------------------- | --------------------------------------------------------------- |
| Session                | On the account                                 | It is revoked, or its credential is gone                        |
| API token              | On the service account                         | It is deleted or expires                                        |
| TLS client certificate | An entry of its own that refers to the account | It is deleted, expires, or no longer refers to the same account |

If a service account exchanges its API token, only the OAuth2 session on the account names the token as its parent. The
issued tokens don't. So a refresh can tell the exchange from a sign-in, and sign-in policies don't apply to it.

A session without a parent is one of a client that signed in with client credentials, and is on the entry of that
client. Older versions also stored one for an exchange. It can't be checked, so it gets no new tokens, and ends at the
next change of the account.

The session consistency plugin uses the same rules, so it does not revoke an OAuth2 session whose parent is an API token
or a certificate.

A parent that is not found may not have replicated yet, so it is accepted in the grace window of 5 minutes:

- For an access token the window starts when the token was issued. So after an API token is deleted, an access token
  that the client already has can work for up to 5 minutes from its issue. A deleted certificate is found in the recycle
  bin, or as a tombstone, so it takes effect at once.
- For new tokens, from a code or a refresh token, the window starts at the sign-in. Each refresh has a new issue time,
  so with that one a client that refreshes often would never leave the window. An API token has no window here: a
  deleted one leaves no trace. If a new API token is used on a server that it has not replicated to, the client can be
  refused and has to try again.

The tests are in `server/lib/src/idm/oauth2_parent_tests.rs`.

### Client Secrets and Sessions

> **Invariant:** when a server has the new secret of an OAuth2 client, it does not accept a session that the client
> started for itself with an old one.

The session consistency plugin ends these sessions on the server where the secret is changed. Another server may start
one with the old secret before the change arrives there, and no plugin runs for a pull. So `merge_state` calls
`end_sessions_of_old_client_secret` in `server/lib/src/entry.rs`: when the merge changes the secret, the server ends all
sessions of the client that it had before.

These were all started with an old secret. A session that was started with the new one can only arrive together with it,
because a server that sends the session also has the change of the secret, and sends it in the same pull. The result
gets the change ID of the current transaction, and replicates as any revocation.

Until every server has pulled from the others, a session that was started with the old secret can still be accepted. The
tests are in `server/lib/src/repl/tests/credential_sessions.rs`.

### API Tokens

A session or a key that is revoked stays in the database as revoked until the trim window has passed, so a merge can see
it. An API token is just removed. Its stored format has no place for such a state, and older versions could not read
one.

So `merge_newer_api_tokens` in `server/lib/src/entry.rs` compares times, for each attribute with API tokens that changed
on two servers. It starts from the tokens of the newer side, as for other attributes, and removes those that the older
side does not have, if they were issued before the last change of the older side. This also applies if the older side
has no tokens left, so it can't be part of `repl_merge_valueset`.

- The older side can't tell whether it deleted such a token or never knew it. Removing it is the safe choice, and the
  cost is that a new token can be lost.
- A result that differs from the newer side gets the change ID of the current transaction, like other merges. Tokens are
  only ever removed, so the servers stop exchanging changes.
- Issue times and change IDs come from the clocks of different servers. The rule holds for tokens that are older than
  the difference of the clocks.
- After the clock of a server was ahead, its change IDs stay ahead until the time catches up. So the issue time that is
  stored is the later of the clock and the change ID of the transaction (`api_token_issued_at`). Otherwise the other
  servers would remove the new tokens of that server. The cost: until the time has caught up, such a token has to be
  destroyed on that server. A deletion on another one looks older than the token.
- Every server must have this rule. One that does not can still replicate its own result to the others.

The tests are in `server/lib/src/repl/tests/api_tokens.rs`.

### Migrations and Change Identifiers

> **Invariants:** a migration only gives a new change ID to an attribute whose value it really changes. In a migration
> that every server runs on its own, the members and classes of a group keep their change ID also if they change.

A migration writes the shipped definition of the built-in entries again. That happens on every server: when the domain
level is raised, with `kubidmd domain remigrate`, at every start of a pre-release, and at the first start of a release
on a database of a pre-release.

#### What broke

`Modify::Present` and `Modify::Purged` record a change even if the value stays the same. So a migration made the whole
member list of a built-in group, and nearly every other shipped attribute, the newest one. A start of a pre-release did
that to 102 of the 110 entries of a new server. Example: B is stopped for an upgrade, and in the meantime a member is
removed from `idm_admins` on A. B starts, runs the migration on its old list, and that list gets a later change ID than
the removal. When the servers replicate, the list of B wins, and the removed member is back on both.

Lost in this way were added and removed members, changes of the password badlist, and the class `time_bounded_grant` of
a built-in group that got a limit for temporary access. That group lost the class but kept `max_grant_duration`, so it
failed the schema check and was recycled as a conflict on all servers. Reviving it fails the same check. The access
rules refuse other changes that the migration could undo, such as deleting a built-in group or making it a POSIX group.
The tests do these internally, as they show the same loss of a class. Changes that the server had already pulled, and
those made after the migration, were safe.

#### The rule for migrations

- `kubidm_migrate_modify` in `server/lib/src/server/migrations.rs` does the same as `internal_modify`, but before the
  entries are stored `keep_change_ids_of_unchanged` in `server/lib/src/entry.rs` gives each attribute whose value is the
  same as before its old change ID back. This includes what plugins wrote.
- A modification of a migration that runs more than once has to use it. `internal_modify` is right only if its filter
  finds nothing the second time.
- Other modifications still record a change if the value was there already. An administrator who adds a member again
  wants it to be there, also if it is removed elsewhere at the same time.

No storage or replication format changed.

#### Migrations that every server runs on its own

An upgrade can ship new members of a group that exists already. From Kanidm 1.12, that is only `idm_high_privilege`.
With a new change ID, the longer list of the server that is upgraded last would replace what was changed on the others
after their upgrade. For example, a group that an administrator adds to `idm_high_privilege` would silently lose the
protection of privileged groups.

So the list keeps its change ID in these three cases (`upgrade_keeps` in `server/lib/src/server/migrations.rs`):

| Start up                                                       | Keeps          | Why every server does it                                    |
| -------------------------------------------------------------- | -------------- | ----------------------------------------------------------- |
| It raises the domain level                                     | Members, class | Servers of different levels don't replicate                 |
| The first one on an upstream database at the same domain level | Members        | All nodes are stopped, and the extension levels add members |
| The first one of a release on a database of a pre-release      | Members, class | A pre-release and a release don't replicate                 |

All servers add the same members to the same list, and end with the same value under the same change ID. A change by an
administrator has a later one, and wins with the shipped members included. The class is kept because the `memberof`
plugin adds one to a group that had none. That would replace the class of a limit for temporary access, and the group
would be recycled as a conflict.

A value that keeps its change ID does not replicate. Two rules follow:

- **Never do this in a migration that can run on one server alone**, such as `kubidmd domain remigrate`, the start of a
  pre-release, or a new extension level on a database that has the marker of an earlier one.
- **What the built-in groups ship with must not change once a domain level is released.** Servers that are upgraded with
  different versions would hold different values under one change ID. `shipped_groups_guard.rs` fails if it does.

If the lists of two servers do differ, `kubidm_complete_member_lists` repairs some cases at the next start. A list that
is older than the marker of the extension level went through the upgrade and was not changed since, so it must have all
members that Kubidm ships. This covers a server that received the marker while it still ran upstream, and so skips the
migrations of the extension levels. It adds only the members that upstream does not ship. An administrator can have
removed one of the others before the first start of Kubidm, and must not get that access back.

It does not repair a list that was changed after the marker was made. That happens if servers that run upstream
replicate with Kubidm, which is not supported: Kubidm pulls a change of `idm_high_privilege` from upstream, and the
other server becomes Kubidm before it has pulled from the first one. Then the first server lacks the members that Kubidm
ships, under the same change ID. A restart does not repair that. The next pull does it for the groups in
`idm_high_privilege`, because a privileged group stays privileged unless someone took it out. Any other list needs a
refresh of the server that lacks the members.

#### The first release on a database of a pre-release

The migration of a domain level can change between a pre-release and the release, and a release does not run it again on
a database that has the level already. So a release repeats it once, on each server, if the database was last started by
a pre-release (`release_repeats_migration` in `server/lib/src/server/migrations.rs`). It knows that from the domain
info:

| `domain_development_taint` | Marker of the extension level | Last started by            | Repeats |
| -------------------------- | ----------------------------- | -------------------------- | ------- |
| `true`                     | any                           | A pre-release              | Yes     |
| None                       | Yes                           | 1.13.0-rc.1 to 1.13.0-rc.4 | Yes     |
| None                       | No                            | Upstream                   | No      |
| `false`                    | any                           | A release                  | No      |

Up to 1.13.0-rc.4 no version stored the attribute, because the code compared the state of the build with a value that a
pre-release had already set in memory. Upstream has the same code. **A release has to store `false`**: without it, a
database of a release looks like one of those pre-releases.

The repeat must not undo what an administrator changed. Of the values that built-in entries ship with, the access rules
let an administrator change only the members of a group and the password badlist. So the repeat does not write these to
an entry that exists already (`ADMIN_CHANGES`). It writes everything else, such as the access rules, and creates entries
that are missing. If the access rules allow more in future (`modify_protected_entry_attrs`), add it there: the test
`test_shipped_values_that_an_admin_can_change` fails otherwise.

The migration also changes OAuth2 clients, which are not built in: a client with `oauth2_jwt_legacy_crypto_enable` is
switched to RS256, and the flag is removed. Every start of a pre-release does the same.

Going back from a release to 1.13.0-rc.1 to rc.4 is not supported. These versions leave the stored `false`, so the next
release does not repeat the migration, and keeps the older definitions that they wrote.

It follows that some changes between a pre-release and the release do not reach a database of that pre-release:

- A new member of a built-in group, or a new entry of the badlist. A member needs a new extension level.
- An attribute that an access rule no longer lets people read. The migration keeps what `acp_search_attr` has already,
  so the rule must be on the list of [Built-in Access Rule Repair](builtin_access_rule_repair.md).

#### What it does not cover

Replication keeps the newest value of an attribute as a whole:

- If the members of one group are changed on two servers during an upgrade, the later change wins.
- If the members of `idm_high_privilege` are changed on a server that still runs upstream and replicates with Kubidm,
  the group can lose the members that Kubidm ships, on one server or on all, until the next pull, see above.
- An administrator removed a member that Kubidm ships. Each migration adds it again, so at every start of a pre-release.
- `kubidmd domain remigrate` runs the migrations of two levels. A value that differs between the two changes there and
  back, and counts as changed. In 1.13 these are values of four access control profiles.

A server without these rules still undoes changes when it starts, and what was undone before is not repaired.

The tests are in `server/lib/src/repl/tests/migration_change_ids.rs`. When an upstream sync touches the migrations, keep
the behaviour described here, also if git reports no conflict.

### An Entry Is Created Again

> **Invariants:** a change never brings a deleted entry back, and an incremental change never stores an entry that is
> not complete.

Each server purges a tombstone on its own schedule, once it is older than `CHANGELOG_MAX_AGE` (7 days). For a short time
one server has purged it and another still has it. The first server then accepts a new entry with the same UUID. This
happens when a tool sets the UUID, or when a built-in entry is created again.

            Server A              Server B
    Time 0: tombstone of X        tombstone of X
    Time 1: purge
    Time 2: create X again
    Time 3:        -- incremental -->
    Time 4:                       purge

#### What broke

The tombstone always won, so B ignored the new entry, but recorded the change IDs as seen. A never sent them again.
After time 4, the next change of X on A reached B with only the attributes that changed. B stored them as an entry
without a UUID. A server can't load such an entry, so B failed at its next start. While it still ran, B could make a
tombstone of the entry later, which deleted it on A too.

#### The rule for tombstones

A live entry replaces a tombstone only if a purge at the moment of its creation would have removed the tombstone. That
is `EntryChangeState::is_purged_at`: the change ID of the creation, minus `CHANGELOG_MAX_AGE`, is later than the change
ID of the tombstone. In all other cases the tombstone wins, as before. `merge_state` applies the rule in three places:

- incoming live entry, stored tombstone: the entry is taken as it is, with the change IDs of its server
- incoming tombstone, stored live entry: the same rule, so that one tombstone and one entry give the same result on
  every server
- two tombstones: the older one is kept as before, unless it was purged before the newer one was made. Then the newer
  one belongs to the entry that was created again. If the older one were kept, a late copy of that entry could replace
  it

A server that has the tombstone can only create the entry after its own purge, so its new entry always passes. The limit
is the constant of the purge. It can't be configured, and it is the same upstream. If a future version changes it, a
server with a shorter limit creates entries that others do not accept until they purge. The check below then applies. A
longer limit is still accepted.

An old copy of the deleted entry never passes:

- The change ID of the creation is set once. Changes, the recycle bin, a revive, a refresh and a backup all keep it.
- An entry becomes a tombstone only after `RECYCLEBIN_MAX_AGE` in the recycle bin, so the tombstone is always later than
  the creation. To pass, the creation would have to be at least 7 days later than the tombstone.
- This covers a server that never saw the deletion, a revived entry and an entry from a refresh. A conflict copy has a
  new UUID, so it never meets the tombstone.
- Memorials skip the recycle bin when the account they belong to is revived. Their tombstone is still later than their
  creation, unless the clocks of the servers differ by more than 7 days. A memorial gives no access.

#### Two tombstones that are close together

The result can depend on the order if two servers made a tombstone of the same deleted entry at different times, and
only the first is old enough for the new entry. For example T1 at day 0, T2 at day 6 and the new entry L at day 7.1. L
replaces T1, but T2 wins against L, and T1 is kept over T2:

- T1 and T2 merge first, then L: L stays
- T1 and L first, then T2: T2 stays
- T2 and L first, then T1: T1 stays

This needs a server that was cut off for days, emptied its recycle bin on its own, and came back before T1 was purged
everywhere. The new entry can then be deleted, or a later change of it is refused by the check below. The old entry can
never come back, because it loses against both tombstones. Create the entry again if that happens.

#### The check before a change is applied

`consumer_apply_changes_v1` first checks every live entry that comes without its `uuid` attribute. If this server has
nothing that it is a change of, the whole incremental is refused. This happens before the first write, so no entry
changes and the RUV does not advance. The log names the UUID.

The result is always an error, and never "refresh required", for two reasons:

- With `automatic_refresh`, "refresh required" replaces the content of this server at once. Changes that the other
  servers have not pulled from it yet would be lost, including logouts and key revocations.
- This server may have deleted and purged the entry, while the supplier never saw that. A refresh from that supplier
  would bring back what was deleted.

So an administrator decides which server to refresh. Until then this server takes no changes from that supplier. Other
servers can still pull from this one.

This gives the administrator `CHANGELOG_MAX_AGE`, not more. What happens after 7 days without an accepted change depends
on which server purges first:

- The supplier: it sees this server as lagging and answers "refresh required" itself. That is the older rule for servers
  that were offline too long, and `automatic_refresh` then applies. If this server was off, the supplier first has to
  pass [a check](#repair-after-a-long-stop).
- This server: its purge removes the range of the supplier from its RUV. If they still share the range of any other
  server, the supplier then supplies its own range from zero, with what it has not trimmed. This server remembers the
  last change that it had of the supplier, and refuses the rest, see
  [The last change of a trimmed server](#the-last-change-of-a-trimmed-server).

These changes come without `uuid` in normal use and are not refused:

- a change, a deletion or a revive of an entry that this server has, with the same creation
- a change of an entry that is a tombstone here, when the tombstone wins
- a change of an entry that loses a UUID conflict against the entry that is stored here

A tombstone has no attributes to miss. A new entry and a conflict entry always come with their `uuid`.

No storage or replication format changed.

#### What is tested and what is inferred

The tests are in `server/lib/src/repl/tests/tombstone_uuid_reuse.rs`, unless another file is named:

- `test_entry_change_state_is_purged_at` (in `repl/entry.rs`): the exact limit
- `test_repl_tombstone_uuid_reuse_merge_order`: an entry that is deleted, created again and deleted again, each more
  than `CHANGELOG_MAX_AGE` after the tombstone before it. Every order of both tombstones with the new entry, and of both
  tombstones with the old entry. The old and the new entry together are not merged
- `test_repl_tombstone_uuid_reuse_order_*`: three servers and one tombstone, with three different pull orders
- `test_repl_tombstone_uuid_reuse_old_copies_stay_deleted`: the old copies from the list above
- `test_repl_tombstone_uuid_reuse_consumer_*` and `test_repl_tombstone_uuid_reuse_supplier_*`: B can load its database,
  make a backup and start again, and A loses neither the entry nor its group membership
- `test_repl_tombstone_uuid_reuse_missing_entry_is_refused` and `test_repl_tombstone_uuid_reuse_stale_supplier`: the
  check refuses a change of a new and of an old entry, and changes nothing. Other servers can still pull

Inferred from the code, not tested:

- What two tombstones that are close together do.
- Only the consumer decides. A server without the fix still ignores the new entry, and can still send a tombstone that
  it made from an entry without a UUID. That tombstone is later than the entry, so it wins. Upgrade every server.
- A server that already has an entry without a UUID is not repaired. See
  [the runbook](../../runbooks/replication.md#entries-that-are-not-complete).

When an upstream sync touches `merge_state` or `consumer_apply_changes_v1`, keep the behaviour described here, also if
git reports no conflict.

### Schema

An unlikely but possible scenario is a set of modifications that create incompatible entry states with regard to schema.
For example:

            Server A            Server B
    Time 0: create group X
    Time 1:        -- incremental -->
    Time 2: modify group X into person X
    Time 3:                     modify group X attr member
    Time 4:       <-- incremental --
    Time 5:        -- incremental -->

It is rare (if not will never happen) that an entry is morphed in place from a group to a person, from one class to a
fundamentally different class. But the possibility exists so we must account for it.

In this case, what would occur is that the attribute of 'member' would be applied to a person, which is invalid for the
kubidm schema. In this case, the entry would be moved into a conflict state since logically it is not valid for
directory operations (even if the attributes and entry level replication requirements for consistency have been met).

#### Changes That Don't Fit Together

Upstream moves such an entry to the recycle bin on each server for itself, without a change id. Kubidm changed that,
because each attribute is merged for itself, also `class`. If one server gives a group its first temporary member, and
another one makes it a POSIX group, the merge has the class of the later change and the attributes of both. So two
normal changes put a group in the recycle bin, and a revive failed because the group was still invalid. If only some
servers saw the bad state, the group stayed live on the others, until a server with it in the recycle bin deleted it
everywhere after a week.

`repair_merge` in `entry/merge_repair.rs` runs after each merge. First of all, **a deletion counts more than a change
that didn't know of it**. If one server deleted the entry, and another one changed its class later, the class of the
change would win and the entry would be live again. The entry goes back to the recycle bin instead. A revive always
changes `recycled_directmemberof`, also if it is empty, so a later change knew of the deletion if the change id of that
attribute is newer than the deletion. This includes built-in groups: while one is in the recycle bin, others lose their
references to it, so it would come back without its place in `idm_high_privilege`, and lower administrators could change
it. The [groups that protect others](missing_builtin_entries.md#groups-that-protect-others) are then restored. Other
built-in entries stay live, such as `admin` and `idm_admin`.

Then, if the entry is not valid:

1. A class that the merge dropped comes back if attributes need it, and if the server that wrote the later class can't
   have known it. It did know it if it ever changed an attribute of that class, because removing a class also removes
   its attributes. A server that has the losing side doesn't see all changes of the other one. It also wants an
   attribute of the class to be as new as the last change of the classes, or newer. So a first temporary member can
   still be lost if the same server then changes another class of the group before it replicates. It is also possible to
   remove an empty `time_bounded_grant` with the raw API. If another server adds a member at that time, the class and
   the member can come back.
2. Otherwise the class may have been removed on purpose. Temporary members, POSIX attributes and the rights of an access
   rule then go, because without them there is less access. An account policy stays, because it restricts people.
3. In any other case the entry goes to the recycle bin. A revive works, as attributes that would prevent it are removed.
4. Built-in entries, groups with an account policy, and entries in `idm_high_privilege` stay live. They get back an
   attribute that they require, and other classes than those in point 2, and lose what still doesn't fit. If an older
   server undid a deletion, this is only for built-in entries that are not groups.

All of this is a normal change, with the change id of the transaction that merged. So other servers get it, also those
with an older version. The class always gets the new change id too: an older server that has the entry in its own
recycle bin would otherwise keep it there. If two servers repair the same entry at once, the later value of each
attribute wins, and a removed attribute stays removed, because a repair never writes a value again that is still there.
In the worst case that is invalid again and gets one more repair, which removes more.

A repair must have a newer change id than what it repairs. The clock of the other server can be ahead, so
`consumer_apply_changes_v1` first makes the change id of the transaction newer than all that arrives (`advance_cid`). It
ignores change ids that are more than 10 minutes ahead of the clock of this server (`REPL_MAX_CID_ADVANCE`), because a
clock that is far off must not spread. The limit must not count from the last change id: a clock that drifts away slowly
would then take all servers along. A deletion still counts if clocks are further apart.

Any other repair can then leave servers different. `repair_set` changes the value, but keeps the newer change id of the
other server. So two servers can have different values with the same change id, and no further pull corrects that. For
example, a server with the right time ends all temporary members, and one that is far ahead changes a member later. If
the first one pulls first, it has no temporary member, and the other one keeps the member **with its access**. Only a
newer change of the same attribute makes them equal, not another change of the entry.

During a rolling upgrade, an older server moves such an entry to its own recycle bin, and sends that along with the
change id that the class already had. `conflict_kind` tells this from a deletion and from a real conflict by the change
ids that changed together with the class. A server with the repair then repairs the entry, and the older one takes that.
If the older server made the earlier change, it has already lost the class of it, so that change is removed.

The older server also takes the entry out of all groups, and that is a normal change of those groups. Others get it,
whether they repaired the entry or had nothing to repair. A privileged group would then be live with all its rights, but
outside of `idm_high_privilege`. The same happens without an older server if two servers change the members of
`idm_high_privilege` at once, as the later list wins.

So there is one rule for all of this: **a privileged group that is live stays privileged, unless someone took it out.**

- **The mark.** If someone takes a group out of `idm_high_privilege`, or of a group in it, and it is then no longer
  privileged, that server also changes the attribute `refers` of the group that was taken out
  (`plugins/privilege_mark.rs`). A group that is only moved to another privileged group gets no mark, because the mark
  doesn't say which group it left. A group never has a value there, so only the change id is stored and replicated.
  Older versions replicate it, but don't make it.
- **The check.** At the end of each pull, in the same transaction, `consumer_keep_protected` looks at all groups that
  were privileged before, and at those that only the list of the other server had. If one is live and no longer
  privileged, it goes back into `idm_high_privilege`, unless the pull brought a mark that is newer than the list that it
  was in. The same goes for `admin` and `idm_admin` and their own groups. Other memberships are only logged.
- **After an older server had marked an entry before its own upgrade**, nobody knows the groups any more. A group that
  is repaired then becomes privileged, whether it was or not.
- **A conflict** also takes an entry out of its groups, for example two groups with the same gid number. If it was
  privileged, `source_uuid` also gets the UUID of `idm_high_privilege`, so that a revive on any server knows it.
- **`idm_high_privilege`** always gets itself back. The check that runs every minute also adds the groups that Kubidm
  ships in it, if they have no mark.

When a group is put back, its class gets a new change id too, as in a repair. Otherwise the older server can keep the
entry in its recycle bin, and take it out of the group again after each pull.

Three limits remain. If someone takes a group out while another server changes the same list, the group can come back
once, because the newer list still had it. If only older servers were there when a group of an administrator lost its
protection, nothing shows that afterwards. And if `idm_high_privilege` itself goes to the recycle bin on a server, a
deleted group forgets that it was in it, so a revive doesn't restore that. The log of the revive says that the entry was
in no group, or that its groups are not known.

If the schema of a server doesn't have a class or attribute of the entry, the server can't judge it. It then does what
upstream does, on this server only. Every start logs entries that are in that state, see
`kubidm_report_local_conflicts`. Nothing corrects them, because they can also have been deleted on purpose.

### Plugin

Finally, plugins allow enforcement of rules above schema. An example is attribute uniqueness. Consider the following
operations.

            Server A            Server B
    Time 0: create entry X      create entry Y
    Time 1:        -- incremental -->
    Time 2:       <-- incremental --
    Time 3: modify entry X attr name = A
    Time 4:                     modify entry Y attr name = A
    Time 5:       <-- incremental --
    Time 6:        -- incremental -->

Here the entry is valid per the entry, attribute and schema rules. However, name is a unique attribute and can not have
duplicates. This is the most likely scenario for conflicts to occur, since users can rename themself at any time.

In this scenario, in the incremental replication both entry Y and X would be move to the conflict state. This is because
the name attribute may have been updated multiple times, or between incremental operations, meaning that either server
can not reliably determine if X or Y is valid at _this_ point in time, and wrt to future replications.

## Incremental Replication

To this point, we have described "refresh" as a full clone of data between servers. This is easy to understand, and
works as you may expect. The full set of all entries and their changestates are sent from a supplier to a consumer,
replacing all database content on the consumer.

Incremental replication however requires knowledge of the state of the consumer and supplier to determine a difference
of the entries between the pair.

To achieve this each server tracks a replication update vector (RUV), that describes the _range_ of changes organised
per server that originated the change. For example, the RUV on server B may contain:

    |-----|----------|----------|
    |     | s_uuid A | s_uuid B |
    |-----|----------|----------|
    | min | T4       | T6       |
    |-----|----------|----------|
    | max | T8       | T16      |
    |-----|----------|----------|

This shows that server B contains the set of data ranging _from_ server A at time 4 and server B at time 6 to the latest
values of server A at time 8 and server B at time 16.

During incremental replication the consumer sends it RUV to the supplier. The supplier calculates the _difference_
between the consumer RUV and the supplier RUV. For example,

    Server A RUV                   Server B RUV
    |-----|----------|----------|  |-----|----------|----------|
    |     | s_uuid A | s_uuid B |  |     | s_uuid A | s_uuid B |
    |-----|----------|----------|  |-----|----------|----------|
    | min | T4       | T6       |  | min | T4       | T6       |
    |-----|----------|----------|  |-----|----------|----------|
    | max | T10      | T16      |  | max | T8       | T20      |
    |-----|----------|----------|  |-----|----------|----------|

If A was the supplier, and B the consumer, when comparing these RUV's Server A would determine that B required the
changes `A {T9, T10}`. Since B is ahead of A wrt to the server B changes, server A would not supply these ranges. In the
reverse, B would supply `B {T17 -> T20}`.

If there were multiple servers, this allows replicas to _proxy_ changes.

    Server A RUV                              Server B RUV
    |-----|----------|----------|----------|  |-----|----------|----------|----------|
    |     | s_uuid A | s_uuid B | s_uuid C |  |     | s_uuid A | s_uuid B | s_uuid C |
    |-----|----------|----------|----------|  |-----|----------|----------|----------|
    | min | T4       | T6       | T5       |  | min | T4       | T6       | T4       |
    |-----|----------|----------|----------|  |-----|----------|----------|----------|
    | max | T10      | T16      | T13      |  | max | T8       | T20      | T8       |
    |-----|----------|----------|----------|  |-----|----------|----------|----------|

In this example, if A were supplying to B, then A would supply `A {T9, T10}` and `C {T9 -> T13}`. This allows the
replication to avoid full connection (where every node must contact every other node).

In order to select the entries for supply, the database maintains an index of entries that are affected by any change
for any cid. This allows range requests to be made for efficient selection of what entries were affected in any cid.

After an incremental replication is applied, the RUV is updated to reflect the application of these differences.

### Indexes After a Pull

Kubidm differs from upstream here. Upstream reloads the schema on every pull, and a reload of the schema rebuilds all
indexes at commit. So the cost of a pull with one changed entry grows with the size of the database.

The schema is not replicated. It only depends on the domain level and the version of the server. So a pull changes the
schema, and with it the set of indexes, only if it changes the domain level of the consumer:

- The consumer has another domain level than its supplier, or the pull brings a domain entry with another level: the
  schema is loaded and all indexes are rebuilt.
- A refresh replaces all entries: all indexes are rebuilt.
- Any other pull: the backend updates the indexes with each entry that it writes, as it does for a local change. What
  depends on the pulled entries, such as access controls, keys and dynamic groups, is still reloaded.

A new version of the server can index more attributes, or fewer, at the same domain level. Start up compares the index
tables with the schema and rebuilds all of them if one is missing, or if there is one that the schema does not use. This
is before replication starts.

An index that misses an entry gives wrong search and access results without an error, and no pull repairs it later. So:

- An upstream sync can bring the reload back in `consumer_apply_changes_v1` without a conflict. The tests in
  `repl/tests/index_content.rs` fail then.
- After each replication test with two servers, the indexes are compared with the entries before anything rebuilds them.
  If that fails, fix the index update. Don't add a rebuild.
- Start up compares only the names of the index tables. If a patch release changes how the keys of an index are made, it
  must also rebuild all indexes once at start up. Otherwise the old keys stay.

`kubidmd database reindex` rebuilds all indexes by hand.

## Lagging / Advanced Consumers

Replication relies on each node periodically communicating for incremental updates. This is because of _deletes_. A
delete event occurs by a Live entry becoming a Tombstone. A tombstone is replicated over the live entry. Tombstones are
then _reaped_ by each node individually once the replication delay window has passed.

This delay window is there to allow every node the chance to have the tombstone replicated to it, so that all nodes will
delete the tombstone at a similar time.

Kubidm: the difference says nothing about what it leaves out. The supplier leaves out a range if both servers have the
same changes, and also if it has fewer than the consumer. So the supplier also sends `known`: the newest change of each
server that it has, within the delay window. The consumer uses it to tell whether the supplier had a change, for example
for the reports of members without an [approval](../../access_control/approvals.md#more-than-one-server). It must never
go into the RUV of the consumer, which describes what the consumer has received. The field is optional: older servers
don't send it and ignore it.

Once the delay window passes, the RUV is _trimmed_. This moves the RUV minimum.

We now need to consider the reason for this trimming process. Lets use these RUV's

    Server A RUV                   Server B RUV
    |-----|----------|----------|  |-----|----------|----------|
    |     | s_uuid A | s_uuid B |  |     | s_uuid A | s_uuid B |
    |-----|----------|----------|  |-----|----------|----------|
    | min | T10      | T6       |  | min | T4       | T9       |
    |-----|----------|----------|  |-----|----------|----------|
    | max | T15      | T16      |  | max | T8       | T20      |
    |-----|----------|----------|  |-----|----------|----------|

The RUV for A on A does not overlap the range of the RUV for A on B (A min 10, B max 8).

This means that a tombstone _could_ have been created at T9 _and then_ reaped. This would mean that B would not have
perceived that delete and then the entry would become a zombie - back from the dead, risen again, escaping the grave,
breaking the tombstone. This could have security consequences especially if the entry was a group providing access or a
user who was needing to be deleted.

To prevent this, we denote server B as _lagging_ since it is too old. We denote A as _advanced_ since it has data newer
that can not be applied to B.

This will "freeze" B, where data will not be supplied to B, nor will data from B be accepted by other nodes. This is to
prevent the risk of data corruption / zombies.

There is some harm to extending the RUV trim / tombstone reaping window. This window could be expanded even to values as
long as years. It would increase the risk of conflicting changes however, where nodes that are segregated for extended
periods have been accepting changes that may conflict with the other side of the topology.

### Trimmed Change Identifiers

> **Invariant:** the start of a range in the RUV never moves back to a change ID that was trimmed.

An entry keeps the change IDs of its attributes for good, also after a purge trimmed them from the RUV. The start of a
range says since when a server knows _all_ changes, including deletions. It is the only way to see that another server
is lagging.

#### What broke

When a server stored an entry from replication, it added all change IDs of that entry to its RUV, also the trimmed ones.
One change of an old entry was enough to move the start of the ranges back by months, until the next purge. A refresh
did the same for every entry. In that time:

- A server that was away for longer than `CHANGELOG_MAX_AGE` was not seen as lagging. It got the new changes, but never
  the deletions and revocations that were already trimmed. Deleted accounts and revoked sessions stayed on it.
- A healthy server could pull from the one that was away, and got deleted entries back.
- A healthy server could be told that it is the lagging one. With `automatic_refresh` it then replaced its content with
  the old one.

#### The rule for stored entries

- `consumer_apply_changes_v1` and `consumer_apply_refresh_v1` in `server/lib/src/repl/consumer.rs` put the anchors of
  the supplier into the RUV **before** they store entries. The same goes for the change ID of the transaction, if a
  merge or a conflict makes a change of its own.
- `update_entry_changestate` in `server/lib/src/repl/ruv.rs` then adds an entry only to change IDs that the RUV has.
  `rebuild` does the same at a start, so the RUV is the same before and after a restart.
- A tombstone is always added. A purge finds the tombstones to delete by their change ID in the RUV, so one that is
  missing there would never be deleted.
- A change ID that is newer than the range of its server is added too. It can't have been trimmed, and
  `refresh_validate_ruv` refuses the changes because of it.
- A supplier sends the range of a server that the consumer does not know from zero. The zero is not stored, because the
  range would then start before every change. The anchors have the real start.
- A refresh from a supplier without any range is refused. The refreshed server would have no overlap with it.

Every server has to follow the rule, because a supplier passes the start of its ranges on in a refresh. No storage or
replication format changed.

#### The last change of a trimmed server

A purge drops the whole range of a server if nothing came from it for `CHANGELOG_MAX_AGE`. After that, a supplier can't
tell a consumer that never knew the server from one that missed its changes: the consumer lacks the range in both cases,
and gets all that the supplier has, from zero. For the second one that is not all. Example: B can't pull from A for 8
days, while A pulls from B. When B can pull again, it gets the changes of A, but not the deletions and revocations that
A has already trimmed.

So `trim_up_to` keeps the last change ID of a server whose range it drops, in the `expired` map of the RUV:

- `incremental_validate_expired` runs before a pull changes anything. If a range from zero belongs to a server in
  `expired`, and the oldest change of that range is newer than the last one we knew, the pull fails with
  `ReplChangesMissed`. If the supplier still has the change that we knew last, nothing is missing.
- The result is an error, not "refresh required". The ranges don't tell which of the two servers was away, and
  `automatic_refresh` could replace the right content with the old one. An operator has to choose.
- `ReplChangesMissed` and `ReplSupplierOutdated` (below) are errors of their own, because this server stays in service.
  Otherwise a healthy server with one supplier would answer 503 after 5 minutes, because the other one is out of date.
  `notify_replication_not_applied` in `server/lib/src/status.rs` counts the supplier as `rejected`, and the server is
  `degraded` and ready. Every other error, `ReplInvalidRUVState` included, is still a failure to apply changes.
- The ID has no entries, and it is not a range. It is never supplied by a pull, and not part of any comparison between
  two servers. A server that is accepted again leaves `expired`.
- A refresh does send it, as a range with one ID (`expired_ruv_range`). The content of the supplier can miss the
  deletions of a server that it has trimmed, so the refreshed server has to refuse that server too.
  `refresh_restore_ruv` puts these ranges into `expired`. The format of a refresh did not change.
- The table of the RUV in the database and the RUV in a backup keep their format. They have one more row for each server
  in `expired`. `restore` recognises it: it is the only change ID of its server, and older than `CHANGELOG_MAX_AGE`
  before the newest change ID. The clock is not used, so the ranges of a server that was off for long stay as they were.
- A tombstone can have such an ID too, see the rule for tombstones above. So `rebuild` adds a tombstone to its change ID
  if that ID is in `expired`. Otherwise no purge would find it.
- An older version reads the row, or the range in a refresh, as a normal range that is too old, and trims it with its
  first purge. Until then a supplier can tell that server to refresh.

#### A supplier that was cut off

The rule above accepts a range from zero if the supplier still has the change that we knew last. But the supplier itself
can be outdated. Example, with A as the consumer:

1. C created an entry. Its last news from A is from day 0. A makes the tombstone of the entry shortly after that.
2. On day 0.5 A pulls from C for the last time. C doesn't pull from A. Both still get the changes of B.
3. C changes the entry. Its purge on day 7 drops the range of A.
4. On day 7.5 the purge of A drops the range of C, and deletes the tombstone.
5. A pulls from C. B is the overlap. The range of C comes from zero, and it still has its change of day 0.5, so nothing
   of C is missing. The entry arrives complete, and would be live on A again.

This works until the next purge of C, at most 10 minutes later. Nothing in the ranges shows it, because a supplier
leaves out servers that it doesn't know. But `known` does. So `incremental_validate_expired` also refuses the pull with
`ReplSupplierOutdated` if all of this is true:

- A range comes from zero, and its server is in `expired`.
- That range has a change that is newer than the last one that we knew.
- The supplier sends `known`. For one of our own ranges, ourselves included, it has no change, or only changes before
  the start of our range.
- Our next purge keeps that range of ours.

If `known` reaches the start of all our ranges, the supplier has missed nothing that we have trimmed. Everything else is
still in our RUV, and wins when it is merged.

Like above, this is an error, so it can't start an automatic refresh. After the next purge of the supplier, its oldest
change is newer than the last one that we knew, and the first rule refuses it with `ReplChangesMissed`.

These cases are healthy, and must go on without an error:

- The first changes of a new server, or of a server that was refreshed. Both have a new server UUID, which is not in
  `expired`.
- A server joins through D while D can't pull from A. Neither of them knows A, but A must get their changes before D is
  refreshed. That is why the check is not on the supplier.
- A removed server that one side has trimmed and the other one has not. Nothing in its range is new. Without that
  condition, a server that only pulls would refuse its supplier for up to 10 minutes each time a server is removed,
  because its supplier never knows it.
- A server that is back just within 7 days, and knows a recent change of the others.
- A domain in which nobody writes. Each purge makes a change ID.

What this check does not cover:

- An older consumer stays unprotected until it is upgraded. And a supplier that doesn't send `known` is accepted as
  before: upstream's servers, and Kubidm before 1.13.0-rc.5.
- The server that deleted the entry is gone for good, and we have trimmed it too. Then it is in none of our ranges.
- The entry was created on a fourth server, and the last change of that server is one that we knew. If the range of the
  supplier is still one of ours, nothing new comes from zero, so nothing is compared. This looks the same as a server
  that was removed, see above. The deleted entry comes back.
- The refusal can end although the supplier was not repaired. D has not trimmed C yet, takes the changes of C, and
  passes the range of C on to A. Then A accepts C again. The deleted entry does not come back on A: D doesn't send it,
  and C only sends later changes of it, which A refuses because the entry is missing. But it stays live on C until C is
  refreshed.
- A false refusal: a server comes back just within 7 days, and another one has joined or was refreshed since it was cut
  off. The one that is back does not know the new one yet. This ends once it has pulled. If its purge comes first, the
  rule above refuses it, and it must be refreshed.
- Another false refusal: the supplier never gets our changes, or those of another server that we know. Examples are a
  server that only pulls, and two replicas that pull from each other and from a primary that pulls from neither. If a
  third server comes back just within 7 days, the supplier takes its changes, and these servers refuse them. This
  doesn't end by itself: each of them must be refreshed from the supplier, which loses the changes that were made only
  on them.

#### What the trimmed ranges do not cover

- Only servers that were trimmed by a version with this rule are remembered. A server that is refreshed from an older
  version does not get the IDs.
- A server purges every 10 minutes. If one server has trimmed a server that comes back after almost exactly 7 days, and
  another one has not yet, the second one can be told to refresh when it pulls from the server that came back. Its next
  purge ends that.
- A consumer that has not purged yet keeps a range that is a little older than `CHANGELOG_MAX_AGE`. It is compared with
  the supplier like any other range.
- A server that was removed for good, or that got a new server UUID, leaves one row behind.

The tests are in `server/lib/src/repl/tests/trimmed_change_ids.rs`. When an upstream sync touches one of these
functions, keep the behaviour described here, also if git reports no conflict.

### Two Deletions of the Same Entry

> **Invariant:** a purge deletes a tombstone once its change ID is trimmed, also if the RUV lists the entry at a later
> change ID.

Two servers can make a tombstone of the same deleted entry at different times, T1 and T2, before they pull from each
other. Or one of them restores the entry at T2, because it doesn't know T1 yet. The tombstone with T1 is kept on every
server, see [the rule for tombstones](#the-rule-for-tombstones). But the server that made the change at T2 has the entry
in its RUV at T1 and at T2, because a merge takes nothing out of the RUV.

#### What broke

Once T1 was trimmed, a purge found the tombstone. The RUV still had the entry at T2, so a safety check stopped the whole
purge with `ReplInvalidRUVState`. All purges of this server failed until T2 was trimmed too. In that time it deleted no
other tombstones, and trimmed nothing.

#### What a purge does now

First `reap_tombstones` takes the tombstones that it deletes out of the lists of the later change IDs (`forget_entries`
in `server/lib/src/repl/ruv.rs`), and logs each of these change IDs. The change IDs, the ranges and `expired` stay as
they are, also if a list is empty then. So the purge changes nothing in what other servers compare.

The old check stays in the code, but can't fail after this step. It only finds out if an upstream sync loses the step.
What keeps an entry from being deleted too early is that the step and the purge only take tombstones that are older than
the trimmed change ID. The other check, for tombstones that are left over without a change ID, works as before.

The purge does not wait for T2. The lists are not stored: a restart builds them from the entries, and the tombstone only
has T1. A purge that waits would give another result after a restart, and a tombstone without a change ID in the RUV is
never deleted.

#### Why T2 gives no protection of its own

What counts is T1, the change ID that the tombstone has after the merge:

- A server that knows T1 has the tombstone, and purges it itself.
- A server that doesn't know T1, and comes back after T1 was trimmed, has missed changes of the server that made T1. It
  is refused or told to refresh because of that range, as described above, if the supplier still has the range. It
  doesn't matter whether it knows T2.

So the limits are the same as for a tombstone that only one server made, and the same as after a restart. In two cases a
server can miss the deletion without being refused:

- The server that made T1 is gone for good. Example: D pulls from B before B knows T1, and has a live copy. B pulls T1,
  then A stops for ever, and D is cut off. About 7 days later B has dropped the range of A, but still overlaps with D.
  So D gets the changes of B, and keeps its live copy.
- A server was cut off but kept running, and others pull from it just after they have trimmed its range. They refuse it
  if it says what it knows, see [A supplier that was cut off](#a-supplier-that-was-cut-off). An older consumer, or one
  that pulls from an older supplier, does not.

The tests are in `server/lib/src/repl/tests/purge_two_deletions.rs`.

### Repair After a Long Stop

A server that was off for longer than `CHANGELOG_MAX_AGE` has missed deletions and revocations, and needs a refresh.
Until its first purge the suppliers answer "refresh required". The purge then removes all of its ranges. It has nothing
in common with the others after that, and both sides answer "unwilling to supply". The purge runs right after the start,
so this is the normal case. From the ranges alone nobody can tell which of the two is outdated.

But the server can know that it was off. `QueryServer::new` runs before anything is written, so the database still has
the time of the last commit and the RUV of that moment. `LongStop` in `server/lib/src/repl/long_stop.rs` records in
memory:

- when the server last ran, and when it started. It is only recorded if there is more than `CHANGELOG_MAX_AGE` between
- the last change of each server that it knew: the last one that an entry still has, the start of the range, or the one
  in `expired`. The empty change IDs of purges after that don't count. The last one of them never reached the others, so
  the check would always fail, and nothing is lost with it

Nothing of this is stored or sent. If a supplier with `automatic_refresh` then answers "refresh required" or "unwilling
to supply", the server asks it for a refresh, as it always could. `consumer_apply_refresh_after_long_stop` compares the
ranges in the refresh with the record, before the first write. The rules are in `LongStop::check`:

| Rule                                                                                                  | Why                                                                                                                                   |
| ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| This server has made no change of its own since it started                                            | The refresh would delete it, and it can be a revocation                                                                               |
| Same domain                                                                                           | Another domain has [its own guard](../../integrations/kubernetes_probes.md#the-domain-mismatch-guard)                                 |
| For each server, the supplier has the last change that this server knew, or a later one. No tolerance | A missing change can be a deletion or a revocation, and the refresh would lose it. That is worse than a repair by hand                |
| The last change of the supplier is less than a day away from the clock of this server                 | The supplier has purged since its own start, and none of the clocks is far off                                                        |
| It is more than `CHANGELOG_MAX_AGE` after the stop                                                    | The clock of this server alone could have been wrong at the start                                                                     |
| One server made changes in the last `CHANGELOG_MAX_AGE` without a gap of more than a day              | A supplier that was off too has missed something itself. Each purge makes a change ID, so a server that runs has one every 10 minutes |

If one of them fails, nothing is written: the content, the RUV, the domain and the server UUID stay as they were. A
refresh that is started by hand is not checked, as a person has decided. After any refresh is committed, the record is
gone, so a second supplier can't replace the content again.

#### Changes of its own

The first rule needs no clock. When a write transaction commits, it looks in the RUV for its own change ID. If that has
entries, the record gets a flag, and this server doesn't repair itself any more. The flag is read inside the write
transaction of the refresh, so nothing can slip in between the check and the first delete. A transaction that is aborted
sets nothing. Purges of the changelog make change IDs without entries, and these don't count.

There is no moment at which the start is over: background tasks begin right after it, and logins soon after. So three
kinds of transactions say that their changes are not lost with a refresh, with `set_no_own_changes`:

- the migrations and other start work, in `initialise_helper`
- `purge_recycled`. After a long stop it turns the whole recycle bin into tombstones, right after the start
- changes that come from a supplier, in `repl/consumer.rs`

Everything else counts, also what is new or was forgotten. That is the safe side, as the result is a repair by hand.
What refuses the repair:

- **Each login that stores a session.** So the server has to stay out of the load balancer until it is repaired.
- A new or changed migration file (`migration_path`). An unchanged one writes nothing.
- The rarer background tasks, if they have something to do: expired grants, `delete_after`, approvals and access
  reviews. `purge_delete_after` could be left out later, like `purge_recycled`: every server deletes the same entries at
  the same time.

The tries are in `server/core/src/repl/long_stop.rs`:

- After a "no", the same supplier is asked again after 5 minutes. Until then it counts as a supplier that refuses, also
  if it answered "refresh required": `/readyz` is 200 and `degraded`, as after the first purge.
- After 4 refreshes from the same supplier that did not pass the check, it is not asked again. Each one is the whole
  database. "Refresh required" then does nothing, and never leads to a refresh without a check. That answer ends with
  the first purge.
- A supplier that can't be reached doesn't use up a try, and neither does an error while the refresh is applied, such as
  a timeout. After an error the next try also waits 5 minutes.
- `apply_refresh` in `server/core/src/repl/mod.rs` chooses between the refresh with the check and the one without. If
  this ever calls `consumer_apply_refresh` for a repair, each "no" becomes a server that is overwritten. The same
  happens if `repl_task` passes `None` instead of `after_long_stop.then_some(..)`, and no test covers that line.

#### What it does not cover

These need a refresh by hand. The server stays as it is:

- A server that was running, but cut off or suspended: it has no record.
- A second start, or an offline command that writes to the database, `configtest` included: the time of the last commit
  is new then.
- The supplier doesn't send `expired` (upstream, and release candidates before 1.13.0-rc.4). It has trimmed this server
  itself in the meantime, so the changes that this server made before the stop seem to be missing.
- The supplier doesn't have the last change of this server because nobody pulled it, or because the supplier forgot the
  server before `expired` was stored.

Two cases pass the check although something can be lost:

- **The supplier was cut off itself**, but was running, and knows all that this server knew. It has missed changes of
  other servers since then, and this server gets the content without them. Nothing is lost that this server had. If the
  supplier was cut off for less than 7 days, both get the rest with the next pulls. If it was longer, the other servers
  refuse both of them, so it is visible and does not spread.
- **The supplier was restored from an old backup**, and has made changes with the same server UUID since then. Its last
  change is newer than the one that this server knew, so it is not visible that changes before the restore are missing.
  Pulls have the same limit. Refresh the others from a restored server, as
  [the runbook](../../runbooks/replication.md#fix) says.

#### Restored servers

`database restore`, `restore-s3` and `recover` end with a reindex, and its commit has the current time. So a server that
was restored from an old backup has no record, and this repair doesn't touch it. There are two exceptions: the reindex
failed and the server is started anyway, or its first start is more than 7 days after the restore.

That does not make the restored content safe. The ranges in the backup are old, so until the first purge a supplier can
answer "refresh required". With `automatic_refresh` that is a refresh as usual, and without a record it is not checked.

A copy or snapshot of the data volume that is more than 7 days old looks like a server that was off since then. With
`automatic_refresh` it takes the content of a server that is not restored. Before its first purge that was always so.

The server can't know that somebody wants the old content, so
[the book](../../backup_and_restore.md#restoring-old-content-in-a-replicated-deployment) says to use `allow-pull` in all
of these cases.

#### What is tested

- The rules, with their limits: in `repl/long_stop.rs`.
- Real servers, in `repl/tests/long_stop.rs`: a repair before and after the first purge, a change that was never sent, a
  supplier from a backup, a supplier without `expired`, all servers off, two of three off, a wrong clock, a clock that
  is corrected after the start, another domain, a second start, a server that was cut off, and a refresh by hand. Each
  refusal also checks that nothing has changed.
- Changes of its own, in the same file: a changed entry and a login refuse. A full recycle bin, an aborted transaction
  and an empty one don't.
- The tries: in `server/core/src/repl/long_stop.rs`. That the refresh of a repair is checked: in
  `server/core/src/repl/mod.rs`. That a restore leaves no record: in `server/core/src/backup/restore.rs`.

An upstream sync can drop the calls in `server/mod.rs`, `server/migrations.rs`, `server/recycle.rs`, `repl/consumer.rs`
and `server/core/src/repl/mod.rs` without a conflict. Keep them.
