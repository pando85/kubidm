# Changing Built-in Access Rules in a Patch Release

A release build rewrites the built-in access rules (access control profiles) only when the domain level changes. A patch
release never changes it. So a fix to a shipped rule would only reach new servers, unless every operator ran
`kubidmd domain remigrate`.

`KUBIDM_CHANGED_BUILTIN_ACPS` in `server/lib/src/server/builtin_acp_repair.rs` lists the rules that a patch release
changed. At every start, after the migrations, the server compares each listed rule with its shipped definition and
corrects it if it differs.

| Listed rule                       | Since  | Change                                                                                 |
| --------------------------------- | ------ | -------------------------------------------------------------------------------------- |
| `idm_acp_people_credential_reset` | 1.13.0 | also grants reading and removing `user_auth_token_session`, to end somebody's sessions |

This one changed before the first stable release of the series. It is listed because an upstream database that is at the
domain level already runs no migration that rewrites the rule, and because a node on an older release candidate brings
the older definition back [at each start](#clusters-on-mixed-versions).

## What Is Repaired

- **What a listed rule grants, to whom and on what** becomes exactly what is shipped: the kinds of operation, attributes
  and classes, the receiver and the target. This also removes what is no longer shipped. `domain remigrate` and an
  upgrade to a new domain level leave some of that in place, see [below](#what-a-rewrite-keeps).
- **Restrictions stay**: a rule that an administrator disabled, or limited to a recent authentication or a time, stays
  so. The name and the description are not changed either.
- **Rules that are not listed are never touched**, whatever an administrator did to them.
- **Nothing is written if the rule already matches**, so there is no new change ID and nothing to replicate.
- **A rule that does not exist is not created.** Two nodes that create the same entry are in conflict.
- **A rule in the recycle bin stays there**, and the server log says so at every start, see
  [Get a Rule Back](#get-a-rule-back-from-the-recycle-bin).

Administrators can't change what a built-in rule grants, but earlier versions allowed it, so a database can still have
such changes. Nothing records that a repair was done: that would be new stored data, which a patch release may not add.
So while a rule is listed, each start reverts these changes too.

## Put a Rule on the List

1. Change the definition in the migration data of the current domain level, `migration_data/dl_1_13/access.rs`. The
   rules that only Kubidm has are in `migration_data/dl14/access.rs`, and its changes to upstream rules in
   `kubidm_patch_builtin_acp`.
2. Add the UUID of the rule to `KUBIDM_CHANGED_BUILTIN_ACPS`, with the release that changed it in a comment. Update the
   snapshot of the shipped rules, `scripts/kubidm-builtin-acps.json`, as `test_kubidm_builtin_acp_snapshot` says. CI
   compares it with every stable release of the series (`scripts/check-builtin-acp-list.py`) and fails while a rule that
   differs is not listed.
3. Check that earlier patch releases can use the new definition: only attributes, classes and groups that they know.
4. Avoid adding or removing a kind of operation (search, create, modify, delete) or another kind of receiver or target.
   These are classes of the entry. If an older node writes the rule before it has received the repair, the merged entry
   can have an attribute without its class. It then fails the schema, and replication moves the rule to the recycle bin
   on every node. The same can happen if the database has a class that an earlier change added.
5. Write in the release notes:
   - the name of the rule, and that all nodes have to be upgraded
   - that every start resets what the rule grants for as long as it is listed. This also **restores rights that an
     administrator removed from it**. The step-up and time conditions of the rule are kept and can be used instead
   - to restart one upgraded node if an older node was removed instead of upgraded, see
     [Clusters on Mixed Versions](#clusters-on-mixed-versions)
6. Keep the rule listed for the whole series and the next `MAJOR.MINOR` one. An upgrade to that one can start from a
   release without the fix, and the rewrite it does is not enough for a rule that grants less than before.

### What a Rewrite Keeps

The rewrite of `domain remigrate` and of a new domain level replaces the target, the receiver groups, the attributes and
classes for create, `acp_modify_present_attr`, `acp_modify_removed_attr` and `acp_modify_class`, but only if the new
definition has them. It keeps:

- additional values of `acp_search_attr`, `acp_modify_present_class` and `acp_modify_remove_class`
- the class of an operation that is no longer shipped, such as `access_control_create`
- every attribute that the new definition does not have at all, with all its values

So a rule that was narrowed in any of these ways must not be taken off the list early.

Only list a rule that changed. There is no reason to list all of them: that would revert every customisation at each
start.

## Clusters on Mixed Versions

Nodes on different patch releases replicate with each other during a rolling upgrade. For each attribute, the last write
wins. A repair writes every part of what the rule grants, so that these stay together.

- **The first upgraded node** repairs the rule and replicates it. Nodes on the older version then use the new definition
  too.
- **An older node that restarts** changes nothing: a release build does not rewrite the rules at start. Three things on
  an older node do bring the older definition back on every node: `kubidmd domain remigrate`, a pre-release build, which
  rewrites the rules at each start, and an earlier patch release that lists the same rule with another definition.
- **An upgraded node corrects the older definition only at its own next start.** If every node is upgraded, that is
  enough: the node that wrote the older definition has it in its own database, so it corrects it when it is upgraded,
  with a newer change ID. Once all have replicated, all have the new definition.
- **An older node that is removed instead of upgraded** never does that. What it wrote, or gave to a node that was
  refreshed from it, stays until an upgraded node starts again. So once the last older node is gone and the others have
  replicated, restart one upgraded node.
- **Two upgraded nodes that start at the same time** both write the repair. The content is the same, so whichever write
  is kept is right. This is a change of an existing entry and not a conflict.
- **A node that is refreshed from an older one** gets the older definition with the rest of the database. It is
  corrected when that older node is upgraded, or at the next start of the refreshed node. If the older node is removed,
  only the restart is left.
- **A node that only pulls** repairs its own copy. Its write does not reach the others, which repair theirs. A later
  change on the supplier has a newer change ID and replaces it.
- **There is no read-only node** that could not write the repair: every node opens its database for writing at start,
  for the migrations. This happens before it serves requests or replicates, so draining and maintenance do not matter.

So finish the upgrade on all nodes, and restart one of them if an older node was removed. Until then, a security fix to
a rule can be undone from an older node.

## Get a Rule Back from the Recycle Bin

A rule in the recycle bin grants nothing. If it is a listed one, the log of an upgraded node has an error with the UUID
at every start. That start has also corrected the rule, which a rule that failed the schema needs before it can be
revived. If the receiver group of the rule is missing too, the start logs that and leaves the rule as it is: revive the
group first, then restart.

1. Upgrade all nodes, and wait until they have replicated. Before that, a node that still has the recycled rule can
   write it again after the revive, which recycles it on every node.
2. As a member of `idm_recycle_bin_admins`, run:

   ```bash
   kubidm recycle-bin revive --name admin <uuid>
   ```

Do it within a week, before the recycle bin is purged. `kubidmd domain remigrate` does not help: it rewrites the
recycled rule, but leaves it in the recycle bin.

After the purge, a tombstone of the rule remains for about another week. In that time `kubidmd domain remigrate` and an
upgrade to a new domain level skip the rule. Once the tombstone is gone on **every** node, either of them creates the
rule again. Doing that earlier can damage the other nodes. How to check it, and what to do then:
[Deleted Built-in Entries](missing_builtin_entries.md#get-the-entry-back).

Going back to an earlier patch release works: the repaired rule is ordinary data to it, and it keeps the new definition.
