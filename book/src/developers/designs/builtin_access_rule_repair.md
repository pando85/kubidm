# Changing Built-in Access Rules in a Patch Release

A release build rewrites the built-in access rules (access control profiles) only when the domain level changes. A patch
release never changes it. So a fix to a shipped rule would only reach new servers, unless every operator ran
`kubidmd domain remigrate`.

`KUBIDM_CHANGED_BUILTIN_ACPS` in `server/lib/src/server/builtin_acp_repair.rs` lists the rules that a patch release
changed. At every start, after the migrations, the server compares each listed rule with its shipped definition and
corrects it if it differs. The list is empty until a release needs it.

## What Is Repaired

- **What a listed rule grants, to whom and on what** becomes exactly what is shipped: the kinds of operation, attributes
  and classes, the receiver and the target. Unlike `domain remigrate`, this also removes read rights (`acp_search_attr`)
  that are no longer shipped.
- **Restrictions stay**: a rule that an administrator disabled, or limited to a recent authentication or a time, stays
  so. The name and the description are not changed either.
- **Rules that are not listed are never touched**, whatever an administrator did to them.
- **Nothing is written if the rule already matches**, so there is no new change ID and nothing to replicate.
- **A rule that does not exist is not created.** Two nodes that create the same entry are in conflict.

Nothing records that the repair was done: that would be new stored data, which a patch release may not add. So while a
rule is listed, each start also reverts an administrator's changes to what it grants.

## Put a Rule on the List

1. Change the definition in the migration data of the current domain level, `migration_data/dl_1_13/access.rs`. The
   rules that only Kubidm has are in `migration_data/dl14/access.rs`, and its changes to upstream rules in
   `kubidm_patch_builtin_acp`.
2. Add the UUID of the rule to `KUBIDM_CHANGED_BUILTIN_ACPS`, with the release that changed it in a comment.
3. Check that earlier patch releases can use the new definition: only attributes, classes and groups that they know.
4. Avoid adding or removing a kind of operation (search, create, modify, delete) or another kind of receiver or target.
   These are classes of the entry. If another node changes the classes of the rule before it has received the repair,
   the merged entry can fail the schema, and replication then moves the rule to the recycle bin. Changing the lists of
   attributes, classes and groups, or the target filter, does not have this risk.
5. Name the rule in the release notes. Say that changes to it by an administrator are reverted, and that a separate rule
   should hold them instead. Ask for all nodes to be upgraded.
6. Keep the rule listed for the whole series and the next `MAJOR.MINOR` one. The upgrade to that one rewrites the rule,
   but keeps read rights that are no longer shipped, and it can start from a release without the fix.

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
- **The older definition does not outlast the upgrade.** An upgraded node corrects it only at its own next start. But
  the node that wrote it has it in its own database, so it corrects it when it is upgraded, with a newer change ID. Once
  every node has been upgraded and has replicated, all have the new definition.
- **Two upgraded nodes that start at the same time** both write the repair. The content is the same, so whichever write
  is kept is right. This is a change of an existing entry and not a conflict.
- **A node that is refreshed from an older one** gets the older definition with the rest of the database. It is
  corrected when that older node is upgraded, or at the next start of the refreshed node.
- **A node that only pulls** repairs its own copy. Its write does not reach the others, which repair theirs. A later
  change on the supplier has a newer change ID and replaces it.
- **There is no read-only node** that could not write the repair: every node opens its database for writing at start,
  for the migrations. This happens before it serves requests or replicates, so draining and maintenance do not matter.

So finish the upgrade on all nodes. Until then, a security fix to a rule can be undone from an older node.

Going back to an earlier patch release works: the repaired rule is ordinary data to it, and it keeps the new definition.
