# My Access

Everyone who signs in to the web interface can see what they have access to: open **My account > My access**, or
`/ui/access`. It works on a phone and without JavaScript.

## What It Shows

- **For a limited time**: the groups that you leave by yourself, the first one first, with the day, the time in UTC and
  how much time is left. This covers [temporary memberships](time_bounded_membership.md) and
  [just-in-time access](../access_control/just_in_time_access.md). If you need one for longer, ask before it ends.
- **Waiting for approval**: the access requests that you made and that nobody has decided yet. Each one leads to its
  page under **Decisions**. Your requests that are decided or expired are there too, see
  [Approval Workflows](../access_control/approvals.md#in-the-web-interface).
- **By a rule**: a [dynamic group](groups.md#rule-based-dynamic-groups) can have a rule about other groups, for example
  "everyone who is on call". You leave such a group when your other groups change, so the page does not say when. The
  same goes for groups that you are in through such a group. The page does not show the rule.
- **Your groups**, or **Without an end date** if you also have some of the kinds above: the groups that you are in
  directly, until somebody changes it.
- **Through another group**: you are in these because another group of yours is a member of them.
- **Groups that come with your account**: built-in groups such as `idm_all_accounts` and `idm_all_persons`. They are
  folded at the end and not counted, unless an administrator added you by hand. Other built-in groups, such as
  `idm_admins`, are in the lists above.

Someone without temporary access and without requests sees only their groups. Lists of more than 20 groups are folded:
select **Show more** to see the rest.

If there is more than one way into a group, the page shows the longest one. For example, if you are in a group for an
hour, and for good because your team is in it, it is under **Through another group**. A permanent membership has no end,
also when there is a temporary one next to it. A group that you are in through a temporary membership of another group
ends together with it.

All times are in UTC. A membership that ends with a day ends at 23:59 UTC, which can be earlier or later in the day
where you are.

## Who Sees What

The page is about the account that is signed in, and nobody else. It has no address for the access of someone else:
administrators use **Admin > People** for that.

- The groups are those in your own `memberof`, which every account can read already with `kubidm self whoami`. If your
  site has changed the access controls so that accounts can't read it, the page is refused.
- New are the days on which your own memberships end. You see them even if you may not read the group. The page does not
  say who else is in a group, who gave you a membership or why, and a membership that starts later is not on it.
- A session that can only read is enough. You don't need to confirm that it is you.
- Service accounts that sign in, such as `admin` and `idm_admin`, see their own groups. API tokens can't open pages of
  the web interface.
- The [anonymous account](anonymous_account.md) is refused, because it belongs to nobody.
