# Mascot animation

- **Status:** Deferred until the [guide](../../guided_web_ui.md) has shipped with still pictures
- **Decision:** the parts of the crab in SVG, moved by CSS. Rive is the fallback, and its code stays
- **Fallback:**
  [Rive execution plan](https://github.com/pando85/kubidm/blob/master/book/src/developers/designs/rive_production_execution_plan.md)
  and [#388](https://github.com/pando85/kubidm/issues/388)

## Why SVG and CSS

- There is no player to download. The one for Rive is 1.3 MB.
- It needs no editor, account or licence, and works on Linux.
- The source is text in Git, so a change can be reviewed like any other.

The limits: natural walking, and going smoothly from one movement to another, are weaker than with Rive. The guide does
not need the crab to walk.

## Steps

Stop after each step. Only go on if the owner approves the result.

1. **Trial.** Take the eyes with their lids, both claws and the tail of the scarf out of the current picture, and fill
   in what was behind them. So it stays exactly the approved crab. It only blinks and waves. The owner sees it beside
   the still picture, on a phone and on a computer, and decides.
2. **Redraw, only if the trial is not good enough.** The crab as vector parts. The owner approves it beside the current
   pictures before anything moves.
3. **The states.** Idle, welcome and success first, then the others. Travel stays a still picture.
4. **Fallback.** Rive, or an illustrator with the existing contract as the brief.

## Rules

- A new renderer stands beside `StaticGuideRenderer` and `RiveGuideRenderer`, behind the same interface and with the
  same names of states. The pages don't know which one is used.
- `KUBIDM_GUIDED_MOTION` keeps deciding whether anything moves. With reduced motion, or if anything fails, the still
  picture is shown.
- Only `transform` and `opacity` are animated.
- Nothing moves without end: a short move on arrival or when something happens, and then the crab is still.
- It is calm on warnings, and does not move at all when it is serious (`critical`).
- It works within the content security policy of the pages, without inline styles or scripts, even where the policy
  would allow them.
- Proposed limit: everything that the animation adds to a page, so parts, styles and script, is at most 60 KB
  compressed. The eight still pictures together have about 65 KB.
- The rules for the size of the guide on a phone apply without change: see "On a phone" in `server/core/UI_LAB.md`.

## Tests

- Every state shows the right parts, and ends still.
- Reduced motion, and `KUBIDM_GUIDED_MOTION` set to `reduced` or `static`, move nothing.
- If a part or the script does not load, the still picture is there.
- Nothing on the page changes its place when the crab appears or moves.
- The assets stay below the limit.
- Pictures of every state for people to look at, on a phone and a computer, light and dark.
