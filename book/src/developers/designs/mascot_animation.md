# Mascot animation

- **Status:** Built. It is on by default, together with the [guide](../../guided_web_ui.md)
- **Decision:** the approved picture of the crab, cut into parts, moved by a small script. An animation made with
  [Rive](https://rive.app) was the other plan ([#388](https://github.com/pando85/kubidm/issues/388)). It was never made,
  and its player was removed

The crab says the messages of the guide in a bubble, at the thing that each one is about. When it has nothing to say, a
small crab rests beside the content. A click on it opens the message again.

## Why this way

- It is exactly the approved crab. The 22 parts are cut out of the shipped picture, and nothing is redrawn. The plan was
  to draw it again in SVG if the cut parts did not look good enough. They did.
- There is no player to download. The one for Rive was 1.3 MB. All of this adds less than 60 KB compressed to a page.
- It needs no editor, account or licence, and the source is text in Git, so a change can be reviewed like any other.
- The movements depend on where things are on the page, and on what happened before. That is easier to write in a script
  than in a file for an animation player, or in CSS keyframes.

## The parts

| File                                     | What it does                                                                                                |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `src/https/views/guide_texts.rs`         | All words, and for each message what it is about, its situation, and whether it belongs to a task           |
| `templates/guide/crab.html`              | The crab, its bubble and its resting place, as a `<template>`                                               |
| `templates/guide/tip.html`               | The message in the page, with the attributes `data-crab-*` that the script reads                            |
| `static/guide_crab.js`                   | Runs before the page is drawn. It loads the rest, or shows the message in the page if anything fails        |
| `static/guide_crab.css`                  | Colours from the theme, so a brand colour counts here too                                                   |
| `static/modules/guide_crab.mjs`          | The companion: reads the message, comes, speaks and goes, and listens to what people do                     |
| `static/modules/guide_crab_director.mjs` | Decides which entrance comes. It knows nothing about the page, and gets the clock and the dice from outside |
| `static/modules/guide_crab_place.mjs`    | Finds a free place for the crab, its bubble and its resting place                                           |
| `static/modules/guide_crab_figure.mjs`   | The poses and gestures                                                                                      |
| `static/img/guide/parts/`                | The parts of the picture. Each has the size of the whole picture, so nothing has to be moved to fit         |

## How it comes

The situation chooses the entrance. If there is no free place for it, the next one is tried.

| Situation                                                            | First                       | Then            |
| -------------------------------------------------------------------- | --------------------------- | --------------- |
| Explains something on the page                                       | Peeks over the card         | Pop-up, walk-in |
| Something happened, for example the changes were saved               | Pops up on the card         | Walk-in, peek   |
| A change of scene: the first visit, a new step, back after two weeks | Walks in along the card     | Pop-up, peek    |
| A warning                                                            | Fades in, always the same   |                 |
| Known by now, or no room                                             | The title at the small crab |                 |

- **Never the same twice in a row.** There are 7, 5 and 6 variations, and a shuffled bag for each: all of them come once
  before one comes again.
- **Rare moments.** Four small ones, about one in ten entrances. A counter decides, not chance. Never on the first
  visit, with a warning or during a task.
- **Quieter with experience.** Each message comes twice in full, once small, then only as a title, and then not at all.
  A new message starts in full.
- **It leaves people in peace.** After it was sent away twice, it only shows titles for 8 hours.

## Rules

- On a wide screen the bubble is at most 200 px from what it explains. The crab uses the upper edge of the card, never
  the edge of the window.
- On a phone it is a sheet at the bottom, at most a third of the screen. The crab stands on a free part of its upper
  edge, where it covers no text and nothing that can be used. If there is none, it sits inside the sheet, beside the
  buttons.
- It never covers what the message is about, the field in use or a main button, and on a wide screen no other field
  either. If there is no such place, it only shows the title.
- At rest on a wide screen it sits beside the last card, or below it, and scrolls with the page. If that is further
  down, it looks over the lower edge of the window, at the column of the page.
- At rest on a phone it looks over the lower edge of the screen and covers nothing that can be used. If a button, link
  or field comes to its corner, it moves along the edge, or looks over what is there. The page ends above it.
- It never comes while somebody types, or while a field with text has the focus. There is one message at a time.
- It never takes the focus by itself. A screen reader hears the message once. Escape sends the crab away.
- Every movement ends, and only `transform` and `opacity` change.
- With reduced motion it only fades in and out. The setting of the device always wins.
- The words come from the server. They are only what is true for the account that sees them. After a success they only
  say what the server knows.
- It works within the content security policy of the pages, without inline styles or scripts, even where the policy
  would allow them.
- If a part is missing, a script fails or it takes longer than 5 seconds, the message stands in the page with the still
  picture. Without scripts it does so from the start.
- Every wait is a timer. The script never waits for an animation to say that it is over: one that was cancelled, or that
  is on a page in the background, never does.

## What the browser remembers

Which entrances came last, how often each message was seen, and whether the crab was sent away. This is in the local
storage of the browser, under a key made from a hash of the account's id. So there is no name in it, but it is no secret
either: whoever knows the id of an account and can look into the browser can find out that the account was used there.
The hash has no key, because the server has none that all replicas share and that fits. Without that storage it only
remembers while the page is open. Behind a reset link it is the same, because the next link in that browser can be for
somebody else. The server stores nothing new: the choice to turn the tips off is on the account as before.

## Settings

`KUBIDM_GUIDED_UI=full` with `KUBIDM_GUIDED_MOTION=auto`, which is what an installation without settings has, shows this
crab. `KUBIDM_GUIDED_MOTION=full` means the same as `auto`. Everything else shows the still pictures in the page.

## Tests

- `guide_crab_director.test.mjs`: the rules of the director, with 6000 arrivals.
- `guide_crab_files.test.mjs`: the limit of 60 KB, no inline styles, no words in the scripts, and that everything a
  message is about exists in a template.
- `crab_companion.e2e.mjs`: the rules above on the real pages, in Chromium and WebKit, on seven sizes of screen.
- `crab_pictures.e2e.mjs`: pictures of the pages, and strips of every way to come, for people to look at.
