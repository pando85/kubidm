# Kubidm UI Lab

The Kubidm UI Lab is a development-only, Storybook-style harness for the mascot-guided identity experience. It uses the
same Askama, HTMX, Bootstrap, CSS, vanilla JavaScript, routing, CSP, and production guide modules as Kubidm rather than
introducing a second frontend framework.

## Safety

The route has two independent gates:

1. it is compiled only when Rust `debug_assertions` are enabled; and
2. it is registered only when `KUBIDM_UI_LAB` is present.

Release builds do not contain the route. The lab uses fixture identities and simulated outcomes; it is not an
authentication endpoint and must not be enabled in production.

## Run the UI Lab

```bash
KUBIDM_UI_LAB=1 KUBIDM_GUIDED_UI=full make run
```

Open:

```text
https://localhost:8443/ui/_lab
```

The development certificate may need to be accepted by the browser.

The product experience has an independent deployment-level presentation switch:

```text
KUBIDM_GUIDED_UI=off      the pages without a guide
KUBIDM_GUIDED_UI=subtle   smaller, and only for what is missing and for the steps
KUBIDM_GUIDED_UI=full     a message on every page and step, the default
KUBIDM_GUIDED_MOTION=auto the crab moves about on the page, the default. Only with KUBIDM_GUIDED_UI=full
KUBIDM_GUIDED_MOTION=full loads the Rive player instead, for its development
KUBIDM_GUIDED_MOTION=static the message stands in the page, with a still picture
```

The switch changes presentation only. It does not alter authentication policy, mechanism ordering, credential
validation, session issuance, endpoint behavior, or form payloads.

## What the lab covers

The lab contains deterministic stories for:

- first encounter/account identification;
- method recommendation and valid alternatives;
- passkey teaching;
- native WebAuthn pending state;
- confirmed authentication;
- Applications travel and settled arrival;
- password as **Works OK**;
- WebAuthn cancellation;
- OAuth destination context;
- reauthentication;
- policy-required action;
- returning experienced user;
- resilience suggestion;
- credential progress;
- journey completion;
- logout/goodbye;
- Crab Dialog variants;
- recommendation taxonomy; and
- authoritative security notices.

Scenario A follows the real product order:

```text
identify
  -> choose
  -> teach passkey
  -> native WebAuthn
  -> server-confirmed success
  -> Applications travel
  -> Applications idle
  -> optional credential improvement
```

## Review controls

The lab separates four independent concerns:

```text
theme:       light | dark
viewport:    desktop | tablet | mobile
motion:      full | reduced | static
guide mode:  full | subtle | off
```

Theme, viewport, motion, and story are linkable through the URL fragment. The operating-system `prefers-reduced-motion`
setting always overrides a Full motion selection.

A runtime panel records semantic `kubidm:guide-state`, `kubidm:guide-diagnostics`, and WebAuthn lifecycle events.

## Semantic contract

Every story exposes renderer-independent product meaning such as:

```text
product state
recommendation
mascot state
severity
motion level
travel direction / gaze where relevant
journey stage
```

The bounded vocabulary lives in `static/modules/guide_contract.mjs`. Stories and product code describe meaning, not
animation clip or rig names.

## Production renderer boundary

`static/modules/guide_renderer.mjs` owns renderer selection:

```text
product / policy state
        -> guidance semantics
        -> GuideRendererController
             -> RiveGuideRenderer       full
             -> StaticGuideRenderer     reduced/static/failure
```

### Full motion

Full internal character animation is Rive-only. The production runtime path is:

```text
static/rive/rive.js
static/rive/rive.wasm
static/img/guide/kubidm-guide.riv
```

The web runtime is pinned/self-hosted and the public WASM fallback URL is explicitly disabled. No CDN is part of the
production renderer.

The real `.riv` contract is defined in:

```text
static/guide_rive_contract.json
```

Required identities:

```text
Artboard:      KubidmGuide
State Machine: ProductGuide
View Model:    GuideState
```

The product communicates through View Models/Data Binding. It does not know animation/bone/transition names.

### Reduced/static/failure

Canonical transparent WebP poses are used for deterministic fallback:

```text
static/img/guide/
├── kubidm-identity-glyph.svg
├── crab-idle.webp
├── crab-welcome.webp
├── crab-guide.webp
├── crab-protect.webp
├── crab-working.webp
├── crab-success.webp
├── crab-warning.webp
└── crab-goodbye.webp
```

There are intentionally no `crab-*.svg` poses and no separate travel artwork. Reduced/static modes never instantiate the
full Rive renderer. Rive/runtime/WASM/asset failure falls back to the same WebPs.

The crab that people see by default does not use Rive: it is made of the parts in `img/guide/parts/`, see
[Mascot animation](../../book/src/developers/designs/mascot_animation.md). What follows is about the Rive renderer. For
it, CSS does not implement internal crab motion. Character geometry, claws, legs, gaze, band tail, success motion, and
travel gait belong to the Rive source.

## Mock Rive modes

Before the real `.riv` exists, the exact production renderer/lifecycle can be tested with an in-memory Data Binding
runtime:

```text
/ui/_lab?rive=mock
```

Failure behavior is deterministic with:

```text
/ui/_lab?rive=mock-fail
```

Development diagnostics are exposed at:

```js
window.__kubidmGuideDiagnostics;
window.__kubidmMockRiveStats;
```

They are test instrumentation only, never security/account state.

## Real product integration

### Sign-in

The sign-in steps have no guide (see [Sign-in steps](#sign-in-steps)), whatever `KUBIDM_GUIDED_UI` says. The stories of
the lab about signing in show the old concept only.

`static/modules/guide_controller.mjs` attaches the renderer to the pages that still have a guide as their scenes change,
and is HTMX-safe.

### Profile and Credentials

The warnings and rules that the server renders remain authoritative, and stand on the page with or without the guide.

The guide says one short message at a time, next to what it is about. All words are in `src/https/views/guide_texts.rs`;
`Editor::moment` in `account.rs` picks the one for the credentials. `Moment::visit` has the shorter words for the bubble
of the crab, what the message is about as a CSS selector, and its situation. After a change of an id in a template, look
there: `guide_crab_files.test.mjs` fails if an id does not exist any more.

### Who sees it

`guide_choice.rs` decides before a page is rendered, so nothing appears and disappears again. Only routes with one of
its two layers can have a guide. The choice comes from the account, or from a cookie if the account could not store it.
Behind a reset link a cookie of its own counts as well, and `POST /ui/api/guide` then writes nothing to an account: the
hidden field `link` in the forms says so.

### On a phone

The guide must never get in the way of reading the page. This is about the message that stands in the page; the rules
for the bubble are in [Mascot animation](../../book/src/developers/designs/mascot_animation.md). `guide_phone.e2e.mjs`
measures this for every message at 390 and 320 px:

- the crab is at most 56 px wide at 390 px and 48 px at 320 px. It stands in the line of the title, and the message has
  the whole width below, at least 220 px;
- the text has the size of the text of the page, and still fits at 200%;
- a message takes at most a third of a 390 x 844 screen, so the heading and the start of the content stay visible;
- it is in the flow of the page: nothing floats, sticks or lies over something else, and nothing is wider than the page;
- the button is at least 44 px high, and no other button is close to it; and
- warnings come first, then the message, then the content.

### Guide markers

With `KUBIDM_GUIDED_UI=off`, a page has no markup, style or script of the guide: all of it stands inside a condition
from `guide.rs`, and `guide_product_bindings.test.mjs` checks that.

| Marker                          | Where                                                                         |
| ------------------------------- | ----------------------------------------------------------------------------- |
| `data-guide-scene`, `-motion`   | `<main>` of every page of "My account", only with `KUBIDM_GUIDED_MOTION=full` |
| `#guide-tip`, `data-guide-mode` | the message, or the note with "Undo" in its place                             |
| `data-guide-slot`, `-image`     | the place of the mascot in the message, and the still picture                 |
| `data-guide-action`             | what the message is about: the id of the `Moment`                             |
| `data-guide-state`              | the picture, which is also the state of the animated mascot                   |
| `data-guide-target`             | the main button                                                               |
| `data-crab-*`                   | what the moving crab needs to know, only with `KUBIDM_GUIDED_MOTION=auto`     |
| `#guide-crab`                   | the template of the moving crab, under the same condition                     |
| `data-crab`, `data-crab-does`   | set by the script on `<html>`: `wait`, `on` or `off`, and what the crab does  |
| `#guide-tip-place`, `#tips`     | the message and the switch in the profile, which change together              |

`static/modules/credential_guide.mjs` lets the animated mascot react to the passkey prompt, which only the browser knows
about. It has no words.

## Teaching decay and privacy

Teaching familiarity is presentation state, not identity/security state. Local state may store story IDs seen,
optional-suggestion dismissal metadata, and whether onboarding teaching has completed.

It stores no username/account identifier, credential information, token, policy result, or authentication result and can
never satisfy policy.

## Reusable Askama primitives

Typed guide components live in `src/https/views/guide.rs` with templates under `templates/guide/`:

- `CrabDialogView`;
- `RecommendationOptionView`;
- `SecurityNoticeView`; and
- `JourneyProgressView`.

Shared styles live in `static/guide.css`; surface-specific layout is separated into settings and UI-Lab stylesheets.

## Partials of the redesigned pages

The redesign (section U0 of `ROADMAP.md`) replaces the pages one at a time. The guide with the mascot stays on the pages
of "My account" (see [Guide markers](#guide-markers)). Its shared pieces are in `templates/kit/` and
`src/https/views/band.rs`. A page that has a `.k-band` counts as rebuilt: section 8 of `static/theme.css` (styles for
the older pages) no longer applies to it, except inside `.k-old`.

**The sentence.** `Band` holds the name and logo of the site, one sentence (the `h1` of the page) and an optional note:

```rust
Band::new(&domain_info)
    .text("Now the password for ")
    .person(&username)
    .note("This is the last step.")
```

| Call                | Shows                                                                          |
| ------------------- | ------------------------------------------------------------------------------ |
| `.text(words)`      | plain words, with the spaces around them                                       |
| `.strong(words)`    | words that stand out, such as "3 groups"                                       |
| `.person(name)`     | a name with its initials                                                       |
| `.group(name)`      | a name with the group icon                                                     |
| `.app(name, image)` | a name with the image at this URL, or the app icon                             |
| `.note(words)`      | one line below the sentence                                                    |
| `.focus()`          | moves the focus to the sentence, for pages that appear without being asked for |

Give every name its own call and never put one into `text` with `format!`: names come from users and applications. The
templates escape each part. Never use `|safe` on them. Sentences over 60 characters get a smaller font by themselves.

**Facing halves** (before sign-in, errors): extend `kit/page_facing.html`, fill the blocks `title` and `content`, and
give the view a method `fn band(&self) -> Band`. `templates/login_denied.html` is an example.

**Slim band** (signed in): see [Navigation](#navigation). `kit/band_slim.html` is the one without a navigation, for a
reset link: nobody is signed in there.

**Icons:** `(% include "kit/icons/alert.html" %)`. A name that does not exist fails the build.

**Support ID:** `(% include "kit/support_id.html" %)`, with `operation_id` in scope.

**Branding** comes from `src/branding.rs`, which checks the `[branding]` settings. In a template,
`crate::https::branding::site()` is the brand of this installation, with or without a domain in scope; in Rust,
`Band::new` takes it. Never write the name "Kubidm" on a page where the name of the site belongs.

| Partial               | Shows                                                  |
| --------------------- | ------------------------------------------------------ |
| `kit/brand.html`      | name and logo, in both bands. Needs a variable `brand` |
| `kit/logo.html`       | the logo alone, for pages without a band               |
| `kit/foot_links.html` | Support, Privacy and Terms, in every footer            |
| `kit/powered.html`    | "Powered by Kubidm", in every footer                   |

A rebuilt page gets all of it from the band, `kit/foot.html` and the base templates. For colours, use the tokens of
`static/theme.css`. A brand only replaces those marked "(brand)".

**A question before something is removed:** `hx-confirm`, `data-confirm-title` and `data-confirm-ok` on the form, and
`kit/confirm_dialog.html` once on the page. `static/account.js` fills in the words as text, so names are safe there.

**Copy:** `(% include "kit/copy_button.html" %)`, with `copy_from` (the id of the element with the text) and
`copy_what`.

**A request that fails:** nothing to do. `static/swap.js` shows `kit/request_failed.html` for every htmx request that
gets an error status or no answer, with the ID for support, and the page stays as it is.

With the UI Lab enabled, `/ui/_lab/band_slim` and `/ui/_lab/band_facing` show both bands with every kind of name.

## Sign-in denied

`src/https/views/signin_policy.rs` has the words for someone whom a sign-in policy stopped: the page
`kit/sign_in_denied.html`, and the notice of the sign-in page when a stronger credential is needed. The cause comes from
`SignInCause` in `server/lib/src/idm/signin_policy/cause.rs`, which has no networks, times or names. Keep it like that,
and never put the cause into a redirect: the application reads those.

With the UI Lab enabled, `/ui/_lab/sign_in_denied/{cause}` shows the page for `rules`, `account`, `time`, `network`,
`pending`, `stronger`, `passkey`, `approved-passkey` and `recent`. `tests/ui/sign_in_denied.e2e.mjs` takes a picture of
each, in the CI artifact `web-ui-pictures-…`.

## Navigation

`base_htmx_with_nav.html` is the frame of every signed in page: the skip link, the band with the navigation
(`navbar.html`), the section menu (`kit/section_menu.html`), the footer and the sign-out dialog. A page fills the block
`main` with one `<main id="main" class="k-stack">` and has a field `navbar_ctx`:

```rust
NavbarCtx::new(&state, &kopid, &client_auth_info, domain_info, Page::Groups)
    .await
    .say(|band| band.strong("12 groups"))
```

- `Page` in `src/https/views/navbar.rs` lists the pages. It decides which entries are marked with `aria-current`, the
  title, the section menu and the sentence of a page that does not call `say`.
- Navigation and section menu are outside `main`, so a partial for htmx has only `main`. After a swap that replaces it,
  `static/swap.js` moves the focus there.
- "Admin" is shown to people who can manage something there besides their own account, and leads to the first page that
  is of use to them. The section menu has only such pages, and the one that is open. `admin_pages`
  (`server/lib/src/server/admin_pages.rs`) decides it from the access rights: a new page of the administration needs a
  field there. "Decisions" is shown while something waits for the person, and on its own page. This only hides entries:
  each page still has to check what its reader may see.
- `handle_open_decisions` (`src/actors/decisions.rs`) returns what waits: the approval requests and access review runs
  that this person can decide on now. It runs for every full page, and leaves early for people who can't decide on
  anything. `/ui/decisions` lists the same, and what is over.
- Content that is not rebuilt yet is in `.k-old`, set by `user_settings_partial_base.html`. Section 8 of
  `static/theme.css` styles it. Remove the class with the last old page.
- `#toast-container` is in `base_htmx.html`, once. htmx 1.9 ignores the body of an answer with an error status, so the
  message of a refusal (403) never appeared. `static/swap.js` lets it through if the answer has `HX-Retarget`. Other
  errors also appear if that header names an element by id.
- If the history of htmx has lost a page, going back loads it again as a whole page (`refreshOnHistoryMiss`).

## My access

`src/https/views/access.rs` shows the groups of the signed in person, the ends of their memberships and their requests
that wait. `server/lib/src/server/my_access.rs` decides what is in it. It takes no account, only the identity of the
caller. Keep it like that, and don't add who else is in a group, who granted something, or what starts later.

The built-in groups that every account gets (`MyGroup::everyone`) are folded at the end and not counted. `idm_admins`
and the like are real access and stay in the lists. Ends always show the time and "UTC", also at the end of a day: the
reader may be in another time zone.

A dynamic group whose rule refers to memberships (`MyGroup::by_rule`) can end when another group does. Never call it
lasting, and don't show the rule.

A list of more than 20 groups is folded with `<details>`. `tests/ui/access.e2e.mjs` takes pictures of a short page, of a
long one and of the open list: `my-access…` in the CI artifact `web-ui-pictures-…`.

## People, groups and OAuth2 clients

The pages are in `src/https/views/admin/`: `people.rs`, `group.rs`, `oauth2.rs`, `membership.rs` for what the first two
share, and `shared.rs` for what all use. They read through `src/actors/directory.rs` and
`server/lib/src/server/directory.rs`, and write through the same handlers as the SCIM and `/v1` APIs. `persons.rs` only
keeps what the profile page uses of upstream's file.

- **Access.** The library reads with the rights of the reader, counts included, and says what they may change. In a
  session that can only read, these are the rights after unlocking, so that the page can offer `admin/locked.html`. The
  rights only decide which controls appear: every write is checked again.
- **Missing or not allowed.** `Visit::missing` answers 404 with the same page for both. The marker `failure::Explained`
  keeps the general "no page at this address" page away from an answer that explains itself.
- **Refusals.** `Visit::refuse(place, refusal)` puts a `Refusal` into the element with this id, which is
  `<div id="…" class="k-refusal" role="alert"></div>` in the form. Add words for an error to `Refusal::from_error`, or
  to `membership::refusal` if it is about members. An error without words shows the operation ID.
- **Search.** A form that works without scripts. While typing, htmx asks for `admin/directory_results.html` alone, 300
  ms after the last key, and drops the answer to an older request. A result count goes to `#directory-status` for screen
  readers.
- **Pages** of 50 rows: `Pager::of` and `kit/pager.html`.
- **Limits.** A list beyond the search limits of the session says so and asks for a search.
- **Dialogs** for deleting and removing are Bootstrap modals with the focus on "Keep". `static/admin.js` fills in who is
  removed, and moves the focus after the members or groups were replaced.
- **Ends of memberships.** `DirectoryRecord::terms` has them, only where the reader may read the members of the group.
  `membership.rs` holds the words, the days that a group takes, and `NewMember::add_to`, which the pages of a group and
  of a person share. It explains what it can before asking the server, and the server still decides.
- **Reset link.** It is only in the answer to the button, as text in `#reset-card`: never in an address, a log, the
  history of htmx or the storage of the browser. `admin.js` removes it when the reader leaves the page, and all admin
  pages have `Cache-Control: no-store`. The view has no `Debug`, so that nobody logs it by accident.
- **OAuth2 clients.** `server/lib/src/server/directory/oauth2.rs` reads what only a client has. `None` means that the
  reader can't read it, and the page leaves it out. The settings show the value in effect, so their defaults have to be
  those of `reload` in `idm/oauth2.rs`: compare them after an upstream sync. Addresses are text and never links, because
  they can have any scheme.
- **Adding a client.** `oauth2_new.rs` sends one request with everything, so that there is never half a client. What it
  checks before is only for better words: the server decides. The rule for `http` addresses is the one of
  `idm/oauth2.rs` at sign-in: compare them after an upstream sync.
- **Client secret.** Handled like the reset link, in `#secret-card`. `OAuth2ClientDetail` never has it, only whether the
  reader may ask for it. The handler wants an unlocked session, although the API gives it to one that can only read.
- The writes in `admin_api_router` need the header `HX-Request`, which a form on another site can't set.
  `own_pages_only` checks it: `HxRequestGuardLayer` of `axum_htmx` runs the handler before it refuses.

## Sign-in steps

`src/https/views/signin.rs` holds the sentences of all steps and `SignInStep`, what a step shows besides its form: whose
sign-in it is, and which ways out there are. The templates are `login*.html`, and they extend `login_base.html`.

| Piece                    | Shows                                                                           |
| ------------------------ | ------------------------------------------------------------------------------- |
| `greeting()`             | the sentence of the first page: `login_heading`, unless an application waits    |
| `login.html`             | the username form, and `login_notice` above it                                  |
| `kit/signin_other.html`  | "Use another method", only for someone who has seen the list of methods         |
| `kit/signin_who.html`    | "Change account", or the way back for someone who is signed in and confirms it  |
| `kit/signin_script.html` | `static/signin.js`: the states of the passkey page, and Show/Hide for passwords |

"Use another method" sends the username again, which starts a new sign-in and keeps the request of a waiting
application. A step knows from the hidden field `chosen` that the list was shown. The field only decides whether the
link appears.

`static/pkhtml.js` asks for the passkey when the page loads, once at a time, and reports with the events
`kubidm:webauthn-start`, `-submit`, `-cancelled` and `-error` on the window. `signin.js` shows the elements whose
`data-on` lists the current state: `ready`, `waiting`, `sending`, `dismissed` or `failed`.

**In a browser with a real authenticator, the passkey page opens its prompt by itself.** Automated tests need a CDP
virtual authenticator, or a stub of `navigator.credentials`, before the first page load. All browser tests here get the
stub from `tests/guide/playwright.mjs`: import from there, never from `@playwright/test`.

The sign-in pages have no `@view-transition`. The next page would have to ask for it too, or the browser reports an
uncaught error, and a sign-in step does not know which page comes next.

If the server no longer has the pending sign-in, `sign_in_gone` in `login.rs` shows the first page again with a notice.
The notice names no cause, because the server does not know it.

## Access requests

`src/https/views/requests.rs` holds the page of one request, `/ui/decisions/request/<uuid>`, and `access_request.html`
is its template. `decisions.rs` has the list. What a page may show comes from `approval_request_view` and
`approval_request_history` in `kubidmd_lib::server::approval`, and a decision goes through the same handler as the API.
The views decide nothing themselves: `can_decide` only chooses whether there are buttons.

- **Text of people** goes through `visible()`, which replaces hidden and direction characters, and into `.k-quote`,
  which keeps line breaks, wraps, and scrolls when it is long. Facts of the server never go into `.k-quote`, except for
  the description of a group, which has its own label.
- **The form** works without scripts. `own_pages_only` refuses a form from another host, also from one below the same
  domain, which gets the session cookie too. It accepts the header of htmx, or `Sec-Fetch-Site: same-origin`, which
  every browser that we support sends with a plain form.
- **After a decision** the answer is a redirect, so that a reload sends nothing. A refused one is a page with status 409
  and the current state. Not 403, which `failure::refused_page_layer` replaces.
- **Confirming** goes to `/ui/decisions/request/<uuid>/confirm` and comes back. Nothing is remembered for afterwards.
- A request that does not exist and one that the reader may not see get the same page.

## Access reviews

`src/https/views/reviews.rs` holds the list, `/ui/decisions/reviews`, and the page of one run,
`/ui/decisions/review/<uuid>`. The templates are `access_reviews.html` and `access_review.html`. What they show comes
from `access_review_run_history` and `access_review_run_view` in `kubidmd_lib::server::access_review`.

- **One form for a page of members.** For each one it sends `do.<uuid>` with the choice, `why.<uuid>` with the reason,
  and `seen.<uuid>` with the record of the decision that the page showed. `access_review_save` leaves out what is
  recorded already, records nothing if another record is the last one by now, and gives the rest to
  `access_review_decide`, the function of the API.
- **When nothing was saved**, the answer is a page with status 409 and the members that were in the form, whatever is
  decided on them by now. Choices stay marked, except those that somebody else overtook.
- **`review.js`** counts what is not saved and warns before leaving. The page works without it: the save bar then says
  that choices count only after saving.
- The field for the reason appears with a new Remove, by CSS alone. The page never fills in a reason that is recorded.

## Consent page

`src/https/views/consent.rs` holds the page and Cancel, `oauth2_consent_request.html` is the template, and Allow is
still `view_consent_post` in `oauth2.rs`.

**The list of released data** comes from `kubidmd_lib::idm::oauth2::consent`, which calls the functions that fill the ID
token and the userinfo response. A claim or scope that the page does not know is shown by its name. After a change to
those functions, for example in an upstream sync, `test_web_consent_lists_what_is_released` compares the page with real
tokens, and fails for a claim that it does not know.

**One form, two buttons.** Both send only the consent token. Cancel has its own `formaction`, `/ui/oauth2/cancel`, so it
works without scripts. Take the address to go back to from the token only, never from the request.

The focus is on the sentence and not on Allow, so that pressing Enter once more after signing in allows nothing.

Long lists use `kit/consent_values.html`: the first values, and the others behind "and 12 more".

## My account

`src/https/views/account.rs` has what the pages show, `reset.rs` and `profile.rs` still have the requests behind them.

**Credentials.** `Editor` turns the state of a credential update session into the sentence, the lists and the bar with
the unsaved changes. The same partial, `credentials_update_partial.html`, is on the credentials page and on the page
behind a reset link, and it is the answer to every change. Answers replace the sentence too (`hx-swap-oob`).

- The server keeps the changes of a session for 15 minutes and drops them after that. The bar says so,
  `static/credentials.js` warns 2 minutes before, and the browser asks before the page is left with unsaved changes.
- `session_gone_layer` answers when the session no longer exists. It replaces the credentials with
  `credentials_gone.html`, whatever the request was.
- The steps push `/ui/reset` as their address, never their own. Loading it shows the unsaved changes again.
- Before the last way to sign in is removed, the question says so (`Editor::is_last_way`). The server decides what may
  be saved.
- `<main hx-history="false">` keeps these pages, with their secrets, out of the copies that htmx makes in the storage of
  the browser. Keep it on every page that can show a secret.
- `static/credentials.js` replaces upstream's `modules/cred_update.mjs`. When upstream changes that file, port the
  change. It creates the passkey as soon as the step opens, so the rule about authenticators below holds here too.

**Profile.** Addresses are the hidden and visible fields `emails[]`; the last one can't be removed, because the server
treats an empty list as "not changed".

**Reset, recovery and sign-up** are facing pages. A reset link that is wrong, used or expired gets one answer on
purpose: do not tell them apart. `kit/protected_form_head.html` and `kit/protected_form_fields.html` are the parts of a
form that `csrf.js` protects.

## Verification workflow

Repo-side deterministic gates:

```bash
cd server/core
pnpm test:ui
pnpm test:guide
pnpm test:guide:e2e
pnpm test:guide:crab
KUBIDM_RIVE_TEST_MODE=mock pnpm guide:performance
KUBIDM_RIVE_TEST_MODE=mock pnpm guide:evidence
```

`pnpm test:browser` opens the pages without the guide, on a server with `KUBIDM_GUIDED_UI=off`. It needs two people who
can sign in with only a password: `KUBIDM_E2E_TEST_USERNAME` and `_PASSWORD`, and `KUBIDM_E2E_PICTURES_USERNAME` and
`_PASSWORD`, whose credentials it changes. `seed.mjs` makes the people, groups and access requests of the other tests
with the API, for which it needs `KUBIDM_E2E_IDM_ADMIN_PASSWORD` and `KUBIDM_E2E_ADMIN_PASSWORD`. Use a new database for
every run. It writes pictures of every page and dialog to `artifacts/ui/`. The job `guide_browser` in
`javascript_lint.yml` shows how to create the people, runs all suites, and keeps their pictures for 3 days
(`web-ui-pictures-…`). Compare them with the design after a change of the look.

`pnpm test:guide:crab` needs a server with `KUBIDM_GUIDED_UI=full` and `KUBIDM_GUIDED_MOTION=auto`, while
`pnpm test:guide:e2e` needs `KUBIDM_GUIDED_MOTION=full`. It makes its own people, so use a new database for every run
too. It writes `crab-*.png` to `artifacts/ui/`: the pages with the crab, and strips of every way in which it comes.

After the real `kubidm-guide.riv` is committed:

```bash
KUBIDM_EXPECT_REAL_RIVE=1 pnpm test:guide:e2e
pnpm guide:performance
KUBIDM_GUIDE_FULL_MATRIX=1 pnpm guide:evidence
pnpm guide:review:validate visual-review.json
```

The complete executable runbook is `tests/guide/README.md`. The authoring/visual quality contract is
`book/src/developers/designs/rive_production_execution_plan.md`.

The final production gate also includes an authenticated staging check of 20 HTMX navigation cycles because the UI Lab
deliberately has no real account/session fixture.

## Development workflow

For every new or changed state:

1. identify authoritative product/policy state;
2. define renderer-independent semantics;
3. create/update deterministic UI Lab story;
4. test light/dark and desktop/tablet/mobile;
5. test full/reduced/static and OS reduced motion;
6. inspect semantic + Rive diagnostics;
7. verify Rive failure leaves the task usable;
8. run deterministic contract/browser/performance gates;
9. generate evidence;
10. run independent visual LLM review;
11. get human approval for canonical silhouette/travel changes; and
12. fix character geometry/motion in Rive, not with CSS.

## Acceptance checklist

A guided state is ready when:

- the primary task is obvious without animation;
- recommendation labels match authoritative server/product semantics;
- valid alternatives are not treated as failures;
- mascot/dialog content is supplementary and accessible;
- security warnings remain authoritative normal UI;
- serious states reduce motion/personality;
- mobile does not require the mascot to complete the task;
- reduced/static preserve all information;
- the mascot never covers controls;
- no action waits for animation; and
- success appears only after a confirmed product/server outcome.
