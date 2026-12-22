# Kubidm web UI

How the pages of the redesign are built, and the UI Lab, which shows their shared parts.

## UI Lab

`/ui/_lab/band_slim` and `/ui/_lab/band_facing` exist only when the server is built with debug assertions and runs with
`KUBIDM_UI_LAB` set. Release builds don't contain them.

```bash
KUBIDM_UI_LAB=1 make run
```

## Partials of the redesigned pages

The redesign (section U0 of `ROADMAP.md`) replaces the pages one at a time. Its shared pieces are in `templates/kit/`
and `src/https/views/band.rs`. A page that has a `.k-band` counts as rebuilt: section 8 of `static/theme.css` (styles
for the older pages) no longer applies to it, except inside `.k-old`.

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
- "Admin" is shown to members of `idm_ui_enable_experimental_features`. "Decisions" is shown while something waits for
  the person, and on its own page. This only hides entries: each page still has to check what its reader may see.
- `handle_open_decisions` (`src/actors/decisions.rs`) returns what waits: the approval requests and access review runs
  that this person can decide on now. It runs for every full page, and leaves early for people who can't decide on
  anything. `/ui/decisions` lists the same.
- Content that is not rebuilt yet is in `.k-old`, set by `user_settings_partial_base.html` and
  `admin/admin_partial_base.html`. Section 8 of `static/theme.css` styles it. Remove the class with the last old page.
- `#toast-container` is in `base_htmx.html`, once. htmx 1.9 ignores the body of an answer with an error status, so the
  message of a refusal (403) never appeared. `static/swap.js` lets it through if the answer has `HX-Retarget`.
- If the history of htmx has lost a page, going back loads it again as a whole page (`refreshOnHistoryMiss`).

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
virtual authenticator, or a stub of `navigator.credentials`, before the first page load. The browser tests get the stub
from `tests/ui/playwright.mjs`: import from there, never from `@playwright/test`.

The sign-in pages have no `@view-transition`. The next page would have to ask for it too, or the browser reports an
uncaught error, and a sign-in step does not know which page comes next.

If the server no longer has the pending sign-in, `sign_in_gone` in `login.rs` shows the first page again with a notice.
The notice names no cause, because the server does not know it.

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

## Checks

```bash
cd server/core
pnpm exec eslint static tests
pnpm prettier
pnpm test:ui
```

`cargo test -p kubidmd_core --lib https` renders the pages in each state, and the `web_*` tests of `server/testkit` send
what their forms send.

`pnpm test:browser` opens the pages in Chromium. It needs a running server (`KUBIDM_UI_BASE_URL`, by default
`https://localhost:8443`) and a person who can sign in with only a password: `KUBIDM_E2E_TEST_USERNAME` and
`KUBIDM_E2E_TEST_PASSWORD`. The job `web_ui_browser` in `javascript_lint.yml` shows how to create one. The tests change
a part of a page many times, and fail when something of it stays behind or a script reports an error.
