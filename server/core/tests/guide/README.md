# Tests of the guide

Unit tests and browser tests of the crab that explains the account pages. How it works is in
[Mascot animation](../../../../book/src/developers/designs/mascot_animation.md) and [UI Lab](../../UI_LAB.md).

From `server/core`:

```bash
pnpm install --frozen-lockfile
pnpm exec playwright install chromium firefox webkit
```

Import `test`, `expect` and the browsers from `playwright.mjs` in this directory, never from `@playwright/test`. The
sign-in page asks for a passkey by itself, and `playwright.mjs` keeps that prompt away from the authenticator of the
person who runs the tests. ESLint checks this.

| Suite                  | Server                                                                  | What it checks                                                           |
| ---------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `pnpm test:guide`      | none                                                                    | the messages, the templates, the parts of the crab and their size        |
| `pnpm test:guide:e2e`  | `KUBIDM_UI_LAB=1 KUBIDM_GUIDED_UI=full KUBIDM_GUIDED_MOTION=static`     | the messages in the page with still pictures, on a phone too; the UI Lab |
| `pnpm test:guide:crab` | `KUBIDM_GUIDED_UI=full KUBIDM_GUIDED_MOTION=auto`, which is the default | the crab that moves about on the page                                    |

Start the server with these variables and `make run`. The tests open `https://localhost:8443`, or `KUBIDM_UI_BASE_URL`.

The browser suites make their own people through the API, so use a new database for every run. The job `guide_browser`
in `.github/workflows/javascript_lint.yml` shows which passwords they need and how to get them. The passwords are masked
there.

The cookies of the server name its domain, and the WebKit for these tests takes none for `localhost`. `keepCookies` in
`crab_steps.mjs` helps out with that. Real domains have no such problem.
