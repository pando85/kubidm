// Playwright for every test and script here. Never import "@playwright/test" directly: the sign-in
// page asks for a passkey by itself, and without this guard that prompt reaches the real
// authenticator of whoever runs the tests. ESLint checks the imports.
import * as playwright from "@playwright/test";

/**
 * Runs in the page, before its own scripts. A prompt stays open until the page closes it, or a test
 * answers it with the event `test:passkey`. Without a `detail` the prompt was cancelled.
 */
function replaceCredentials() {
    const prompt = ({ signal } = {}) =>
        new Promise((resolve, reject) => {
            if (signal?.aborted) reject(signal.reason);
            signal?.addEventListener("abort", () => reject(signal.reason), { once: true });
            const answer = ({ detail }) => (detail ? resolve(detail) : reject(new Error("cancelled")));
            addEventListener("test:passkey", answer, { once: true });
        });
    const credentials = Object.freeze({
        get: prompt,
        create: prompt,
        store: prompt,
        preventSilentAccess: async () => {},
        guardedByTests: true,
    });
    Object.defineProperty(Navigator.prototype, "credentials", { configurable: false, get: () => credentials });
}

/** Every context of this browser, however it is opened, gets the replacement before its first page. */
function guard(browser) {
    const newContext = browser.newContext.bind(browser);
    browser.newContext = async (options) => {
        const context = await newContext(options);
        await context.addInitScript(replaceCredentials);
        return context;
    };
    browser.newPage = async (options) => {
        const context = await browser.newContext(options);
        const page = await context.newPage();
        page.once("close", () => context.close());
        return page;
    };
    return browser;
}

/**
 * The development server has a certificate that no browser knows. With `ignoreHTTPSErrors` alone,
 * Chromium still reports it on every new connection, and then starts the request again. After 32 of
 * those a request fails with `ERR_TOO_MANY_RETRIES`, now and then on pages with many pictures. This
 * switch stops the report. The other browsers don't know it.
 */
function acceptCertificate(browserName, options = {}) {
    if (browserName !== "chromium") return options;
    return { ...options, args: [...(options.args ?? []), "--ignore-certificate-errors"] };
}

const guarded = (type) => ({
    name: () => type.name(),
    launch: async (options) => guard(await type.launch(acceptCertificate(type.name(), options))),
});

export const chromium = guarded(playwright.chromium);
export const firefox = guarded(playwright.firefox);
export const webkit = guarded(playwright.webkit);
export const expect = playwright.expect;
export const test = playwright.test.extend({
    launchOptions: [
        async ({ launchOptions, browserName }, use) => use(acceptCertificate(browserName, launchOptions)),
        { scope: "worker" },
    ],
    browser: [async ({ browser }, use) => use(guard(browser)), { scope: "worker" }],
});
