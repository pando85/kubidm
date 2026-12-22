import { expect, test } from "./playwright.mjs";

const isGuarded = (page) => page.evaluate(() => navigator.credentials.guardedByTests === true);

test("no page of the tests can reach a real authenticator", async ({ page, context, browser }) => {
    await page.goto("/ui/login");
    expect(await isGuarded(page)).toBe(true);

    const second = await context.newPage();
    await second.goto("/ui/login");
    expect(await isGuarded(second)).toBe(true);

    const url = page.url();
    for (const open of [
        async () => (await browser.newContext({ ignoreHTTPSErrors: true })).newPage(),
        () => browser.newPage({ ignoreHTTPSErrors: true }),
    ]) {
        const other = await open();
        await other.goto(url);
        expect(await isGuarded(other)).toBe(true);
        await other.context().close();
    }
});
