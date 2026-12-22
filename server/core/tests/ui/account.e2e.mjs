import { expect, test } from "./playwright.mjs";

// A person who signs in with only a password. That session may change things without confirming.
const username = process.env.KUBIDM_E2E_TEST_USERNAME;
const password = process.env.KUBIDM_E2E_TEST_PASSWORD;

let pageErrors;

test.beforeEach(({ page }) => {
    // Not skipped: a run without the person would look like a pass.
    expect(username && password, "KUBIDM_E2E_TEST_USERNAME and KUBIDM_E2E_TEST_PASSWORD are needed").toBeTruthy();
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

async function signIn(page) {
    await page.goto("/ui/login");
    await page.locator("#username").fill(username);
    await page.locator('form[action="/ui/login/begin"] button[type="submit"]').click();
    await page.locator('form[action="/ui/login/pw"] #password').fill(password);
    const signedIn = page.waitForURL((url) => !url.pathname.startsWith("/ui/login"));
    await page.locator('form[action="/ui/login/pw"] button[type="submit"]').click();
    await signedIn;
}

/** A page load would lose this mark, and with it everything that stayed behind. */
const mark = (page) => page.evaluate(() => (globalThis.sameDocument = true));

/** How many elements there are, without what is being replaced right now. */
async function size(page) {
    const elements = page.locator("html:not(:has(.htmx-request, .htmx-swapping, .htmx-settling)) *");
    await expect.poll(() => elements.count()).toBeGreaterThan(0);
    return elements.count();
}

async function nothingStayedBehind(page, elements) {
    await expect.poll(() => size(page)).toBe(elements);
    expect(await page.evaluate(() => globalThis.sameDocument)).toBe(true);
    for (const once of ["main", "h1", "header", "#toast-container", "#signoutModal"]) {
        await expect(page.locator(once), once).toHaveCount(1);
    }
    await expect(page.locator(".modal-backdrop, .toast")).toHaveCount(0);
    expect(pageErrors).toEqual([]);
}

test("The review of the profile replaces the form cleanly", async ({ page }) => {
    test.setTimeout(90_000);
    await signIn(page);
    await page.goto("/ui/profile");

    let review;
    for (let cycle = 0; cycle < 20; cycle += 1) {
        await mark(page);
        await page.locator("[name=displayname]").fill(`Cycle ${cycle}`);
        await page.getByRole("button", { name: "Save profile" }).click();
        await expect(page.locator("main")).toContainText("Before:");
        review ??= await size(page);
        await nothingStayedBehind(page, review);
        await page.getByRole("link", { name: "Discard" }).click();
        await expect(page.locator("[name=displayname]")).toBeVisible();
    }
    expect(pageErrors).toEqual([]);
});

test("The steps of the credentials page leave nothing behind", async ({ page }) => {
    test.setTimeout(90_000);
    await signIn(page);
    await page.goto("/ui/update_credentials");
    await mark(page);
    const elements = await size(page);

    for (let cycle = 0; cycle < 20; cycle += 1) {
        // The prompt for the new passkey is still open when the step ends.
        await page.getByRole("button", { name: "Add passkey" }).click();
        await expect(page.locator("#passkeyNamingForm")).toBeVisible();
        await page.getByRole("button", { name: "Cancel" }).click();
        await expect(page.locator("#passkeys")).toBeVisible();

        // The question before a removal, answered with no.
        await page.getByRole("button", { name: /^Delete/ }).click();
        await page.locator("#confirm-dialog").getByRole("button", { name: "Cancel" }).click();
        await expect(page.locator("#confirm-dialog")).toBeHidden();
    }
    await nothingStayedBehind(page, elements);

    for (let cycle = 0; cycle < 2; cycle += 1) {
        for (const name of ["Profile", "Credentials"]) {
            const menu = page.getByRole("navigation", { name: "Section" });
            await menu.getByRole("link", { name, exact: true }).click();
            await expect(menu.locator("[aria-current=page]")).toHaveText(name);
        }
    }
    expect(pageErrors).toEqual([]);
});

test("No way out of the sign-in pages causes a page error", async ({ page }) => {
    const settled = async (where) => {
        await page.waitForLoadState("networkidle");
        await page.waitForTimeout(300);
        expect(pageErrors, where).toEqual([]);
    };

    for (const reducedMotion of ["no-preference", "reduce"]) {
        await page.emulateMedia({ reducedMotion });
        await page.context().clearCookies();

        await page.goto("/ui/login");
        await page.evaluate(() => {
            location.href = "/ui/no-such-page";
        });
        await page.waitForURL("**/ui/no-such-page");
        await settled("to an error page");
        await page.goBack();
        await settled("back to the sign-in page");
        await page.goForward();
        await settled("forward to the error page");

        await signIn(page);
        await settled("to the apps");
    }
});
