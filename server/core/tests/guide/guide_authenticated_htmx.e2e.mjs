import { expect, test } from "./playwright.mjs";

const fixtureUsername = process.env.KUBIDM_E2E_TEST_USERNAME || "guide_e2e_user";
const fixturePassword = process.env.KUBIDM_E2E_TEST_PASSWORD;
// Each settled HTMX response may expose any credential state that the server policy derives.
const credentialAction = /^credential_(setup|attention_required|policy_conflict)$/;

test.describe.configure({ retries: 0 });

async function loginAsFixture(page) {
    await page.goto("/ui/login");
    await expect(page.locator("#username")).toBeVisible();
    await page.locator("#username").fill(fixtureUsername);
    await page.locator('form[action="/ui/login/begin"] button[type="submit"]').click();

    const passwordChoice = page.locator(
        'form[action="/ui/login/mech_choose"]:has(input[name="mech"][value="password"]) button[type="submit"]',
    );
    if (await passwordChoice.isVisible().catch(() => false)) {
        await passwordChoice.click();
    }

    const passwordInput = page.locator('form[action="/ui/login/pw"] #password');
    await expect(passwordInput).toBeVisible();
    await passwordInput.fill(fixturePassword);

    const signedIn = page.waitForURL((url) => !url.pathname.startsWith("/ui/login"), { timeout: 15_000 });
    await page.locator('form[action="/ui/login/pw"] button[type="submit"]').click();
    await signedIn;
}

async function clickSettings(page, label) {
    await page.getByRole("navigation", { name: "Section" }).getByRole("link", { name: label, exact: true }).click();
}

async function assertStableGuide(page, expectedAction) {
    await expect(page.locator('main[data-guide-scene="settings"]')).toHaveCount(1);
    await expect(page.locator("[data-guide-slot]")).toHaveCount(1);
    await expect(page.locator('main[data-guide-scene="settings"] [data-guide-state]').first()).toHaveAttribute(
        "data-guide-action",
        expectedAction,
    );

    // The destination semantic marker above is emitted by the settled HTMX response.
    // At that point replacement must have destroyed any previous renderer instance.
    expect(await page.locator("[data-guide-rive-canvas]").count()).toBeLessThanOrEqual(1);
}

function collectPageErrors(page) {
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    return errors;
}

test.beforeEach(({ browserName }) => {
    test.skip(browserName !== "chromium", "the authenticated HTMX fixture is intentionally exercised once in Chromium");
    test.skip(!fixturePassword, "requires the deterministic normal-person password provisioned by CI");
});

const slotSize = (page) => page.locator("[data-guide-slot]").evaluate((slot) => slot.querySelectorAll("*").length);

// A page load would lose this, and with it every leak.
const markDocument = (page) =>
    page.evaluate(() => {
        globalThis.__sameDocument = true;
    });

async function assertNothingStayedBehind(page, renderedSlot) {
    await expect.poll(() => slotSize(page)).toBe(renderedSlot);
    expect(await page.evaluate(() => globalThis.__sameDocument)).toBe(true);
    for (const once of ["main", "header", "#toast-container", "#signoutModal", "#confirm-dialog"]) {
        await expect(page.locator(once), once).toHaveCount(1);
    }
}

test("Profile and its review swap without guide DOM leaks", async ({ page }) => {
    test.setTimeout(120_000);
    const pageErrors = collectPageErrors(page);

    await loginAsFixture(page);
    for (let cycle = 0; cycle < 10; cycle += 1) {
        await page.goto("/ui/profile");
        // The password of the fixture gives a session that may edit without confirming again.
        await assertStableGuide(page, "profile_edit");
        await markDocument(page);
        const renderedSlot = await slotSize(page);

        await page.locator("#persondisplayname").fill(`Guide cycle ${cycle}`);
        await page.getByRole("button", { name: "Save profile" }).click();
        await assertStableGuide(page, "profile_review");
        await assertNothingStayedBehind(page, renderedSlot);

        // A link: it loads the page again.
        await page.getByRole("link", { name: "Discard" }).click();
        await assertStableGuide(page, "profile_edit");
    }
    expect(pageErrors, `unexpected page errors after HTMX churn: ${pageErrors.join(" | ")}`).toEqual([]);
});

test("Credentials survive 20 HTMX cycles without guide DOM leaks", async ({ page }) => {
    test.setTimeout(120_000);
    const pageErrors = collectPageErrors(page);

    await loginAsFixture(page);
    await page.goto("/ui/update_credentials");
    await assertStableGuide(page, credentialAction);
    await markDocument(page);
    const renderedSlot = await slotSize(page);

    for (let cycle = 0; cycle < 20; cycle += 1) {
        await page.getByRole("button", { name: "Add passkey", exact: true }).click();
        await assertStableGuide(page, "passkey_enrolment");
        await page.getByRole("button", { name: "Cancel", exact: true }).click();
        await assertStableGuide(page, credentialAction);
        await expect(page.locator("[data-guide-milestone]")).toHaveCount(4);
        await assertNothingStayedBehind(page, renderedSlot);
    }
    expect(pageErrors, `unexpected page errors after HTMX churn: ${pageErrors.join(" | ")}`).toEqual([]);
});

test("The section menu leads to pages with a working guide", async ({ page }) => {
    const pageErrors = collectPageErrors(page);
    await loginAsFixture(page);
    await page.goto("/ui/profile");

    for (let cycle = 0; cycle < 2; cycle += 1) {
        await clickSettings(page, "Credentials");
        await assertStableGuide(page, credentialAction);
        await clickSettings(page, "Profile");
        await assertStableGuide(page, "profile_edit");
    }
    expect(pageErrors).toEqual([]);
});

test("No way out of the sign-in pages causes a page error", async ({ page }) => {
    const pageErrors = collectPageErrors(page);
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

        await loginAsFixture(page);
        await settled("to the apps");
    }
});
