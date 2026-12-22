import { expect, test } from "../guide/playwright.mjs";
import { accessRequests, PASSWORD } from "./seed.mjs";
import { picture, signIn, unlock } from "./steps.mjs";

// Deciding on access requests: every state as a picture, and what only a browser can show.
const pathOf = (id) => `/ui/decisions/request/${id}`;
const button = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page) => page.locator("h1");

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Access requests, from the list to every kind of answer", async ({ page, browser, request }) => {
    test.setTimeout(300_000);
    const { secrets, requests, decide } = await accessRequests(request);
    const secret = secrets["ines.varga"];
    await signIn(page, "ines.varga", PASSWORD, secret);
    const waiting = page.locator(".k-nav .k-count");

    await test.step("The list", async () => {
        await page.goto("/ui/decisions");
        await expect(heading(page)).toHaveText("4 decisions are waiting for you");
        await expect(waiting).toHaveText("4");
        await picture(page, "decisions");
    });

    await test.step("Confirming leads back to the request, and decides nothing", async () => {
        await page.goto(pathOf(requests.person));
        await expect(button(page, "Approve")).toHaveCount(0);
        await picture(page, "request-confirm");
        await unlock(page, PASSWORD, secret, { path: pathOf(requests.person), link: "Confirm that it is you" });
        expect(new URL(page.url()).pathname).toBe(pathOf(requests.person));
        await expect(page.locator("main")).toContainText("Approvals, 1 of 2");
        await expect(waiting).toHaveText("4");
        await picture(page, "request");
    });

    await test.step("Approving with the keyboard", async () => {
        await page.getByLabel("Comment (optional)").focus();
        await page.keyboard.type("Seen the contract.");
        await page.keyboard.press("Tab");
        await expect(button(page, "Approve")).toBeFocused();
        await page.keyboard.press("Enter");
        await expect(heading(page)).toContainText("can now be added to people_editors");
        expect(new URL(page.url()).pathname).toBe(pathOf(requests.person));
        // Read out first, and not a control.
        await expect(page.locator("main .k-note")).toBeFocused();
        await expect(waiting).toHaveText("3");
        await expect(page.locator("main")).toContainText("Seen the contract.");
        await picture(page, "request-approved");
        // The answer was a redirect, so that loading the page again sends nothing.
        await page.reload();
        await expect(waiting).toHaveText("3");
    });

    await test.step("Long and hostile text stays in its box", async () => {
        await page.goto(pathOf(requests.long));
        const reason = page.locator(".k-written .k-quote");
        await expect(reason).toContainText("<script>alert(1)</script> https://example.com/");
        await expect(reason).toContainText("\ufffdegnihtyreve\ufffd");
        await expect(reason.locator("a, b, script")).toHaveCount(0);
        const { height } = await reason.boundingBox();
        expect(height).toBeLessThan(250);
        await picture(page, "request-long");
        await page.getByLabel("Comment (optional)").fill("Use the runbook account instead.");
        await button(page, "Reject").click();
        await expect(heading(page)).toContainText("was rejected");
        await expect(page.locator("main")).toContainText("Use the runbook account instead.");
        await picture(page, "request-rejected");
    });

    await test.step("A request that somebody else ended in the meantime", async () => {
        await page.goto(pathOf(requests.group));
        await picture(page, "request-group");
        await decide("marta.lindqvist", requests.group, "reject", "Add the people one by one, please.");
        await button(page, "Approve").click();
        await expect(page.locator("main .k-note.bad")).toContainText("Your approval was not recorded.");
        await expect(page.locator("main")).toContainText("Add the people one by one, please.");
        await expect(button(page, "Approve")).toHaveCount(0);
        await picture(page, "request-refused");
    });

    await test.step("Without scripts, and pressed twice", async () => {
        const context = await browser.newContext({
            baseURL: new URL(page.url()).origin,
            ignoreHTTPSErrors: true,
            javaScriptEnabled: false,
            storageState: await page.context().storageState(),
        });
        const plain = await context.newPage();
        await plain.goto(pathOf(requests.temporary));
        await button(plain, "Approve").dblclick();
        await expect(heading(plain)).toContainText("is a member of on_call for a time");
        await expect(plain.getByText("You approved this on")).toBeVisible();
        await expect(plain.locator("main")).toContainText("Approvals, 1 of 1");
        await context.close();
        await page.goto(pathOf(requests.temporary));
        await picture(page, "request-active");
    });

    await test.step("Your own request, and the list afterwards", async () => {
        await page.goto(pathOf(requests.own));
        await expect(button(page, "Approve")).toHaveCount(0);
        await picture(page, "request-own");
        await page.goto("/ui/decisions");
        await expect(heading(page)).toHaveText("Nothing needs your decision");
        await expect(waiting).toHaveCount(0);
        await picture(page, "decisions-later");
    });

    await test.step("Somebody without any requests", async () => {
        const context = await browser.newContext({ baseURL: new URL(page.url()).origin, ignoreHTTPSErrors: true });
        const other = await context.newPage();
        await signIn(other, "wen.zhao", PASSWORD, secrets["wen.zhao"]);
        await other.goto("/ui/decisions");
        await expect(other.getByText("Nothing is waiting for you")).toBeVisible();
        await picture(other, "decisions-empty");
        const answer = await other.goto(pathOf(requests.own));
        expect(answer.status()).toBe(404);
        await context.close();
    });
});
