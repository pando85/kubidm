import { expect, test } from "../guide/playwright.mjs";
import { accessReviews, PASSWORD } from "./seed.mjs";
import { picture, signIn, unlock } from "./steps.mjs";

// Access reviews: every state as a picture, and what only a browser can show.
const LIST = "/ui/decisions/reviews";
const pathOf = (run) => `/ui/decisions/review/${run}`;
const heading = (page) => page.locator("h1");
const save = (page) => page.getByRole("button", { name: "Save decisions" });
const row = (page, name) =>
    page.locator("tbody tr").filter({ has: page.locator(".k-who b", { hasText: new RegExp(`^${name}$`) }) });
const pick = (page, name, action) => row(page, name).locator(".k-pick label", { hasText: action }).click();
const chosen = (page, name) => row(page, name).locator("input:checked");
const unsaved = (page) => page.locator("#review-unsaved");
const tab = (page, name) => page.getByRole("navigation", { name: "Show" }).getByRole("link", { name });

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Access reviews, from the list to the end", async ({ page, browser, request }) => {
    test.setTimeout(300_000);
    const { secrets, runs, decide, cancel } = await accessReviews(request);
    const secret = secrets["freya.holm"];
    const vpn = pathOf(runs.vpn_users);
    await signIn(page, "freya.holm", PASSWORD, secret);
    const waiting = page.locator(".k-nav .k-count");

    await test.step("The list", async () => {
        await page.goto(LIST);
        await expect(heading(page)).toHaveText("2 access reviews need your decisions");
        await expect(waiting).toHaveText("2");
        await expect(page.locator(".k-side .k-count")).toHaveText("2");
        await picture(page, "reviews");
        await page.getByRole("link", { name: "vpn_users" }).click();
        expect(new URL(page.url()).pathname).toBe(vpn);
    });

    await test.step("Confirming leads back to the review, and decides nothing", async () => {
        await expect(save(page)).toHaveCount(0);
        await picture(page, "review-confirm");
        await unlock(page, PASSWORD, secret, { path: vpn, link: "Confirm that it is you" });
        expect(new URL(page.url()).pathname).toBe(vpn);
        await expect(heading(page)).toHaveText(/^Decide who stays in\s+vpn_users$/);
        await expect(page.locator("tbody input:checked")).toHaveCount(0);
        await expect(row(page, "freya.holm")).toContainText("This is you.");
        await expect(row(page, "chidi.eze")).toContainText("anyway");
        await expect(row(page, "nils.berger")).toContainText("Also a member through network_ops");
        await expect(unsaved(page)).toHaveText("Nothing to save.");
    });

    await test.step("Choosing, and taking it back", async () => {
        const why = row(page, "emeka.obi").getByLabel("Why remove emeka.obi? (optional)");
        await expect(why).toBeHidden();
        await pick(page, "emeka.obi", "Remove");
        await why.fill("Moved to Graz");
        await pick(page, "nils.berger", "Keep");
        await expect(unsaved(page)).toHaveText("2 decisions are not saved.");
        await expect(row(page, "emeka.obi")).toContainText("Not saved yet");
        await expect(page.getByText("Not saved yet").filter({ visible: true })).toHaveCount(2);
        await picture(page, "review");
        await page.getByRole("button", { name: "Undo" }).click();
        await expect(unsaved(page)).toHaveText("Nothing to save.");
        await expect(why).toBeHidden();
    });

    await test.step("Several with one save, with the keyboard", async () => {
        await row(page, "nils.berger").getByRole("radio", { name: "Keep" }).focus();
        await page.keyboard.press("Space");
        await expect(chosen(page, "nils.berger")).toHaveValue("keep");
        await page.keyboard.press("ArrowRight");
        await expect(chosen(page, "nils.berger")).toHaveValue("remove");
        await page.keyboard.press("ArrowLeft");
        await pick(page, "emeka.obi", "Remove");
        await row(page, "emeka.obi").getByRole("textbox").fill("Moved to Graz");
        // Enter in the field saves, as in every form.
        await page.keyboard.press("Enter");
        await expect(page.getByText("Your decisions are saved.")).toBeVisible();
        await expect(page.locator("main .k-note.ok")).toBeFocused();
        expect(new URL(page.url()).search).toBe("");
        await expect(row(page, "emeka.obi")).toHaveCount(0);
        await expect(waiting).toHaveText("2");
        await expect(unsaved(page)).toHaveText("Nothing to save.");
        await picture(page, "review-saved");
    });

    await test.step("What others decided, and why", async () => {
        await tab(page, /^Remove/).click();
        await expect(row(page, "emeka.obi")).toContainText("Removed by you");
        await expect(row(page, "emeka.obi").getByRole("textbox")).toHaveCount(0);
        const reason = row(page, "kaveh.moradi").locator(".k-quote");
        await expect(reason).toContainText("<b>Really</b> https://example.com/ \ufffdyllaer\ufffd");
        await expect(reason.locator("a, b")).toHaveCount(0);
        await picture(page, "review-removed");
    });

    await test.step("Somebody else decided in the meantime", async () => {
        await tab(page, /^Undecided/).click();
        await decide("vpn_users", "chidi.eze", "remove", "The contract is over.");
        await pick(page, "chidi.eze", "Keep");
        await pick(page, "network_ops", "Keep");
        await save(page).click();
        await expect(page.locator("main .k-note.bad")).toContainText("there is another decision on chidi.eze");
        await expect(row(page, "chidi.eze")).toContainText("The contract is over.");
        await expect(chosen(page, "chidi.eze")).toHaveValue("remove");
        await expect(chosen(page, "network_ops")).toHaveValue("keep");
        await expect(unsaved(page)).toHaveText("1 decision is not saved.");
        await picture(page, "review-refused");
        await save(page).click();
        await expect(page.getByText("Your decisions are saved.")).toBeVisible();
    });

    await test.step("Without scripts, and pressed twice, until nobody is left", async () => {
        const context = await browser.newContext({
            baseURL: new URL(page.url()).origin,
            ignoreHTTPSErrors: true,
            javaScriptEnabled: false,
            storageState: await page.context().storageState(),
        });
        const plain = await context.newPage();
        await plain.goto(vpn);
        await expect(unsaved(plain)).toHaveText("Choices count only after you save them.");
        await pick(plain, "bartholomew-christopher.featherstonehaugh", "Keep");
        await save(plain).dblclick();
        await expect(heading(plain)).toHaveText(/^Everyone you can decide on in\s+vpn_users is decided$/);
        await expect(chosen(plain, "bartholomew-christopher.featherstonehaugh")).toHaveValue("keep");
        await context.close();
        await page.goto(vpn);
        await expect(waiting).toHaveText("1");
        await picture(page, "review-done");
    });

    await test.step("A review that ended", async () => {
        await page.goto(pathOf(runs.contractors));
        await cancel("contractors");
        await pick(page, "emeka.obi", "Remove");
        await save(page).click();
        await expect(page.locator("main .k-note.bad")).toContainText("The review was cancelled in the meantime.");
        await expect(save(page)).toHaveCount(0);
        await picture(page, "review-cancelled");
        await page.goto(LIST);
        await expect(heading(page)).toHaveText("No access review needs your decisions");
        await expect(waiting).toHaveCount(0);
        await picture(page, "reviews-later");
    });
});
