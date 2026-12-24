import { expect, test } from "../guide/playwright.mjs";
import { ownAccess, PASSWORD } from "./seed.mjs";
import { picture, signIn } from "./steps.mjs";

// The page "My access": somebody with everyday groups, and somebody with a lot to look at.
const heading = (page) => page.locator("h1");
const section = (page, title) =>
    page.locator("main section").filter({ has: page.getByRole("heading", { name: title }) });

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("My access, short and long", async ({ page, browser, request }) => {
    test.setTimeout(240_000);
    const secrets = await ownAccess(request);

    await test.step("Everyday groups", async () => {
        await signIn(page, "noor.haddad", PASSWORD, secrets["noor.haddad"]);
        await page.goto("/ui/profile");
        await page.getByRole("link", { name: "My access" }).click();
        await expect(page).toHaveURL(/\/ui\/access$/);
        await expect(heading(page)).toHaveText("You are in 2 groups");
        await expect(section(page, "Your groups")).toContainText("design_team");
        await expect(section(page, "Through another group")).toContainText("berlin_office");
        await expect(page.locator("main")).not.toContainText("Until");
        await expect(page.getByText("idm_all_persons")).toBeHidden();
        await picture(page, "my-access");
    });

    await test.step("Many groups, some for a time, and a request", async () => {
        const context = await browser.newContext({ baseURL: new URL(page.url()).origin, ignoreHTTPSErrors: true });
        const other = await context.newPage();
        await signIn(other, "oskar.nyberg", PASSWORD, secrets["oskar.nyberg"]);
        await other.goto("/ui/access");
        await expect(heading(other)).toHaveText("You are in 29 groups, 3 of them for a limited time");
        const ending = section(other, "For a limited time").locator("li");
        await expect(ending).toHaveCount(3);
        await expect(ending.first()).toContainText("release_managers");
        await expect(ending.first()).toContainText("6 days left");
        await expect(ending.first()).toContainText(/Until \d+ \w+ \d{4}, \d\d:\d\d UTC/);
        await expect(ending.nth(1)).toContainText("Through another group");
        await picture(other, "my-access-many");

        // Following a request leads to its page.
        await other.getByRole("link", { name: "You ask to join warehouse_admins for a time" }).click();
        await expect(other.locator("main")).toContainText("This is your own request.");

        // The rest of a long list opens without scripts.
        const plainContext = await browser.newContext({
            baseURL: new URL(page.url()).origin,
            ignoreHTTPSErrors: true,
            javaScriptEnabled: false,
            storageState: await context.storageState(),
        });
        const plain = await plainContext.newPage();
        await plain.goto("/ui/access");
        await expect(plain.getByText("project_24")).toBeHidden();
        await plain.getByText(/^Show \d+ more groups$/).click();
        await expect(plain.getByText("project_24")).toBeVisible();
        await plainContext.close();

        await other.goto("/ui/access");
        await other.getByText(/^Show \d+ more groups$/).click();
        await picture(other, "my-access-many-open");
        await context.close();
    });
});
