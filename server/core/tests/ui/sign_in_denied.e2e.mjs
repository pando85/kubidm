import { expect, test } from "../guide/playwright.mjs";
import { appWithPolicy, PASSWORD, person } from "./seed.mjs";
import { confirm, picture, signIn } from "./steps.mjs";

// What someone sees whom a sign-in policy stops: every cause as a picture, and the way to a stronger
// sign-in.
const heading = (page) => page.locator("h1");

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Why an app can't be opened", async ({ page }) => {
    test.setTimeout(120_000);
    for (const [cause, sentence] of [
        ["rules", "This app can't let anyone in right now"],
        ["account", "You can't open this app right now"],
        ["time", "You can't open this app at this time"],
        ["network", "You can't open this app from this network"],
        ["pending", "We are still finishing your sign-in"],
        ["stronger", "This app needs a stronger sign-in"],
        ["passkey", "This app needs a passkey"],
        ["approved-passkey", "This app needs an approved passkey"],
        ["recent", "This app needs a recent sign-in"],
    ]) {
        await page.goto(`/ui/_lab/sign_in_denied/${cause}`);
        await expect(heading(page)).toHaveText(sentence);
        // The page takes the place of the app, so it is read out.
        await expect(heading(page)).toBeFocused();
        await expect(page.locator("[data-guide-mode], #guide-crab")).toHaveCount(0);
        await picture(page, `denied-${cause}`);
    }
});

test("An app that needs a passkey", async ({ page, request }) => {
    test.setTimeout(120_000);
    const { idmAdmin, secret } = await person(request, "petra.novak", "Petra Novák");
    const app = await appWithPolicy(idmAdmin, "vault", "Vault", {
        sign_in_policy_credential_type_minimum: ["passkey"],
    });
    await signIn(page, "petra.novak", PASSWORD, secret);

    // The server records the session a moment after the sign-in.
    const reason = page.getByText("this app needs a passkey");
    await expect(async () => {
        await page.goto(app);
        await expect(reason).toBeVisible({ timeout: 1000 });
    }).toPass({ timeout: 30_000 });
    await expect(heading(page)).toContainText("Sign in to continue to");
    await expect(page.locator("#username")).toHaveValue("petra.novak");
    await picture(page, "sign-in-passkey-needed");

    // Without a passkey they sign in as usual, and are then told what is missing.
    await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
    await page.getByRole("button", { name: "I don't have a passkey yet" }).click();
    await confirm(page, PASSWORD, secret);
    await expect(heading(page)).toHaveText(/This app needs a passkey|We are still finishing your sign-in/);
});
