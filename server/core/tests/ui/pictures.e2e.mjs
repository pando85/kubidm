import { expect, test } from "../guide/playwright.mjs";
import { picture, ready, signIn, totpCode, unlock } from "./steps.mjs";

// Every page and dialog of "My account" and of the pages for people who can't sign in, as a picture.
// The way there is a test of its own: this person sets up a password, a code, a UNIX password and an
// SSH key. The person needs a password at the start and is different afterwards.
const username = process.env.KUBIDM_E2E_PICTURES_USERNAME;
const generated = process.env.KUBIDM_E2E_PICTURES_PASSWORD;
const PASSWORD = "correct-Tidal-88-lantern!";
const SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP ines.varga@laptop";

const button = (page, name) => page.getByRole("button", { name, exact: true });
const dialog = (page) => page.locator("#confirm-dialog");
const heading = (page) => page.locator("h1");
const unsaved = (page) => page.locator("#unsaved-text");

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Pages for people who can't sign in", async ({ page }) => {
    test.setTimeout(120_000);
    await page.goto("/ui/reset");
    await picture(page, "reset");
    await page.goto("/ui/reset?token=11111-22222-33333-44444");
    await expect(page.locator(".k-err")).toBeVisible();
    // The code must not stay in the history of the browser.
    expect(page.url()).not.toContain("11111");
    await picture(page, "reset-wrong");

    for (const [name, fields] of [
        ["recover", ["email"]],
        ["signup", ["username", "display_name", "email"]],
    ]) {
        await page.goto(`/ui/${name}`);
        await picture(page, name);
        for (const field of fields) {
            await page.locator(`#protected_form [name=${field}]`).fill(field === "email" ? "no@example.com" : "nobody");
        }
        await page.locator("#protected_form_submit").click();
        await expect(heading(page)).toHaveText("Check your inbox", { timeout: 60_000 });
        await picture(page, `${name}-sent`);
    }
});

test("My account, from a first password to a saved change", async ({ page, browser }) => {
    test.setTimeout(420_000);
    expect(username && generated, "KUBIDM_E2E_PICTURES_USERNAME and _PASSWORD are needed").toBeTruthy();
    await signIn(page, username, generated);

    await test.step("Profile", async () => {
        await page.goto("/ui/profile");
        await button(page, "Add email address").click();
        const address = page.locator("#emailAddresses input[type=email]").last();
        await address.fill("ines.example.com");
        await button(page, "Save profile").click();
        await expect(page.getByText("An email address needs an @ sign")).toBeVisible();
        await picture(page, "profile-edit");
        await address.fill("ines@example.com");
        await page.locator("#persondisplayname").fill("Ines Varga");
        await button(page, "Save profile").click();
        await expect(page.locator("main")).toContainText("Before:");
        await picture(page, "profile-changes");
        await button(page, "Save changes").click();
        await expect(page.getByText("Your changes are saved.")).toBeVisible();
        await expect(heading(page)).toContainText("Ines Varga");
        await picture(page, "profile-saved");
    });

    await test.step("Wi-Fi", async () => {
        await page.goto("/ui/radius");
        await picture(page, "wifi-none");
        await button(page, "Make a Wi-Fi password").click();
        const password = page.locator("#wifi-password");
        await expect(password).toBeVisible();
        const first = await password.textContent();
        await picture(page, "wifi");
        await button(page, "Make a new one").click();
        await expect(dialog(page)).toHaveClass(/show/);
        await picture(page, "wifi-dialog", { wholePage: false });
        await dialog(page).getByRole("button", { name: "Cancel" }).click();
        await expect(dialog(page)).toBeHidden();
        expect(await password.textContent()).toBe(first);
    });

    let secret;
    await test.step("Credentials", async () => {
        await page.goto("/ui/update_credentials");
        await picture(page, "credentials-first");
        await button(page, "Delete generated password").click();
        await expect(dialog(page)).toContainText("Delete the generated password?");
        await expect(dialog(page)).toContainText("This is the only way to sign in to this account.");
        await expect(dialog(page)).not.toContainText("Your passkeys stay.");
        await picture(page, "dialog-last-way", { wholePage: false });
        await dialog(page).locator("#confirm-ok").click();
        await expect(unsaved(page)).toContainText("You cannot save yet.");
        await picture(page, "credentials-empty");

        await button(page, "Add passkey").click();
        await expect(page.getByText("Follow the steps in the window")).toBeVisible();
        await picture(page, "passkey");
        await button(page, "Cancel").click();

        await button(page, "Set password").click();
        await ready(page.locator("#new-password"));
        await page.locator("#new-password").pressSequentially("password12345");
        await page.locator("#new-password-check").pressSequentially("passwor");
        await expect(page.locator("#password-validation-feedback .k-err").first()).toBeVisible();
        await expect(page.getByText("Does not match the first one.")).toBeVisible();
        await picture(page, "credential-password");
        await page.locator("#new-password").fill(PASSWORD);
        await page.locator("#new-password-check").fill(PASSWORD);
        await button(page, "Use this password").click();
        await expect(unsaved(page)).toBeVisible();
        await picture(page, "credentials-blocked");

        await button(page, "Add authenticator app").click();
        await ready(page.locator("#new-totp-name"));
        await picture(page, "totp");
        await page.getByText("Can't scan it? Type it in").click();
        secret = await page.locator("#totp-secret").textContent();
        await page.locator("#new-totp-name").fill("Pixel 8");
        await page.locator("#new-totp-check").fill("nothing");
        await button(page, "Add this app").click();
        await expect(page.locator("#totp-code-error")).toBeVisible();
        await picture(page, "totp-error");
    });
    await test.step("Authenticator app, SSH key and UNIX password", async () => {
        await page.locator("#new-totp-check").fill(totpCode(secret));
        await button(page, "Add this app").click();
        await expect(page.locator("#password")).toContainText("Pixel 8");

        await button(page, "Add SSH key").click();
        await ready(page.locator("#key-title"));
        await page.locator("#key-title").fill("ines-thinkpad");
        await page.locator("#key-content").fill("not a key");
        await page.locator(".k-step button[type=submit]").click();
        await expect(page.locator("#key-validation-feedback")).toBeVisible();
        await picture(page, "ssh-error");
        await page.locator("#key-content").fill(SSH_KEY);
        await page.locator(".k-step button[type=submit]").click();
        await expect(page.locator("#ssh-keys")).toContainText("ines-thinkpad");

        await button(page, "Set UNIX password").click();
        await ready(page.locator("#new-password"));
        await picture(page, "unix");
        await page.locator("#new-password").fill(`${PASSWORD}2`);
        await page.locator("#new-password-check").fill(`${PASSWORD}2`);
        await button(page, "Use this password").click();
        await expect(page.locator("#unix-password")).toContainText("Not saved yet");
        await expect(heading(page)).toHaveText("Your changes are not saved yet");
        await picture(page, "credentials-pending");
    });

    await test.step("Questions and failures", async () => {
        await page.locator("#ssh-keys").getByRole("button", { name: "Remove ines-thinkpad" }).click();
        await expect(dialog(page)).toContainText("Remove the SSH key ines-thinkpad?");
        await picture(page, "dialog-remove", { wholePage: false });
        await page.keyboard.press("Escape");
        await expect(dialog(page)).toBeHidden();
        await button(page, "Discard").click();
        await expect(dialog(page)).toContainText("Discard your changes?");
        await picture(page, "dialog-discard", { wholePage: false });
        await dialog(page).getByRole("button", { name: "Cancel" }).click();
        await expect(dialog(page)).toBeHidden();

        await page.route("**/ui/api/cu_commit", (route) =>
            route.fulfill({ status: 503, headers: { "X-KUBIDM-OPID": "f614dede-c776-4335-8b5a-e715fe7bc63a" } }),
        );
        await button(page, "Save changes").click();
        const message = page.locator("[data-request-failed]");
        await expect(message).toContainText("f614dede-c776-4335-8b5a-e715fe7bc63a");
        await expect(unsaved(page)).toContainText("SSH keys");
        await picture(page, "request-failed", { wholePage: false });
        await message.getByRole("button", { name: "Close" }).click();
        await page.unroute("**/ui/api/cu_commit");

        // The password that this session began with is gone.
        await button(page, "Save changes").click();
        await page.waitForURL("**/ui/login*");
    });

    await test.step("Signed in with the new credentials", async () => {
        await signIn(page, username, PASSWORD, secret);
        await page.goto("/ui/profile");
        await picture(page, "profile-locked");
        await unlock(page, PASSWORD, secret);
        await page.goto("/ui/update_credentials");
        await expect(heading(page)).toHaveText("You can sign in with a password and code");
        await picture(page, "credentials");
        await page.locator("#ssh-keys").getByRole("button", { name: "Remove ines-thinkpad" }).click();
        await dialog(page).locator("#confirm-ok").click();
        await expect(unsaved(page)).toContainText("SSH keys");
        await button(page, "Save changes").click();
        await expect(page.getByText("Your changes are saved.")).toBeVisible();
        await picture(page, "credentials-saved");
    });

    await test.step("Reset links", async () => {
        const link = async () => {
            await page.goto("/ui/enrol");
            return page.locator("#enrol-link").textContent();
        };
        const token = new URL(await link()).search;
        await picture(page, "enrol");

        const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: new URL(page.url()).origin });
        const other = await context.newPage();
        await other.goto(`/ui/reset${token}`);
        await expect(other.locator("main")).toContainText("Ines Varga");
        expect(other.url()).not.toContain("token");
        await picture(other, "link");
        await context.clearCookies();
        await other.getByRole("button", { name: "Add another authenticator app" }).click();
        await expect(other.locator("#credentials-gone")).toBeVisible();
        await picture(other, "gone");

        const second = new URL(await link()).search;
        await other.goto(`/ui/revoke${second}`);
        await picture(other, "revoke");
        await button(other, "Revoke the link").click();
        await expect(heading(other)).toContainText("no longer works");
        await picture(other, "revoked");
        await context.close();
    });
});
