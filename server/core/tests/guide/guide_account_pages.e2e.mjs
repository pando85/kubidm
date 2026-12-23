import { picture, signIn } from "../ui/steps.mjs";
import { expect, test } from "./playwright.mjs";

// Pictures of the pages of "My account" with the guide, for people to look at.
const username = process.env.KUBIDM_E2E_TEST_USERNAME || "guide_e2e_user";
const password = process.env.KUBIDM_E2E_TEST_PASSWORD;

test("Pictures of Profile and Credentials with the guide", async ({ page, browserName }) => {
    test.skip(browserName !== "chromium", "one browser is enough for the pictures");
    test.skip(!password, "requires the deterministic normal-person password provisioned by CI");
    test.setTimeout(120_000);
    const button = (name) => page.getByRole("button", { name, exact: true });
    const scene = page.locator("main [data-guide-state]").first();
    // The still artwork: it does not depend on the Rive asset.
    const mascot = page.locator("[data-guide-slot] img");

    await signIn(page, username, password);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/ui/profile");
    await expect(scene).toHaveAttribute("data-guide-action", "profile-edit");
    await expect(mascot).toBeVisible();
    await picture(page, "guided-profile");
    await page.locator("#persondisplayname").fill("Ines Varga");
    await button("Save profile").click();
    await expect(scene).toHaveAttribute("data-guide-action", "profile-review");
    await expect(mascot).toBeVisible();
    await picture(page, "guided-profile-changes");

    await page.goto("/ui/update_credentials");
    await expect(scene).toHaveAttribute("data-guide-action", "generated-password");
    await expect(mascot).toBeVisible();
    await picture(page, "guided-credentials");

    await button("Add passkey").click();
    await expect(scene).toHaveAttribute("data-guide-action", "add-passkey");
    // The prompt of the device is open: only the browser knows that.
    await expect(scene).toHaveAttribute("data-guide-state", "working");
    await picture(page, "guided-passkey");
    await button("Cancel").click();

    // Never saved: the other tests sign in with this password.
    await button("Delete generated password").click();
    await page.locator("#confirm-ok").click();
    await expect(page.locator("#unsaved-text")).toBeVisible();
    await expect(scene).toHaveAttribute("data-guide-action", /^(nothing-yet|passkey-needed)$/);
    await picture(page, "guided-credentials-empty");
    await button("Set password").click();
    await expect(scene).toHaveAttribute("data-guide-action", "new-password");
    await picture(page, "guided-password");
    await button("Cancel").click();
    await button("Discard").click();
    await page.locator("#confirm-ok").click();
    await expect(page.locator("#unsaved-text")).toHaveCount(0);

    for (const [name, path, moment] of [
        ["wifi", "/ui/radius", "wifi-none"],
        ["enrol", "/ui/enrol", "add-device"],
    ]) {
        await page.goto(path);
        await expect(scene).toHaveAttribute("data-guide-action", moment);
        await picture(page, `guided-${name}`);
    }
});
