import { expect, test } from "./playwright.mjs";

const required = [
    ["first_encounter", "first-login", "identify", "welcome"],
    ["method_choice", "method-choice", "choose_method", "guide"],
    ["passkey_teaching", "passkey-story", "teach_passkey", "guide"],
    ["webauthn_pending", "passkey-working", "webauthn_pending", "working"],
    ["confirmed_success", "success", "authentication_confirmed", "success"],
    ["applications_travel", "applications-arrival", "applications_arrival", "travel"],
    ["applications_idle", "applications", "applications", "idle"],
    ["password_works_ok", "password-ok", "password_selected", "guide"],
    ["webauthn_cancelled", "webauthn-cancel", "webauthn_interrupted", "guide"],
    ["oauth_context", "oauth", "oauth_context", "guide"],
    ["reauthentication", "reauth", "reauthentication", "protect"],
    ["policy_required", "policy-required", "policy_required", "protect"],
    ["returning_user", "returning", "normal_login", "idle"],
    ["credential_progress", "credentials-progress", "credential_setup", "idle"],
    ["logout_goodbye", "goodbye", "logout", "goodbye"],
];

test("every story of the lab reaches its state and shows the crab", async ({ page }) => {
    test.setTimeout(60_000);

    for (const [scenario, story, productState, mascotState] of required) {
        await page.goto(`/ui/_lab#story=${story}&theme=light&viewport=desktop&motion=full`);
        await expect(page.locator("#ui-lab-product-state"), scenario).toHaveText(productState);
        await expect(page.locator("#ui-lab-mascot-state"), scenario).toHaveText(mascotState);
        const picture = mascotState === "travel" ? "idle" : mascotState;
        const crab = page.locator("[data-lab-mascot-image]").first();
        await expect(crab, scenario).toBeVisible();
        await expect(crab, scenario).toHaveAttribute("src", new RegExp(`/crab-${picture}\\.webp$`));
    }
});
