import { expect, test } from "../guide/playwright.mjs";
import {
    administrators,
    appWithPolicy,
    createGroup,
    createPerson,
    PASSWORD,
    readOnlyToken,
    setCredentials,
} from "./seed.mjs";
import { picture, ready, signIn, unlock } from "./steps.mjs";

// The pages for access rules and sign-in policies: as pictures, and the step between a form and
// saving it, which needs a browser.
//
// The files run in the order of their names, and this one has to run before requests.e2e.mjs: that
// one adds an approval policy, and from then on nobody gets into a group of administrators without
// an approved request.
const button = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page) => page.locator("h1");

/** The step that says what a change does, which takes the place of the form. */
async function check(page) {
    await button(page, "Show what it does").click();
    await ready(page.locator("#check-title"));
    // It is read out, and the keyboard goes on from there.
    await expect(page.locator("#check-title")).toBeFocused();
}

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Access rules", async ({ page, request }) => {
    test.setTimeout(240_000);
    const { idmAdmin, admin } = await administrators(request);
    await createPerson(idmAdmin, "rosa.keller", "Rosa Keller");
    const secret = await setCredentials(idmAdmin, "rosa.keller");
    await admin.addMembers("idm_access_control_admins", ["rosa.keller"]);
    await signIn(page, "rosa.keller", PASSWORD, secret);

    await page.goto("/ui/admin/access_rules");
    await expect(heading(page)).toHaveText(/^\d+ access rules say who may do what$/);
    await picture(page, "access-rules");
    await page.goto("/ui/admin/access_rules?q=idm_acp_application_manage");
    await page.getByRole("link", { name: "idm_acp_application_manage", exact: true }).click();
    await expect(heading(page)).toHaveText("idm_acp_application_manage applies, without conditions");
    const rule = new URL(page.url()).pathname;
    await expect(button(page, "Show what it does")).toHaveCount(0);
    await picture(page, "access-rule-locked");

    await unlock(page, PASSWORD, secret, { path: rule, link: "Unlock" });
    await page.goto(rule);
    await page.locator("#confirm-recent").check();
    await page.locator("#max_age").fill("10");
    await page.locator("#until").fill("2033-05-31T18:00");
    await picture(page, "access-rule-form");

    await page.locator("#max_age").fill("0");
    await button(page, "Show what it does").click();
    await expect(page.getByText("Nobody can ever meet 0.")).toBeVisible();
    await expect(page.locator("#max_age")).toBeFocused();
    await ready(page.locator("#max_age"));
    await picture(page, "access-rule-form-refused");
    await page.locator("#max_age").fill("10");
    await expect(page.locator("#until")).toHaveValue("2033-05-31T18:00");
    await check(page);
    await expect(page.locator("#check-effect")).toContainText("gives less access than now");
    await expect(page.locator("#check-warnings")).toContainText("another identity provider never meet this");
    await picture(page, "access-rule-check");
    // Going back loses nothing.
    await button(page, "Back").click();
    await ready(page.locator("#max_age"));
    await expect(page.locator("#max_age")).toHaveValue("10");
    await expect(page.locator("#until")).toHaveValue("2033-05-31T18:00");
    await check(page);
    await button(page, "Save").click();
    await expect(heading(page)).toHaveText("idm_acp_application_manage applies, with conditions");
    await expect(page.getByText("The conditions were saved.")).toBeVisible();
    await picture(page, "access-rule");

    await page.goto("/ui/admin/access_rules?q=idm_acp_acp_manage");
    await page.getByRole("link", { name: "idm_acp_acp_manage", exact: true }).click();
    await expect(page.locator("#rule-protected")).toBeVisible();
    await picture(page, "access-rule-protected");
    await page.goto("/ui/admin/access_rule/11111111-1111-4111-8111-111111111111/view");
    await picture(page, "access-rule-missing");
});

// The server of this test has no other identity provider, and an anonymous session is as limited. Only
// here does it get rights.
test("A session that can only read", async ({ page, context, request }) => {
    const { admin } = await administrators(request);
    await admin.addMembers("idm_access_control_admins", ["anonymous"]);
    const value = await readOnlyToken(request);
    await context.addCookies([
        { name: "bearer", value, domain: "localhost", path: "/", secure: true, httpOnly: true, sameSite: "Lax" },
    ]);
    await page.goto("/ui/admin/access_rules?q=idm_acp_application_manage");
    await page.getByRole("link", { name: "idm_acp_application_manage", exact: true }).click();
    await expect(page.getByText("Read only.")).toBeVisible();
    await expect(page.getByRole("link", { name: "Unlock" })).toHaveCount(0);
    await expect(button(page, "Show what it does")).toHaveCount(0);
    await picture(page, "access-rule-read-only");
});

test("Sign-in policies", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin } = await administrators(request);
    await createPerson(idmAdmin, "jonas.weber", "Jonas Weber");
    const secret = await setCredentials(idmAdmin, "jonas.weber");
    await idmAdmin.addMembers("idm_oauth2_admins", ["jonas.weber"]);
    await createGroup(idmAdmin, "contract_staff", { member: ["jonas.weber"] });
    await appWithPolicy(idmAdmin, "payroll", "Payroll", {
        sign_in_policy_credential_type_minimum: ["passkey"],
        sign_in_policy_max_auth_age: ["3600"],
    });
    await signIn(page, "jonas.weber", PASSWORD, secret);

    await test.step("Add one for an app", async () => {
        const app = `/ui/admin/oauth2/${await idmAdmin.uuid("oauth2", "payroll")}/view`;
        await unlock(page, PASSWORD, secret, { path: app, link: "Unlock" });
        await page.goto(app);
        await expect(page.locator("#client-policies")).toContainText("payroll_policy");
        await picture(page, "oauth2-client-policies");
        await page.getByRole("link", { name: "Add sign-in policy" }).click();
        await expect(page.locator("#name")).toBeFocused();
        await expect(page.locator("#clients")).toHaveValue("payroll");
        await picture(page, "sign-in-policy-new");

        await page.locator("#name").fill("payroll_contract_staff");
        await page.locator("#description").fill("Agreed with the works council.");
        await page.locator("#groups").fill("contract_staff");
        await page.locator("#minimum").selectOption("mfa");
        await page.locator("#networks").fill("10.20.0.0/16\n10.30.0.0/33");
        await page.locator("#windows").fill("mon-fri 07:00-19:00");
        await button(page, "Add sign-in policy").click();
        await expect(page.getByText("Invalid network '10.30.0.0/33'")).toBeVisible();
        await expect(page.locator("#networks")).toBeFocused();
        await expect(page.locator("#networks")).toHaveValue("10.20.0.0/16\n10.30.0.0/33");
        await expect(page.locator("#minimum")).toHaveValue("mfa");
        await picture(page, "sign-in-policy-new-refused");
        await ready(page.locator("#networks"));
        await page.locator("#networks").fill("10.20.0.0/16\n10.30.0.0/16");
        await button(page, "Add sign-in policy").click();
        await expect(heading(page)).toHaveText("payroll_contract_staff only reports, and refuses nobody");
        await picture(page, "sign-in-policy-reports");
    });
    const policy = new URL(page.url()).pathname;

    await test.step("Enforce it", async () => {
        const dialog = page.locator("#enforceModal");
        await button(page, "Enforce").click();
        await expect(button(dialog, "Cancel")).toBeFocused();
        await expect(dialog).toContainText("You are in one of these groups");
        await expect(dialog).toContainText("which is in none of these networks");
        await expect(dialog).toContainText("If all these groups are deleted, the policy is for everyone.");
        await picture(page, "sign-in-policy-enforce", { wholePage: false });
        await button(dialog, "Cancel").click();
        await expect(dialog).toBeHidden();
        await expect(page.locator("#policy-trial")).toBeVisible();
        await button(page, "Enforce").click();
        await expect(button(dialog, "Cancel")).toBeFocused();
        await button(dialog, "Enforce").click();
        await expect(heading(page)).toHaveText("payroll_contract_staff refuses sign-ins that don't meet it");
        await picture(page, "sign-in-policy");
    });

    await test.step("Change it", async () => {
        await page.getByRole("link", { name: "Change", exact: true }).click();
        await expect(heading(page)).toHaveText("Change payroll_contract_staff");
        await picture(page, "sign-in-policy-edit");
        await page.locator("#groups").fill("");
        await page.locator("#minimum").selectOption("passkey");
        await check(page);
        await expect(page.locator("#check-effect")).toHaveText("The policy refuses more sign-ins than now.");
        await expect(page.locator("#check-warnings")).toContainText("This is for everyone, and for you too.");
        await expect(page.locator("#check-lines > div")).toHaveCount(2);
        await picture(page, "sign-in-policy-check");
        // Going back loses nothing, also not the lines of a field.
        await button(page, "Back").click();
        await ready(page.locator("#networks"));
        await expect(page.locator("#networks")).toHaveValue("10.20.0.0/16\n10.30.0.0/16");
        await expect(page.locator("#minimum")).toHaveValue("passkey");
        await page.locator("#groups").fill("contract_staff");
        await check(page);
        await button(page, "Save").click();
        await expect(page).toHaveURL(new RegExp(`${policy}\\?done=saved$`));
        await expect(page.locator("#policy-summary")).toContainText("members of contract_staff need a passkey");
    });

    await test.step("The list, and the other pages", async () => {
        await page.goto("/ui/admin/sign_in_policies");
        await expect(page.locator("#sign-in-policies")).toContainText("payroll_contract_staff");
        await picture(page, "sign-in-policies");
        await page.goto("/ui/admin/sign_in_policies?q=nothing-has-this-name");
        await picture(page, "sign-in-policies-none");
        await page.goto("/ui/admin/sign_in_policy/11111111-1111-4111-8111-111111111111/view");
        await picture(page, "sign-in-policy-missing");
    });

    await test.step("Delete it", async () => {
        await page.goto(policy);
        const dialog = page.locator("#deleteModal");
        await button(page, "Delete policy").click();
        await expect(button(dialog, "Cancel")).toBeFocused();
        await picture(page, "sign-in-policy-delete", { wholePage: false });
        await button(dialog, "Delete policy").click();
        await expect(page.getByText("The sign-in policy was deleted.")).toBeVisible();
        await expect(page.locator("#sign-in-policies")).not.toContainText("payroll_contract_staff");
    });
});
