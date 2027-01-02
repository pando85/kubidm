import { expect, test } from "../guide/playwright.mjs";
import { administrators, createPerson, PASSWORD, setCredentials } from "./seed.mjs";
import { picture, ready, signIn, unlock } from "./steps.mjs";

// The pages for outside identity providers, and the link of a person to one. No provider is ever
// asked: the addresses lead nowhere, or to this server.
//
// The files run in the order of their names, and this one has to run before requests.e2e.mjs: that
// one adds an approval policy, and from then on nobody gets into a group of administrators without
// an approved request.
const SECRET = "the-secret-of-the-partner";
const button = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page) => page.locator("h1");

/** Open a dialog, and wait until it works. */
async function dialog(page, name, modal) {
    await button(page, name).click();
    const opened = page.locator(modal);
    await expect(opened.locator("[autofocus]")).toBeFocused();
    return opened;
}

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Identity providers", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin, admin } = await administrators(request);
    await createPerson(idmAdmin, "clara.vogt", "Clara Vogt");
    await createPerson(idmAdmin, "emil.sand", "Emil Sand");
    const secret = await setCredentials(idmAdmin, "clara.vogt");
    await idmAdmin.addMembers("idm_people_admins", ["clara.vogt"]);
    await idmAdmin.addMembers("idm_oauth2_account_admins", ["clara.vogt"]);
    await admin.addMembers("idm_oauth2_client_admins", ["clara.vogt"]);
    const person = `/ui/admin/person/${await idmAdmin.uuid("person", "emil.sand")}/view`;
    await signIn(page, "clara.vogt", PASSWORD, secret);

    await test.step("Add one", async () => {
        await page.goto("/ui/admin/providers");
        await expect(heading(page)).toHaveText("You can see no identity providers");
        await picture(page, "providers-none");
        await unlock(page, PASSWORD, secret, { path: "/ui/admin/provider/new", link: "Unlock" });
        await page.goto("/ui/admin/provider/new");
        await expect(page.locator("#name")).toBeFocused();
        await picture(page, "provider-new");

        await page.locator("#name").fill("partner_company");
        await page.locator("#display_name").fill("Partner Company");
        await page.locator("#description").fill("For the people of the shared project.");
        await page.locator("#client_id").fill("kubidm");
        await page.locator("#client_secret").fill(SECRET);
        await page.locator("#issuer").fill("https://login.partner.example");
        await page.locator("#authorisation_endpoint").fill("https://login.partner.example/authorize");
        await page.locator("#token_endpoint").fill("http://login.partner.example/token");
        await page.locator("#jwks_uri").fill("https://login.partner.example/keys");
        await button(page, "Add identity provider").click();
        await expect(page.getByText("The address has to start with https://.")).toBeVisible();
        await expect(page.locator("#token_endpoint")).toBeFocused();
        // The server never sends the secret back, and it doesn't have to be typed again.
        await expect(page.locator("#client_secret")).toHaveValue(SECRET);
        expect(await page.content()).not.toContain(SECRET);
        await picture(page, "provider-new-refused");
        await ready(page.locator("#token_endpoint"));
        await page.locator("#token_endpoint").fill("https://login.partner.example/token");
        await button(page, "Add identity provider").click();
        await expect(heading(page)).toHaveText("Nobody signs in through partner_company yet");
        await picture(page, "provider-added");
    });
    const provider = new URL(page.url()).pathname;

    await test.step("Link a person", async () => {
        await page.goto(person);
        await expect(page.locator("#person-sign-in")).toContainText("No identity provider.");
        await picture(page, "person-not-linked");
        const link = await dialog(page, "Link to a provider", "#linkModal");
        await picture(page, "person-link", { wholePage: false });
        await link.locator("#link-login-name").fill("emil@partner.example");
        await link.locator("#link-subject").fill("7d1f0c52");
        await button(link, "Link").click();
        await expect(page.locator("#person-sign-in")).toContainText("7d1f0c52");
        await expect(button(page, "Link to a provider")).toHaveCount(0);
        await picture(page, "person-linked");
    });

    await test.step("Look at it, and change it", async () => {
        await page.goto("/ui/admin/providers");
        await expect(page.locator("#identity-providers")).toContainText("Sign in with Partner Company");
        await picture(page, "providers");
        await page.goto(provider);
        await expect(heading(page)).toHaveText("1 person signs in through partner_company");
        await picture(page, "provider");
        const linked = await dialog(page, "Delete provider", "#deleteModal");
        await expect(linked).toContainText("1 person signs in through it.");
        await expect(button(linked, "Delete provider")).toHaveCount(0);
        await picture(page, "provider-delete-linked", { wholePage: false });
        await button(linked, "Close").click();
        await expect(linked).toBeHidden();

        // What was typed is gone when the dialog is closed.
        let replace = await dialog(page, "Replace secret", "#secretModal");
        await replace.locator("#new-client-secret").fill("half-of-a-sec");
        await button(replace, "Cancel").click();
        await expect(replace).toBeHidden();
        replace = await dialog(page, "Replace secret", "#secretModal");
        await expect(replace.locator("#new-client-secret")).toHaveValue("");
        await picture(page, "provider-secret", { wholePage: false });
        await replace.locator("#new-client-secret").fill("another-secret");
        await button(replace, "Replace secret").click();
        await expect(page.getByText("Saved.")).toBeVisible();

        await page.getByRole("link", { name: "Change", exact: true }).click();
        await expect(heading(page)).toHaveText("Change partner_company");
        await expect(page.locator("#client_secret")).toHaveCount(0);
        await picture(page, "provider-edit");
        await page.goto("/ui/admin/provider/11111111-1111-4111-8111-111111111111/view");
        await picture(page, "provider-missing");
    });

    await test.step("Unlink the person, and delete it", async () => {
        await page.goto(person);
        const unlink = await dialog(page, "Unlink", "#unlinkModal");
        await picture(page, "person-unlink", { wholePage: false });
        await button(unlink, "Unlink").click();
        await expect(page.locator("#person-sign-in")).toContainText("No identity provider.");

        await page.goto(provider);
        const remove = await dialog(page, "Delete provider", "#deleteModal");
        await picture(page, "provider-delete", { wholePage: false });
        await button(remove, "Delete provider").click();
        await expect(page.getByText("The identity provider was deleted.")).toBeVisible();
        await expect(page.getByText("partner_company")).toHaveCount(0);
    });
});
