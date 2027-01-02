import { expect, test } from "../guide/playwright.mjs";
import { administrators } from "./seed.mjs";
import { picture } from "./steps.mjs";

// The "Sign in with ..." buttons of the login page. The providers don't exist, so the browser gets no
// further than the address it is sent to. The Rust tests sign in with a real one.
//
// The providers are deleted at the end: providers.e2e.mjs begins with an empty list, and the login
// page is on the pictures of other files.
const SITE = "https://login.partner.example";
const buttons = (page) => page.locator("#login-providers button");

/** Returns the uuid. Without a `displayName` the provider has no button. */
async function addProvider(admin, name, displayName) {
    await admin.post("/v1/federation/oauth2", {
        attrs: {
            class: ["oauth2_federation", "object"],
            name: [name],
            oauth2_client_id: ["kubidm"],
            oauth2_client_secret: ["a-secret-for-tests"],
            oauth2_issuer: [SITE],
            oauth2_authorisation_endpoint: [`${SITE}/authorize`],
            oauth2_token_endpoint: [`${SITE}/token`],
            oauth2_jwks_uri: [`${SITE}/keys`],
            ...(displayName && { oauth2_display_name: [displayName] }),
        },
    });
    return (await admin.get(`/v1/federation/oauth2/${name}`)).attrs.uuid[0];
}

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

test("Sign in with another service", async ({ page, request }) => {
    test.setTimeout(180_000);
    const { admin } = await administrators(request);
    const added = [];
    const add = async (name, displayName) => {
        const uuid = await addProvider(admin, name, displayName);
        added.push(name);
        return uuid;
    };

    try {
        await test.step("Without a display name there is no button", async () => {
            await add("quiet_partner");
            await page.goto("/ui/login");
            await expect(page.locator("#username")).toBeFocused();
            await expect(page.locator("#login-providers")).toHaveCount(0);
            await picture(page, "login-providers-none");
        });

        await test.step("One button", async () => {
            const uuid = await add("example_corp", "Example Corp");
            await page.goto("/ui/login");
            await expect(buttons(page)).toHaveText(["Sign in with Example Corp"]);
            await expect(buttons(page)).toHaveAttribute("value", uuid);
            // The username still comes first.
            await expect(page.locator("#username")).toBeFocused();
            await picture(page, "login-providers-one");
        });

        await test.step("Several, one of them with a long name", async () => {
            await add("north_library", "Library of the University of the Far North and its Partners");
            await add("zebra", "Zebra <b>& Sons</b>");
            await page.goto("/ui/login");
            await expect(buttons(page)).toHaveText([
                "Sign in with Example Corp",
                "Sign in with Library of the University of the Far North and its Partners",
                "Sign in with Zebra <b>& Sons</b>",
            ]);
            await picture(page, "login-providers-several");
        });

        // The browser may stay busy with the page of the provider, which it can't load. What comes after
        // it is in another tab, so that nothing interrupts it: an answer of the provider works once.
        const back = await page.context().newPage();
        back.on("pageerror", (error) => pageErrors.push(error.message));

        await test.step("The button leads to the provider, which refuses", async () => {
            // This fails as well if the content security policy of the page stops the redirect.
            const leaves = page.waitForRequest((sent) => sent.url().startsWith(`${SITE}/authorize?`));
            await buttons(page).first().click();
            const asked = new URL((await leaves).url()).searchParams;
            expect(asked.get("code_challenge_method")).toBe("S256");
            expect(asked.has("login_hint")).toBe(false);

            const answer = new URLSearchParams({ error: "access_denied", state: asked.get("state") });
            await back.goto(`/ui/login/oauth2_landing?${answer}`);
            await expect(back.getByRole("alert")).toContainText("The other service did not sign you in.");
            await picture(back, "login-provider-error");
        });

        await test.step("The provider knows them, but nobody here is linked", async () => {
            await back.goto("/ui/_lab/provider_refused");
            await expect(back.getByRole("alert")).toContainText("You can't sign in with that service here.");
            await picture(back, "login-provider-refused");
        });
    } finally {
        for (const name of added) await admin.delete(`/v1/federation/oauth2/${name}`);
    }
});
