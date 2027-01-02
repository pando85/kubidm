import { expect, test } from "../guide/playwright.mjs";
import { administrators, createGroup, createPerson, PASSWORD, setCredentials } from "./seed.mjs";
import { startTarget } from "./scim_mock.mjs";
import { confirm, picture, ready, signIn, unlock } from "./steps.mjs";

// The pages for people, groups, OAuth2 clients, SCIM targets and the server as pictures, and the dialogs, which need a browser.
const button = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page) => page.locator("h1");

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

/** Open a dialog, take its picture, and leave it with the button that changes nothing. */
async function lookAtDialog(page, opener, id, name, stay = "Keep") {
    await opener.click();
    const dialog = page.locator(id);
    await expect(button(dialog, stay)).toBeFocused();
    await picture(page, name, { wholePage: false });
    await button(dialog, stay).click();
    await expect(dialog).toBeHidden();
}

test("People and groups", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin } = await administrators(request);
    for (const [name, displayname] of [
        ["pat.admin", "Pat Admin"],
        ["salma.haddad", "Salma Haddad"],
        ["milo.ferreira", "Milo Ferreira"],
    ]) {
        await createPerson(idmAdmin, name, displayname);
    }
    const secret = await setCredentials(idmAdmin, "pat.admin");
    for (const group of ["idm_people_admins", "idm_group_admins"]) {
        await idmAdmin.addMembers(group, ["pat.admin"]);
    }
    await createGroup(idmAdmin, "office_vienna", { description: ["Doors and printers of the office in Vienna."] });
    await idmAdmin.addMembers("office_vienna", ["salma.haddad"]);
    await createGroup(idmAdmin, "travel_desk", { description: ["Books trips for others."] });
    for (const name of ["office_vienna", "travel_desk"]) {
        await idmAdmin.post(`/v1/group/${name}/_attr/class`, ["time_bounded_grant"]);
    }
    await idmAdmin.post("/v1/group/office_vienna/_time_bounded_member", {
        member: "milo.ferreira",
        valid_until: new Date(Date.now() + 14 * 86_400_000).toISOString(),
    });
    const person = `/ui/admin/person/${await idmAdmin.uuid("person", "salma.haddad")}/view`;
    const group = `/ui/admin/group/${await idmAdmin.uuid("group", "office_vienna")}/view`;

    await signIn(page, "pat.admin", PASSWORD, secret);

    await test.step("Lists", async () => {
        for (const [name, path] of [
            ["people", "/ui/admin/persons"],
            ["people-none", "/ui/admin/persons?q=nobody-has-this-name"],
            ["groups", "/ui/admin/groups"],
            ["group-missing", "/ui/admin/group/11111111-1111-4111-8111-111111111111/view"],
        ]) {
            await page.goto(path);
            await picture(page, name);
        }
    });

    await test.step("Before and after unlocking", async () => {
        await page.goto(person);
        await expect(button(page, "Delete person")).toHaveCount(0);
        await picture(page, "person-locked");
        await unlock(page, PASSWORD, secret);
        await page.goto(person);
        await picture(page, "person");
        await lookAtDialog(page, button(page, "Delete person"), "#deleteModal", "person-delete");
    });

    await test.step("Add to a group", async () => {
        const dialog = page.locator("#groupModal");
        const name = dialog.locator("#group-name");
        await button(page, "Add to a group").click();
        await expect(name).toBeFocused();
        await picture(page, "person-group-add", { wholePage: false });
        await name.fill("no_such_group");
        await button(dialog, "Add to group").click();
        await expect(dialog.getByText("No group has this name.")).toBeVisible();
        await picture(page, "person-group-refused", { wholePage: false });
        await name.fill("travel_desk");
        const inThreeDays = new Date(Date.now() + 3 * 86_400_000).toISOString();
        await dialog.locator("#group-until").fill(inThreeDays.slice(0, 10));
        await button(dialog, "Add to group").click();
        await expect(dialog).toBeHidden();
        await expect(page.locator("#groups-title")).toBeFocused();
        await expect(page.locator(".k-band")).toContainText("One membership ends on");
        await expect(heading(page)).toContainText("belongs to 4 groups");
        await expect(page.locator("aside")).toContainText("lose 4 groups and every app");
        await expect(page.locator("#groups-status")).toContainText("Salma Haddad was added to travel_desk until");
        await picture(page, "person-group-added");

        // The dialog is empty the next time, and Escape changes nothing.
        await ready(button(page, "Add to a group"));
        await button(page, "Add to a group").click();
        await expect(name).toBeFocused();
        await expect(name).toHaveValue("");
        await page.keyboard.press("Escape");
        await expect(dialog).toBeHidden();
    });

    await test.step("Reset link", async () => {
        await button(page, "Create reset link").click();
        await expect(page.locator("#reset-title")).toBeFocused();
        await expect(page.locator("#reset-link")).toContainText("/ui/reset?token=");
        await expect(page.locator('[data-copy="reset-link"]')).toBeVisible();
        await picture(page, "person-reset-link");
        expect(new URL(page.url()).search).toBe("");
        const kept = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
        expect(kept).not.toContain("token=");
        // It is gone after leaving the page.
        await page.goto("/ui/admin/persons");
        await page.goBack();
        await expect(heading(page)).toContainText("Salma Haddad");
        await expect(page.locator("#reset-link")).toHaveCount(0);
    });

    await test.step("Add a person", async () => {
        await page.goto("/ui/admin/person/new");
        await picture(page, "person-new");
        await page.locator("#name").fill("salma.haddad");
        await page.locator("#display_name").fill("Salma H.");
        await button(page, "Add person").click();
        await expect(page.getByText("Someone already uses salma.haddad.")).toBeVisible();
        await picture(page, "person-new-error");
        await page.locator("#name").fill("aoife.brennan");
        await page.locator("#display_name").fill("Aoife Brennan");
        await button(page, "Add person").click();
        await expect(page.getByText("Aoife Brennan has an account now.")).toBeVisible();
        await picture(page, "person-added");
    });

    await test.step("A group and its members", async () => {
        await page.goto(group);
        await picture(page, "group");
        await page.locator("#add-member-input").fill("nobody.here");
        await button(page, "Add member").click();
        await expect(page.locator("#add-member-refusal .k-note")).toBeVisible();
        await picture(page, "group-member-refused");
        await lookAtDialog(page, button(page, "Remove Salma Haddad"), "#removeModal", "group-member-remove");
        await lookAtDialog(page, button(page, "Delete group"), "#deleteModal", "group-delete");

        await button(page, "Remove Salma Haddad").click();
        await page.locator("#removeModal").getByRole("button", { name: "Remove", exact: true }).click();
        await expect(button(page, "Remove Salma Haddad")).toHaveCount(0);
        await expect(page.locator("#members-title")).toBeFocused();
        await expect(heading(page)).toContainText("1 member");

        await page.goto(group.replace("/view", "/edit"));
        await picture(page, "group-edit");
        await page.goto("/ui/admin/group/new");
        await picture(page, "group-new");
    });
});

test("OAuth2 clients", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin } = await administrators(request);
    await createPerson(idmAdmin, "lena.oduya", "Lena Oduya");
    const secret = await setCredentials(idmAdmin, "lena.oduya");
    await idmAdmin.addMembers("idm_oauth2_admins", ["lena.oduya"]);
    for (const name of ["wiki_editors", "wiki_readers"]) await createGroup(idmAdmin, name);
    const client = (kind, name, displayname, attrs = {}) =>
        idmAdmin.post(`/v1/oauth2/${kind}`, {
            attrs: {
                name: [name],
                displayname: [displayname],
                oauth2_rs_origin_landing: [`https://${name}.example.com/`],
                ...attrs,
            },
        });
    await client("_basic", "team_wiki", "Team Wiki", { oauth2_allow_insecure_client_disable_pkce: ["true"] });
    await client("_public", "phone_app", "Phone App");
    const wiki = "/v1/oauth2/team_wiki";
    for (const address of ["https://team_wiki.example.com/oauth2/callback", "app://com.example.team-wiki"]) {
        await idmAdmin.post(`${wiki}/_attr/oauth2_rs_origin`, [address]);
    }
    await idmAdmin.post(`${wiki}/_scopemap/wiki_editors`, ["openid", "profile", "email", "groups"]);
    await idmAdmin.post(`${wiki}/_scopemap/wiki_readers`, ["openid", "profile"]);
    await idmAdmin.post(`${wiki}/_sup_scopemap/wiki_editors`, ["wiki_write"]);
    await idmAdmin.post(`${wiki}/_claimmap/wiki_role/wiki_editors`, ["editor", "reviewer"]);
    const stored = await idmAdmin.get(`${wiki}/_basic_secret`);
    const uuid = await idmAdmin.uuid("oauth2", "team_wiki");
    const view = `/ui/admin/oauth2/${uuid}/view`;
    const secretCard = page.locator("#secret-card");
    let locked;

    await signIn(page, "lena.oduya", PASSWORD, secret);

    await test.step("List", async () => {
        await page.goto("/ui/admin/oauth2");
        await picture(page, "oauth2-clients");
        await page.goto("/ui/admin/oauth2?q=nothing-has-this-name");
        await picture(page, "oauth2-clients-none");
        await page.goto("/ui/admin/oauth2/11111111-1111-4111-8111-111111111111/view");
        await picture(page, "oauth2-client-missing");
    });

    await test.step("Before and after unlocking", async () => {
        await page.goto("/ui/admin/oauth2?q=team");
        await page.getByRole("link", { name: "Team Wiki" }).click();
        await expect(heading(page)).toContainText("Team Wiki is open to 2 groups");
        await expect(button(page, "Show secret")).toHaveCount(0);
        await picture(page, "oauth2-client-locked");
        locked = await page.context().cookies();
        await unlock(page, PASSWORD, secret);
        await page.goto(view);
        expect(await page.content()).not.toContain(stored);
        await picture(page, "oauth2-client");
        await lookAtDialog(page, button(page, "Delete client"), "#deleteModal", "oauth2-client-delete");
    });

    await test.step("Secret", async () => {
        await ready(button(page, "Show secret"));
        await button(page, "Show secret").click();
        await expect(page.locator("#secret-title")).toBeFocused();
        await expect(page.locator("#client-secret")).toHaveText(stored);
        await expect(secretCard.locator('[data-copy="client-secret"]')).toBeVisible();
        await picture(page, "oauth2-client-secret");
        expect(page.url()).not.toContain(stored);
        const kept = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
        expect(kept).not.toContain(stored);
        // A browser that keeps the page for Back gets it without the secret.
        await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
        expect(await page.content()).not.toContain(stored);
        // It is gone after leaving the page.
        await page.goto("/ui/admin/oauth2");
        await page.goBack();
        await expect(heading(page)).toContainText("Team Wiki");
        await expect(page.locator("#client-secret")).toHaveCount(0);
    });

    await test.step("A public client that nobody can use", async () => {
        await page.goto(`/ui/admin/oauth2/${await idmAdmin.uuid("oauth2", "phone_app")}/view`);
        await expect(heading(page)).toContainText("nobody yet");
        await expect(secretCard).toHaveCount(0);
        await picture(page, "oauth2-client-public");
        await button(page, "Delete client").click();
        await page.locator("#deleteModal").getByRole("button", { name: "Delete client", exact: true }).click();
        await expect(page.getByText("The OAuth2 client was deleted.")).toBeVisible();
        await expect(page.getByRole("link", { name: "Phone App" })).toHaveCount(0);
        await picture(page, "oauth2-client-deleted");
    });

    await test.step("Add a client", async () => {
        await page.goto("/ui/admin/oauth2");
        await page.getByRole("link", { name: "Add OAuth2 client" }).click();
        await expect(page.locator("#display_name")).toBeFocused();
        await picture(page, "oauth2-client-new");
        await page.locator("#display_name").fill("Photo Library");
        await page.locator("#name").fill("photo_library");
        await page.locator("#landing").fill("https://photos.example.com");
        await page.locator("#redirects").fill("https://photos.example.com/callback\nphotos.example.com/mobile");
        await page.locator("#group").fill("wiki_readers");
        await button(page, "Add OAuth2 client").click();
        await expect(page.getByText("photos.example.com/mobile is not a full address.")).toBeVisible();
        await expect(page.locator("#redirects")).toBeFocused();
        await picture(page, "oauth2-client-new-error");
        await page.locator("#redirects").fill("https://photos.example.com/callback\napp://com.example.photos");

        // As if the unlocked time had ended. Unlocking in a new tab keeps what was entered.
        await ready(button(page, "Add OAuth2 client"));
        await page.context().addCookies(locked);
        await button(page, "Add OAuth2 client").click();
        const unlockHere = page.getByRole("link", { name: "Unlock in a new tab" });
        await expect(unlockHere).toBeVisible();
        await picture(page, "oauth2-client-new-locked");
        const [tab] = await Promise.all([page.waitForEvent("popup"), unlockHere.click()]);
        await confirm(tab, PASSWORD, secret);
        await tab.close();
        await expect(page.locator("#name")).toHaveValue("photo_library");
        await button(page, "Add OAuth2 client").click();
        await expect(page.getByText("The client was added.")).toBeVisible();
        await expect(heading(page)).toContainText("Photo Library is open to 1 group");
        await picture(page, "oauth2-client-added");
    });

    await test.step("A long name without spaces", async () => {
        await client("_basic", "long_name", "W".repeat(120));
        await page.goto(`/ui/admin/oauth2/${await idmAdmin.uuid("oauth2", "long_name")}/view`);
        await expect(button(page, "Show secret")).toBeVisible();
        for (const width of [320, 390, 1280]) {
            await page.setViewportSize({ width, height: 800 });
            const tooWide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            expect(tooWide, `at ${width}`).toBeLessThanOrEqual(0);
        }
    });
});

test("Lists that need an unlocked session", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin, admin } = await administrators(request);
    for (const [name, displayname] of [
        ["nadia.fischer", "Nadia Fischer"],
        ["ivo.petrov", "Ivo Petrov"],
    ]) {
        await createPerson(idmAdmin, name, displayname);
    }
    const secret = await setCredentials(idmAdmin, "nadia.fischer");
    await idmAdmin.addMembers("idm_people_pii_read", ["nadia.fischer"]);
    await admin.addMembers("idm_access_control_admins", ["nadia.fischer"]);
    const person = `/ui/admin/person/${await idmAdmin.uuid("person", "ivo.petrov")}/view`;
    const offer = page.getByText("You may see more here after you confirm that it's you.");
    const lists = [
        ["people", "/ui/admin/persons"],
        ["groups", "/ui/admin/groups"],
    ];

    // What lets her read people and groups. No built-in rule has a condition, so a site sets it.
    const rules = [
        "idm_acp_people_read",
        "idm_acp_people_pii_read",
        "idm_acp_group_read",
        "idm_acp_group_entry_managed_by_modify",
    ];
    const setCondition = (...condition) =>
        admin.post("/v1/raw/modify", {
            filter: { or: rules.map((name) => ({ eq: ["name", name] })) },
            modlist: { mods: [{ purged: "acp_require_reauth" }, ...condition] },
        });
    await setCondition({ present: ["acp_require_reauth", "true"] });
    try {
        await signIn(page, "nadia.fischer", PASSWORD, secret);

        await test.step("Before unlocking", async () => {
            // Until the server has written the new session, it can't be unlocked.
            await expect(async () => {
                await page.goto("/ui/admin/persons");
                await expect(offer).toBeVisible({ timeout: 1000 });
            }).toPass({ timeout: 30_000 });
            for (const [name, path] of lists) {
                await page.goto(path);
                await expect(offer).toBeVisible();
                await expect(page.locator("main")).not.toContainText("Ivo Petrov");
                await picture(page, `${name}-list-locked`);
            }
            await page.goto("/ui/admin/persons?q=ivo");
            await expect(page.getByText("Nobody matches")).toBeVisible();
            await expect(offer).toBeVisible();
            await picture(page, "people-list-locked-none");
            await page.goto(person);
            await expect(heading(page)).not.toContainText("Ivo Petrov");
            await expect(offer).toBeVisible();
            await picture(page, "person-missing-locked");
        });

        await test.step("After unlocking", async () => {
            await unlock(page, PASSWORD, secret, { path: "/ui/admin/persons?q=ivo", link: "Unlock" });
            await expect(page).toHaveURL(/\/ui\/admin\/persons\?q=ivo$/);
            await expect(page.locator("#persons")).toContainText("Ivo Petrov");
            for (const [name, path] of lists) {
                await page.goto(path);
                await expect(page.locator("main table")).toBeVisible();
                await expect(offer).toHaveCount(0);
                await picture(page, `${name}-list-unlocked`);
            }
            await page.goto(person);
            await expect(heading(page)).toContainText("Ivo Petrov");
        });
    } finally {
        // The other tests use the same server.
        await setCondition();
    }
});

test("SCIM targets", async ({ page, request }) => {
    test.setTimeout(420_000);
    const { idmAdmin, admin } = await administrators(request);
    for (const [name, displayname] of [
        ["leena.koski", "Leena Koski"],
        ["bruno.reyes", "Bruno Reyes"],
        ["anouk.meijer", "Anouk Meijer"],
    ]) {
        await createPerson(idmAdmin, name, displayname);
    }
    const secret = await setCredentials(idmAdmin, "leena.koski");
    await createGroup(idmAdmin, "wiki_accounts", { member: ["bruno.reyes", "anouk.meijer"] });
    await createGroup(idmAdmin, "wiki_moderators", { member: ["bruno.reyes"] });
    await admin.addMembers("idm_scim_provisioning_admins", ["leena.koski"]);
    await signIn(page, "leena.koski", PASSWORD, secret);

    const wiki = await startTarget();
    const broken = await startTarget({
        error: `The licence has <b>no seats</b> left. See https://example.com/ \u202eereh\u202c ${"W".repeat(140)}`,
    });
    const longName = "another_target_whose_name_is_much_longer_than_a_phone_is_wide";
    const create = async (name, address) => {
        await admin.post("/v1/scim_target", { attrs: { name: [name], scim_target_url: [address] } });
        return `/ui/admin/scim_target/${await admin.uuid("scim_target", name)}/view`;
    };
    const set = (name, attr, value) => admin.post(`/v1/scim_target/${name}/_attr/${attr}`, [value]);
    const setToken = (name) => admin.put(`/v1/scim_target/${name}/_bearer_token`, "browser-test-token");
    /** The server with the targets works on its own. Open the page until it has the result. */
    const until = (path, check) =>
        expect(async () => {
            await page.goto(path);
            await check({ timeout: 1000 });
        }).toPass({ timeout: 60_000 });

    try {
        await test.step("None yet", async () => {
            await page.goto("/ui/apps");
            await page.getByRole("link", { name: "Admin", exact: true }).first().click();
            await expect(page).toHaveURL(/\/ui\/admin\/scim_targets$/);
            await expect(heading(page)).toContainText("no SCIM targets");
            await picture(page, "scim-targets-none");
        });

        const path = await create("company_wiki", wiki.address);
        await set("company_wiki", "scim_target_scope_group", "wiki_accounts");
        await set("company_wiki", "scim_target_group", "wiki_moderators");
        let locked;

        await test.step("Before unlocking, and without a token", async () => {
            await page.goto("/ui/admin/scim_targets");
            await page.getByRole("link", { name: "company_wiki" }).click();
            await expect(heading(page)).toContainText("company_wiki is switched off");
            await expect(page.getByText("first confirm that it's you")).toBeVisible();
            await expect(button(page, "Start trial")).toHaveCount(0);
            await expect(page.locator("#target-no-token")).toBeVisible();
            await picture(page, "scim-target-locked");
            await setToken("company_wiki");
            locked = await page.context().cookies();
            await unlock(page, PASSWORD, secret);
            await page.goto(path);
            await expect(page.locator("#target-no-token")).toHaveCount(0);
            await picture(page, "scim-target-off");
        });

        await test.step("A trial sends nothing", async () => {
            const answer = wiki.hold();
            await button(page, "Start trial").click();
            await expect(page.getByRole("status")).toContainText("company_wiki gets nothing");
            await expect(heading(page)).toContainText("is in a trial");
            await expect(page.locator("#target-waiting")).toHaveText("No result yet");
            await picture(page, "scim-target-trial-started");
            await lookAtDialog(
                page,
                button(page, "Switch on"),
                "#onModal",
                "scim-target-switch-on-no-result",
                "Cancel",
            );
            answer();
            // Two people, a group, and who is in it.
            await until(path, (wait) => expect(page.locator("#target-waiting")).toContainText("4 changes", wait));
            await picture(page, "scim-target-trial");
            expect(wiki.reads()).toBeGreaterThan(0);
            expect(wiki.writes()).toBe(0);
        });

        await test.step("Switch it on", async () => {
            const dialog = page.locator("#onModal");
            await expect(dialog).toContainText("The trial found 4 changes to send.");
            await expect(dialog).toContainText("sent before are deactivated there");
            await lookAtDialog(page, button(page, "Switch on"), "#onModal", "scim-target-switch-on", "Cancel");

            // Somebody else makes it delete accounts while this page is open.
            await set("company_wiki", "scim_target_deprovision_delete", "true");
            await button(page, "Switch on").click();
            await button(dialog, "Switch on").click();
            await expect(dialog.getByRole("alert")).toContainText("Someone changed this target");
            await picture(page, "scim-target-switch-on-changed", { wholePage: false });
            await dialog.getByRole("link", { name: "Show it as it is now" }).click();
            await expect(dialog).toBeHidden();
            await expect(dialog).toContainText("sent before are deleted there");
            await lookAtDialog(page, button(page, "Switch on"), "#onModal", "scim-target-switch-on-delete", "Cancel");

            // As if the unlocked time had ended.
            const unlocked = await page.context().cookies();
            await button(page, "Switch on").click();
            await page.context().addCookies(locked);
            await button(dialog, "Switch on").click();
            await expect(dialog.getByRole("alert")).toContainText("First confirm that it's you.");
            await page.context().addCookies(unlocked);
            await button(dialog, "Switch on").click();
            await expect(page.getByRole("status")).toContainText("company_wiki is switched on");
            await until(path, (wait) => expect(heading(page)).toContainText("is up to date", wait));
            await picture(page, "scim-target");
            expect(wiki.names()).toEqual(["anouk.meijer", "bruno.reyes", "wiki_moderators"]);
        });

        await test.step("Compare now", async () => {
            await button(page, "Compare now").click();
            await expect(page.getByRole("status")).toContainText("You asked for a full comparison");
            await picture(page, "scim-target-asked");
        });

        await test.step("Several, and one that fails", async () => {
            const failing = await create("payroll", broken.address);
            await set("payroll", "scim_target_scope_group", "wiki_accounts");
            await set("payroll", "scim_target_deprovision_delete", "true");
            await setToken("payroll");
            await set("payroll", "scim_target_enabled", "true");
            const long = await create(
                longName,
                "https://user:not-for-a-page@long.example.com/scim/v2?key=not-for-a-page",
            );
            await until(failing, (wait) => expect(page.locator("#target-state")).toContainText("no seats", wait));
            await expect(page.locator("#target-todo")).toContainText("doesn't get changes");
            await picture(page, "scim-target-failing");
            await page.goto(long);
            expect(await page.content()).not.toContain("not-for-a-page");
            await picture(page, "scim-target-long-name");
            await page.goto("/ui/admin/scim_targets");
            await expect(heading(page)).toContainText("3 SCIM targets");
            await picture(page, "scim-targets");
        });

        await test.step("Switch it off", async () => {
            await page.goto(path);
            const off = page.locator("aside").getByRole("button", { name: "Switch off", exact: true });
            await lookAtDialog(page, off, "#offModal", "scim-target-switch-off");
            await off.click();
            await button(page.locator("#offModal"), "Switch off").click();
            await expect(page.getByRole("status")).toContainText("What it already has stays there.");
            await expect(heading(page)).toContainText("company_wiki is switched off");
            // Nothing was removed there.
            expect(wiki.names()).toHaveLength(3);
        });

        await test.step("One that is gone", async () => {
            // Also so that the page about the server, which comes next, has only its own targets.
            for (const name of ["company_wiki", "payroll", longName]) await admin.delete(`/v1/scim_target/${name}`);
            await page.goto(path);
            await expect(heading(page)).toContainText("There is no SCIM target here");
            await picture(page, "scim-target-missing");
        });
    } finally {
        wiki.stop();
        broken.stop();
    }
});

test("This server", async ({ page, request }) => {
    const { idmAdmin, admin } = await administrators(request);
    await createPerson(idmAdmin, "otis.brandt", "Otis Brandt");
    const secret = await setCredentials(idmAdmin, "otis.brandt");
    await signIn(page, "otis.brandt", PASSWORD, secret);

    await test.step("Without the right", async () => {
        await expect(page.getByRole("link", { name: "Admin", exact: true })).toHaveCount(0);
        await page.goto("/ui/admin/server");
        await expect(heading(page)).toHaveText("You can't open this page");
    });

    await test.step("With the right", async () => {
        for (const group of ["domain_admins", "idm_scim_provisioning_admins"]) {
            await admin.addMembers(group, ["otis.brandt"]);
        }
        const target = (name) =>
            admin.post("/v1/scim_target", {
                attrs: { name: [name], scim_target_url: [`https://${name}.example.com/scim/v2`] },
            });
        await target("team_chat");
        await target("a_target_whose_name_is_much_longer_than_a_phone_is_wide");
        await admin.post("/v1/scim_target/team_chat/_attr/scim_target_enabled", ["true"]);

        await page.goto("/ui/apps");
        await page.getByRole("link", { name: "Admin", exact: true }).first().click();
        await page.getByRole("navigation", { name: "Section" }).getByRole("link", { name: "This server" }).click();
        await expect(page).toHaveURL(/\/ui\/admin\/server$/);
        await expect(heading(page)).toContainText(/this server/i);
        await expect(page.locator("#server-todos")).toContainText("team_chat");
        await expect(page.locator("#server-uuid")).toHaveText(/^[0-9a-f-]{36}$/);
        await picture(page, "server");
    });
});

test("Delegations", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin, admin } = await administrators(request);
    for (const [name, displayname] of [
        ["dana.kovac", "Dana Kovač"],
        ["hugo.lindt", "Hugo Lindt"],
        ["petra.sand", "Petra Sand"],
    ]) {
        await createPerson(idmAdmin, name, displayname);
    }
    const secret = await setCredentials(idmAdmin, "dana.kovac");
    const longName = "a_group_whose_name_is_much_longer_than_a_phone_is_wide";
    for (const [name, members] of [
        ["helpdesk_lisbon", ["hugo.lindt"]],
        ["staff_lisbon", ["petra.sand"]],
        ["contractors_lisbon", []],
        [longName, []],
    ]) {
        await createGroup(idmAdmin, name);
        if (members.length) await idmAdmin.addMembers(name, members);
    }
    await idmAdmin.addMembers("idm_group_admins", ["dana.kovac"]);
    await admin.addMembers("idm_access_control_admins", ["dana.kovac"]);
    await signIn(page, "dana.kovac", PASSWORD, secret);

    await test.step("None yet", async () => {
        await page.goto("/ui/admin/groups");
        await page.getByRole("navigation", { name: "Section" }).getByRole("link", { name: "Delegations" }).click();
        await expect(heading(page)).toContainText("There are no delegations");
        await picture(page, "delegations-none");
        await page.getByRole("link", { name: "Add delegation" }).click();
        await expect(page.getByText("first confirm that it's you")).toBeVisible();
    });

    await test.step("Add one", async () => {
        await unlock(page, PASSWORD, secret);
        await page.goto("/ui/admin/delegation/new");
        await expect(page.locator("#receiver")).toBeFocused();
        await picture(page, "delegation-new");
        await page.locator("#receiver").fill("helpdesk_lisbon");
        await page.getByLabel("Reset credentials").check();
        await page.locator("#scope").fill("staff_lisbonn");
        await button(page, "Add delegation").click();
        await expect(page.getByText("No group has this name.")).toBeVisible();
        await expect(page.locator("#scope")).toBeFocused();
        await expect(page.getByLabel("Reset credentials")).toBeChecked();
        await picture(page, "delegation-new-error");
        await ready(page.locator("#scope"));
        await page.locator("#scope").fill("idm_admins");
        await button(page, "Add delegation").click();
        await expect(page.locator("#form-refusal")).toContainText("has high privilege");
        await expect(page.locator("#form-refusal")).toBeFocused();
        await expect(page.getByText("No group has this name.")).toHaveCount(0);
        await picture(page, "delegation-new-refused");
        await page.locator("#scope").fill("staff_lisbon");
        await button(page, "Add delegation").click();
        await expect(page.getByText("The delegation was added.")).toBeVisible();
        await expect(heading(page)).toContainText("helpdesk_lisbon can reset credentials in staff_lisbon");
        await picture(page, "delegation");
    });

    await test.step("Several", async () => {
        const grant = (template, receiver, scope, filter) =>
            admin.post("/v1/delegation", { template, receiver, scope, filter });
        await grant("group_admin", "helpdesk_lisbon", "contractors_lisbon", null);
        const narrow = { and: [{ pres: "mail" }, { andnot: { eq: ["memberof", "contractors_lisbon"] } }] };
        const { uuid } = await grant("user_admin", longName, "staff_lisbon", narrow);
        await page.goto("/ui/admin/delegations");
        await expect(heading(page)).toContainText("3 delegations");
        await expect(page.locator("#delegations")).toContainText("part of staff_lisbon");
        await picture(page, "delegations");
        await page.goto(`/ui/admin/delegation/${uuid}/view`);
        await expect(page.locator("#delegation-narrowed")).toContainText("Is not in contractors_lisbon");
        await picture(page, "delegation-narrowed");
        await page.goto(`/ui/admin/group/${await idmAdmin.uuid("group", "staff_lisbon")}/view`);
        await expect(page.locator("#group-delegations tbody tr")).toHaveCount(2);
        await picture(page, "delegations-of-group");
    });

    await test.step("End one", async () => {
        await page.locator("#group-delegations").getByRole("link", { name: "helpdesk_lisbon" }).click();
        await lookAtDialog(page, button(page, "End delegation"), "#endModal", "delegation-end");
        await button(page, "End delegation").click();
        await button(page.locator("#endModal"), "End delegation").click();
        await expect(page.getByText("The delegation was ended.")).toBeVisible();
        await expect(heading(page)).toContainText("2 delegations");
        await page.goBack();
        await page.reload();
        await expect(heading(page)).toHaveText("This delegation is not there");
        await picture(page, "delegation-missing");
    });
});

test("Groups with a rule", async ({ page, request }) => {
    test.setTimeout(300_000);
    const { idmAdmin } = await administrators(request);
    for (const [name, displayname] of [
        ["rita.rules", "Rita Rules"],
        ["omar.stein", "Omar Stein"],
        ["lena.park", "Lena Park"],
    ]) {
        await createPerson(idmAdmin, name, displayname);
    }
    const secret = await setCredentials(idmAdmin, "rita.rules");
    for (const group of ["idm_dyngroup_admins", "idm_group_admins", "idm_people_admins"]) {
        await idmAdmin.addMembers(group, ["rita.rules"]);
    }
    for (const [name, members] of [
        ["engineering", ["omar.stein", "lena.park"]],
        ["freelancers", ["lena.park"]],
    ]) {
        await createGroup(idmAdmin, name);
        await idmAdmin.addMembers(name, members);
    }
    await signIn(page, "rita.rules", PASSWORD, secret);
    await unlock(page, PASSWORD, secret);
    const tests = page.locator('select[name="test"]');
    const values = page.locator('input[name="value"]');

    await test.step("Add a group with a rule", async () => {
        await page.goto("/ui/admin/group/new");
        await picture(page, "group-new-with-link");
        await page.getByRole("link", { name: "Add a group with a rule" }).click();
        await expect(page.locator("#name")).toBeFocused();
        await picture(page, "rule-new");

        // Nothing was entered, so there is no rule for everyone to save.
        await page.locator("#name").fill("everyone");
        await button(page, "Write it as JSON").click();
        await expect(page.locator("#json")).toHaveValue("");
        await ready(button(page, "Add group"));
        await button(page, "Add group").click();
        await expect(page.getByText("Enter a rule.")).toBeVisible();
        await ready(button(page, "Use a list of conditions"));
        await button(page, "Use a list of conditions").click();
        await expect(values).toHaveValue("");
        await ready(button(page, "Add group"));
        await page.locator("#name").fill("vpn_engineers");
        await page.locator("#description").fill("Can use the VPN of the engineers.");
        await values.fill("engineering");
        await button(page, "Add a condition").click();
        await expect(values).toHaveCount(2);
        await expect(values.nth(1)).toBeFocused();
        await expect(values.nth(0)).toHaveValue("engineering");
        await ready(button(page, "Add group"));
        await tests.nth(1).selectOption("not_in_group");
        await values.nth(1).fill("freelancer");

        // The Enter key sends the form and does not press a button of a condition.
        await values.nth(1).press("Enter");
        await expect(page.getByText("No group has this name.")).toBeVisible();
        await expect(values.nth(1)).toBeFocused();
        await picture(page, "rule-new-error");
        await ready(button(page, "Add group"));
        await values.nth(1).fill("freelancers");
        await button(page, "Add group").click();
        await expect(page.getByText("The group was added. Its rule decides who is in it.")).toBeVisible();
        await expect(heading(page)).toContainText("vpn_engineers has 1 member");
        await expect(page.locator("#members")).toContainText("Omar Stein");
        await picture(page, "rule-group");
    });

    await test.step("Change the rule", async () => {
        await page.getByRole("link", { name: "Change the rule" }).click();
        await expect(values.nth(1)).toHaveValue("freelancers");
        await picture(page, "rule-change");
        await page.getByRole("button", { name: "Remove condition 2" }).click();
        await expect(values).toHaveCount(1);
        await ready(values);
        await values.fill("vpn_engineers");
        await button(page, "Save rule").click();
        await expect(page.getByText("A rule would then ask for the members that it decides itself.")).toBeVisible();
        await picture(page, "rule-refused");
        await values.fill("engineering");
        await button(page, "Write it as JSON").click();
        await expect(page.locator("#json")).toBeFocused();
        await picture(page, "rule-json");
        await ready(button(page, "Save rule"));
        await page
            .locator("#json")
            .fill(
                '{"or":[{"eq":["memberof","engineering"]},{"and":[{"eq":["class","person"]},{"cnt":["name","rita"]}]}]}',
            );
        await button(page, "Save rule").click();
        await expect(page.getByText("Your changes were saved.")).toBeVisible();
        await expect(heading(page)).toContainText("vpn_engineers has 3 members");
        await picture(page, "rule-group-nested");
    });

    await test.step("Relations that a rule must not have", async () => {
        await page.goto(`/ui/admin/group/${await idmAdmin.uuid("group", "engineering")}/view`);
        await page.locator("#add-member-input").fill("vpn_engineers");
        await button(page, "Add member").click();
        await expect(page.locator("#add-member-refusal")).toContainText("the members that it decides itself");
        await picture(page, "rule-member-refused");
        await button(page, "Delete group").click();
        const dialog = page.locator("#deleteModal");
        await button(dialog, "Delete group").click();
        await expect(dialog).toContainText("First change the rule of vpn_engineers");
        await picture(page, "rule-delete-refused", { wholePage: false });
    });

    await test.step("Narrow screens", async () => {
        const group = await idmAdmin.uuid("group", "vpn_engineers");
        for (const path of ["/ui/admin/group/new/rule", `/ui/admin/group/${group}/view`]) {
            await page.goto(path);
            for (const width of [320, 390]) {
                await page.setViewportSize({ width, height: 800 });
                const tooWide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
                expect(tooWide, `${path} at ${width}`).toBeLessThanOrEqual(0);
            }
        }
    });
});
