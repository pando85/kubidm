import { expect, test } from "../guide/playwright.mjs";
import { administrators, createGroup, createPerson, PASSWORD, setCredentials } from "./seed.mjs";
import { picture, ready, signIn, unlock } from "./steps.mjs";

// The pages for people and groups as pictures, and the dialogs, which need a browser.
const button = (page, name) => page.getByRole("button", { name, exact: true });
const heading = (page) => page.locator("h1");

let pageErrors;

test.beforeEach(({ page }) => {
    pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
});

test.afterEach(() => expect(pageErrors).toEqual([]));

/** Open a dialog, take its picture, and leave it with the button that changes nothing. */
async function lookAtDialog(page, opener, id, name) {
    await opener.click();
    const dialog = page.locator(id);
    await expect(button(dialog, "Keep")).toBeFocused();
    await picture(page, name, { wholePage: false });
    await button(dialog, "Keep").click();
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
    for (const group of ["idm_ui_enable_experimental_features", "idm_people_admins", "idm_group_admins"]) {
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
