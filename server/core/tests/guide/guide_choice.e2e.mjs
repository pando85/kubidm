import { readFile } from "node:fs/promises";
import { administrators, createPerson, PASSWORD, setCredentials } from "../ui/seed.mjs";
import { picture, ready, signIn, unlock } from "../ui/steps.mjs";
import { expect, test } from "./playwright.mjs";

// Turning the guide off and on, for the people of their own that these tests make. Others sign in
// with the person of the other tests at the same time, and would lose the guide.
const tip = (page) => page.locator("#guide-tip");
const toggle = (page) => page.getByRole("switch", { name: "Show tips" });
const turnOff = (page) => page.getByRole("button", { name: "Don't show me tips again" });
const undo = (page) => page.getByRole("button", { name: "Undo" });
const crab = (page) => page.locator("main img[src*='crab']");

// Making the same person again would fail.
test.describe.configure({ retries: 0 });

test.beforeEach(({ browserName }) => {
    test.skip(browserName !== "chromium", "one browser is enough, and each person can be made once");
    test.setTimeout(240_000);
});

async function person(request, name, displayname) {
    const { idmAdmin } = await administrators(request);
    await createPerson(idmAdmin, name, displayname);
    await idmAdmin.post(`/v1/person/${name}/_unix`, { gidnumber: null, shell: null });
    await idmAdmin.addMembers("idm_people_self_name_write", [name]);
    return { idmAdmin, secret: await setCredentials(idmAdmin, name) };
}

async function hasNoGuide(page) {
    await expect(page.locator("main")).toBeVisible();
    await expect(tip(page)).toHaveCount(0);
    await expect(crab(page)).toHaveCount(0);
}

test("A person turns the guide off for good, and on again", async ({ page, browser, request }) => {
    const { secret } = await person(request, "guide.wanda", "Wanda Kowalczyk");
    const { secret: otherSecret } = await person(request, "guide.milo", "Milo Brandt");

    await page.goto("/ui/login");
    await expect(tip(page)).toHaveCount(0);
    await signIn(page, "guide.wanda", PASSWORD, secret);
    await page.goto("/ui/apps");
    await expect(tip(page)).toHaveCount(0);

    await test.step("Off, with the keyboard", async () => {
        await page.goto("/ui/profile");
        await expect(tip(page)).toHaveAttribute("data-guide-action", "profile-locked");
        await expect(toggle(page)).toBeChecked();
        await picture(page, "guide-profile-locked");
        await turnOff(page).focus();
        await page.keyboard.press("Enter");
        await expect(tip(page)).toContainText("You can turn them back on in your profile.");
        await expect(tip(page)).toBeFocused();
        await expect(toggle(page)).not.toBeChecked();
        await expect(crab(page)).toHaveCount(0);
        await picture(page, "guide-turned-off");
        // On the account, and not in this browser.
        expect((await page.context().cookies()).map(({ name }) => name)).not.toContain("kubidm-guide");
    });

    await test.step("It stays off, here and in another browser", async () => {
        await page.reload();
        await hasNoGuide(page);
        await expect(toggle(page)).not.toBeChecked();
        await picture(page, "guide-off-profile");
        const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: new URL(page.url()).origin });
        const elsewhere = await context.newPage();
        await signIn(elsewhere, "guide.wanda", PASSWORD, secret);
        await elsewhere.goto("/ui/profile");
        await hasNoGuide(elsewhere);
        await context.close();
    });

    await test.step("Somebody else in the same browser has their own choice", async () => {
        await page.goto("/ui/logout");
        await signIn(page, "guide.milo", PASSWORD, otherSecret);
        await page.goto("/ui/profile");
        await expect(crab(page)).toBeVisible();
        await expect(toggle(page)).toBeChecked();
        await page.goto("/ui/logout");
        await signIn(page, "guide.wanda", PASSWORD, secret);
        await page.goto("/ui/profile");
        await hasNoGuide(page);
    });

    await test.step("On, with the keyboard", async () => {
        await toggle(page).focus();
        await page.keyboard.press("Space");
        await expect(tip(page)).toHaveAttribute("data-guide-action", "profile-locked");
        await expect(toggle(page)).toBeChecked();
        await expect(toggle(page)).toBeFocused();
        await toggle(page).scrollIntoViewIfNeeded();
        await picture(page, "guide-switch", { wholePage: false });
    });

    await test.step("What was typed stays", async () => {
        await unlock(page, PASSWORD, secret);
        const name = page.locator("#persondisplayname");
        await name.fill("Wanda K.");
        await turnOff(page).click();
        await expect(tip(page)).toContainText("Tips are off.");
        await expect(name).toHaveValue("Wanda K.");
        await undo(page).click();
        await expect(tip(page)).toHaveAttribute("data-guide-action", "profile-edit");
        await expect(tip(page)).toBeFocused();
        await expect(name).toHaveValue("Wanda K.");
        await picture(page, "guide-profile-edit");
    });

    await test.step("In a step of the credentials", async () => {
        await page.goto("/ui/update_credentials");
        await expect(tip(page)).toHaveAttribute("data-guide-action", "first-passkey");
        await picture(page, "guide-credentials");
        await page.getByRole("button", { name: "Add SSH key", exact: true }).click();
        await ready(page.locator("#key-title"));
        await expect(tip(page)).toHaveAttribute("data-guide-action", "add-ssh-key");
        await picture(page, "guide-ssh-key");
        await page.locator("#key-title").fill("laptop");
        await turnOff(page).click();
        await expect(undo(page)).toBeVisible();
        await expect(page.locator("#key-title")).toHaveValue("laptop");
        await picture(page, "guide-ssh-key-turned-off");
        await page.getByRole("button", { name: "Cancel", exact: true }).click();
        await expect(page.locator("#ssh-keys")).toBeVisible();
        await hasNoGuide(page);
    });
});

test("Behind a reset link only the browser remembers", async ({ page, request }) => {
    const { idmAdmin, secret } = await person(request, "guide.noor", "Noor Haddad");
    const { token } = await idmAdmin.get("/v1/person/guide.noor/_credential/_update_intent");

    await page.goto(`/ui/reset?token=${token}`);
    await expect(tip(page)).toHaveAttribute("data-guide-action", "getting-back-in");
    await picture(page, "guide-link");
    await turnOff(page).click();
    await expect(tip(page)).toContainText("Tips are off for reset links in this browser.");
    await picture(page, "guide-link-turned-off");
    await page.goto("/ui/reset");
    await hasNoGuide(page);

    const cookies = (await page.context().cookies()).filter(({ name }) => name.startsWith("kubidm-guide"));
    expect(cookies).toHaveLength(1);
    expect(cookies[0]).toMatchObject({
        name: "kubidm-guide-link",
        value: "off",
        path: "/ui",
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
    });

    // The same person, signed in: the account does not know about it.
    await signIn(page, "guide.noor", PASSWORD, secret);
    await page.goto("/ui/profile");
    await expect(crab(page)).toBeVisible();
    await expect(toggle(page)).toBeChecked();
});

test("Every message, as one picture", async ({ page, request }) => {
    const { secret } = await person(request, "guide.ruth", "Ruth Amsel");
    const texts = await readFile(new URL("../../src/https/views/guide_texts.rs", import.meta.url), "utf8");
    const moments = [...texts.matchAll(/^ {4}[A-Z]\w+ "([\w-]+)" "\w+"$/gm)].map(([, id]) => id);
    expect(moments.length).toBeGreaterThan(20);

    // Some of them need rules or devices that this server doesn't have. "Undo" asks for any message.
    await signIn(page, "guide.ruth", PASSWORD, secret);
    await page.goto("/ui/profile");
    const missing = await page.evaluate(async (ids) => {
        const list = document.createElement("div");
        list.className = "k-stack";
        const without = [];
        for (const moment of ids) {
            const response = await fetch("/ui/api/guide", {
                method: "POST",
                headers: { "HX-Request": "true" },
                body: new URLSearchParams({ tips: "on", moment }),
            });
            const answer = new DOMParser().parseFromString(await response.text(), "text/html");
            const message = answer.querySelector(`#guide-tip[data-guide-action="${moment}"]`);
            if (message) list.append(message);
            else without.push(moment);
        }
        const main = document.querySelector("main");
        const heading = main.querySelector("h1");
        main.replaceChildren(...(heading ? [heading] : []), list);
        return without;
    }, moments);
    expect(missing).toEqual([]);
    await expect(tip(page)).toHaveCount(moments.length);
    await picture(page, "guide-every-message");
});
