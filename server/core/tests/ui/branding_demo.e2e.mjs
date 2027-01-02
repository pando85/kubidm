// Pictures of an example company. PHASE: plain, settings, css or quiet.
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { expect, test } from "../guide/playwright.mjs";
import { administrators, createGroup, PASSWORD, setCredentials } from "./seed.mjs";
import { ready, signIn, totpCode, unlock } from "./steps.mjs";

const PHASE = process.env.PHASE;
const OUT = new URL(`../../artifacts/demo/${PHASE}/`, import.meta.url).pathname;
const STATE = process.env.DEMO_STATE;
const DEMO = new URL("../../../../demo/", import.meta.url).pathname;
const branded = PHASE !== "plain";

test.use({ deviceScaleFactor: 2 });

const APPS = [
    ["letterbox", "Letterbox", "mail", "everyday", "mill_staff"],
    ["shift_rota", "Shift Rota", "rota", "everyday", "mill_staff"],
    ["mill_handbook", "Mill Handbook", "handbook", "everyday", "mill_staff"],
    ["stockroom", "Stockroom", "stock", "production", "press_floor"],
    ["press_floor", "Press Floor", "press", "production", "press_floor"],
    ["ink_recipes", "Ink Recipes", "ink", "production", "press_floor"],
    ["order_ledger", "Order Ledger", "orders", "office", "accounts"],
    ["payslips", "Payslips", "pay", "office", "mill_staff"],
    ["wages_admin", "Wages Admin", "wages", "office", "wages_office"],
];
const PEOPLE = [
    ["wren.halloway", "Wren Halloway"],
    ["idris.pemberton", "Idris Pemberton"],
    ["marisol.quintero", "Marisol Quintero"],
    ["tobias.fennimore", "Tobias Fennimore"],
    ["anouk.desrosiers", "Anouk Desrosiers"],
    ["callum.strand", "Callum Strand"],
    ["yuki.amberley", "Yuki Amberley"],
];
const GROUPS = [
    ["mill_staff", "Everyone who works at the mill.", PEOPLE.map(([name]) => name)],
    ["press_floor", "Runs the presses and mixes the ink.", ["wren.halloway", "callum.strand", "yuki.amberley"]],
    ["bindery", "Folds, sews and binds the books.", ["anouk.desrosiers", "tobias.fennimore"]],
    ["accounts", "Orders, invoices and payments.", ["marisol.quintero", "wren.halloway"]],
    ["wages_office", "Pays the wages.", ["marisol.quintero"]],
    ["help_desk", "Helps people who cannot sign in.", ["idris.pemberton"]],
];

const appUrl = (name) => {
    const host = APPS.find(([app]) => app === name)?.[2] ?? name;
    return `/ui/oauth2?${new URLSearchParams({
        client_id: name,
        response_type: "code",
        redirect_uri: `https://${host}.quillmoor.example/cb`,
        scope: "openid profile email groups",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        code_challenge_method: "S256",
    })}`;
};

const failures = [];
/** One thing that goes wrong must not cost the other pictures. */
async function attempt(page, name, what) {
    try {
        await test.step(name, what);
    } catch (error) {
        failures.push(`${name}: ${error.message}`);
        console.log(`FAILED ${name}: ${error.message}`);
        await page.screenshot({ path: `${OUT}failed-${name}.png` }).catch(() => {});
    }
}

async function shoot(page, name) {
    await mkdir(OUT, { recursive: true });
    await page.waitForLoadState("networkidle").catch(() => {});
    await page.evaluate(() => document.fonts.ready);
    for (const [width, height] of [
        [390, 844],
        [1280, 800],
    ]) {
        await page.setViewportSize({ width, height });
        for (const colorScheme of ["light", "dark"]) {
            await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
            await page.evaluate(() => window.scrollTo(0, 0));
            await page.waitForTimeout(150);
            const path = `${OUT}${name}-${width}-${colorScheme}`;
            await page.screenshot({ path: `${path}.png`, animations: "disabled" });
            const tall = await page.evaluate(() => document.documentElement.scrollHeight - window.innerHeight);
            if (tall > 8) await page.screenshot({ path: `${path}-full.png`, fullPage: true, animations: "disabled" });
            const wide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            if (wide > 0) console.log(`TOO WIDE ${PHASE} ${name} ${width}: ${wide}px`);
        }
    }
    console.log(`PAGE ${PHASE} ${name} | ${await page.title()} | ${new URL(page.url()).pathname}`);
}

async function seed(request) {
    const { idmAdmin, admin } = await administrators(request);
    for (const [name, displayname] of PEOPLE) {
        await idmAdmin.post("/v1/person", {
            attrs: { name: [name], displayname: [displayname] },
        });
        await idmAdmin
            .post(`/v1/person/${name}/_attr/mail`, [`${name}@quillmoor.example`])
            .catch((error) => console.log(`mail: ${error.message}`));
    }
    const secrets = {};
    for (const name of ["wren.halloway", "idris.pemberton"]) {
        secrets[name] = (await setCredentials(idmAdmin, name)).toString("hex");
    }
    for (const [name, description, member] of GROUPS) {
        await createGroup(idmAdmin, name, { description: [description], member });
    }
    for (const [name, displayname, host, tag, group] of APPS) {
        await idmAdmin.post("/v1/oauth2/_public", {
            attrs: {
                name: [name],
                displayname: [displayname],
                oauth2_rs_origin_landing: [`https://${host}.quillmoor.example/`],
                oauth2_strict_redirect_uri: ["true"],
            },
        });
        await idmAdmin.post(`/v1/oauth2/${name}/_attr/oauth2_rs_origin`, [`https://${host}.quillmoor.example/cb`]);
        await idmAdmin.post(`/v1/oauth2/${name}/_scopemap/${group}`, ["openid", "profile", "email", "groups"]);
    }
    await idmAdmin.addMembers("idm_people_self_name_write", ["wren.halloway"]);
    for (const group of ["idm_people_admins", "idm_group_admins", "idm_oauth2_admins"]) {
        await idmAdmin.addMembers(group, ["idris.pemberton"]);
    }
    await writeFile(STATE, JSON.stringify({ secrets }), { mode: 0o600 });
    return { admin };
}

/** Icons, sections and the stored name, as an operator sets them after the apps are there. */
async function dress(request) {
    const { idmAdmin, admin } = await administrators(request);
    for (const [name, , , tag] of APPS) {
        const tagged = await request.fetch(`/v1/oauth2/${name}`, {
            method: "PATCH",
            headers: { authorization: `Bearer ${idmAdmin.token}` },
            data: { attrs: { tag: [tag] } },
        });
        if (!tagged.ok()) console.log(`tag of ${name}: ${tagged.status()} ${await tagged.text()}`);
        if (name === "wages_admin") continue;
        const answer = await request.post(`/v1/oauth2/${name}/_image`, {
            headers: { authorization: `Bearer ${idmAdmin.token}` },
            multipart: {
                image: { name: `${name}.svg`, mimeType: "image/svg+xml", buffer: await readFile(`${DEMO}apps/${name}.svg`) },
            },
        });
        if (!answer.ok()) throw new Error(`image of ${name}: ${answer.status()} ${await answer.text()}`);
    }
    await admin.put("/v1/domain/_attr/domain_display_name", ["Quillmoor Works"]);
}

test(`Pictures: ${PHASE}`, async ({ page, request, browser }) => {
    test.setTimeout(900_000);
    await mkdir(OUT, { recursive: true });
    if (PHASE === "plain") await seed(request);
    if (PHASE === "settings") await attempt(page, "dress", () => dress(request));
    const { secrets } = JSON.parse(await readFile(STATE, "utf8"));
    const secret = (name) => Buffer.from(secrets[name], "hex");
    const wren = secret("wren.halloway");
    const idris = secret("idris.pemberton");
    const baseURL = process.env.KUBIDM_UI_BASE_URL;
    const other = async () =>
        (await browser.newContext({ baseURL, ignoreHTTPSErrors: true, deviceScaleFactor: 2 })).newPage();

    if (PHASE === "quiet") {
        await signIn(page, "wren.halloway", PASSWORD, wren);
        await unlock(page, PASSWORD, wren);
        await page.goto("/ui/update_credentials");
        await shoot(page, "credentials");
        return;
    }

    await attempt(page, "sign-in", async () => {
        await page.goto("/ui/login");
        await shoot(page, "sign-in");
        await page.locator("#username").fill("wren.halloway");
        await page.locator('form[action="/ui/login/begin"] button[type="submit"]').click();
        await expect(page.locator("#totp")).toBeVisible();
        await shoot(page, "code");
        await page.locator('form[action="/ui/login/totp"] #totp').fill(totpCode(wren));
        await page.locator('form[action="/ui/login/totp"] button[type="submit"]').click();
        await expect(page.locator('form[action="/ui/login/pw"] #password')).toBeVisible();
        await shoot(page, "password");
        await page.locator('form[action="/ui/login/pw"] #password').fill("wrong password");
        await page.locator('form[action="/ui/login/pw"] button[type="submit"]').click();
        await page.waitForLoadState();
        await shoot(page, "password-wrong");
    });
    await attempt(page, "apps", async () => {
        await page.context().clearCookies();
        await signIn(page, "wren.halloway", PASSWORD, wren);
        await page.goto("/ui/apps");
        await shoot(page, "apps");
    });
    await attempt(page, "error-404", async () => {
        await page.goto("/ui/nothing-here");
        await shoot(page, "error-404");
    });
    await attempt(page, "error-reset", async () => {
        const second = await other();
        await second.goto("/ui/reset?token=11111-22222-33333-44444");
        await shoot(second, "error-reset");
        await second.context().close();
    });
    if (!branded) {
        expect(failures).toEqual([]);
        return;
    }

    await attempt(page, "app-sign-in", async () => {
        const second = await other();
        await second.goto(appUrl("ink_recipes"));
        await shoot(second, "app-sign-in");
        await second.locator("#username").fill("wren.halloway");
        await second.locator('form[action="/ui/login/begin"] button[type="submit"]').click();
        await second.locator('form[action="/ui/login/totp"] #totp').fill(totpCode(wren));
        await second.locator('form[action="/ui/login/totp"] button[type="submit"]').click();
        await expect(second.locator('form[action="/ui/login/pw"] #password')).toBeVisible();
        await shoot(second, "app-password");
        await second.locator('form[action="/ui/login/pw"] #password').fill(PASSWORD);
        await second.locator('form[action="/ui/login/pw"] button[type="submit"]').click();
        await expect(second.getByRole("button", { name: /Allow|Continue/ }).first()).toBeVisible();
        await shoot(second, "consent");
        await second.context().close();
    });
    await attempt(page, "error-denied", async () => {
        await page.goto(appUrl("wages_admin"));
        await shoot(page, "error-denied");
    });
    await attempt(page, "error-unknown-app", async () => {
        await page.goto(appUrl("no_such_app"));
        await shoot(page, "error-unknown-app");
    });
    await attempt(page, "profile", async () => {
        await page.goto("/ui/profile");
        await shoot(page, "profile-locked");
        await unlock(page, PASSWORD, wren);
        await page.goto("/ui/profile");
        await shoot(page, "profile");
    });
    await attempt(page, "credentials", async () => {
        await page.goto("/ui/update_credentials");
        await shoot(page, "credentials");
        await page.getByRole("button", { name: /authenticator app/i }).first().click();
        await ready(page.locator("#new-totp-name"));
        await shoot(page, "authenticator");
    });
    await attempt(page, "access", async () => {
        await page.goto("/ui/access");
        await shoot(page, "access");
    });

    const desk = await other();
    await attempt(desk, "admin-sign-in", async () => {
        await signIn(desk, "idris.pemberton", PASSWORD, idris);
        await unlock(desk, PASSWORD, idris, { path: "/ui/profile" }).catch((error) => console.log(`unlock: ${error.message}`));
    });
    const { idmAdmin } = await administrators(request);
    const wrenView = `/ui/admin/person/${await idmAdmin.uuid("person", "wren.halloway")}/view`;
    const appView = `/ui/admin/oauth2/${await idmAdmin.uuid("oauth2", "ink_recipes")}/view`;
    for (const [name, path] of [
        ["admin-people", "/ui/admin/persons"],
        ["admin-person", wrenView],
        ["admin-person-new", "/ui/admin/person/new"],
        ["admin-groups", "/ui/admin/groups"],
        ["admin-apps", "/ui/admin/oauth2"],
        ["admin-app", appView],
        ["admin-app-new", "/ui/admin/oauth2/new"],
        ["admin-server", "/ui/admin/server"],
        ["admin-missing", "/ui/admin/person/11111111-1111-4111-8111-111111111111/view"],
    ]) {
        await attempt(desk, name, async () => {
            await desk.goto(path);
            await shoot(desk, name);
        });
    }
    if (PHASE === "settings") {
        const manifest = await request.get("/manifest.webmanifest");
        await writeFile(`${OUT}manifest.json`, await manifest.text());
        await page.goto("/ui/login");
        await writeFile(`${OUT}head.html`, await page.evaluate(() => document.head.outerHTML));
        const sheet = await page.evaluate(
            () => [...document.querySelectorAll("link[rel=stylesheet]")].map((link) => link.getAttribute("href")),
        );
        for (const href of sheet.filter((href) => href.includes("brand"))) {
            await writeFile(`${OUT}branding.css`, await (await request.get(href)).text());
        }
    }
    expect(failures).toEqual([]);
});
