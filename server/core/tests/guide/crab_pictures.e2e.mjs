import { mkdir } from "node:fs/promises";
import { SIZES, button, mate, open, rest, rules, say, settled, visitor } from "./crab_steps.mjs";
import { ready } from "../ui/steps.mjs";
import { expect, test } from "./playwright.mjs";

// Pictures of the real pages with the crab, and strips of the ways in which it comes, for people to
// look at. What can be checked without looking is checked here too.
const PICTURES = new URL("../../artifacts/ui/", import.meta.url).pathname;
const CREDENTIALS = "/ui/update_credentials";
const SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP laptop";
const FRAMES = 8;

test.beforeAll(() => mkdir(PICTURES, { recursive: true }));

async function take(page, name, colorScheme) {
    // No button looks as if somebody is about to press it.
    await page.mouse.move(2, 400);
    // Until it has finished pointing.
    await page.waitForTimeout(2600);
    await rules(page, name);
    const { width } = page.viewportSize();
    await page.screenshot({ path: `${PICTURES}crab-${name}-${width}-${colorScheme}.png` });
}

for (const size of ["phone", "desktop"]) {
    for (const colorScheme of ["light", "dark"]) {
        test(`Pictures of the pages, ${size}, ${colorScheme}`, async ({ page, request, browserName }) => {
            test.skip(browserName !== "chromium", "one browser is enough for the pictures");
            await page.setViewportSize(SIZES[size]);
            await page.emulateMedia({ colorScheme });
            await visitor(page, request, browserName, `pictures.${size}.${colorScheme}`);
            const picture = (name) => take(page, name, colorScheme);

            await open(page, "/ui/profile");
            await settled(page);
            await picture("profile");
            await page.locator("#persondisplayname").fill("Nadia Okafor-Lindqvist");
            await page.getByRole("button", { name: "Save profile" }).click();
            await expect(page.locator("#guide-tip")).toHaveAttribute("data-guide-action", "profile-review");
            await settled(page, /^(talking|waiting)$/);
            await picture("review");
            await open(page, CREDENTIALS);
            await settled(page);
            await picture("credentials");
            if (await mate(page).isVisible()) await button(page, "Got it").click();
            await settled(page, /^(resting|waiting)$/);
            await picture("resting");
            await page.evaluate(() => scrollTo({ top: document.documentElement.scrollHeight, behavior: "instant" }));
            await picture("resting-end");
            await open(page, CREDENTIALS, { seen: { "first-passkey": 3 } });
            await settled(page, /^waiting$/);
            await picture("title");

            await page.getByRole("button", { name: "Add SSH key", exact: true }).click();
            await ready(page.locator("#key-title"));
            await settled(page, /^(talking|waiting)$/);
            await picture("step");
            await page.locator("#key-title").fill("laptop");
            await page.locator("#key-content").fill(SSH_KEY);
            await page.locator(".k-step button[type=submit]").click();
            await expect(page.locator("#guide-tip")).toHaveAttribute("data-guide-action", "unsaved");
            await settled(page, /^(talking|waiting)$/);
            await picture("unsaved");
            await page.getByRole("button", { name: "Save changes" }).click();
            await expect(page.locator("#guide-tip")).toHaveAttribute("data-crab-cheer", "");
            await settled(page, /^(talking|waiting)$/);
            await picture("saved");

            await open(page, "/ui/radius");
            await settled(page);
            await picture("wifi-none");
            await page.getByRole("button", { name: "Make a Wi-Fi password" }).click();
            await expect(page.locator("#guide-tip")).toHaveAttribute("data-crab-cheer", "");
            await settled(page, /^(talking|waiting)$/);
            await picture("wifi");
            await open(page, "/ui/enrol");
            await settled(page);
            await picture("enrol");

            await open(page, CREDENTIALS);
            await settled(page);
            await say(page, { guideAction: "passkey-unchecked", crabWhy: "warning" });
            await page.waitForTimeout(700);
            await settled(page);
            await picture("warning");
            if (!(await mate(page).isVisible())) await rest(page).click();
            await settled(page, /^talking$/);
            await button(page, "Don't show me tips again").click();
            await expect(mate(page)).toContainText("Tips are off.");
            await picture("off");
        });
    }
}

test("Pictures on large screens", async ({ page, request, browserName }) => {
    test.skip(browserName !== "chromium", "one browser is enough for the pictures");
    await visitor(page, request, browserName, "pictures.large");
    for (const [size, colorScheme] of [
        ["wide", "light"],
        ["huge", "dark"],
    ]) {
        await page.setViewportSize(SIZES[size]);
        await page.emulateMedia({ colorScheme });
        for (const [name, path] of [
            ["profile", "/ui/profile"],
            ["credentials", CREDENTIALS],
        ]) {
            await open(page, path);
            await settled(page);
            await take(page, name, colorScheme);
        }
    }
});

/** The part of the screen with the crab. `isAll`: with the whole card, since it goes to its other end. */
async function around(page, isAll) {
    const { width, height } = page.viewportSize();
    if (width < 640) return { x: 0, y: Math.round(height * 0.55), width, height: Math.round(height * 0.45) };
    const box = await page.locator(isAll ? ".has-crab" : ".crab-stand").boundingBox();
    if (isAll) box.height = 0;
    const clip = { width: isAll ? Math.round(box.width) + 60 : 640, height: 330 };
    const inside = (at, room) => Math.round(Math.min(Math.max(0, at), room));
    return {
        x: inside(box.x + box.width / 2 - clip.width / 2, width - clip.width),
        y: inside(box.y + box.height / 2 - clip.height / 2, height - clip.height),
        ...clip,
    };
}

/** Pictures as fast as the browser gives them, and eight of them in a row. */
async function strip(page, start, ms, isAll = false) {
    await start();
    await expect(mate(page)).toBeVisible();
    const clip = await around(page, isAll);
    const { act, entrance } = await mate(page).evaluate((element) => ({ ...element.dataset }));
    const all = [];
    const begun = Date.now();
    while (Date.now() - begun < ms) {
        const at = Date.now() - begun;
        const picture = await page.screenshot({ type: "jpeg", quality: 80, scale: "css", clip });
        all.push({ at, picture: picture.toString("base64") });
    }
    const last = all.length - 1;
    const frames = Array.from({ length: FRAMES }, (_, i) => all[Math.round((i * last) / (FRAMES - 1))]);
    return { act, entrance, frames };
}

/** One picture with a row for each strip. */
async function sheet(context, name, rows, width) {
    const page = await context.newPage();
    const cells = rows.flatMap(({ act, frames }) =>
        frames.map(({ at, picture }, i) => {
            const words = i ? `${at} ms` : `<b>${act}</b>`;
            return `<div>${words}<img src="data:image/jpeg;base64,${picture}" style="width:${width}px;display:block"></div>`;
        }),
    );
    const style = `display:grid;gap:8px;padding:8px;width:max-content;grid-template-columns:repeat(${FRAMES},${width}px)`;
    await page.setContent(
        `<body style="margin:0;background:#dde1e4;font:14px sans-serif"><div id="sheet" style="${style}">${cells.join("")}</div>`,
        { waitUntil: "load" },
    );
    await page.locator("#sheet").screenshot({ path: `${PICTURES}crab-strip-${name}.png` });
    await page.close();
}

const WAYS = {
    explain: { entrance: "peek", variations: 7, ms: 2200 },
    happened: { entrance: "pop", variations: 5, ms: 3200 },
    scene: { entrance: "walk", variations: 6, ms: 2600 },
};

for (const size of ["desktop", "phone"]) {
    test(`Every way to come, ${size}`, async ({ page, context, request, browserName }) => {
        test.setTimeout(420_000);
        await visitor(page, request, browserName, `ways.${size}`);
        // Room beside the card, and above the sheet of a phone, for the ways that need it. Without it the
        // crab sits in the sheet, and does not walk.
        await page.setViewportSize(size === "desktop" ? SIZES.wide : { ...SIZES.phone, height: 888 });
        for (const [why, { entrance, variations, ms }] of Object.entries(WAYS)) {
            await open(page, CREDENTIALS, { seen: { "first-passkey": 9 } });
            await settled(page, /^resting$/);
            // It can't come round the side of a sheet.
            const count = size === "phone" && why === "explain" ? variations - 1 : variations;
            const rows = [];
            for (let i = 0; i < count; i += 1) {
                const change = { guideAction: `${why}-${i}`, crabWhy: why };
                if (why === "happened") change.crabCheer = "";
                rows.push(await strip(page, () => say(page, change), ms));
                await settled(page, /^talking$/);
                await rules(page, `${why} ${i}`);
            }
            const came = rows.map(({ act }) => act.split(" ")[0]);
            expect.soft([...new Set(rows.map((row) => row.entrance))], why).toEqual([entrance]);
            expect.soft(new Set(came).size, `${why}: ${came}`).toBe(count);
            if (browserName === "chromium")
                await sheet(context, `${entrance}-${size}`, rows, size === "phone" ? 240 : 300);
        }
        const rare = [];
        for (const [name, why] of [
            ["wrong-side", "explain"],
            ["slip", "happened"],
            ["overshoot", "scene"],
        ]) {
            await open(page, CREDENTIALS, {
                seen: { "first-passkey": 9 },
                calm: 1,
                bags: { rare: [name], peek: ["claws-right"] },
            });
            await settled(page, /^resting$/);
            rare.push(await strip(page, () => say(page, { guideAction: name, crabWhy: why }), 4200, true));
            expect.soft(rare.at(-1).act).toContain(name);
            await settled(page, /^talking$/);
            await rules(page, name);
        }
        if (browserName === "chromium") await sheet(context, `rare-${size}`, rare, size === "phone" ? 240 : 420);
    });
}
