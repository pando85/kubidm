import {
    SIZES,
    answerPrompt,
    button,
    does,
    inline,
    keepCookies,
    mate,
    open,
    problems,
    remember,
    rest,
    rules,
    say,
    scroll,
    settled,
    visitor,
} from "./crab_steps.mjs";
import { ready } from "../ui/steps.mjs";
import { expect, test } from "./playwright.mjs";

const SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP laptop";
const CREDENTIALS = "/ui/update_credentials";
const focused = (page) => page.evaluate(() => document.activeElement?.className || document.activeElement?.tagName);

test("It comes at the thing that it is about, on every screen", async ({ page, request, browserName }) => {
    test.setTimeout(420_000);
    const errors = problems(page);
    await visitor(page, request, browserName, "sizes");
    for (const [size, viewport] of Object.entries(SIZES)) {
        await page.setViewportSize(viewport);
        for (const path of ["/ui/profile", CREDENTIALS, "/ui/radius", "/ui/enrol"]) {
            await open(page, path);
            const now = await settled(page, /^(talking|waiting)$/);
            // On a phone there is often only room for the title.
            if (viewport.width > 640) expect.soft(now, `${path} on ${size}`).toBe("talking");
            await rules(page, path);
        }
        await open(page, CREDENTIALS, { visit: 0 });
        await settled(page, /^(talking|waiting)$/);
        await rules(page, "the first visit");
    }
    expect(errors).toEqual([]);
});

test("In a step it stands on its card, and not on the way back", async ({ page, request, browserName }) => {
    test.setTimeout(300_000);
    await visitor(page, request, browserName, "steps");
    for (const size of ["landscape", "desktop", "wide", "huge"]) {
        await page.setViewportSize(SIZES[size]);
        for (const [name, field, moment] of [
            ["Add passkey", "#passkeyNamingSafariBtn", "add-passkey"],
            ["Set UNIX password", "#new-password", "unix-password"],
        ]) {
            await open(page, CREDENTIALS, { seen: { "first-passkey": 9 } });
            await settled(page);
            await page.getByRole("button", { name, exact: true }).first().click();
            await ready(page.locator(field));
            if (moment === "add-passkey") await answerPrompt(page, false);
            await expect(inline(page)).toHaveAttribute("data-guide-action", moment);
            await settled(page, /^(talking|waiting)$/);
            await rules(page, `${name} on ${size}`);
        }
    }
});

test("The step for a passkey goes on without it", async ({ page, request, browserName }) => {
    test.setTimeout(300_000);
    await visitor(page, request, browserName, "passkey");
    const label = page.locator("#passkey-label");
    for (const size of ["phone", "small", "desktop"]) {
        await page.setViewportSize(SIZES[size]);
        for (const isCancelledFirst of [true, false]) {
            await open(page, CREDENTIALS, { seen: { "first-passkey": 9 } });
            await settled(page);
            await page.getByRole("button", { name: "Add passkey", exact: true }).click();
            await ready(page.locator("#passkeyNamingSafariBtn"));
            // The window of the browser is open. Longer than somebody hesitates, and it still stays away.
            await page.waitForTimeout(5500);
            await expect(mate(page), size).toHaveCount(0);
            await expect(page.locator(".crab-label"), size).toBeHidden();
            if (isCancelledFirst) {
                await answerPrompt(page, false);
                await expect(page.locator("#passkeyNamingSafariBtn")).toBeFocused();
                await settled(page, /^(talking|waiting)$/);
                await rules(page, `cancelled, ${size}`);
                await page.keyboard.press("Enter");
                await expect(page.locator("#passkey-state [data-on=waiting]")).toBeVisible();
            }
            await answerPrompt(page, true);
            await expect(label).toBeFocused();
            await expect(mate(page), size).toHaveCount(0);
            await rules(page, `created, ${size}`);
            await page.waitForTimeout(5500);
            await expect(mate(page), size).toHaveCount(0);
            await expect(label).toBeFocused();
            await rules(page, `created, and later, ${size}`);
        }
    }
});

test("What has to be checked stays in view", async ({ page, request, browserName }) => {
    test.setTimeout(300_000);
    await visitor(page, request, browserName, "review");
    for (const size of ["phone", "small", "landscape", "desktop", "wide"]) {
        await page.setViewportSize(SIZES[size]);
        await open(page, "/ui/profile", { seen: { "profile-edit": 9 } });
        await settled(page);
        await page.locator("#persondisplayname").fill("Nadia Okafor-Lindqvist");
        await page.getByRole("button", { name: "Save profile" }).click();
        await expect(inline(page)).toHaveAttribute("data-guide-action", "profile-review");
        const now = await settled(page, /^(talking|waiting)$/);
        if (SIZES[size].width > 1100) expect.soft(now, size).toBe("talking");
        await rules(page, `the review of the profile, ${size}`);
    }
});

/** Runs in the page: what can be used and lies under the bubble. "focused": only if it has the focus. */
const under = (what) => {
    const bubble = document.querySelector(".crab-bubble");
    if (!bubble || document.documentElement.dataset.crabDoes !== "talking") return [];
    const b = bubble.getBoundingClientRect();
    const covered = [...document.querySelectorAll("a, button:enabled, input:enabled, textarea:enabled")]
        .filter((element) => !element.closest(".crab-mate, .crab-rest") && element.type !== "hidden")
        .filter((element) => what !== "focused" || element === document.activeElement)
        .filter((element) => {
            const r = element.getBoundingClientRect();
            return r.width && r.left < b.right && r.right > b.left && r.top < b.bottom && r.bottom > b.top;
        });
    if (what === "focus") covered[0]?.focus();
    return covered.map((element) => element.id || element.textContent.trim());
};

test("It never covers what has the focus", async ({ page, request, browserName }) => {
    test.setTimeout(300_000);
    await visitor(page, request, browserName, "focus");
    for (const size of ["phone", "desktop"]) {
        await page.setViewportSize(SIZES[size]);
        for (const path of ["/ui/profile", CREDENTIALS]) {
            await open(page, path);
            expect.soft(await settled(page, /^(talking|waiting)$/), `${path} on ${size}`).toBe("talking");
            if ((await page.evaluate(under, "focus")).length) {
                await settled(page, /^resting$/);
                await open(page, path);
                await settled(page);
            }
            for (let at = 0; at < 30; at += 1) {
                await page.keyboard.press("Tab");
                await page.waitForTimeout(60);
                expect(await page.evaluate(under, "focused"), `${path} on ${size}, ${at}`).toEqual([]);
            }
        }
    }
});

test("The resting crab is not placed again while the page scrolls", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "scroll");
    await page.setViewportSize({ width: 1920, height: 700 });
    await open(page, CREDENTIALS, { seen: { "first-passkey": 9 } });
    await settled(page, /^resting$/);
    const result = await page.evaluate(async () => {
        const pause = () => new Promise((done) => setTimeout(done, 80));
        scrollTo({ top: document.documentElement.scrollHeight, behavior: "instant" });
        for (let at = 0; at < 6; at += 1) await pause();
        let writes = 0;
        const observer = new MutationObserver((list) => (writes += list.length));
        const crab = document.querySelector(".crab-rest");
        observer.observe(crab, { attributes: true });
        for (const by of [-10, -10, -10, 10, 10, 10]) {
            scrollBy({ top: by, behavior: "instant" });
            await pause();
        }
        observer.disconnect();
        return { writes, isFree: crab.classList.contains("is-free"), scrolled: scrollY > 100 };
    });
    expect(result).toEqual({ writes: 0, isFree: true, scrolled: true });
});

/** Runs in the page: scrolls through all of it, and says what can be used and lies under the resting crab. */
const underRest = async () => {
    const covered = new Set();
    const look = (where) => {
        const crab = document.querySelector(".crab-rest").getBoundingClientRect();
        if (!crab.width || crab.top < 0 || crab.bottom > innerHeight + 1) covered.add(`${where}: no crab in view`);
        for (const one of document.querySelectorAll("a, button, input, select, textarea, summary")) {
            if (one.closest(".crab-mate, .crab-rest, .visually-hidden")) continue;
            const r = one.getBoundingClientRect();
            const across = Math.min(r.right, crab.right) - Math.max(r.left, crab.left);
            const along = Math.min(r.bottom, crab.bottom) - Math.max(r.top, crab.top);
            if (r.width && r.height && across > 1 && along > 1) {
                covered.add(`${where}: ${one.textContent.trim() || one.id || one.tagName}`);
            }
        }
    };
    const end = () => document.documentElement.scrollHeight - innerHeight;
    for (let top = 0; ; top += 30) {
        scrollTo({ top, behavior: "instant" });
        for (let frame = 0; frame < 3; frame += 1) await new Promise(requestAnimationFrame);
        look(top < end() ? "on the way" : "at the end");
        if (top >= end()) return [...covered];
    }
};

test("On a phone the resting crab is on nothing that can be used", async ({ page, request, browser, browserName }) => {
    test.setTimeout(420_000);
    const { idmAdmin, username } = await visitor(page, request, browserName, "corner");
    const check = async (one, where) => {
        await settled(one, /^(talking|waiting|resting)$/);
        await one.keyboard.press("Escape");
        for (const size of ["100%", "200%"]) {
            await one.evaluate((value) => (document.documentElement.style.fontSize = value), size);
            await settled(one, /^resting$/);
            expect.soft(await one.evaluate(underRest), `${where}, letters at ${size}`).toEqual([]);
        }
    };
    await page.setViewportSize(SIZES.phone);
    for (const path of ["/ui/profile", CREDENTIALS, "/ui/radius", "/ui/enrol"]) {
        await open(page, path);
        await check(page, path);
    }
    await open(page, CREDENTIALS);
    await settled(page);
    await page.getByRole("button", { name: "Add SSH key", exact: true }).click();
    await ready(page.locator("#key-title"));
    await check(page, "a step");

    const { token } = await idmAdmin.get(`/v1/person/${username}/_credential/_update_intent`);
    const baseURL = new URL(page.url()).origin;
    const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL, viewport: SIZES.phone });
    await keepCookies(context, browserName);
    const other = await context.newPage();
    await other.goto(`/ui/reset?token=${token}`);
    await check(other, "a reset link");
    await context.close();

    // The other pages do not have it.
    for (const path of ["/ui/apps", "/ui/access"]) {
        await page.goto(path);
        await expect(page.locator("main"), path).toBeVisible();
        await expect(rest(page), path).toHaveCount(0);
    }
});

test("Got it, the small crab, Escape and a click beside it", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "people");
    await open(page, CREDENTIALS);
    expect(await settled(page)).toBe("talking");
    // It is said once, and nobody loses their place.
    await expect(page.locator(".crab-live")).toHaveText(/^Tip: \w/);
    expect(await focused(page)).not.toMatch(/crab/);

    await button(page, "Got it").click();
    await settled(page, /^resting$/);
    await expect(mate(page)).toHaveCount(0);
    await rules(page, "at rest");

    // With a pointer the focus is not moved.
    await rest(page).click();
    await settled(page, /^talking$/);
    await rules(page, "asked for");
    await page.keyboard.press("Escape");
    await settled(page, /^resting$/);

    // With the keyboard it goes along: into the bubble, and back.
    await rest(page).focus();
    await page.keyboard.press("Enter");
    await settled(page, /^talking$/);
    await expect(button(page, "Got it")).toBeFocused();
    await page.keyboard.press("Tab");
    // Safari on a Mac skips buttons with this key unless it is told not to.
    if (browserName !== "webkit") await expect(button(page, "Don't show me tips again")).toBeFocused();
    await button(page, "Got it").focus();
    await page.keyboard.press("Escape");
    await settled(page, /^resting$/);
    await expect(rest(page)).toBeFocused();

    await rest(page).click();
    await settled(page, /^talking$/);
    await page.locator("h1").click();
    await settled(page, /^resting$/);

    // The window gets narrower while the focus is in the bubble.
    await rest(page).focus();
    await page.keyboard.press("Enter");
    await expect(button(page, "Got it")).toBeFocused();
    await page.setViewportSize({ width: 1000, height: 800 });
    await settled(page, /^resting$/);
    await expect(rest(page)).toBeFocused();
    await rules(page, "a narrower window");

    // A finger hits every button.
    await page.setViewportSize(SIZES.phone);
    await rest(page).click();
    await settled(page, /^talking$/);
    for (const name of ["Got it", "Don't show me tips again"]) {
        const { height, width } = await button(page, name).boundingBox();
        expect(Math.min(height, width), name).toBeGreaterThanOrEqual(44);
    }
    await rules(page, "asked for");
    await button(page, "Got it").click();
    await settled(page, /^resting$/);
    const { height, width } = await rest(page).boundingBox();
    expect(Math.min(height, width)).toBeGreaterThanOrEqual(44);
});

test("Sent away twice, it only waits", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "peace");
    for (const path of [CREDENTIALS, "/ui/radius"]) {
        // The memory goes on from one page to the next.
        if (path === CREDENTIALS) await open(page, path);
        else await page.goto(path);
        expect(await settled(page)).toBe("talking");
        await page.keyboard.press("Escape");
        await settled(page, /^resting$/);
    }
    await page.goto("/ui/enrol");
    expect(await settled(page)).toBe("waiting");
    await rules(page, "it waits");
});

test("Never while somebody types, and after a success", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "typing");
    await open(page, CREDENTIALS);
    await settled(page);
    await page.getByRole("button", { name: "Add SSH key", exact: true }).click();
    const title = page.locator("#key-title");
    await ready(title);
    await expect(mate(page)).toHaveCount(0);
    await title.focus();
    // Somebody who hesitates gets help, and keeps the focus.
    await settled(page, /^(talking|waiting)$/);
    await expect(title).toBeFocused();
    await rules(page, "a step");
    await page.keyboard.type("lap");
    await expect(mate(page)).toHaveCount(0);

    await open(page, CREDENTIALS);
    await settled(page);
    await page.getByRole("button", { name: "Add SSH key", exact: true }).click();
    await ready(title);
    await title.focus();
    for (const letter of "my laptop at home") {
        await page.keyboard.type(letter);
        await page.waitForTimeout(400);
        expect(await does(page), "while typing").toMatch(/^(coming|resting)$/);
    }
    // It stays away as long as there is something in the field.
    await page.waitForTimeout(5000);
    await expect(mate(page)).toHaveCount(0);

    await page.locator("#key-content").fill(SSH_KEY);
    await page.locator(".k-step button[type=submit]").click();
    await expect(inline(page)).toHaveAttribute("data-guide-action", "unsaved");
    await settled(page, /^(talking|waiting)$/);
    await rules(page, "not saved yet");
    // The bar stays where it is, and the page moves under the bubble on it.
    for (let at = 0; at < 8; at += 1) {
        await scroll(page, at < 4 ? -160 : 160);
        await rules(page, `scrolled, ${at}`);
    }
    await page.getByRole("button", { name: "Save changes" }).click();
    await expect(inline(page)).toHaveAttribute("data-crab-cheer", "");
    await settled(page, /^(talking|waiting)$/);
    await expect(page.locator(".crab-live")).toContainText("Your changes are saved");
    await rules(page, "saved");
});

test("Off, Undo, and on again in the profile", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "choice");
    const turnOff = () => button(page, "Don't show me tips again");
    const toggle = page.getByRole("switch", { name: "Show tips" });

    await open(page, "/ui/profile");
    expect(await settled(page)).toBe("talking");
    await page.locator("#persondisplayname").evaluate((field) => (field.value = "Nadia O."));
    await turnOff().focus();
    await page.keyboard.press("Enter");
    await expect(mate(page)).toContainText("Tips are off.");
    await expect(toggle).not.toBeChecked();
    await expect(button(page, "Undo")).toBeFocused();
    await expect(page.locator("#persondisplayname")).toHaveValue("Nadia O.");
    await rules(page, "turned off");
    // Longer than a double click.
    await page.waitForTimeout(600);
    await page.keyboard.press("Enter");
    await settled(page, /^resting$/);
    await expect(toggle).toBeChecked();

    // For good: it says goodbye, and is gone on the next page too.
    await rest(page).click();
    await settled(page, /^talking$/);
    await turnOff().click();
    await expect(mate(page)).toContainText("Tips are off.");
    await page.mouse.move(2, 400);
    await expect(mate(page)).toHaveCount(0, { timeout: 25_000 });
    await expect(rest(page)).toBeHidden();
    await page.goto(CREDENTIALS);
    await page.waitForTimeout(2500);
    await expect(inline(page)).toHaveCount(0);
    await expect(mate(page)).toHaveCount(0);

    await page.goto("/ui/profile");
    await expect(toggle).not.toBeChecked();
    await toggle.focus();
    await page.keyboard.press("Space");
    await settled(page);
    await expect(toggle).toBeChecked();
    await expect(toggle).toBeFocused();
    await rules(page, "on again");
    await page.keyboard.press("Space");
    await expect(toggle).not.toBeChecked();
    await expect(mate(page)).toHaveCount(0);
    await expect(rest(page)).toBeHidden();
});

test("On a phone it stands on nothing of the page, also when it says that tips are off", async ({
    page,
    request,
    browserName,
}) => {
    test.setTimeout(300_000);
    await visitor(page, request, browserName, "free");
    let inside = 0;
    for (const size of ["phone", "small"]) {
        await page.setViewportSize(SIZES[size]);
        for (const path of [CREDENTIALS, "/ui/enrol", "/ui/profile"]) {
            await open(page, path);
            await settled(page, /^(talking|waiting)$/);
            // Pressed or not: the same holds.
            if (!(await mate(page).isVisible())) await rest(page).click();
            await settled(page, /^talking$/);
            if ((await rules(page, `${path} on ${size}`)).isInside) inside += 1;
            await button(page, "Don't show me tips again").click();
            await expect(mate(page)).toContainText("Tips are off.");
            await rules(page, `${path} on ${size}, tips are off`);
            await page.waitForTimeout(600);
            await button(page, "Undo").click();
            await settled(page, /^resting$/);
        }
    }
    expect(inside, "where nothing is free it sits beside the buttons").toBeGreaterThan(0);
});

test("The second click of a double click does nothing", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "twice");
    const toggle = page.getByRole("switch", { name: "Show tips" });
    const OFF = "Don't show me tips again";
    const middle = async (name) => {
        const { x, y, width, height } = await button(page, name).boundingBox();
        return [x + width / 2, y + height / 2];
    };
    await open(page, "/ui/profile");
    expect(await settled(page)).toBe("talking");

    // It says goodbye, and the other button can still be seen.
    const off = await middle(OFF);
    await button(page, "Got it").click();
    await page.mouse.click(...off);
    await settled(page, /^resting$/);
    await page.waitForTimeout(1000);
    await expect(toggle).toBeChecked();

    // "Undo" comes to where the second click goes.
    await rest(page).click();
    await settled(page, /^talking$/);
    const again = await middle(OFF);
    await page.mouse.click(...again);
    await page.waitForFunction(() => document.documentElement.dataset.crabDoes === "off");
    await page.mouse.click(...again);
    await page.waitForTimeout(1200);
    await expect(toggle).not.toBeChecked();
    await expect(mate(page)).toContainText("Tips are off.");

    // And this one would turn them off again.
    const undo = await middle("Undo");
    await page.mouse.click(...undo);
    await page.waitForFunction(() => document.querySelector("#tips-on").checked);
    await page.mouse.click(...undo);
    await page.waitForTimeout(1200);
    await expect(toggle).toBeChecked();
    await expect(mate(page)).toHaveCount(0);
    await expect(rest(page)).toBeVisible();
});

test("htmx replaces the page around it", async ({ page, request, browserName }) => {
    const errors = problems(page);
    await visitor(page, request, browserName, "swaps");
    await open(page, CREDENTIALS);
    await settled(page);
    const elements = () => page.locator("body *").count();
    let before = 0;
    for (let cycle = 0; cycle < 12; cycle += 1) {
        // Each time in another moment of another entrance. The keyboard, since it may stand on the button.
        await say(page, { guideAction: `round-${cycle}`, crabWhy: ["explain", "happened", "scene"][cycle % 3] });
        await page.waitForTimeout(700 + cycle * 170);
        await page.getByRole("button", { name: "Add SSH key", exact: true }).press("Enter");
        await ready(page.locator("#key-title"));
        await expect(mate(page), "it does not stay from the last step").toHaveCount(0);
        await page.getByRole("button", { name: "Cancel", exact: true }).click();
        await ready(page.locator("#ssh-keys"));
        await settled(page, /^resting$/);
        await rules(page, `round ${cycle}`);
        before ||= await elements();
        expect(await elements()).toBe(before);
    }

    // What it talks about goes away, and nothing else changes.
    await open(page, CREDENTIALS);
    expect(await settled(page)).toBe("talking");
    await page.evaluate(() => {
        for (const button of document.querySelectorAll("#passkeys button, #attested-passkeys button")) button.remove();
        const detail = { elt: document.querySelector("#guide-tip") };
        document.body.dispatchEvent(new CustomEvent("htmx:afterSettle", { bubbles: true, detail }));
    });
    await settled(page, /^resting$/);

    // The card under it goes away.
    await open(page, CREDENTIALS);
    expect(await settled(page)).toBe("talking");
    await page.evaluate(() => {
        document.querySelector(".has-crab").remove();
        const detail = { elt: document.querySelector("#guide-tip") };
        document.body.dispatchEvent(new CustomEvent("htmx:afterSettle", { bubbles: true, detail }));
    });
    await settled(page, /^resting$/);
    await expect(mate(page)).toHaveCount(0);
    expect(errors).toEqual([]);
});

test("Without scripts, or with a part missing, the message stands in the page", async ({
    page,
    request,
    browser,
    browserName,
}) => {
    await visitor(page, request, browserName, "missing");
    const isAsBefore = async (one, what) => {
        await expect(inline(one), what).toBeVisible({ timeout: 15_000 });
        await expect(inline(one).locator("img"), what).toBeVisible();
        await expect(inline(one).getByRole("button", { name: "Don't show me tips again" }), what).toBeVisible();
        await expect(mate(one), what).toHaveCount(0);
        await expect(rest(one), what).toHaveCount(0);
    };
    for (const missing of ["parts/leg-l1.webp", "modules/guide_crab_place.mjs", "modules/guide_crab.mjs"]) {
        // The version at the end can have any character.
        const files = (url) => url.pathname.endsWith(missing);
        await page.route(files, (route) => route.abort());
        await page.goto("/ui/profile");
        await isAsBefore(page, missing);
        await page.unroute(files);
    }
    const slow = (url) => url.pathname.endsWith("parts/body.webp");
    await page.route(slow, () => {});
    await page.goto("/ui/profile", { waitUntil: "domcontentloaded" });
    await isAsBefore(page, "too slow");
    await page.unroute(slow);

    const context = await browser.newContext({
        ignoreHTTPSErrors: true,
        baseURL: new URL(page.url()).origin,
        javaScriptEnabled: false,
        storageState: await page.context().storageState(),
    });
    const without = await context.newPage();
    await without.goto("/ui/profile");
    await isAsBefore(without, "without scripts");
    await context.close();
});

test("Without the storage of the browser it still works", async ({ page, request, browserName }) => {
    const errors = problems(page);
    await visitor(page, request, browserName, "forgetful");
    await page.addInitScript(() => {
        Object.defineProperty(window, "localStorage", {
            get() {
                throw new Error("not allowed");
            },
        });
    });
    for (const path of [CREDENTIALS, "/ui/radius"]) {
        await page.goto(path);
        await settled(page, /^(talking|waiting)$/);
        await rules(page, "without storage");
    }
    expect(errors.filter((error) => !/not allowed/.test(error) || /guide_crab/.test(error))).toEqual([]);
});

/** Runs in the page: everything that moves now, except what only fades. */
const moving = () =>
    document
        .getAnimations()
        .filter((animation) => animation.playState === "running" && animation.effect.target?.closest("[class^=crab]"))
        .filter((animation) => animation.effect.getKeyframes().some((frame) => frame.transform || frame.rotate))
        .map((animation) => animation.effect.target.className);

test("With less motion it only fades", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "calm");
    await page.emulateMedia({ reducedMotion: "reduce" });
    const nothingMoves = async (ms) => {
        for (let at = 0; at < ms; at += 100) {
            expect(await page.evaluate(moving)).toEqual([]);
            await page.waitForTimeout(100);
        }
    };
    for (const size of ["desktop", "phone"]) {
        await page.setViewportSize(SIZES[size]);
        await open(page, CREDENTIALS);
        await nothingMoves(3000);
        await settled(page, /^(talking|waiting)$/);
        await rules(page, "less motion");
        await say(page, { guideAction: "unsaved", crabWhy: "happened", crabCheer: "" });
        await nothingMoves(2500);
        await page.keyboard.press("Escape");
        await nothingMoves(1000);
        await settled(page, /^(resting|waiting)$/);
    }
});

test("A warning is always the same, and calm", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "serious");
    await open(page, CREDENTIALS);
    await settled(page);
    const places = [];
    for (let time = 0; time < 2; time += 1) {
        await say(page, { guideAction: "passkey-unchecked", crabWhy: "warning" });
        for (let at = 0; at < 2500; at += 100) {
            expect(await page.evaluate(moving)).toEqual([]);
            await page.waitForTimeout(100);
        }
        expect(await settled(page)).toBe("talking");
        const { entrance, act, crab } = await rules(page, "a warning");
        places.push({ entrance, act, crab });
        await say(page, { guideAction: "ways-in", crabWhy: "explain" });
        await settled(page);
        await remember(page);
        await page.reload();
        await settled(page);
    }
    expect(places[0]).toEqual(places[1]);
});

test("The words can be read in light and dark", async ({ page, request, browserName }) => {
    await visitor(page, request, browserName, "colours");
    for (const colorScheme of ["light", "dark"]) {
        await page.emulateMedia({ colorScheme });
        await open(page, CREDENTIALS);
        expect(await settled(page)).toBe("talking");
        const contrast = await page.evaluate(() => {
            const canvas = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
            const light = (color) => {
                canvas.fillStyle = color;
                canvas.fillRect(0, 0, 1, 1);
                const [r, g, b] = [...canvas.getImageData(0, 0, 1, 1).data].map((value) => {
                    const part = value / 255;
                    return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
                });
                return 0.2126 * r + 0.7152 * g + 0.0722 * b;
            };
            const bubble = document.querySelector(".crab-bubble");
            const back = light(getComputedStyle(bubble).backgroundColor);
            return [".crab-text", "b", ".crab-call", ".crab-got", ".crab-off"].map((name) => {
                const front = light(getComputedStyle(bubble.querySelector(name)).color);
                return [name, (Math.max(front, back) + 0.05) / (Math.min(front, back) + 0.05)];
            });
        });
        for (const [name, value] of contrast) {
            expect.soft(value, `${name}, ${colorScheme}`).toBeGreaterThanOrEqual(4.5);
        }
    }
});

test("Behind a reset link nothing is remembered, and Undo works", async ({ page, request, browser, browserName }) => {
    const { idmAdmin, username } = await visitor(page, request, browserName, "link");
    const { token } = await idmAdmin.get(`/v1/person/${username}/_credential/_update_intent`);
    const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: new URL(page.url()).origin });
    await keepCookies(context, browserName);
    const other = await context.newPage();
    await other.goto(`/ui/reset?token=${token}`);
    await settled(other, /^talking$/);
    await rules(other, "a reset link");
    expect(await other.evaluate(() => Object.keys(localStorage).filter((key) => /crab/.test(key)))).toEqual([]);
    await button(other, "Don't show me tips again").click();
    await expect(mate(other)).toContainText("Tips are off for reset links in this browser.");
    await other.waitForTimeout(600);
    await button(other, "Undo").click();
    await settled(other, /^resting$/);
    await expect(rest(other)).toBeVisible();
    await context.close();
});

test("The pages for signing in do not have it", async ({ page }) => {
    for (const path of ["/ui/login", "/ui/reset"]) {
        await page.goto(path);
        await expect(page.locator("#guide-crab, script[src*=guide_crab], .crab-rest"), path).toHaveCount(0);
    }
});
