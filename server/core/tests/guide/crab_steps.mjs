// What the browser tests of the crab do more than once.
import { PASSWORD, person } from "../ui/seed.mjs";
import { signIn, unlock } from "../ui/steps.mjs";
import { expect } from "./playwright.mjs";

export const SIZES = {
    phone: { width: 390, height: 844 },
    small: { width: 320, height: 568 },
    tablet: { width: 768, height: 1024 },
    landscape: { width: 1024, height: 768 },
    desktop: { width: 1280, height: 800 },
    wide: { width: 1920, height: 1080 },
    huge: { width: 2560, height: 1440 },
};
/** On a wide screen a message comes at the thing that it is about. */
const NEAR = 200;

export const mate = (page) => page.locator(".crab-mate");
export const rest = (page) => page.locator(".crab-rest");
export const inline = (page) => page.locator("#guide-tip");
export const button = (page, name) => mate(page).getByRole("button", { name, exact: true });
export const does = async (page) => (await page.locator("html").getAttribute("data-crab-does")) ?? "";

/**
 * The cookies of the server name its domain. That is "localhost" here, and the WebKit for these tests
 * takes no cookie for a name without a dot. So its pages are asked for from outside of it, which puts
 * the cookies into its store. It can't be given a redirect, only a page that leads on.
 */
export async function keepCookies(context, browserName) {
    if (browserName !== "webkit") return;
    await context.route(/^https:\/\/[^/]+\/ui\//, async (route) => {
        const request = route.request();
        if (!["document", "xhr", "fetch"].includes(request.resourceType())) return route.fallback();
        try {
            const response = await route.fetch({ maxRedirects: request.isNavigationRequest() ? 0 : 20 });
            const { location } = response.headers();
            if (response.status() < 300 || response.status() > 399) return await route.fulfill({ response });
            const body = `<meta http-equiv="refresh" content="0;url=${new URL(location, request.url())}">`;
            return await route.fulfill({ contentType: "text/html", body });
        } catch {
            // The test is over, or the page went on to somewhere else.
            return route.abort().catch(() => {});
        }
    });
}

/** Somebody who is signed in and may change things. Each test and browser has its own. */
export async function visitor(page, request, browserName, name) {
    const username = `crab.${name}.${browserName}`;
    await keepCookies(page.context(), browserName);
    const { idmAdmin, secret } = await person(request, username, "Nadia Okafor");
    await signIn(page, username, PASSWORD, secret);
    await unlock(page, PASSWORD, secret);
    return { idmAdmin, username, secret };
}

/** What the browser remembers about the visits, before the next page is opened. */
export async function remember(page, memory = {}) {
    await page.evaluate((known) => {
        const { crabKey } = document.getElementById("guide-crab").dataset;
        const memories = { visit: 5, at: Date.now(), calm: 99, ...known };
        localStorage.setItem(`kubidm-guide-crab.${crabKey}`, JSON.stringify(memories));
        // The crab of this page may still be about to write down this visit, on top of that. The page is left now.
        Storage.prototype.setItem = () => {};
    }, memory);
}

/** Opens a page as somebody who has been here before, but has not seen this message. */
export async function open(page, path, memory) {
    await remember(page, memory);
    await page.goto(path);
}

/** Until it has come, and said what it has to say, or is at rest. */
export async function settled(page, wanted = /^(talking|waiting|resting|off)$/) {
    for (;;) {
        await expect.poll(() => does(page), { timeout: 15_000 }).toMatch(wanted);
        await page.waitForFunction(() => {
            const { crabDoes } = document.documentElement.dataset;
            const isStill = (part) => !part?.classList.contains("is-waiting") && !part?.getAnimations().length;
            if (crabDoes === "waiting") return isStill(document.querySelector(".crab-label"));
            const bubble = document.querySelector(".crab-bubble");
            return crabDoes !== "talking" || (bubble && isStill(bubble));
        });
        // It may have gone on in the meantime.
        const now = await does(page);
        if (wanted.test(now)) return now;
    }
}

/** Turns the wheel, until the page is still and the crab has gone if something came to where it is. */
export async function scroll(page, by) {
    await page.mouse.wheel(0, by);
    await page.waitForTimeout(500);
    await page.evaluate(async () => {
        for (let still = 0, last = scrollY; still < 10; last = scrollY) {
            await new Promise(requestAnimationFrame);
            still = scrollY === last ? still + 1 : 0;
        }
    });
    await settled(page);
}

/** The same page with another message, as if the server had sent it. `undefined` takes something away. */
export async function say(page, change) {
    await page.evaluate((changes) => {
        const tip = document.getElementById("guide-tip");
        const next = tip.cloneNode(true);
        for (const [name, value] of changes) {
            if (value === null) delete next.dataset[name];
            else next.dataset[name] = value;
        }
        tip.replaceWith(next);
        window.htmx.process(next);
        const hadFocus = document.activeElement !== document.body;
        const detail = { elt: next, target: next, successful: true };
        next.dispatchEvent(new CustomEvent("htmx:afterSettle", { bubbles: true, detail }));
        // The page takes the focus back after a change. Nothing had it, and pictures should not show it.
        if (!hadFocus) document.activeElement.blur();
    }, Object.entries(change));
}

/** Answers the prompt for a passkey. It is none of the browser, see playwright.mjs, and so is what it creates. */
export async function answerPrompt(page, isCreated) {
    await expect(page.locator("#passkey-state [data-on=waiting]")).toBeVisible();
    await page.evaluate((created) => {
        const bytes = () => new ArrayBuffer(16);
        const response = { attestationObject: bytes(), clientDataJSON: bytes(), getTransports: () => [] };
        const passkey = { id: "test", rawId: bytes(), type: "public-key", response };
        const detail = created ? { ...passkey, getClientExtensionResults: () => ({}) } : null;
        dispatchEvent(new CustomEvent("test:passkey", { detail }));
    }, isCreated);
}

/** Runs in the page: where everything is. */
function measure() {
    const plain = (element) => {
        const { left, top, right, bottom, width, height } = element.getBoundingClientRect();
        return { left, top, right, bottom, width, height };
    };
    const isShown = (element) => {
        const { width, height } = element.getBoundingClientRect();
        return width > 0 && height > 0;
    };
    const first = (selector) => (selector ? [...document.querySelectorAll(selector)].find(isShown) : null) ?? null;
    const one = document.querySelector(".crab-mate:not([hidden])");
    const resting = document.querySelector(".crab-rest:not([hidden])");
    const label = resting?.querySelector(".crab-label");
    const tip = document.getElementById("guide-tip");
    const target = first(tip?.dataset.crabAbout);
    const field = document.activeElement?.matches("main :is(input, textarea)") ? document.activeElement : null;
    const keep = [...document.querySelectorAll("main .btn-primary"), target, field]
        .filter((element) => element && isShown(element))
        .map((element) => ({ name: element.id || element.textContent.trim(), ...plain(element) }));
    const buttons = [...document.querySelectorAll("main .btn-primary")]
        .filter(isShown)
        .map((element) => ({ name: element.textContent.trim(), ...plain(element) }));
    // What has to be checked before it counts, by its words.
    const check = "#unsaved-text, [data-to-check] :is(dt, dd, b, small, .k-state)";
    for (const element of document.querySelectorAll(check)) {
        const words = document.createRange();
        words.selectNodeContents(element);
        for (const { left, top, right, bottom } of words.getClientRects()) {
            keep.push({ name: element.textContent.trim(), left, top, right, bottom });
        }
    }
    const ours = ".crab-mate, .crab-rest, .visually-hidden";
    const isSheet = Boolean(one?.classList.contains("is-sheet"));
    // On a wide screen the other fields stay free too. A phone has no room for that.
    const fields = "main :is(input:not([type=checkbox], [type=radio], [type=hidden]), textarea, select)";
    for (const element of innerWidth <= 640 ? [] : document.querySelectorAll(fields)) {
        if (isShown(element)) keep.push({ name: element.id, ...plain(element) });
    }
    // All that can be read or used on the page.
    const page = [...document.querySelectorAll("a, button, input, select, textarea, summary, main svg, main img")]
        .filter((element) => !element.closest(ours) && isShown(element))
        .map((element) => ({ name: element.id || element.textContent.trim() || element.tagName, ...plain(element) }));
    const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (texts.nextNode()) {
        const { data, parentElement } = texts.currentNode;
        if (!data.trim() || parentElement.closest(ours)) continue;
        const words = document.createRange();
        words.selectNodeContents(texts.currentNode);
        for (const { left, top, right, bottom } of words.getClientRects()) {
            page.push({ name: data.trim(), left, top, right, bottom });
        }
    }
    const thing = first(tip?.dataset.crabNear) ?? target;
    return {
        path: [...document.querySelectorAll(".breadcrumb-item")].filter(isShown).map(plain),
        entrance: one?.dataset.entrance,
        act: one?.dataset.act,
        isSheet,
        isInside: Boolean(one?.classList.contains("is-inside")),
        page,
        own: one ? [...one.querySelectorAll("button")].filter(isShown).map(plain) : [],
        bubble: one && plain(one.querySelector(".crab-bubble")),
        crab: one && plain(one.querySelector(".crab-stand")),
        seat: resting && plain(resting.querySelector(".crab-seat")),
        label: label?.textContent ? plain(label) : null,
        thing: thing && plain(thing),
        keep,
        buttons,
        sideways: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        width: innerWidth,
        height: innerHeight,
        inline: Boolean(tip && isShown(tip)),
        copies: ["crab-mate", "crab-rest", "crab-live"].map((name) => document.getElementsByClassName(name).length),
    };
}

const across = (a, b) =>
    Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
    Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1;
const distance = (a, b) =>
    Math.hypot(Math.max(0, a.left - b.right, b.left - a.right), Math.max(0, a.top - b.bottom, b.top - a.bottom));

/** What holds wherever and however it comes. */
export async function rules(page, where) {
    const now = await page.evaluate(measure);
    const at = `${where} at ${now.width} px${now.act ? ` (${now.entrance}, ${now.act})` : ""}`;
    const is = (value, what) => expect.soft(value, `${at}: ${what}`);
    is(now.sideways, "nothing scrolls sideways").toBeLessThanOrEqual(0);
    is(now.inline, "the message is not there twice").toBe(false);
    is(Math.max(...now.copies), "there is one crab").toBeLessThanOrEqual(1);
    is(Boolean(now.bubble && now.seat), "it is in one place").toBe(false);
    const parts = { bubble: now.bubble, crab: now.crab, title: now.label };
    // Its feet stand on the edge of the card, and may touch what is right below.
    if (parts.crab) parts.crab = { ...parts.crab, bottom: parts.crab.bottom - 12 };
    for (const [name, part] of Object.entries(parts)) {
        if (!part) continue;
        const covered = now.keep.filter((other) => across(part, other)).map((other) => other.name);
        is(covered, `the ${name} covers nothing that is needed`).toEqual([]);
        const isInside =
            part.left >= -1 && part.right <= now.width + 1 && part.top >= -1 && part.bottom <= now.height + 1;
        is(isInside, `the ${name} is on the screen: ${JSON.stringify(part)}`).toBe(true);
    }
    if (now.seat) {
        const covered = now.buttons.filter((other) => across(now.seat, other)).map((other) => other.name);
        is(covered, "at rest it is on no main button").toEqual([]);
    }
    if (now.bubble && now.isSheet) {
        const share = (now.bubble.bottom - Math.min(now.bubble.top, now.crab.top)) / now.height;
        is(share, "a third of the screen").toBeLessThanOrEqual(1 / 3 + 0.01);
        if (now.isInside) {
            is(now.own.filter((other) => across(now.crab, other)).length, "it is on no button of the sheet").toBe(0);
        } else {
            const covered = now.page.filter((other) => across(parts.crab, other)).map((other) => other.name);
            is(covered, "on a phone the crab covers nothing of the page").toEqual([]);
        }
    }
    if (now.bubble && !now.isSheet && now.thing) {
        is(distance(now.bubble, now.thing), "it is at what it explains").toBeLessThanOrEqual(NEAR);
    }
    // The way back stands right above the card of a step. The bubble may touch it, since there is little room.
    if (now.crab && !now.isSheet) {
        is(now.path.filter((part) => across(parts.crab, part)).length, "it stands on no path").toBe(0);
    }
    return now;
}

/** Script errors, and pictures or scripts that the page may not load. */
export function problems(page) {
    const list = [];
    page.on("pageerror", (error) => list.push(error.message));
    page.on("console", (message) => {
        if (message.type() === "error" && /Content.Security.Policy|Refused/i.test(message.text())) {
            list.push(message.text());
        }
    });
    return list;
}
