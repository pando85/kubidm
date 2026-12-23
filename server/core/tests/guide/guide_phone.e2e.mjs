import { readFile } from "node:fs/promises";
import { PASSWORD, person } from "../ui/seed.mjs";
import { picture, ready, signIn, unlock } from "../ui/steps.mjs";
import { expect, test } from "./playwright.mjs";

// On a phone the guide must never get in the way of reading the page.
const PHONES = [
    { width: 390, height: 844, crab: 56 },
    { width: 320, height: 568, crab: 48 },
];
const LONGEST = 6;
const SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP laptop";

test.describe.configure({ retries: 0 });

test.beforeEach(async ({ page, browserName }) => {
    test.skip(browserName !== "chromium", "one browser is enough, and each person can be made once");
    test.setTimeout(240_000);
    // Only the still pictures.
    await page.emulateMedia({ reducedMotion: "reduce" });
});

/** Every message as the server renders it. "Undo" asks for any of them. */
async function everyMessage(page) {
    const texts = await readFile(new URL("../../src/https/views/guide_texts.rs", import.meta.url), "utf8");
    const moments = [...texts.matchAll(/^ {4}[A-Z]\w+ "([\w-]+)" "\w+"$/gm)].map(([, id]) => id);
    expect(moments.length).toBeGreaterThan(20);
    const messages = await page.evaluate(async (ids) => {
        const all = [];
        for (const moment of ids) {
            const response = await fetch("/ui/api/guide", {
                method: "POST",
                headers: { "HX-Request": "true" },
                body: new URLSearchParams({ tips: "on", moment }),
            });
            const answer = new DOMParser().parseFromString(await response.text(), "text/html");
            const message = answer.querySelector(`#guide-tip[data-guide-action="${moment}"]`);
            // Only somebody who asked for it gets the focus moved to it.
            message?.removeAttribute("autofocus");
            all.push({ moment, html: message?.outerHTML, letters: message?.textContent.length });
        }
        return all;
    }, moments);
    expect(messages.filter(({ html }) => !html)).toEqual([]);
    return messages;
}

/** Runs in the page. Sizes are in CSS pixels. */
async function measure() {
    const tip = document.getElementById("guide-tip");
    const picture = tip.querySelector("img");
    await picture.decode();
    const [title, message] = tip.querySelectorAll("p");
    const button = tip.querySelector("button");
    const box = tip.getBoundingClientRect();
    const near = (other) =>
        other.left < box.right + 8 &&
        other.right > box.left - 8 &&
        other.top < box.bottom + 8 &&
        other.bottom > box.top - 8;
    const flow = [];
    for (let node = tip; node && node !== document.body; node = node.parentElement) {
        const { position, float } = getComputedStyle(node);
        if (!["static", "relative"].includes(position) || float !== "none") flow.push(node.className || node.tagName);
    }
    // The bar with "Save changes" stays at the bottom of the window, over whatever is scrolled there.
    const tooNear = [...document.querySelectorAll("a, button, input, textarea, h1, h2, h3")]
        .filter((other) => !tip.contains(other) && !other.closest(".k-savebar") && other.getClientRects().length > 0)
        .filter((other) => near(other.getBoundingClientRect()))
        .map((other) => other.outerHTML.slice(0, 100));
    // This scrolls.
    const covered = [title, message, button].filter((part) => {
        part.scrollIntoView({ block: "center" });
        const { left, top, width, height } = part.getBoundingClientRect();
        return !tip.contains(document.elementFromPoint(left + Math.min(width / 2, 40), top + height / 2));
    });
    // Without the guide the page may be too wide by itself. That is not for the guide to solve.
    const excess = () => document.documentElement.scrollWidth - window.innerWidth;
    const tooWide = excess();
    tip.hidden = true;
    tip.style.display = "none";
    const tooWideWithout = excess();
    tip.hidden = false;
    tip.style.display = "";
    return {
        crab: picture.getBoundingClientRect().width,
        original: picture.naturalWidth,
        reserved: [picture.getAttribute("width"), picture.getAttribute("height")].every((size) => Number(size) > 0),
        height: box.height,
        inside: box.left >= 0 && box.right <= window.innerWidth,
        cut: [title, message, button].filter((part) => part.scrollWidth > part.clientWidth + 1).length,
        column: message.getBoundingClientRect().width,
        text: parseFloat(getComputedStyle(message).fontSize),
        pageText: parseFloat(getComputedStyle(document.body).fontSize),
        button: button.getBoundingClientRect().height,
        flow,
        covered: covered.length,
        near: tooNear,
        addsWidth: Math.max(tooWide, 0) - Math.max(tooWideWithout, 0),
        tooWideWithout,
    };
}

function check(size, phone, name) {
    const at = `${name} at ${phone.width} px`;
    const is = (value, what) => expect.soft(value, `${at}: ${what}`);
    is(size.crab, "the crab is small").toBeLessThanOrEqual(phone.crab);
    is(size.crab * 3, "the crab is sharp").toBeLessThanOrEqual(size.original);
    is(size.reserved, "the picture has a place before it loads").toBe(true);
    if (phone.width === 390) is(size.height, "a third of the screen").toBeLessThanOrEqual(phone.height / 3);
    is(size.column, "the text has room").toBeGreaterThanOrEqual(220);
    is(size.text, "the size of the text").toBe(Math.max(size.pageText, 16));
    is(size.button, "a finger can hit the button").toBeGreaterThanOrEqual(44);
    is(size.inside, "inside the window").toBe(true);
    is(size.cut, "nothing is cut off").toBe(0);
    is(size.flow, "in the flow of the page").toEqual([]);
    is(size.covered, "nothing is over it").toBe(0);
    is(size.near, "nothing else is that close").toEqual([]);
    is(size.addsWidth, "it does not make the page wider").toBeLessThanOrEqual(0);
}

test("Every message leaves the page readable on a phone", async ({ page, request }) => {
    const { secret } = await person(request, "guide.ruth", "Ruth Amsel");
    await signIn(page, "guide.ruth", PASSWORD, secret);
    await page.goto("/ui/profile");
    await page.evaluate(() => document.fonts.ready);
    const messages = await everyMessage(page);
    const show = (html) =>
        page.evaluate((content) => {
            document.getElementById("guide-tip-place").innerHTML = content;
        }, html);

    for (const phone of PHONES) {
        await page.setViewportSize(phone);
        for (const { moment, html } of messages) {
            await show(html);
            check(await page.evaluate(measure), phone, moment);
        }
    }

    // Somebody who reads with letters twice the size.
    await page.setViewportSize(PHONES[0]);
    await page.evaluate(() => (document.documentElement.style.fontSize = "200%"));
    let pageIsTooWide = 0;
    for (const { moment, html } of messages) {
        await show(html);
        const size = await page.evaluate(measure);
        const is = (value, what) => expect.soft(value, `${moment} with large text: ${what}`);
        is(size.text, "the text grows").toBe(32);
        is(size.crab, "the crab does not").toBeLessThanOrEqual(PHONES[0].crab);
        is(size.inside, "inside the window").toBe(true);
        is(size.cut, "nothing is cut off").toBe(0);
        is(size.addsWidth, "it does not make the page wider").toBeLessThanOrEqual(0);
        pageIsTooWide = size.tooWideWithout;
    }
    if (pageIsTooWide > 0) {
        console.log(`Without the guide, the profile with 200% text is ${pageIsTooWide} px wider than a phone.`);
    }
    await page.evaluate(() => (document.documentElement.style.fontSize = ""));

    const sheet = (some) =>
        page.evaluate(
            (content) => {
                const list = document.createElement("div");
                list.className = "k-stack";
                list.innerHTML = content;
                document.querySelector("main").replaceChildren(list);
            },
            some.map(({ html }) => html).join(""),
        );
    await sheet(messages);
    await expect(page.locator(".k-tip")).toHaveCount(messages.length);
    await picture(page, "guide-every-message");
    await sheet([...messages].sort((a, b) => b.letters - a.letters).slice(0, LONGEST));
    await picture(page, "guide-longest-messages", { sizes: [[320, 568]] });
});

/** Runs in the page: what somebody sees who has just opened it. */
function firstScreen() {
    window.scrollTo(0, 0);
    const tip = document.getElementById("guide-tip");
    const visible = (node) => node.getClientRects().length > 0 && !tip.contains(node) && !node.contains(tip);
    const isAfter = (node) => Boolean(tip.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING);
    const main = [...document.querySelectorAll("main *")].filter(visible);
    const content = main.find((node) => isAfter(node) && node.matches("h2, h3, p, form, svg, .k-card"));
    return {
        heading: document.querySelector("h1").getBoundingClientRect().bottom,
        tip: tip.getBoundingClientRect().top,
        end: tip.getBoundingClientRect().bottom,
        saveBar: document.querySelector(".k-savebar")?.getBoundingClientRect().top ?? Infinity,
        content: content.getBoundingClientRect().top,
        warningsAfter: main.filter((node) => node.matches(".k-note.bad, .k-note.wait") && isAfter(node)).length,
    };
}

test("On a phone each page starts with its heading, warnings and content", async ({ page, request }) => {
    const { secret } = await person(request, "guide.otto", "Otto Lindgren");
    const button = (name) => page.getByRole("button", { name, exact: true });
    const tip = page.locator("#guide-tip");
    await page.setViewportSize(PHONES[0]);

    async function checkPage(moment) {
        await expect(tip).toHaveAttribute("data-guide-action", moment);
        await page.evaluate(() => document.fonts.ready);
        for (const phone of PHONES) {
            await page.setViewportSize(phone);
            const first = await page.evaluate(firstScreen);
            const is = (value, what) => expect.soft(value, `${moment} at ${phone.width} px: ${what}`);
            is(first.heading, "the heading comes first").toBeLessThanOrEqual(first.tip);
            is(first.warningsAfter, "warnings come before the message").toBe(0);
            if (phone.width === 390) {
                is(first.content, "the content starts on it").toBeLessThan(phone.height);
                is(first.end, "the bar for saving is not over it").toBeLessThanOrEqual(first.saveBar);
            }
            check(await page.evaluate(measure), phone, moment);
        }
        await page.setViewportSize(PHONES[0]);
    }

    await signIn(page, "guide.otto", PASSWORD, secret);
    await page.goto("/ui/profile");
    await checkPage("profile-locked");
    await unlock(page, PASSWORD, secret);
    await checkPage("profile-edit");
    await page.locator("#persondisplayname").fill("Otto L.");
    await button("Save profile").click();
    await checkPage("profile-review");

    await page.goto("/ui/enrol");
    await checkPage("add-device");
    await page.goto("/ui/radius");
    await checkPage("wifi-none");
    await button("Make a Wi-Fi password").click();
    await checkPage("wifi");

    await page.goto("/ui/update_credentials");
    await checkPage("first-passkey");
    for (const [name, field, moment] of [
        ["Add passkey", "#passkeyNamingSafariBtn", "add-passkey"],
        ["Add SSH key", "#key-title", "add-ssh-key"],
        ["Set UNIX password", "#new-password", "unix-password"],
    ]) {
        await button(name).click();
        await ready(page.locator(field));
        await checkPage(moment);
        await button("Cancel").click();
        await expect(tip).toHaveAttribute("data-guide-action", "first-passkey");
    }
    await button("Add SSH key").click();
    await ready(page.locator("#key-title"));
    await page.locator("#key-title").fill("laptop");
    await page.locator("#key-content").fill(SSH_KEY);
    await page.locator(".k-step button[type=submit]").click();
    await checkPage("unsaved");
});
