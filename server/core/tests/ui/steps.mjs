// What the browser tests of the pages do more than once.
import { createHmac } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { expect } from "../guide/playwright.mjs";

const PICTURES = new URL("../../artifacts/ui/", import.meta.url).pathname;

/** The code that an authenticator app shows now, for the bytes of the secret. */
export function codeFor(key) {
    const time = Buffer.alloc(8);
    time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
    const hash = createHmac("sha256", key).update(time).digest();
    const at = hash[hash.length - 1] & 15;
    return String((hash.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** The same for the secret in base 32, as the page shows it. */
export function totpCode(secret) {
    if (Buffer.isBuffer(secret)) return codeFor(secret);
    const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const bits = [...secret].map((letter) => letters.indexOf(letter).toString(2).padStart(5, "0")).join("");
    return codeFor(Buffer.from(bits.match(/[01]{8}/g).map((byte) => parseInt(byte, 2))));
}

/** The password, and the code before it if the account has one. */
export async function confirm(page, password, secret) {
    if (secret) {
        await page.locator('form[action="/ui/login/totp"] #totp').fill(totpCode(secret));
        await page.locator('form[action="/ui/login/totp"] button[type="submit"]').click();
    }
    await page.locator('form[action="/ui/login/pw"] #password').fill(password);
    const done = page.waitForURL((url) => !url.pathname.startsWith("/ui/login") && url.pathname !== "/ui/unlock");
    await page.locator('form[action="/ui/login/pw"] button[type="submit"]').click();
    await done;
}

/**
 * Wait for `field`, which htmx puts on the page, and until it works. htmx shows new content and
 * connects it to its events 20 ms later. A person can't type that fast, but a test can, and then the
 * server is never asked. The class is gone in the same moment.
 */
export async function ready(field) {
    await expect(field).toBeVisible();
    await expect(field.page().locator(".htmx-added")).toHaveCount(0);
}

export async function signIn(page, username, password, secret) {
    await page.goto("/ui/login");
    await page.locator("#username").fill(username);
    await page.locator('form[action="/ui/login/begin"] button[type="submit"]').click();
    await confirm(page, password, secret);
}

/** Confirm that it is you, with a link on the page at `path`. It leads back to that page. */
export async function unlock(page, password, secret, { path = "/ui/profile", link = "Unlock to edit" } = {}) {
    // The server writes the new session a moment after signing in. Until then it can't be confirmed.
    await expect(async () => {
        await page.goto(path);
        await page.getByRole("link", { name: link }).click();
        await expect(page.locator("#login")).toBeVisible({ timeout: 1000 });
    }).toPass({ timeout: 30_000 });
    await confirm(page, password, secret);
}

const PHONE_AND_DESKTOP = [
    [390, 844],
    [1280, 800],
];

/**
 * Pictures of what the page shows now, for people to look at: two widths, light and dark. What can
 * be checked without looking is checked here.
 */
export async function picture(page, name, { wholePage = true, sizes = PHONE_AND_DESKTOP } = {}) {
    await mkdir(PICTURES, { recursive: true });
    await page.evaluate(() => document.fonts.ready);
    for (const [width, height] of sizes) {
        await page.setViewportSize({ width, height });
        for (const colorScheme of ["light", "dark"]) {
            await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
            await page.screenshot({
                path: `${PICTURES}${name}-${width}-${colorScheme}.png`,
                fullPage: wholePage,
                animations: "disabled",
            });
        }
        const tooWide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect.soft(tooWide, `${name} at ${width} px is wider than the window`).toBeLessThanOrEqual(0);
    }
    await expect.soft(page.locator("h1"), name).toHaveCount(1);
    await expect.soft(page.locator("main"), name).toHaveCount(1);
}
