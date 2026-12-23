import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";
import { gzipSync } from "node:zlib";

const source = (path) => readFile(new URL(`../../${path}`, import.meta.url), "utf8");
const bytes = (path) => readFile(new URL(`../../${path}`, import.meta.url));

const PARTS = "static/img/guide/parts/";
const MODULES = (await readdir(new URL("../../static/modules", import.meta.url)))
    .filter((name) => name.startsWith("guide_crab"))
    .map((name) => `static/modules/${name}`);
const SCRIPTS = ["static/guide_crab.js", ...MODULES];

test("all that it adds to a page is at most 60 KB compressed", async () => {
    // The pictures are compressed already.
    const parts = await readdir(new URL(`../../${PARTS}`, import.meta.url));
    let size = 0;
    for (const part of parts) size += (await bytes(PARTS + part)).length;
    for (const file of [...SCRIPTS, "static/guide_crab.css", "templates/guide/crab.html"]) {
        size += gzipSync(await bytes(file)).length;
    }
    console.log(`The crab adds ${(size / 1000).toFixed(1)} KB.`);
    assert.ok(size <= 60_000, `${size} bytes`);
});

test("the template has every part, and nothing else", async () => {
    const template = await source("templates/guide/crab.html");
    const used = new Set(
        [...template.matchAll(/src="\/pkg\/img\/guide\/parts\/([\w-]+\.webp)"/g)].map(([, part]) => part),
    );
    const files = await readdir(new URL(`../../${PARTS}`, import.meta.url));
    assert.deepEqual([...used].sort(), files.sort());
    for (const part of files) {
        const picture = await bytes(PARTS + part);
        assert.equal(picture.subarray(0, 4).toString("ascii"), "RIFF", part);
        assert.equal(picture.subarray(8, 12).toString("ascii"), "WEBP", part);
    }
    // Every picture of the crab is only for looking at: the words say everything.
    const pictures = template.match(/<img [^>]*>/g);
    assert.equal(pictures.length, pictures.filter((picture) => picture.includes('alt=""')).length);
});

test("no styles or scripts inside the page, and nothing from elsewhere", async () => {
    for (const file of ["templates/guide/crab.html", "templates/guide/tip.html"]) {
        assert.doesNotMatch(await source(file), /\sstyle=|\son\w+=|<script|<style/, file);
    }
    for (const file of SCRIPTS) {
        const script = await source(file);
        assert.doesNotMatch(
            script,
            /innerHTML|insertAdjacentHTML|document\.write|setAttribute\("style"|\beval\b/,
            file,
        );
        assert.doesNotMatch(script, /https?:/, file);
        for (const [, from] of script.matchAll(/^import .* from "(.*)";$/gm)) {
            assert.match(from, /^\.\/guide_crab_\w+\.mjs$/, file);
        }
    }
    assert.doesNotMatch(await source("static/guide_crab.css"), /@import|url\(/);
});

test("nothing waits for an animation to say that it is over", async () => {
    for (const file of SCRIPTS) {
        assert.doesNotMatch(await source(file), /\.finished|onfinish|animationend|transitionend/, file);
    }
    // And only what costs nothing is moved: no layout, no size.
    const css = await source("static/guide_crab.css");
    assert.doesNotMatch(css, /@keyframes/);
    for (const [, moved] of css.matchAll(/transition:([^;]*);/g)) {
        assert.match(moved.replace(/\s+/g, " "), /^ (none|rotate .*translate .*scale .*)$/);
    }
});

test("the director knows nothing about the page", async () => {
    const director = await source("static/modules/guide_crab_director.mjs");
    const code = director.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    assert.doesNotMatch(code, /\b(document|window|localStorage|matchMedia|setTimeout|import)\b/);
});

test("all words come from the server", async () => {
    const words = await source("src/https/views/guide_texts.rs");
    const template = (await source("templates/guide/crab.html"))
        .replace(/\/\*.*?\*\//gs, "")
        .replace(/\(%.*?%\)|\(\(.*?\)\)|<[^>]*>/gs, "");
    assert.equal(template.trim(), "");
    for (const name of ["GOT_IT", "OPEN", "TIP", "READY", "CALLS"]) {
        assert.match(words, new RegExp(`pub\\(crate\\) const ${name}: `));
    }
    for (const file of SCRIPTS) {
        // A sentence would have a capital letter, spaces and an end.
        const strings = (await source(file)).replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
        assert.doesNotMatch(strings, /"[A-Z][a-z']+( [\w']+)+[.!?]"/, file);
    }
});

test("what a message is about can be found on the page", async () => {
    const texts = await source("src/https/views/guide_texts.rs");
    const visits = texts.slice(texts.indexOf("fn visit("), texts.indexOf("fn success("));
    const ids = new Set([...visits.matchAll(/#([a-zA-Z][\w-]*)/g)].map(([, id]) => id));
    assert.ok(ids.size > 12, [...ids].join(" "));
    const names = await readdir(new URL("../../templates", import.meta.url), { recursive: true });
    const pages = await Promise.all(
        names.filter((name) => name.endsWith(".html")).map((name) => source(`templates/${name}`)),
    );
    for (const id of ids) {
        assert.ok(
            // A field of the profile gets its id from a macro.
            pages.some((page) => page.includes(`id="${id}"`) || page.includes(`edit_field("${id}"`)),
            `#${id}`,
        );
    }
});

test("only the pages with a guide load it, and only if it may move", async () => {
    const condition = "(% if crate::https::views::guide::guide_crab_possible() %)";
    const names = await readdir(new URL("../../templates", import.meta.url), { recursive: true });
    const loading = [];
    for (const name of names.filter((file) => file.endsWith(".html"))) {
        const page = await source(`templates/${name}`);
        if (!page.includes("/pkg/guide_crab.")) continue;
        loading.push(name);
        const [before, after] = page.split(condition);
        assert.doesNotMatch(before, /guide_crab/, name);
        const [scripts, rest] = after.split("(% endif %)");
        assert.match(scripts, /\/pkg\/guide_crab\.css/);
        assert.match(scripts, /<script src="\/pkg\/guide_crab\.js/);
        assert.doesNotMatch(rest ?? "", /\/pkg\/guide_crab\./, name);
    }
    assert.deepEqual(loading.sort(), ["credentials_reset.html", "user_settings.html"]);
});
