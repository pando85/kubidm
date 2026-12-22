import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";

test("no page fades into the next one", async () => {
    // Both pages would have to ask for it. A sign-in page can't know what comes next, and the
    // browser reports an uncaught error if that page doesn't.
    for (const directory of ["templates", "static"]) {
        const url = new URL(`../../${directory}/`, import.meta.url);
        const files = await readdir(url, { recursive: true });
        for (const file of files.filter((name) => /\.(html|css)$/.test(name))) {
            assert.doesNotMatch(await readFile(new URL(file, url), "utf8"), /@view-transition/, `${directory}/${file}`);
        }
    }
});
