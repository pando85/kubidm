import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";

import { MascotState } from "../../static/modules/guide_contract.mjs";

const pictures = new URL("../../static/img/guide/", import.meta.url);

test("there is a still picture of the crab for every state", async () => {
    // On its way it has the picture of "idle".
    const states = Object.values(MascotState).filter((state) => state !== MascotState.TRAVEL);
    const files = (await readdir(pictures)).filter((name) => name.startsWith("crab-"));
    assert.deepEqual(files.sort(), states.map((state) => `crab-${state}.webp`).sort());
    for (const file of files) {
        const bytes = await readFile(new URL(file, pictures));
        assert.equal(bytes.subarray(0, 4).toString("ascii"), "RIFF", file);
        assert.equal(bytes.subarray(8, 12).toString("ascii"), "WEBP", file);
    }
});
