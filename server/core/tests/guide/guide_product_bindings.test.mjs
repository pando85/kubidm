import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";

async function source(relativePath) {
    return readFile(new URL(`../../${relativePath}`, import.meta.url), "utf8");
}

function includesAll(text, path, expected) {
    for (const fragment of expected) {
        assert.ok(text.includes(fragment), `${path} must contain ${JSON.stringify(fragment)}`);
    }
}

const guide = "crate::https::views::guide";

test("every page and step of My account has a message", async () => {
    const texts = await source("src/https/views/guide_texts.rs");
    const views = {
        "templates/credential_update_add_passkey_partial.html": ["AddPasskey", "AddApprovedPasskey"],
        "templates/credential_update_add_password_partial.html": ["NewPassword"],
        "templates/credential_update_add_totp_partial.html": ["AddApp"],
        "templates/credential_update_add_ssh_publickey_partial.html": ["AddSshKey"],
        "templates/credential_update_set_unixcred_partial.html": ["UnixPassword"],
        "templates/credentials_gone.html": ["TimeIsUp"],
        "templates/user_settings/profile_changes_partial.html": ["ProfileReview"],
        "src/https/views/radius.rs": ["Wifi", "WifiNone"],
        "templates/enrol_device.html": ["AddDevice"],
        "src/https/views/profile.rs": ["ProfileEdit", "ProfileLocked", "ProfileReadOnly"],
        "src/https/views/account.rs": [
            "RulesConflict",
            "PasskeyUnchecked",
            "NothingYet",
            "PasskeyNeeded",
            "GeneratedPassword",
            "CodeNeeded",
            "PasswordNeeded",
            "Unsaved",
            "GettingBackIn",
            "FirstPasskey",
            "SecondPasskey",
            "BackupCodes",
            "WaysIn",
        ],
    };
    const used = [];
    for (const [path, moments] of Object.entries(views)) {
        const text = await source(path);
        for (const moment of moments) {
            assert.match(text, new RegExp(`Moment::${moment}\\b`), `${path}: ${moment}`);
            used.push(moment);
        }
    }
    const known = [...texts.matchAll(/^ {4}([A-Z]\w+) "[\w-]+" "\w+"$/gm)].map(([, moment]) => moment);
    assert.deepEqual(used.sort(), known.sort());

    includesAll(
        await source("templates/user_settings_profile_partial.html"),
        "templates/user_settings_profile_partial.html",
        ["self.tip()", `${guide}::switch(self.moment())`, 'id="guide-tip-place"'],
    );
    for (const page of ["credentials_update_partial", "radius"]) {
        includesAll(await source(`templates/${page}.html`), page, ["self.tip()"]);
    }
});

test("a message shows the mascot, says it in words and can be turned off", async () => {
    includesAll(await source("templates/guide/tip.html"), "templates/guide/tip.html", [
        "data-guide-slot",
        "data-guide-image",
        "data-guide-state",
        "data-guide-action",
        'aria-hidden="true"',
        'alt=""',
        "text.title",
        "text.message",
        "texts::TURN_OFF",
    ]);
});

test("the words stand in one place", async () => {
    const templates = await readdir(new URL("../../templates/guide", import.meta.url));
    for (const file of ["tip.html", "tips_off.html", "tips_switch.html", "answer.html", "crab.html"]) {
        assert.ok(templates.includes(file), file);
        const text = (await source(`templates/guide/${file}`))
            .replace(/\/\*.*?\*\//gs, "")
            .replace(/<noscript>.*?<\/noscript>/gs, "")
            .replace(/\(%.*?%\)|\(\(.*?\)\)|<[^>]*>/gs, "");
        assert.equal(text.trim(), "", file);
    }
    assert.doesNotMatch(await source("static/modules/credential_guide.mjs"), /textContent|innerHTML/);
});

test("the Rive player is only loaded when it is asked for", async () => {
    for (const path of ["templates/user_settings.html", "templates/credentials_reset.html"]) {
        const [, animated] = (await source(path)).split(`(% if ${guide}::guided_ui_animated() %)`);
        const [scripts] = animated.split("(% endif %)");
        includesAll(scripts, path, ["/pkg/modules/guide_controller.mjs", "/pkg/modules/credential_guide.mjs"]);
    }
    for (const page of ["user_settings_partial_base", "credentials_status", "credentials_reset"]) {
        includesAll(await source(`templates/${page}.html`), page, [
            `(% if ${guide}::guided_ui_animated() %) data-guide-scene=`,
        ]);
    }
    for (const step of ["passkey", "password", "totp"]) {
        includesAll(await source(`templates/credential_update_add_${step}_partial.html`), step, [
            'data-guide-target="primary-action"',
        ]);
    }
});

test("the mascot reacts to what the device does with a passkey", async () => {
    const { passkeyReaction } = await import("../../static/modules/credential_guide.mjs");
    const parts = (shown) =>
        ["ready", "waiting", "failed", "created"].map((on) => ({ dataset: { on }, hidden: on !== shown }));
    assert.equal(passkeyReaction(parts("ready")), null);
    assert.equal(passkeyReaction(parts("waiting")), "working");
    assert.equal(passkeyReaction(parts("failed")), "warning");
    // The server has not seen it yet.
    assert.equal(passkeyReaction(parts("created")), "guide");
    assert.equal(passkeyReaction([]), null);
});

test("the guide leaves no trace when it is off", async () => {
    // Everything of it in the pages of "My account" stands between a condition and its end.
    const condition = /^\(% if (let Some\(\w+\) = )?(crate::https::views::guide::\w+\(.*\)|self\.tip\(\)) %\)$/;
    for (const path of [
        "base_htmx",
        "user_settings",
        "user_settings_partial_base",
        "user_settings_profile_partial",
        "user_settings/profile_changes_partial",
        "credentials_status",
        "credentials_reset",
        "credentials_gone",
        "credentials_update_partial",
        "credential_update_add_passkey_partial",
        "credential_update_add_password_partial",
        "credential_update_add_ssh_publickey_partial",
        "credential_update_add_totp_partial",
        "credential_update_set_unixcred_partial",
        "enrol_device",
        "radius",
    ]) {
        let depth = 0;
        const always = (await source(`templates/${path}.html`))
            .split(/(\(%.*?%\))/s)
            .filter((part) => {
                if (depth > 0) {
                    if (/^\(%-? if /.test(part)) depth += 1;
                    if (/^\(%-? endif /.test(part)) depth -= 1;
                    return false;
                }
                if (condition.test(part)) {
                    depth = 1;
                    return false;
                }
                return true;
            })
            .join("");
        assert.equal(depth, 0, path);
        assert.doesNotMatch(always, /guide|crab/, path);
    }
});

test("no page fades into the next one", async () => {
    // Both pages would have to ask for it. A sign-in page can't know what comes next, and the
    // browser reports an uncaught error if that page doesn't.
    for (const directory of ["templates", "static"]) {
        const files = await readdir(new URL(`../../${directory}`, import.meta.url), { recursive: true });
        for (const file of files.filter((name) => /\.(html|css)$/.test(name))) {
            assert.doesNotMatch(await source(`${directory}/${file}`), /@view-transition/, `${directory}/${file}`);
        }
    }
});
