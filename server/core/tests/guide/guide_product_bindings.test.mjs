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

test("guided settings bindings remain present", async () => {
    const files = {
        "templates/base_htmx.html": await source("templates/base_htmx.html"),
        "templates/user_settings.html": await source("templates/user_settings.html"),
        "templates/user_settings_partial_base.html": await source("templates/user_settings_partial_base.html"),
        "templates/user_settings_profile_partial.html": await source("templates/user_settings_profile_partial.html"),
        "templates/user_settings/profile_changes_partial.html": await source(
            "templates/user_settings/profile_changes_partial.html",
        ),
        "templates/credentials_status.html": await source("templates/credentials_status.html"),
        "templates/credentials_reset.html": await source("templates/credentials_reset.html"),
    };

    includesAll(files["templates/base_htmx.html"], "templates/base_htmx.html", ["data-guide-motion-config"]);
    includesAll(files["templates/user_settings.html"], "templates/user_settings.html", [
        "/pkg/modules/guide_controller.mjs",
        "/pkg/modules/credential_guide.mjs",
    ]);
    includesAll(files["templates/user_settings_partial_base.html"], "templates/user_settings_partial_base.html", [
        'data-guide-scene="settings"',
        "data-guide-slot",
    ]);
    includesAll(files["templates/user_settings_profile_partial.html"], "templates/user_settings_profile_partial.html", [
        'data-guide-scene="profile"',
        "profile_edit",
        "profile_readonly",
        'data-guide-target="primary-action"',
    ]);
    includesAll(
        files["templates/user_settings/profile_changes_partial.html"],
        "templates/user_settings/profile_changes_partial.html",
        [
            'data-guide-scene="profile"',
            'data-guide-action="profile_review"',
            'data-guide-story-id="profile-review"',
            'data-guide-target="primary-action"',
        ],
    );
    includesAll(files["templates/credentials_status.html"], "templates/credentials_status.html", [
        'data-guide-scene="credentials"',
        "data-guide-credential-state",
        'data-guide-action="credential_setup"',
    ]);
    includesAll(files["templates/credentials_reset.html"], "templates/credentials_reset.html", [
        'data-guide-scene="credentials"',
        "/pkg/modules/guide_controller.mjs",
        "/pkg/modules/credential_guide.mjs",
        "data-guide-slot",
    ]);
});

test("guided credential-enrolment subflows keep semantic steps and primary actions", async () => {
    const passkey = await source("templates/credential_update_add_passkey_partial.html");
    const password = await source("templates/credential_update_add_password_partial.html");
    const passwordFields = await source("templates/kit/new_password_fields.html");
    const totp = await source("templates/credential_update_add_totp_partial.html");

    includesAll(passkey, "templates/credential_update_add_passkey_partial.html", [
        'data-guide-credential-step="passkey_enrolment"',
        'data-guide-story-id="passkey-enrolment-name"',
        'data-guide-target="primary-action"',
    ]);
    includesAll(password, "templates/credential_update_add_password_partial.html", [
        'data-guide-credential-step="password_setup"',
        'data-guide-story-id="password-alternative"',
        'data-guide-target="primary-action"',
        '(% include "kit/new_password_fields.html" %)',
    ]);
    includesAll(passwordFields, "templates/kit/new_password_fields.html", [
        'hx-post="/ui/api/check_password_strength"',
    ]);
    includesAll(totp, "templates/credential_update_add_totp_partial.html", [
        'data-guide-credential-step="totp_enrolment"',
        'data-guide-story-id="totp-basics"',
        'data-guide-target="primary-action"',
    ]);
});

test("the guide leaves no trace when it is off", async () => {
    // Everything of it in the pages of "My account" stands between a condition and its end.
    for (const path of [
        "base_htmx",
        "user_settings",
        "user_settings_partial_base",
        "user_settings_profile_partial",
        "user_settings/profile_changes_partial",
        "credentials_status",
        "credentials_reset",
        "credentials_update_partial",
        "credential_update_add_passkey_partial",
        "credential_update_add_password_partial",
        "credential_update_add_totp_partial",
    ]) {
        let depth = 0;
        const always = (await source(`templates/${path}.html`))
            .split(/(\(%.*?%\))/s)
            .filter((part) => {
                if (depth > 0) {
                    if (/^\(% if /.test(part)) depth += 1;
                    if (/^\(% endif /.test(part)) depth -= 1;
                    return false;
                }
                if (/^\(% if crate::https::views::guide::guided_ui_\w+\(\) %\)$/.test(part)) {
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
