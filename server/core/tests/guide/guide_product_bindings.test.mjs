import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

async function source(relativePath) {
    return readFile(new URL(`../../${relativePath}`, import.meta.url), "utf8");
}

function includesAll(text, path, expected) {
    for (const fragment of expected) {
        assert.ok(text.includes(fragment), `${path} must contain ${JSON.stringify(fragment)}`);
    }
}

test("guided Applications, settings and logout bindings remain present", async () => {
    const files = {
        "templates/base_htmx.html": await source("templates/base_htmx.html"),
        "templates/apps.html": await source("templates/apps.html"),
        "templates/apps_partial.html": await source("templates/apps_partial.html"),
        "templates/base_htmx_with_nav.html": await source("templates/base_htmx_with_nav.html"),
        "templates/signout_modal.html": await source("templates/signout_modal.html"),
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
    includesAll(files["templates/apps.html"], "templates/apps.html", [
        "/pkg/modules/guide_controller.mjs",
        "/pkg/modules/guide_apps.mjs",
    ]);
    includesAll(files["templates/apps_partial.html"], "templates/apps_partial.html", [
        'data-guide-scene="applications"',
        "applications_empty",
        "data-guide-slot",
    ]);
    includesAll(files["templates/base_htmx_with_nav.html"], "templates/base_htmx_with_nav.html", [
        "/pkg/modules/guide_logout.mjs",
    ]);
    includesAll(files["templates/signout_modal.html"], "templates/signout_modal.html", [
        "/pkg/img/guide/crab-goodbye.webp",
    ]);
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
        'hx-post="/ui/api/check_password_strength"',
    ]);
    includesAll(totp, "templates/credential_update_add_totp_partial.html", [
        'data-guide-credential-step="totp_enrolment"',
        'data-guide-story-id="totp-basics"',
        'data-guide-target="primary-action"',
    ]);
});
