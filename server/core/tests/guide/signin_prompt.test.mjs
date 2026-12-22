import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

// The scripts of the passkey step, run against the few parts of a page that they use. Node has no
// WebAuthn, so nothing here can reach a real authenticator.
const sources = await Promise.all(
    ["pkhtml.js", "signin.js"].map((name) => readFile(new URL(`../../static/${name}`, import.meta.url), "utf8")),
);

const settle = () => new Promise((resolve) => setImmediate(resolve));

function node(dataset = {}) {
    const listeners = {};
    const attributes = new Map();
    return {
        dataset,
        hidden: false,
        focused: 0,
        addEventListener: (type, run) => (listeners[type] ??= []).push(run),
        fire: (type, event = {}) => (listeners[type] || []).forEach((run) => run(event)),
        setAttribute: (name, value) => attributes.set(name, value),
        removeAttribute: (name) => attributes.delete(name),
        getAttribute: (name) => attributes.get(name) ?? null,
        focus() {
            this.focused += 1;
        },
    };
}

function passkeyPage(credentials) {
    const challenge = btoa(JSON.stringify({ publicKey: { challenge: "AAAA", allowCredentials: [{ id: "AAAA" }] } }));
    const page = {
        form: { ...node({ challenge }), sent: 0 },
        cred: { value: "" },
        button: node(),
        cancel: node(),
        parts: ["ready", "waiting", "sending", "dismissed failed", "dismissed", "failed"].map((on) => node({ on })),
    };
    page.form.submit = () => (page.form.sent += 1);
    const byId = {
        "cred-form": page.form,
        cred: page.cred,
        "start-passkey-button": page.button,
        "webauthn-cancel": page.cancel,
    };
    const target = new EventTarget();
    page.window = target;
    const context = {
        window: target,
        addEventListener: target.addEventListener.bind(target),
        document: {
            getElementById: (id) => byId[id] ?? null,
            querySelectorAll: (selector) => (selector === "[data-on]" ? page.parts : []),
        },
        navigator: { credentials },
        Base64: { toUint8Array: () => new Uint8Array(3), fromUint8Array: () => "AAAA" },
        console: { error() {}, debug() {} },
        AbortController,
        CustomEvent,
        Uint8Array,
        atob,
        JSON,
    };
    vm.createContext(context);
    for (const source of sources) vm.runInContext(source, context);
    page.shown = () => page.parts.filter((part) => !part.hidden).map((part) => part.dataset.on);
    page.load = () => target.dispatchEvent(new Event("load"));
    return page;
}

/** An authenticator that answers when the test says so. */
function authenticator() {
    const prompts = [];
    return {
        prompts,
        get({ publicKey, signal }) {
            return new Promise((resolve, reject) => {
                prompts.push({ publicKey, resolve, reject });
                signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
            });
        },
    };
}

test("the prompt opens by itself, once at a time", async () => {
    const device = authenticator();
    const page = passkeyPage(device);
    assert.equal(device.prompts.length, 0);

    page.load();
    assert.equal(device.prompts.length, 1);
    assert.ok(ArrayBuffer.isView(device.prompts[0].publicKey.challenge));
    assert.deepEqual(page.shown(), ["waiting"]);
    assert.equal(page.button.getAttribute("aria-busy"), "true");

    page.button.fire("click");
    assert.equal(device.prompts.length, 1);
});

test("an answer is sent to the server and not shown as a success", async () => {
    const device = authenticator();
    const page = passkeyPage(device);
    page.load();
    device.prompts[0].resolve({ id: "key", rawId: [], type: "public-key", response: {} });
    await settle();

    assert.equal(page.form.sent, 1);
    assert.equal(JSON.parse(page.cred.value).id, "key");
    assert.deepEqual(page.shown(), ["sending"]);
});

test("a dismissed prompt says so and can be opened again", async () => {
    const device = authenticator();
    const page = passkeyPage(device);
    page.load();
    device.prompts[0].reject(new DOMException("no", "NotAllowedError"));
    await settle();

    assert.deepEqual(page.shown(), ["dismissed failed", "dismissed"]);
    assert.equal(page.button.getAttribute("aria-busy"), null);
    assert.equal(page.button.focused, 1);
    assert.equal(device.prompts.length, 1, "it must not ask again without being told to");

    page.button.fire("click");
    assert.equal(device.prompts.length, 2);
    assert.deepEqual(page.shown(), ["waiting"]);
    assert.equal(page.form.sent, 0);
});

test("Cancel closes the prompt", async () => {
    const device = authenticator();
    const page = passkeyPage(device);
    page.load();
    page.cancel.fire("click");
    await settle();
    assert.deepEqual(page.shown(), ["dismissed failed", "dismissed"]);
});

test("a browser that can't use passkeys gets a message", async () => {
    const page = passkeyPage(undefined);
    page.load();
    await settle();
    assert.deepEqual(page.shown(), ["dismissed failed", "failed"]);
    assert.equal(page.form.sent, 0);
});
