import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

// The step that creates a passkey, against the few parts of a page that it uses. The authenticator
// is a fake: Node has no WebAuthn, so nothing here can reach a real one.
const source = await readFile(new URL("../../static/credentials.js", import.meta.url), "utf8");
const settle = () => new Promise((resolve) => setImmediate(resolve));

function node(extra = {}) {
    return {
        dataset: {},
        hidden: false,
        focused: 0,
        addEventListener(type, run) {
            this[`on${type}`] = run;
        },
        focus() {
            this.focused += 1;
        },
        ...extra,
    };
}

function page({ create, seconds = 900, unsaved = false } = {}) {
    const challenge = {
        publicKey: { challenge: "Y2g", user: { id: "dXM" }, excludeCredentials: [{ id: "b2xk", type: "public-key" }] },
    };
    const step = {
        editor: node({ dataset: { seconds: String(seconds) }, querySelector: () => null, querySelectorAll: () => [] }),
        form: node({ dataset: { challenge: btoa(JSON.stringify(challenge)) }, isConnected: true }),
        button: node({ textContent: "" }),
        label: node(),
        data: node({ value: "" }),
        time: node({ textContent: "", remove() {} }),
        states: ["ready", "waiting", "failed", "created"].map((on) => node({ dataset: { on } })),
    };
    const byId = {
        credentialUpdateDynamicSection: step.editor,
        passkeyNamingForm: step.form,
        passkeyNamingSafariBtn: step.button,
        "passkey-label": step.label,
        "passkey-create-data": step.data,
        "credentials-time": step.time,
    };
    if (unsaved) byId["unsaved-changes"] = node();
    const window = new EventTarget();
    const document = new EventTarget();
    const timers = [];
    const sent = [];
    Object.assign(window, {
        atob,
        Base64: {
            toUint8Array: (text) => new Uint8Array(Buffer.from(text, "base64url")),
            fromUint8Array: (bytes) => Buffer.from(bytes).toString("base64url"),
        },
        htmx: { ajax: (...request) => sent.push(request) },
    });
    Object.assign(document, {
        body: {},
        activeElement: null,
        getElementById: (id) => byId[id] ?? null,
        querySelectorAll: () => step.states,
    });
    vm.runInNewContext(source, {
        window,
        document,
        navigator: { credentials: { create } },
        setTimeout: (run, delay) => timers.push({ run, delay }),
        clearTimeout() {},
        console: new Proxy({}, { get: () => assert.fail("nothing here may be logged") }),
    });
    const open = () => {
        const event = Object.assign(new Event("htmx:afterSettle"), { detail: { elt: { contains: () => false } } });
        document.dispatchEvent(event);
        return settle();
    };
    const leave = () => {
        const event = new Event("beforeunload", { cancelable: true });
        window.dispatchEvent(event);
        return event.defaultPrevented;
    };
    const state = () => step.states.filter((s) => !s.hidden).map((s) => s.dataset.on);
    return { ...step, byId, timers, sent, open, leave, state };
}

const bytes = (text) => new Uint8Array(Buffer.from(text)).buffer;
const created = {
    id: "id",
    rawId: bytes("raw"),
    type: "public-key",
    getClientExtensionResults: () => ({ credProps: { rk: true }, uvm: [[1]] }),
    response: {
        attestationObject: bytes("att"),
        clientDataJSON: bytes("client"),
        getTransports: () => ["internal"],
    },
};

test("known passkeys are passed on as bytes, and the new one gets a name", async () => {
    let asked;
    const step = page({
        create: async ({ publicKey }) => {
            asked = publicKey;
            return created;
        },
    });
    await step.open();
    assert.equal(Buffer.from(asked.challenge).toString(), "ch");
    assert.equal(Buffer.from(asked.user.id).toString(), "us");
    assert.equal(Buffer.from(asked.excludeCredentials[0].id).toString(), "old");
    assert.deepEqual(step.state(), ["created"]);
    assert.equal(step.label.focused, 1);
    assert.deepEqual(JSON.parse(step.data.value), {
        id: "id",
        rawId: "cmF3",
        response: { attestationObject: "YXR0", clientDataJSON: "Y2xpZW50", transports: ["internal"] },
        type: "public-key",
        extensions: { credProps: { rk: true } },
    });
});

test("a refused passkey can be tried again, and asks once per step", async () => {
    let asked = 0;
    const step = page({
        create: async () => {
            asked += 1;
            if (asked === 1) throw new Error("no");
            return created;
        },
    });
    await step.open();
    await step.open();
    assert.equal(asked, 1);
    assert.deepEqual(step.state(), ["failed"]);
    assert.equal(step.button.textContent, "Try again");
    assert.equal(step.button.focused, 1);
    await step.button.onclick();
    assert.deepEqual(step.state(), ["created"]);
});

test("a passkey that comes after leaving the step is dropped", async () => {
    let finish;
    const step = page({ create: () => new Promise((resolve) => (finish = resolve)) });
    await step.open();
    step.form.isConnected = false;
    finish(created);
    await settle();
    assert.equal(step.data.value, "");
});

test("leaving asks only while something is not saved", () => {
    assert.equal(page().leave(), false);
    assert.equal(page({ unsaved: true }).leave(), true);
});

test("the time to save ends with a warning before", () => {
    const step = page({ unsaved: true });
    const [warn, end] = step.timers;
    assert.equal(warn.delay, 780_000);
    warn.run();
    assert.match(step.time.textContent, /2 minutes left/);
    assert.equal(end.delay, 905_000);
    end.run();
    assert.equal(step.leave(), false);
    assert.deepEqual(step.sent[0].slice(0, 2), ["POST", "/ui/api/cancel_mfareg"]);

    const calm = page();
    calm.timers[0].run();
    assert.equal(calm.time.textContent, "");
});
