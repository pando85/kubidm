import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const source = await readFile(new URL("../../static/swap.js", import.meta.url), "utf8");

// The message of a failed request, with the few parts of a page that it uses.
function page() {
    const target = new EventTarget();
    const toasts = [];
    const makeToast = () => {
        const id = { textContent: "" };
        const support = { hidden: true, querySelector: () => id };
        const texts = ["error", "unavailable", "refused", "offline"].map((failed) => ({ dataset: { failed } }));
        return {
            texts,
            support,
            id,
            querySelectorAll: () => texts,
            querySelector: () => support,
            remove() {
                toasts.splice(toasts.indexOf(this), 1);
            },
        };
    };
    const byId = {
        "request-failed": { content: { firstElementChild: { cloneNode: makeToast } } },
        "toast-container": { querySelectorAll: () => [...toasts], append: (toast) => toasts.push(toast) },
    };
    target.getElementById = (id) => byId[id] ?? null;
    target.querySelector = () => null;
    vm.runInNewContext(source, { document: target });
    const fire = (type, detail) => target.dispatchEvent(Object.assign(new Event(type), { detail }));
    return { toasts, byId, fire, shown: () => toasts.map((t) => t.texts.find((x) => !x.hidden).dataset.failed) };
}

const answer = (status, headers = {}) => ({ xhr: { status, getResponseHeader: (name) => headers[name] ?? null } });

for (const [status, kind] of [
    [500, "error"],
    [502, "error"],
    [503, "unavailable"],
    [400, "refused"],
]) {
    test(`an answer with ${status} shows a message with the ID for support`, () => {
        const { toasts, fire, shown } = page();
        fire("htmx:responseError", answer(status, { "X-KUBIDM-OPID": "<b>id</b>" }));
        assert.deepEqual(shown(), [kind]);
        assert.equal(toasts[0].support.hidden, false);
        assert.equal(toasts[0].id.textContent, "<b>id</b>");
    });
}

test("no answer has no ID, and only the last message stays", () => {
    const { toasts, fire, shown } = page();
    fire("htmx:responseError", answer(500, { "X-KUBIDM-OPID": "id" }));
    fire("htmx:sendError", {});
    assert.deepEqual(shown(), ["offline"]);
    assert.equal(toasts[0].support.hidden, true);
    fire("htmx:timeout", {});
    assert.equal(toasts.length, 1);
});

test("a page without a place for messages does not fail", () => {
    const { byId, toasts, fire } = page();
    delete byId["toast-container"];
    fire("htmx:responseError", answer(500));
    assert.equal(toasts.length, 0);
});

test("only a refusal that names its place is shown, never an error", () => {
    const { fire } = page();
    for (const [status, headers, swap] of [
        [403, { "HX-Retarget": "body" }, true],
        [403, {}, undefined],
        [500, { "HX-Retarget": "body" }, undefined],
        [503, { "HX-Retarget": "body" }, undefined],
    ]) {
        const detail = answer(status, headers);
        fire("htmx:beforeSwap", detail);
        assert.equal(detail.shouldSwap, swap, `${status}`);
    }
});
