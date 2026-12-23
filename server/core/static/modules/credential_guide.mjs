// How the animated mascot reacts on the credentials page to what only the browser knows. The server
// chooses the message and the state that belongs to it (data-guide-state, see views/guide_texts.rs).
// There are no words in here, and without this module everything still works.
import { MascotState } from "./guide_contract.mjs";

// The parts of the passkey step that credentials.js shows, by their data-on. A passkey that the device
// created still needs a name and the answer of the server, so it is not a success yet.
const PASSKEY_REACTIONS = Object.freeze({
    waiting: MascotState.WORKING,
    failed: MascotState.WARNING,
    created: MascotState.GUIDE,
});

let observer = null;
let observed = null;

/** The state for the part that is shown now, or null: then the one from the server stays. */
export function passkeyReaction(parts) {
    const shown = [...parts].find((part) => !part.hidden);
    return PASSKEY_REACTIONS[shown?.dataset.on] ?? null;
}

function react() {
    const tip = document.querySelector("#credentialUpdateDynamicSection [data-guide-state]");
    const reaction = observed && passkeyReaction(observed.querySelectorAll("[data-on]"));
    if (!tip) return;
    // To go back to it, for example after a second try.
    tip.dataset.guideServerState ??= tip.dataset.guideState;
    const state = reaction ?? tip.dataset.guideServerState;
    if (tip.dataset.guideState !== state) tip.dataset.guideState = state;
}

function syncCredentialGuide() {
    const step = document.getElementById("passkey-state");
    if (step !== observed) {
        observer?.disconnect();
        observed = step;
        if (step) {
            observer = new MutationObserver(react);
            observer.observe(step, { subtree: true, attributes: true, attributeFilter: ["hidden"] });
        }
    }
    react();
}

if (typeof document !== "undefined") {
    document.body.addEventListener("htmx:afterSettle", syncCredentialGuide);
    syncCredentialGuide();
}
