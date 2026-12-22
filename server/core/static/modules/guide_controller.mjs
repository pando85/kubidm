import "./guide_experience.mjs";
import { MascotState, MotionLevel, Recommendation, Severity, normaliseGuideState } from "./guide_contract.mjs";
import { createGuideRenderer } from "./guide_renderer.mjs";

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

let sceneRoot = null;
let renderer = null;
let sceneObserver = null;

function currentMotionLevel() {
    const explicit = sceneRoot?.dataset.guideMotion;
    const configured = document.body?.dataset.guideMotionConfig;

    if (explicit === MotionLevel.STATIC || configured === MotionLevel.STATIC) {
        return MotionLevel.STATIC;
    }
    if (reducedMotion.matches) return MotionLevel.REDUCED;
    if (explicit === MotionLevel.REDUCED || configured === MotionLevel.REDUCED) {
        return MotionLevel.REDUCED;
    }
    return MotionLevel.FULL;
}

function semanticNode() {
    return sceneRoot?.querySelector("[data-guide-state]") || sceneRoot;
}

function readState(overrides = {}) {
    if (!sceneRoot) return null;
    const node = semanticNode();
    return normaliseGuideState({
        productState: node?.dataset.guideAction || sceneRoot.dataset.guideScene || "unknown",
        recommendation: node?.dataset.guideRecommendation || Recommendation.NONE,
        severity: node?.dataset.guideSeverity || Severity.NEUTRAL,
        mascotState: node?.dataset.guideState || MascotState.IDLE,
        motionLevel: currentMotionLevel(),
        travelDirection: node?.dataset.guideTravelDirection || sceneRoot.dataset.guideTravelDirection || "right",
        lookX: node?.dataset.guideLookX ?? sceneRoot.dataset.guideLookX ?? 0,
        lookY: node?.dataset.guideLookY ?? sceneRoot.dataset.guideLookY ?? 0,
        ...overrides,
    });
}

function ensureRenderer() {
    if (!sceneRoot) return null;
    const slot = sceneRoot.querySelector("[data-guide-slot]");
    if (!slot) {
        renderer?.destroy();
        renderer = null;
        return null;
    }
    if (!renderer || renderer.slot !== slot) {
        renderer?.destroy();
        renderer = createGuideRenderer(slot, { renderer: "auto" });
    }
    return renderer;
}

function clearDocumentState() {
    delete document.documentElement.dataset.guideScene;
    delete document.documentElement.dataset.guideState;
    delete document.documentElement.dataset.guideSeverity;
    delete document.documentElement.dataset.guideMotion;
}

function publish(overrides = {}) {
    const state = readState(overrides);
    if (!state || !sceneRoot) return null;

    document.documentElement.dataset.guideScene = sceneRoot.dataset.guideScene || "unknown";
    document.documentElement.dataset.guideState = state.mascotState;
    document.documentElement.dataset.guideSeverity = state.severity;
    document.documentElement.dataset.guideMotion = state.motionLevel;

    ensureRenderer()?.setState(state);
    window.dispatchEvent(new CustomEvent("kubidm:guide-state", { detail: state }));
    return state;
}

function observeScene() {
    sceneObserver?.disconnect();
    sceneObserver = null;
    if (!sceneRoot) return;
    sceneObserver = new MutationObserver(() => publish());
    sceneObserver.observe(sceneRoot, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: [
            "data-guide-state",
            "data-guide-action",
            "data-guide-recommendation",
            "data-guide-severity",
            "data-guide-motion",
            "data-guide-travel-direction",
            "data-guide-look-x",
            "data-guide-look-y",
        ],
    });
}

function syncScene() {
    // Not on the document element: publish() copies the state there, and to observe the copy as
    // well would never end.
    const nextScene = document.body.querySelector("[data-guide-scene]");
    if (nextScene === sceneRoot) {
        publish();
        return;
    }

    sceneObserver?.disconnect();
    renderer?.destroy();
    renderer = null;
    sceneRoot = nextScene;

    if (!sceneRoot) {
        clearDocumentState();
        return;
    }

    observeScene();
    publish();
}

document.body.addEventListener("htmx:beforeRequest", () => {
    publish({ mascotState: MascotState.WORKING });
});

document.body.addEventListener("htmx:afterSettle", () => syncScene());
document.body.addEventListener("htmx:responseError", () => {
    syncScene();
    publish({ mascotState: MascotState.WARNING, severity: Severity.CAUTION });
});

reducedMotion.addEventListener("change", () => publish());
syncScene();
