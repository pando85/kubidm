import { MascotState, Severity } from "./guide_contract.mjs";

function setSceneState(
    scene,
    { action, mascotState, severity = Severity.NEUTRAL, travelDirection = "right", lookX = 0, lookY = 0 },
) {
    scene.dataset.guideAction = action;
    scene.dataset.guideState = mascotState;
    scene.dataset.guideSeverity = severity;
    scene.dataset.guideTravelDirection = travelDirection;
    scene.dataset.guideLookX = String(lookX);
    scene.dataset.guideLookY = String(lookY);
}

function settle(scene) {
    setSceneState(scene, {
        action: "applications",
        mascotState: MascotState.IDLE,
        severity: Severity.NEUTRAL,
        lookX: 0.15,
    });
}

function syncApplicationsScene() {
    const scene = document.querySelector('[data-guide-scene="applications"]');
    if (scene) settle(scene);
}

document.body.addEventListener("htmx:afterSettle", syncApplicationsScene);
syncApplicationsScene();
