import { MascotState, Severity } from "./guide_contract.mjs";
import { syncGuideExperience } from "./guide_experience.mjs";

let scene = null;
let stateNode = null;
let dialog = null;
let title = null;
let message = null;

function bindScene() {
    const nextScene = document.querySelector('[data-guide-scene="credentials"]');
    if (nextScene === scene) return Boolean(scene);

    scene = nextScene;
    stateNode = scene?.querySelector("[data-guide-credential-state]") || null;
    dialog = scene?.querySelector("[data-guide-credential-dialog]") || null;
    title = scene?.querySelector("[data-guide-credential-title]") || null;
    message = scene?.querySelector("[data-guide-credential-message]") || null;
    return Boolean(scene);
}

function hasPendingChanges(dynamicSection) {
    const discard = dynamicSection?.querySelector('[hx-post="/ui/api/cu_cancel"]');
    return Boolean(discard && !discard.disabled);
}

function hasConfiguredPasskey(dynamicSection) {
    return Boolean(dynamicSection?.querySelector('[hx-post="/ui/api/remove_passkey"]'));
}

// The page says both in words. These are the same facts from the server, for the guide.
function hasPrimaryCredential(dynamicSection) {
    return dynamicSection.dataset.guidePrimary === "true";
}

function policy(dynamicSection) {
    return dynamicSection.dataset.guidePolicy || "ok";
}

function milestone(name) {
    return stateNode?.querySelector(`[data-guide-milestone="${name}"]`) || null;
}

function setMilestone(name, complete, detail) {
    const item = milestone(name);
    if (!item) return;

    item.dataset.complete = String(Boolean(complete));
    const detailNode = item.querySelector("[data-guide-milestone-detail]");
    if (detailNode && detail) detailNode.textContent = detail;
}

function syncMilestones(dynamicSection) {
    const hasPasskey = hasConfiguredPasskey(dynamicSection);
    const hasPrimary = hasPrimaryCredential(dynamicSection);
    const hasWarnings = policy(dynamicSection) !== "ok";
    const pending = hasPendingChanges(dynamicSection);

    setMilestone(
        "sign-in-method",
        hasPasskey || hasPrimary,
        hasPasskey || hasPrimary
            ? "A configured sign-in method is visible in this editor."
            : "No configured sign-in method is currently visible in this editor.",
    );
    setMilestone(
        "passkey",
        hasPasskey,
        hasPasskey
            ? "At least one passkey is configured."
            : "No passkey is currently visible here. This is optional unless policy says otherwise.",
    );
    setMilestone(
        "policy",
        !hasWarnings,
        hasWarnings
            ? "Review the authoritative warning below."
            : "The editor currently reports no unresolved policy warning.",
    );
    setMilestone(
        "saved",
        !pending,
        pending
            ? "There are pending edits that have not been committed yet."
            : "The editor currently reports no pending changes.",
    );

    const suggestion = stateNode?.querySelector('[data-guide-suggestion-id="consider-passkey"]');
    if (suggestion) {
        // A recommendation is eligible only when it is genuinely optional here:
        // no passkey is visible and the authoritative editor reports no warning.
        suggestion.dataset.guideSuggestionEligible = String(!hasPasskey && !hasWarnings);
    }
}

function setDialog({ variant = "orient", heading, text }) {
    if (dialog) dialog.dataset.variant = variant;
    if (title) title.textContent = heading;
    if (message) message.textContent = text;
}

function setState({ action, mascotState, severity }) {
    if (!stateNode) return;
    stateNode.dataset.guideAction = action;
    stateNode.dataset.guideState = mascotState;
    stateNode.dataset.guideSeverity = severity;
}

function syncCredentialStep(dynamicSection) {
    const activeStep = dynamicSection.querySelector("[data-guide-credential-step]");
    if (!activeStep) return false;

    const step = activeStep.dataset.guideCredentialStep;
    if (step === "passkey_enrolment") {
        setDialog({
            variant: "orient",
            heading: "Adding a passkey",
            text: "Follow the enrollment step below. Your browser or authenticator owns the sensitive approval; Kubidm keeps the setup context and policy visible.",
        });
        setState({
            action: "passkey_enrolment",
            mascotState: MascotState.PROTECT,
            severity: Severity.NEUTRAL,
        });
        return true;
    }

    if (step === "totp_enrolment") {
        setDialog({
            variant: "orient",
            heading: "Adding TOTP",
            text: "Connect your authenticator, name it, then prove the generated code works. Any validation message below remains authoritative.",
        });
        setState({
            action: "totp_enrolment",
            mascotState: MascotState.GUIDE,
            severity: Severity.NEUTRAL,
        });
        return true;
    }

    if (step === "password_setup") {
        setDialog({
            variant: "orient",
            heading: "Setting a password",
            text: "Create a password that satisfies the policy feedback below. This is a valid method when the account policy permits it.",
        });
        setState({
            action: "password_setup",
            mascotState: MascotState.GUIDE,
            severity: Severity.NEUTRAL,
        });
        return true;
    }

    return false;
}

function finishSync() {
    if (scene) syncGuideExperience(scene);
}

function syncCredentialGuide() {
    if (!bindScene() || !stateNode) return;

    const dynamicSection = scene.querySelector("#credentialUpdateDynamicSection");
    if (!dynamicSection) return;

    const isGone = dynamicSection.querySelector("#credentials-gone") !== null;
    const progress = stateNode.querySelector("[data-guide-credential-progress]");
    if (progress) progress.hidden = isGone;
    if (isGone) {
        setDialog({
            heading: "Time to start again",
            text: "Changes that were not saved are gone. What was saved before still works. Start again below when you are ready.",
        });
        setState({
            action: "credential_session_gone",
            mascotState: MascotState.GUIDE,
            severity: Severity.NEUTRAL,
        });
        finishSync();
        return;
    }

    // A step takes the place of the list, so there is nothing to read the progress from.
    if (syncCredentialStep(dynamicSection)) {
        finishSync();
        return;
    }

    syncMilestones(dynamicSection);

    if (policy(dynamicSection) === "conflict") {
        setDialog({
            heading: "Policy needs attention",
            text: "The credential editor reports a blocking policy conflict. Follow the authoritative warning below before trying to save.",
        });
        setState({
            action: "credential_policy_conflict",
            mascotState: MascotState.WARNING,
            severity: Severity.CRITICAL,
        });
        finishSync();
        return;
    }

    if (policy(dynamicSection) === "attention") {
        setDialog({
            variant: "suggest",
            heading: "A requirement needs attention",
            text: "Start with the warning below. It comes from your account policy, and the editor will tell you when the requirement is satisfied.",
        });
        setState({
            action: "credential_attention_required",
            mascotState: MascotState.PROTECT,
            severity: Severity.CAUTION,
        });
        finishSync();
        return;
    }

    if (hasPendingChanges(dynamicSection)) {
        setDialog({
            variant: "suggest",
            heading: "Changes ready to review",
            text: "You have unsaved credential changes. Review them, then use Save Changes when you are ready.",
        });
        setState({
            action: "credential_changes_pending",
            mascotState: MascotState.GUIDE,
            severity: Severity.NEUTRAL,
        });
        finishSync();
        return;
    }

    setDialog({
        heading: "Your sign-in setup",
        text: "I’ll put required policy first, explain unfamiliar choices, and keep optional improvements optional. The credential editor below remains the source of truth.",
    });
    setState({
        action: "credential_setup",
        mascotState: MascotState.IDLE,
        severity: Severity.NEUTRAL,
    });
    finishSync();
}

document.body.addEventListener("htmx:afterSettle", syncCredentialGuide);
syncCredentialGuide();
