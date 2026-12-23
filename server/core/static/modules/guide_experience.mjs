import {
    guideExperienceLevel,
    markGuideOnboardingComplete,
    markStorySeen,
    recordSuggestionDismissal,
    shouldShowSuggestion,
    shouldTeachStory,
} from "./guide_preferences.mjs";

function bindStory(node) {
    const storyId = node.dataset.guideStoryId;
    // Several events lead here for one page. A story that was shown on it stays.
    if (!storyId || node.dataset.guideStoryShown === "true") return;

    const shouldShow = shouldTeachStory(storyId);
    node.hidden = !shouldShow;
    if (!shouldShow) return;

    node.dataset.guideStoryShown = "true";
    markStorySeen(storyId);
}

function bindSuggestion(node) {
    const suggestionId = node.dataset.guideSuggestionId;
    if (!suggestionId) return;
    const eligible = node.dataset.guideSuggestionEligible !== "false";
    node.hidden = !eligible || !shouldShowSuggestion(suggestionId);
}

export function syncGuideExperience(scene = document.body.querySelector("[data-guide-scene]")) {
    if (!(scene instanceof HTMLElement)) return;

    scene.dataset.guideExperience = guideExperienceLevel();

    scene.querySelectorAll("[data-guide-story-id]").forEach(bindStory);
    scene.querySelectorAll("[data-guide-suggestion-id]").forEach(bindSuggestion);
}

export function completeGuideOnboarding() {
    markGuideOnboardingComplete();
    syncGuideExperience();
}

document.addEventListener("click", (event) => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    const button = target.closest("[data-guide-dismiss-suggestion]");
    if (!button) return;
    const container = button.closest("[data-guide-suggestion-id]");
    if (!container) return;
    recordSuggestionDismissal(container.dataset.guideSuggestionId);
    container.hidden = true;
});

window.addEventListener("kubidm:guide-state", (event) => {
    const state = event.detail;
    if (state?.productState === "authentication_confirmed") {
        completeGuideOnboarding();
    }
});

document.body.addEventListener("htmx:afterSettle", () => syncGuideExperience());
syncGuideExperience();
