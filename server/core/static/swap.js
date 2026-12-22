/* Kubidm: what htmx 1.9 does not do by itself. */

// It ignores the content of an answer with an error status. A refusal names the place for its
// message in HX-Retarget, and so does an error that has a place of its own on the page, by id.
// Other errors have no content to show.
document.addEventListener("htmx:beforeSwap", (event) => {
    const { xhr } = event.detail;
    const place = xhr.getResponseHeader("HX-Retarget");
    if (place && (xhr.status === 403 || (xhr.status >= 400 && place.startsWith("#")))) {
        event.detail.shouldSwap = true;
        event.detail.isError = false;
    }
});

// When the whole content was replaced, the focus is lost with it. Continue at the new content.
document.addEventListener("htmx:afterSettle", (event) => {
    const main = document.querySelector("main#main");
    if (main && event.detail.elt.contains(main) && document.activeElement === document.body) {
        main.tabIndex = -1;
        main.focus({ preventScroll: true });
    }
});

// A button whose request fails must not stay silent. The page stays as it is, with everything that
// is not saved yet, and a message says what to do.
function showFailure(kind, id) {
    const template = document.getElementById("request-failed");
    const container = document.getElementById("toast-container");
    if (!template || !container) return;

    const toast = template.content.firstElementChild.cloneNode(true);
    toast.querySelectorAll("[data-failed]").forEach((text) => {
        text.hidden = text.dataset.failed !== kind;
    });
    const support = toast.querySelector("[data-failed-id]");
    support.hidden = !id;
    support.querySelector("span").textContent = id || "";
    container.querySelectorAll("[data-request-failed]").forEach((earlier) => earlier.remove());
    container.append(toast);
}

document.addEventListener("htmx:responseError", (event) => {
    const { xhr } = event.detail;
    const kind = xhr.status === 503 ? "unavailable" : xhr.status >= 500 ? "error" : "refused";
    showFailure(kind, xhr.getResponseHeader("X-KUBIDM-OPID"));
});

for (const type of ["htmx:sendError", "htmx:timeout"]) {
    document.addEventListener(type, () => showFailure("offline"));
}
