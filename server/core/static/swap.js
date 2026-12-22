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
