/* Kubidm: what htmx 1.9 does not do by itself. */

// It ignores the content of an answer with an error status. A refusal names the place for its
// message in HX-Retarget. Other refusals have no content to show.
document.addEventListener("htmx:beforeSwap", (event) => {
    const { xhr } = event.detail;
    if (xhr.status === 403 && xhr.getResponseHeader("HX-Retarget")) {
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
