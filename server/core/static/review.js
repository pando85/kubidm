/* Kubidm: the page of an access review says what is not saved yet. It works without this. */

(function () {
    const form = document.getElementById("review");
    const words = document.getElementById("review-unsaved");

    // The note after saving must not come back with the address.
    const address = new URL(window.location.href);
    if (address.searchParams.has("saved")) {
        address.searchParams.delete("saved");
        window.history.replaceState(window.history.state, "", address);
    }
    if (!form || !words) return;

    const nothing = words.textContent;
    let unsaved = 0;
    let sending = false;

    function update() {
        unsaved = 0;
        for (const pick of form.querySelectorAll("[data-saved]")) {
            const choice = pick.querySelector("input:checked")?.value ?? "";
            const changed = choice !== pick.dataset.saved;
            pick.closest("tr").querySelector("[data-unsaved]").hidden = !changed;
            if (changed) unsaved += 1;
        }
        if (unsaved === 0) words.textContent = nothing;
        else words.textContent = unsaved === 1 ? "1 decision is not saved." : `${unsaved} decisions are not saved.`;
    }

    form.addEventListener("change", update);
    // The fields change after the event.
    form.addEventListener("reset", () => setTimeout(update));
    form.addEventListener("submit", () => (sending = true));
    window.addEventListener("pageshow", () => {
        sending = false;
        update();
    });
    window.addEventListener("beforeunload", (event) => {
        if (unsaved > 0 && !sending) event.preventDefault();
    });
})();
