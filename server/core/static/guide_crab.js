/* Kubidm: starts the crab that moves about on the page, if there is a message for it. This runs
   before the page is drawn, so that the message does not stand in the page first and then go away.
   If anything is missing or takes too long, the message stands in the page with the still picture. */

(function () {
    const LIMIT = 5000;
    const root = document.documentElement;
    // The same version of the files as this one.
    const version = new URL(document.currentScript.src).search;
    let begun = false;

    // See guide_crab.css: "wait" and "on" hide the message in the page.
    root.dataset.crab = "wait";

    function begin() {
        if (begun || !document.querySelector("#guide-tip[data-crab-why]")) return;
        begun = true;
        const limit = setTimeout(() => (root.dataset.crab = "off"), LIMIT);
        import(`/pkg/modules/guide_crab.mjs${version}`)
            .then(({ prepare }) => prepare())
            .then((start) => {
                clearTimeout(limit);
                // Too late: somebody may already be reading the message in the page.
                if (root.dataset.crab !== "wait") return;
                root.dataset.crab = "on";
                start();
            })
            .catch(() => {
                clearTimeout(limit);
                root.dataset.crab = "off";
            });
    }

    document.addEventListener("DOMContentLoaded", begin);
    // The message can also come later, for example with the switch in the profile.
    document.addEventListener("htmx:afterSettle", begin);
})();
