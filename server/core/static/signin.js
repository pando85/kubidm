/* What the sign-in steps do on their own. The passkey prompt itself is in pkhtml.js. */

(function () {
    // The passkey and security key steps: pkhtml.js says what happens, the page shows it.
    const startButton =
        document.getElementById("start-passkey-button") || document.getElementById("start-seckey-button");

    function show(state) {
        document.querySelectorAll("[data-on]").forEach((node) => {
            node.hidden = !node.dataset.on.split(" ").includes(state);
        });
        if (state === "waiting" || state === "sending") {
            startButton.setAttribute("aria-busy", "true");
        } else {
            startButton.removeAttribute("aria-busy");
        }
    }

    if (startButton) {
        window.addEventListener("kubidm:webauthn-start", () => show("waiting"));
        window.addEventListener("kubidm:webauthn-submit", () => show("sending"));
        window.addEventListener("kubidm:webauthn-cancelled", () => {
            show("dismissed");
            startButton.focus();
        });
        window.addEventListener("kubidm:webauthn-error", () => {
            show("failed");
            startButton.focus();
        });
        // Back from a later page: the browser may show this one as it was left.
        window.addEventListener("pageshow", (event) => {
            if (event.persisted) show("ready");
        });
    }

    document.querySelectorAll("[data-reveal]").forEach((button) => {
        const field = document.getElementById(button.dataset.reveal);
        const label = button.firstElementChild;

        function reveal(visible) {
            field.type = visible ? "text" : "password";
            label.textContent = visible ? "Hide" : "Show";
        }

        button.hidden = false;
        button.addEventListener("click", () => reveal(field.type === "password"));
        // Password managers look for a password field when the form is sent.
        field.form.addEventListener("submit", () => reveal(false));
    });
})();
