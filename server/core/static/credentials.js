/* Kubidm: the credentials page. It keeps unsaved changes from getting lost without a word, compares
   the two passwords, and creates passkeys. It took the place of upstream's modules/cred_update.mjs.
   Nothing here is written to the console: it all is about credentials. */

(function () {
    const EDITOR = "credentialUpdateDynamicSection";
    const WARN_SECONDS = 120;

    // Unsaved changes ------------------------------------------------------------------------------
    // The steps, such as a new password, take the place of the list with the changes. So remember.
    let pending = false;
    let section = null;
    let timers = [];

    const editor = () => document.getElementById(EDITOR);

    function say(id, text) {
        const place = document.getElementById(id);
        if (place) place.textContent = text;
    }

    function hasInput() {
        const fields = editor()?.querySelectorAll(".k-step input:not([type=hidden]):not([hidden]), .k-step textarea");
        return [...(fields || [])].some((field) => field.value !== field.defaultValue);
    }

    function read() {
        const current = editor();
        if (!current) {
            pending = false;
            timers.forEach(clearTimeout);
            timers = [];
            return;
        }
        if (!current.querySelector(".k-step")) {
            pending = document.getElementById("unsaved-changes") !== null;
        }
    }

    window.addEventListener("beforeunload", (event) => {
        if (pending || hasInput()) {
            event.preventDefault();
            // Older browsers need this.
            event.returnValue = "Unsaved changes will be lost.";
        }
    });

    // The server drops the changes some time after the page was opened. Say so before and after.
    function startTimers() {
        const seconds = Number(editor()?.dataset.seconds);
        if (!seconds || timers.length) return;
        timers = [
            setTimeout(
                () => {
                    if (!pending && !hasInput()) return;
                    const note = document.getElementById("credentials-time");
                    note.className = "k-note wait";
                    note.textContent = "2 minutes left to save. After that your changes are lost.";
                },
                (seconds - WARN_SECONDS) * 1000,
            ),
            // The server answers what is true: that the changes are gone.
            setTimeout(
                () => {
                    pending = false;
                    document.getElementById("credentials-time").remove();
                    window.htmx.ajax("POST", "/ui/api/cancel_mfareg", { target: `#${EDITOR}`, swap: "outerHTML" });
                },
                (seconds + 5) * 1000,
            ),
        ];
    }

    // The answers of the server --------------------------------------------------------------------
    document.addEventListener("htmx:beforeRequest", (event) => {
        const from = event.detail.elt.closest?.(`#${EDITOR} section`);
        if (from) section = from.id;
    });

    // A form with errors comes back with this status, and htmx ignores its content.
    document.addEventListener("htmx:beforeSwap", (event) => {
        const { xhr } = event.detail;
        if (xhr.status === 422 && xhr.responseText && !xhr.getResponseHeader("HX-Retarget")) {
            event.detail.shouldSwap = true;
            event.detail.isError = false;
        }
    });

    document.addEventListener("htmx:afterSettle", (event) => {
        read();
        const current = editor();
        if (!current) return;
        // A new page has a new session, for example after saving.
        if (event.detail.elt.contains(document.getElementById("credentials-live"))) {
            timers.forEach(clearTimeout);
            timers = [];
            startTimers();
        }
        startPasskeyStep();

        const words = document.getElementById("unsaved-text");
        say("credentials-live", words ? words.textContent : "");

        // The button that had the focus is gone. Go on at the part of the page that changed.
        if (document.activeElement !== document.body) return;
        const next =
            current.querySelector("[autofocus], #credentials-gone, .k-step button") ||
            (section && document.getElementById(section)?.querySelector("h2")) ||
            current.querySelector("h2");
        if (!next) return;
        if (!next.matches("input, textarea, button")) next.tabIndex = -1;
        next.focus();
    });

    // Passwords ------------------------------------------------------------------------------------
    function mark(field, message, valid) {
        field.classList.toggle("is-invalid", !valid);
        if (valid) field.removeAttribute("aria-invalid");
        else field.setAttribute("aria-invalid", "true");
        if (message) message.hidden = valid;
    }

    document.addEventListener("input", (event) => {
        if (!["new-password", "new-password-check"].includes(event.target.id)) return;
        const first = document.getElementById("new-password");
        const again = document.getElementById("new-password-check");
        // Not while the second one is empty. KeePassXC also sends events when both are.
        const equal = again.value === "" || again.value === first.value;
        mark(again, document.querySelector("#neq-password-validation-feedback p"), equal);
        document.getElementById("password-submit").disabled = !equal;
    });

    // The answer to the check of the first one only has the reasons against it.
    document.addEventListener("htmx:afterSwap", (event) => {
        if (event.detail.target.id !== "password-validation-feedback") return;
        const reasons = event.detail.target.querySelector(".k-err");
        mark(document.getElementById("new-password"), null, reasons === null);
    });

    // Passkeys -------------------------------------------------------------------------------------
    let started = null;

    function show(state) {
        document.querySelectorAll(".k-step [data-on]").forEach((node) => {
            node.hidden = !node.dataset.on.split(" ").includes(state);
        });
        const button = document.getElementById("passkeyNamingSafariBtn");
        button.disabled = state === "waiting";
        button.textContent = state === "failed" ? "Try again" : "Create passkey";
        if (state === "failed") button.focus();
    }

    function encode(credential) {
        const text = (buffer) => window.Base64.fromUint8Array(new Uint8Array(buffer), true);
        const extensions = credential.getClientExtensionResults();
        extensions.uvm = undefined;
        return JSON.stringify({
            id: credential.id,
            rawId: text(credential.rawId),
            response: {
                attestationObject: text(credential.response.attestationObject),
                clientDataJSON: text(credential.response.clientDataJSON),
                transports: credential.response.getTransports(),
            },
            type: credential.type,
            extensions,
        });
    }

    async function createPasskey() {
        const form = document.getElementById("passkeyNamingForm");
        show("waiting");
        try {
            const { publicKey } = JSON.parse(window.atob(form.dataset.challenge));
            publicKey.challenge = window.Base64.toUint8Array(publicKey.challenge);
            publicKey.user.id = window.Base64.toUint8Array(publicKey.user.id);
            for (const known of publicKey.excludeCredentials || []) {
                known.id = window.Base64.toUint8Array(known.id);
            }
            const credential = await navigator.credentials.create({ publicKey });
            // Cancelled in the page meanwhile.
            if (!form.isConnected) return;
            document.getElementById("passkey-create-data").value = encode(credential);
            show("created");
            document.getElementById("passkey-label").focus();
        } catch {
            if (form.isConnected) show("failed");
        }
    }

    function startPasskeyStep() {
        const form = document.getElementById("passkeyNamingForm");
        if (!form || form === started) return;
        started = form;
        document.getElementById("passkeyNamingSafariBtn").addEventListener("click", createPasskey);
        createPasskey();
    }

    read();
    startTimers();
})();
