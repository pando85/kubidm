/* Kubidm: what the pages of "My account" do on their own. Everything is bound to the document, since
   htmx replaces parts of the page. The steps of the credentials page are in credentials.js. */

(function () {
    // A reset link and the page after saving have a parameter that must not stay in the address: the
    // history of the browser keeps it, and so does a copied address.
    function cleanAddress() {
        const address = new URL(window.location.href);
        const isReset = address.pathname === "/ui/reset" && address.searchParams.has("token");
        if (!isReset && !address.searchParams.has("saved")) return;
        address.searchParams.delete("token");
        address.searchParams.delete("saved");
        window.history.replaceState(window.history.state, "", address);
    }

    // The question before something is removed. Without the dialog, htmx asks with its own.
    let confirmed = null;

    function askFirst(event) {
        const form = event.detail.elt;
        const dialog = document.getElementById("confirm-dialog");
        if (!event.detail.question || !dialog || !form.dataset.confirmTitle) return;
        event.preventDefault();
        // As text: the words contain names that people chose.
        document.getElementById("confirm-title").textContent = form.dataset.confirmTitle;
        document.getElementById("confirm-text").textContent = event.detail.question;
        document.getElementById("confirm-ok").textContent = form.dataset.confirmOk;
        confirmed = null;
        const modal = window.bootstrap.Modal.getOrCreateInstance(dialog);
        document.getElementById("confirm-ok").onclick = () => {
            confirmed = () => event.detail.issueRequest(true);
            modal.hide();
        };
        dialog.addEventListener(
            "hidden.bs.modal",
            () => {
                form.querySelector("button")?.focus();
                // Only now: the answer may replace the page, and the dialog with it.
                confirmed?.();
                confirmed = null;
            },
            { once: true },
        );
        modal.show();
    }

    async function copy(button) {
        const label = button.firstElementChild;
        try {
            await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
            label.textContent = "Copied";
        } catch {
            // Not allowed here. Select the text, so that it can be copied by hand.
            window.getSelection().selectAllChildren(document.getElementById(button.dataset.copy));
            label.textContent = "Selected";
        }
        setTimeout(() => (label.textContent = "Copy"), 4000);
    }

    // The email addresses of the profile. The server keeps the last one, so it has no button.
    function removeRow(button) {
        const list = button.closest("ul");
        button.closest("li").remove();
        prepare();
        (
            list.querySelector("[data-remove-row]:not([hidden])") || list.querySelector("input:not([type=hidden])")
        )?.focus();
    }

    function prepare() {
        document.querySelectorAll("[data-copy]").forEach((button) => (button.hidden = false));
        const removers = document.querySelectorAll("[data-remove-row]");
        removers.forEach((button) => (button.hidden = removers.length < 2));
        cleanAddress();
    }

    // The words of the page in place of those of the browser.
    function showInvalid(event) {
        const field = event.target;
        if (!field.dataset.invalid) return;
        event.preventDefault();
        const id = `${field.id}-error`;
        if (!document.getElementById(id)) {
            const error = document.createElement("p");
            error.className = "k-err";
            error.id = id;
            error.setAttribute("role", "alert");
            error.textContent = field.dataset.invalid;
            field.after(error);
        }
        field.classList.add("is-invalid");
        field.setAttribute("aria-invalid", "true");
        field.setAttribute("aria-describedby", id);
        if (field.form.querySelector(":invalid") === field) field.focus();
    }

    function clearInvalid(event) {
        const field = event.target;
        if (!field.dataset?.invalid || !field.validity.valid) return;
        document.getElementById(`${field.id}-error`)?.remove();
        field.classList.remove("is-invalid");
        field.removeAttribute("aria-invalid");
        field.removeAttribute("aria-describedby");
    }

    document.addEventListener("htmx:confirm", askFirst);
    document.addEventListener("click", (event) => {
        const button = event.target.closest?.("[data-copy], [data-remove-row]");
        if (button) (button.dataset.copy ? copy : removeRow)(button);
    });
    document.addEventListener("invalid", showInvalid, true);
    document.addEventListener("input", clearInvalid);
    document.addEventListener("htmx:afterSettle", prepare);
    document.addEventListener("htmx:pushedIntoHistory", cleanAddress);
    prepare();
})();
