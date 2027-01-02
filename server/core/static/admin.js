/* global bootstrap */
/* Kubidm: the dialogs for deleting a person, group, OAuth2 client or identity provider, for adding a
   person to a group, for linking them to an identity provider, for replacing the client secret of one, and
   for removing a member. The last one serves all rows. */

const place = (modal) => modal.querySelector(".k-refusal");

// What was typed there is gone when the dialog is closed.
const fresh = ["groupModal", "linkModal", "secretModal"];

document.addEventListener("show.bs.modal", (event) => {
    const modal = event.target;
    place(modal)?.replaceChildren();
    if (fresh.includes(modal.id)) {
        modal.querySelector("form").reset();
    }
    if (modal.id !== "removeModal" || !event.relatedTarget) {
        return;
    }
    const { member, name, page } = event.relatedTarget.dataset;
    modal.querySelector("[name=member]").value = member;
    modal.querySelector("[name=page]").value = page;
    modal.querySelector("[data-member-name]").textContent = name;
});

// The focus starts on the button that changes nothing.
document.addEventListener("shown.bs.modal", (event) => {
    event.target.querySelector("[autofocus]")?.focus();
});

// Parts of the page that a change replaces, and with them the button or field that had the focus.
const parts = {
    "group-members": { dialog: "removeModal", title: "members-title", field: "add-member-input" },
    "person-groups": { dialog: "groupModal", title: "groups-title" },
};

document.addEventListener("htmx:afterSwap", (event) => {
    const part = parts[event.detail.target.id];
    if (!part) {
        return;
    }
    const dialog = document.getElementById(part.dialog);
    const focus = () => {
        const byAdding = event.detail.requestConfig.path.endsWith("/add_member");
        const field = byAdding && document.getElementById(part.field);
        (field || document.getElementById(part.title))?.focus();
    };
    if (dialog?.classList.contains("show")) {
        // Bootstrap gives the focus back to the button, which is gone.
        dialog.addEventListener("hidden.bs.modal", focus, { once: true });
        bootstrap.Modal.getInstance(dialog).hide();
    } else {
        focus();
    }
});

// These are secrets. The browser may keep the page for its Back button.
const secrets = { "reset-link": "reset-card", "client-secret": "secret-card" };

window.addEventListener("pagehide", () => {
    for (const [secret, card] of Object.entries(secrets)) {
        if (document.getElementById(secret)) {
            document.getElementById(card).replaceChildren();
        }
    }
});
