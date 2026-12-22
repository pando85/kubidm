/* global bootstrap */
/* Kubidm: the dialogs for deleting a person or group, and for removing a member. The last one serves
   all rows. */

const place = (modal) => modal.querySelector(".k-refusal");

document.addEventListener("show.bs.modal", (event) => {
    const modal = event.target;
    place(modal)?.replaceChildren();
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

// The members were replaced, and with them the button or field that had the focus.
document.addEventListener("htmx:afterSwap", (event) => {
    if (event.detail.target.id !== "group-members") {
        return;
    }
    const removing = document.getElementById("removeModal");
    const focus = () => {
        const field = document.getElementById("add-member-input");
        const byAdding = event.detail.requestConfig.path.endsWith("/add_member");
        (byAdding && field ? field : document.getElementById("members-title")).focus();
    };
    if (removing?.classList.contains("show")) {
        // Bootstrap gives the focus back to the button, which is gone.
        removing.addEventListener("hidden.bs.modal", focus, { once: true });
        bootstrap.Modal.getInstance(removing).hide();
    } else {
        focus();
    }
});
