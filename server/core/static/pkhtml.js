/**
 * Initiates the passkey login process by requesting credentials from the user.
 *
 * This function retrieves the credential request options from the DOM, converts
 * necessary fields from Base64 to Uint8Array, and then uses the Web Authentication API
 * to get the user's credentials. Upon successful retrieval, it encodes the assertion
 * response back to Base64 and submits the form with the credential data.
 *
 * The lifecycle events (kubidm:webauthn-*) tell signin.js what to show. They deliberately
 * contain no credential material. An assertion being obtained is not authentication
 * success: only the server may determine that.
 *
 * @function passkey_login
 * @throws {Error} If the passkey authentication process fails.
 */

function dispatchWebauthnEvent(name, detail = {}) {
    window.dispatchEvent(new CustomEvent(`kubidm:webauthn-${name}`, { detail }));
}

// The prompt that is open, if any. The browser allows one at a time.
let pendingPrompt = null;

function passkey_login() {
    if (pendingPrompt) return;
    try {
        start_passkey_login();
    } catch (error) {
        // No WebAuthn in this browser, or not on this page.
        pendingPrompt = null;
        console.error(`Failed to start passkey authentication: ${error}`);
        dispatchWebauthnEvent("error", { reason: error?.name || "Error" });
    }
}

function start_passkey_login() {
    let form = document.getElementById("cred-form");
    let credentialRequestOptions = JSON.parse(atob(form.dataset.challenge));
    credentialRequestOptions.publicKey.challenge = Base64.toUint8Array(credentialRequestOptions.publicKey.challenge);
    credentialRequestOptions.publicKey.allowCredentials?.forEach(function (listItem) {
        listItem.id = Base64.toUint8Array(listItem.id);
    });

    const prompt = new AbortController();
    const assertionPromise = navigator.credentials.get({
        publicKey: credentialRequestOptions.publicKey,
        signal: prompt.signal,
    });
    pendingPrompt = prompt;
    dispatchWebauthnEvent("start");

    assertionPromise
        .then((assertion) => {
            document.getElementById("cred").value = JSON.stringify({
                id: assertion.id,
                rawId: Base64.fromUint8Array(new Uint8Array(assertion.rawId), true),
                type: assertion.type,
                response: {
                    authenticatorData: Base64.fromUint8Array(
                        new Uint8Array(assertion.response.authenticatorData),
                        true,
                    ),
                    clientDataJSON: Base64.fromUint8Array(new Uint8Array(assertion.response.clientDataJSON), true),
                    signature: Base64.fromUint8Array(new Uint8Array(assertion.response.signature), true),
                    userHandle: Base64.fromUint8Array(new Uint8Array(assertion.response.userHandle), true),
                },
            });

            // This means the browser produced an assertion and Kubidm is about to
            // submit it. It must never be interpreted as authentication success.
            dispatchWebauthnEvent("submit");
            document.getElementById("cred-form").submit();
        })
        .catch((error) => {
            pendingPrompt = null;
            const name = error?.name || "Error";
            console.error(`Failed to complete passkey authentication: ${error}`);

            if (name === "NotAllowedError" || name === "AbortError") {
                // WebAuthn intentionally groups user cancellation, timeout, and some
                // unavailable-credential cases under NotAllowedError. Do not claim to
                // know which one occurred.
                dispatchWebauthnEvent("cancelled", { reason: name });
            } else {
                dispatchWebauthnEvent("error", { reason: name });
            }
        });
}

const passkeyButton = document.getElementById("start-passkey-button");
if (passkeyButton) {
    passkeyButton.addEventListener("click", () => {
        passkey_login();
    });
}

const seckeyButton = document.getElementById("start-seckey-button");
if (seckeyButton) {
    seckeyButton.addEventListener("click", () => {
        passkey_login();
    });
}

document.getElementById("webauthn-cancel")?.addEventListener("click", () => pendingPrompt?.abort());

// Back from a later page: the browser may show this one as it was left.
addEventListener("pageshow", (event) => {
    if (event.persisted) pendingPrompt = null;
});

try {
    addEventListener("load", () => {
        passkey_login();
    });
} catch (error) {
    console.error(`Failed to add load-time event listener for passkey authentication: ${error}`);
}
