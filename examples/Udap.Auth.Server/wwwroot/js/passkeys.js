// Passkeys (WebAuthn). A button marked data-passkey="create" or "get" asks the server for the options
// (data-options-url, a POST in the same form), shows the browser's passkey prompt, puts what the browser
// returns in the form's hidden field and posts the form. The server checks it; nothing is decided here.
(() => {
    const supported = window.PublicKeyCredential
        && typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function"
        && typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function";

    const buttons = document.querySelectorAll("button[data-passkey]");

    for (const button of buttons) {
        const form = button.closest("form[data-passkey-form]");
        const status = form.querySelector("[data-passkey-status]");

        if (!supported) {
            button.disabled = true;
            status.textContent = "This browser can't use passkeys. Update it, or use another way to sign in.";
            continue;
        }

        button.addEventListener("click", async () => {
            button.disabled = true;
            status.textContent = "Waiting for your device…";

            try {
                const token = form.querySelector("input[name=__RequestVerificationToken]").value;
                const response = await fetch(button.dataset.optionsUrl, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: { "Content-Type": "application/x-www-form-urlencoded" },
                    body: new URLSearchParams({ __RequestVerificationToken: token })
                });

                if (!response.ok) {
                    throw new Error("options " + response.status);
                }

                const options = await response.json();

                const credential = button.dataset.passkey === "create"
                    ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
                    : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });

                form.querySelector("[data-passkey-credential]").value = JSON.stringify(credential);
                form.submit();
            } catch (error) {
                button.disabled = false;
                // NotAllowedError: the person closed the prompt, or it timed out. Nothing went wrong.
                status.textContent = error && error.name === "NotAllowedError"
                    ? "No passkey was used. Try again when you're ready."
                    : error && error.name === "InvalidStateError"
                        ? "This device already has a passkey for this account."
                        : "The passkey didn't work. Try again, or use another way.";
            }
        });
    }
})();
