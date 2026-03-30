document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector("#shorten-form");
    if (!form) {
        return;
    }

    const urlInput = document.querySelector("#original_url");
    const passwordInput = document.querySelector("#url_password");
    const resultCard = document.querySelector("#result-card");
    const shortUrlLink = document.querySelector("#short-url-link");
    const originalUrlText = document.querySelector("#original-url-text");
    const errorMessage = document.querySelector("#error-message");
    const copyButton = document.querySelector("#copy-button");
    const statusBadge = document.querySelector("#result-status-badge");
    const protectionBadge = document.querySelector("#result-protection-badge");
    const tableBody = document.querySelector("#urls-table-body");
    const tableWrapper = document.querySelector("#links-table-wrapper");
    const emptyState = document.querySelector("#empty-state");
    const linkCount = document.querySelector("#links-created-count");

    const toggleError = (message = "") => {
        if (!message) {
            errorMessage.classList.add("d-none");
            errorMessage.textContent = "";
            return;
        }

        errorMessage.textContent = message;
        errorMessage.classList.remove("d-none");
    };

    const renderResult = (data) => {
        shortUrlLink.href = data.short_url;
        shortUrlLink.textContent = data.short_url;
        originalUrlText.textContent = data.original_url;
        copyButton.dataset.clipboardText = data.short_url;
        copyButton.textContent = "Copy";
        statusBadge.textContent = data.reused_existing ? "Existing link reused" : "New short link created";
        statusBadge.className = `badge ${data.reused_existing ? "text-bg-secondary" : "text-bg-primary"}`;

        if (data.password_protected) {
            protectionBadge.classList.remove("d-none");
        } else {
            protectionBadge.classList.add("d-none");
        }

        resultCard.classList.remove("d-none");
    };

    const prependHistoryRow = (data) => {
        if (data.reused_existing || !tableBody || !tableWrapper || !emptyState || !linkCount) {
            return;
        }

        const protectionClass = data.password_protected ? "text-bg-dark" : "text-bg-light";
        const protectionLabel = data.password_protected ? "Password" : "Public";
        const row = document.createElement("tr");
        row.innerHTML = `
            <td>
                <a href="${data.short_url}" target="_blank" rel="noopener noreferrer">${data.short_url}</a>
            </td>
            <td class="text-break">${data.original_url}</td>
            <td><span class="badge ${protectionClass}">${protectionLabel}</span></td>
            <td>0</td>
            <td>Just now</td>
        `;

        tableBody.prepend(row);
        tableWrapper.classList.remove("d-none");
        emptyState.classList.add("d-none");
        linkCount.textContent = String(Number(linkCount.textContent || 0) + 1);
    };

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        toggleError();
        resultCard.classList.add("d-none");

        const submitButton = form.querySelector('button[type="submit"]');
        const previousLabel = submitButton.textContent;
        submitButton.disabled = true;
        submitButton.textContent = "Shortening...";

        try {
            const response = await fetch(form.dataset.shortenUrl, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                },
                body: JSON.stringify({
                    original_url: urlInput.value.trim(),
                    url_password: passwordInput.value.trim(),
                }),
            });

            const contentType = response.headers.get("content-type") || "";
            const data = contentType.includes("application/json")
                ? await response.json()
                : { error: "Unexpected server response. Please log in again and retry." };

            if (!response.ok) {
                throw new Error(data.error || "Something went wrong while shortening the URL.");
            }

            renderResult(data);
            prependHistoryRow(data);
            urlInput.value = "";
            passwordInput.value = "";
        } catch (error) {
            toggleError(error.message);
        } finally {
            submitButton.disabled = false;
            submitButton.textContent = previousLabel;
        }
    });

    copyButton.addEventListener("click", async () => {
        const value = copyButton.dataset.clipboardText;
        if (!value) {
            return;
        }

        try {
            await navigator.clipboard.writeText(value);
            copyButton.textContent = "Copied!";
        } catch (_error) {
            copyButton.textContent = "Copy failed";
        }
    });
});
