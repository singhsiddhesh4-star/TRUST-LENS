document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("feedback-form");
    const scanIdInput = document.getElementById("feedback-scan-id");
    const typeInput = document.getElementById("feedback-type");
    const explanationInput = document.getElementById("feedback-details");
    const message = document.getElementById("feedback-message");
    const submitButton = form.querySelector("button[type='submit']");

    const scanIdFromLink = new URLSearchParams(window.location.search).get("scan_id");
    if (scanIdFromLink && /^[1-9]\d*$/.test(scanIdFromLink)) {
        scanIdInput.value = scanIdFromLink;
        explanationInput.focus();
    }

    form.addEventListener("submit", async event => {
        event.preventDefault();
        const scanId = Number(scanIdInput.value);
        const explanation = explanationInput.value.trim();
        if (!Number.isSafeInteger(scanId) || scanId < 1) {
            message.textContent = "Enter the ID of a saved scan.";
            message.classList.add("is-error");
            return;
        }
        if (!explanation || explanation.length > 2000) {
            message.textContent = "Add an explanation of 1 to 2,000 characters.";
            message.classList.add("is-error");
            return;
        }

        submitButton.disabled = true;
        message.classList.remove("is-error");
        message.textContent = "Submitting feedback…";
        try {
            const response = await fetch("/api/feedback", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({
                    scan_id: scanId,
                    feedback_type: typeInput.value,
                    explanation
                })
            });
            const payload = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
            message.textContent = `Feedback #${payload.feedback_id} is Pending review for saved scan #${payload.scan_id}. A challenge does not change the analysis result.`;
            explanationInput.value = "";
        } catch (error) {
            message.textContent = error instanceof TypeError
                ? "Could not reach the TRUSTLENS server. Try again when it is running."
                : error.message;
            message.classList.add("is-error");
        } finally {
            submitButton.disabled = false;
        }
    });
});
