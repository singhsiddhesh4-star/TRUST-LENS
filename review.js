document.addEventListener("DOMContentLoaded", () => {
    const loadButton = document.getElementById("load-review");
    const tokenInput = document.getElementById("review-token");
    const queue = document.getElementById("review-queue");
    const statusMessage = document.getElementById("review-message");

    function renderSummary(rows) {
        const counts = { Pending: 0, Reviewed: 0, Resolved: 0 };
        rows.forEach(row => {
            if (Object.prototype.hasOwnProperty.call(counts, row.review_status)) {
                counts[row.review_status] += 1;
            }
        });
        document.getElementById("review-pending-count").textContent = counts.Pending.toLocaleString();
        document.getElementById("review-reviewed-count").textContent = counts.Reviewed.toLocaleString();
        document.getElementById("review-resolved-count").textContent = counts.Resolved.toLocaleString();
    }

    function headers() {
        const value = tokenInput.value.trim();
        const result = { "Accept": "application/json" };
        if (value) result.Authorization = `Bearer ${value}`;
        return result;
    }

    async function request(url, options = {}) {
        const response = await fetch(url, { ...options, headers: { ...headers(), ...(options.headers || {}) } });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
        return payload;
    }

    function render(rows) {
        renderSummary(rows);
        queue.replaceChildren();
        if (!rows.length) {
            const empty = document.createElement("p");
            empty.textContent = "No feedback has been submitted yet.";
            queue.appendChild(empty);
            return;
        }
        rows.forEach(row => {
            const card = document.createElement("article");
            card.className = "review-card";
            const heading = document.createElement("h2");
            heading.textContent = `Feedback #${row.id} · Scan #${row.scan_id}`;
            const type = document.createElement("p");
            type.textContent = `Type: ${row.feedback_type}`;
            const explanation = document.createElement("p");
            explanation.textContent = row.explanation;
            const timestamp = document.createElement("time");
            timestamp.textContent = `Submitted: ${row.created_at || "Time unavailable"}`;
            timestamp.dateTime = row.created_at || "";
            const status = document.createElement("p");
            status.className = "review-status";
            status.textContent = `Status: ${row.review_status}`;
            card.append(heading, type, explanation, timestamp, status);

            if (row.review_status !== "Resolved") {
                if (row.review_status === "Pending") {
                    const reviewed = document.createElement("button");
                    reviewed.type = "button";
                    reviewed.textContent = "Mark Reviewed";
                    reviewed.addEventListener("click", () => updateStatus(row.id, "Reviewed", reviewed));
                    card.appendChild(reviewed);
                }
                const resolved = document.createElement("button");
                resolved.type = "button";
                resolved.textContent = "Resolve";
                resolved.addEventListener("click", () => updateStatus(row.id, "Resolved", resolved));
                card.appendChild(resolved);
            }
            queue.appendChild(card);
        });
    }

    async function loadQueue() {
        loadButton.disabled = true;
        statusMessage.textContent = "Loading review queue…";
        queue.replaceChildren();
        try {
            const payload = await request("/api/feedback/review");
            render(Array.isArray(payload.feedback) ? payload.feedback : []);
            statusMessage.textContent = "Review queue loaded.";
        } catch (error) {
            statusMessage.textContent = error instanceof TypeError
                ? "Could not connect to the TRUSTLENS server."
                : error.message;
        } finally {
            loadButton.disabled = false;
        }
    }

    async function updateStatus(feedbackId, reviewStatus, button) {
        button.disabled = true;
        statusMessage.textContent = `Updating feedback #${feedbackId}…`;
        try {
            await request(`/api/feedback/${feedbackId}/review`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ review_status: reviewStatus })
            });
            statusMessage.textContent = `Feedback #${feedbackId} marked ${reviewStatus}.`;
            await loadQueue();
        } catch (error) {
            statusMessage.textContent = error instanceof TypeError
                ? "Could not connect to the TRUSTLENS server."
                : error.message;
            button.disabled = false;
        }
    }

    loadButton.addEventListener("click", loadQueue);
});
