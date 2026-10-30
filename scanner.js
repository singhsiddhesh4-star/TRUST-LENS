const messageInput = document.getElementById("messageInput");
const senderInput = document.getElementById("senderInput");
const scanButton = document.getElementById("scanButton");
const charCount = document.getElementById("charCount");

const emptyResult = document.getElementById("emptyResult");
const analysisResult = document.getElementById("analysisResult");
const resultStatus = document.getElementById("resultStatus");
const riskLevel = document.getElementById("riskLevel");
const riskScore = document.getElementById("riskScore");
const evidenceList = document.getElementById("evidenceList");
const recommendationText = document.getElementById("recommendationText");
const challengeResult = document.getElementById("challengeResult");

let selectedType = "SMS";
const defaultEmptyTitle = emptyResult.querySelector("h3").textContent;
const defaultEmptyText = emptyResult.querySelector("p").textContent;

document.querySelectorAll(".scanner-type").forEach(button => {
    button.addEventListener("click", () => {
        document.querySelectorAll(".scanner-type").forEach(item => {
            item.classList.remove("selected");
        });
        button.classList.add("selected");
        selectedType = button.dataset.type;
    });
});

messageInput.addEventListener("input", () => {
    charCount.textContent = `${messageInput.value.length} characters`;
});

function showFailure(title, description) {
    analysisResult.hidden = true;
    emptyResult.hidden = false;
    emptyResult.querySelector("h3").textContent = title;
    emptyResult.querySelector("p").textContent = description;
}

function riskColor(risk) {
    return {
        Critical: "#ff4148",
        High: "#ff6745",
        Medium: "#ffc13d",
        Low: "#35df9d"
    }[risk] || "#aeb7c2";
}

function convertScoreToTenPoint(score, scoreScale) {
    const numericScore = Number(score);
    const numericScale = Number(scoreScale);
    if (!Number.isFinite(numericScore) || numericScale !== 100) {
        throw new Error("The server must return a numeric risk score on the 0–100 scale.");
    }

    const boundedScore = Math.min(100, Math.max(0, numericScore));
    const convertedScore = boundedScore * 10 / numericScale;
    return Math.round((convertedScore + Number.EPSILON) * 10) / 10;
}

function scoreMatchesRiskTier(score, risk) {
    const bounds = {
        Low: [0, 20],
        Medium: [20, 40],
        High: [40, 70],
        Critical: [70, 101]
    }[risk];
    return Boolean(bounds) && Number.isFinite(Number(score))
        && Number(score) >= bounds[0] && Number(score) < bounds[1];
}

scanButton.addEventListener("click", async () => {
    const message = messageInput.value.trim();
    const sender = senderInput.value.trim();

    if (!message) {
        showFailure("Message required", "Paste a message before starting the analysis.");
        resultStatus.textContent = "INPUT REQUIRED";
        messageInput.focus();
        return;
    }

    if (message.length > 10000) {
        showFailure("Message is too long", "Messages must be 10,000 characters or fewer.");
        resultStatus.textContent = "INVALID INPUT";
        messageInput.focus();
        return;
    }

    scanButton.disabled = true;
    challengeResult.hidden = true;
    scanButton.textContent = "Analysing...";
    resultStatus.textContent = "ANALYSING MESSAGE";
    emptyResult.querySelector("h3").textContent = defaultEmptyTitle;
    emptyResult.querySelector("p").textContent = defaultEmptyText;

    try {
        const response = await fetch("/api/scans", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                message,
                channel: selectedType,
                sender: sender || null
            })
        });

        const result = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(result.error || `The server returned HTTP ${response.status}.`);
        }

        // Current Flask code nests detector output under "analysis". Also
        // accept the flat shape returned by older/running backend versions.
        const analysis = result.analysis && typeof result.analysis === "object"
            ? result.analysis
            : result;
        if (!analysis || typeof analysis.risk !== "string" || !Number.isFinite(analysis.score)) {
            throw new Error("The server response did not include a valid analysis.");
        }
        if (!scoreMatchesRiskTier(analysis.score, analysis.risk)) {
            throw new Error("The server returned a risk tier that conflicts with its 0–100 score.");
        }
        if (!Number.isInteger(result.scan_id) || result.scan_id < 1) {
            throw new Error("The server did not return a valid saved scan ID.");
        }

        const color = riskColor(analysis.risk);
        riskLevel.textContent = `${analysis.risk} Risk`;
        riskLevel.style.color = color;
        const scoreOutOfTen = convertScoreToTenPoint(analysis.score, analysis.score_scale);
        const formattedScore = Number.isInteger(scoreOutOfTen) ? String(scoreOutOfTen) : scoreOutOfTen.toFixed(1);
        riskScore.textContent = `${formattedScore}/10`;
        riskScore.style.color = color;

        evidenceList.replaceChildren();
        const structuredEvidence = Array.isArray(analysis.evidence) ? analysis.evidence : [];
        if (typeof analysis.threat_type === "string" && analysis.threat_type.trim()) {
            const threatTypeItem = document.createElement("li");
            threatTypeItem.textContent = `Threat type: ${analysis.threat_type}`;
            evidenceList.appendChild(threatTypeItem);
        }
        structuredEvidence.forEach(entry => {
            const item = document.createElement("li");
            const title = document.createElement("strong");
            title.textContent = String(entry.signal || "Detection signal").replace(/_/g, " ");
            item.appendChild(title);
            if (typeof entry.matched_text === "string" && entry.matched_text.length) {
                const quote = document.createElement("blockquote");
                quote.textContent = `“${entry.matched_text}”`;
                item.appendChild(quote);
            }
            const explanation = document.createElement("span");
            explanation.textContent = entry.explanation || "This signal contributed to the assessment.";
            item.appendChild(explanation);
            if (typeof entry.sender_value === "string" && entry.sender_value) {
                const senderContext = document.createElement("small");
                senderContext.textContent = `User supplied sender (not authenticated): ${entry.sender_value}`;
                item.appendChild(senderContext);
            }
            evidenceList.appendChild(item);
        });
        if (!structuredEvidence.length) {
            const reasons = Array.isArray(analysis.reasons) ? analysis.reasons : [];
            if (!reasons.length && !analysis.threat_type) {
                reasons.push("No specific warning patterns were detected by the rule-based checks.");
            }
            reasons.forEach(reason => {
                const item = document.createElement("li");
                item.textContent = reason;
                evidenceList.appendChild(item);
            });
        }

        const recommendations = {
            Critical: "Do not click the link or send money. Never share an OTP, password, UPI PIN, or CVV. Open the official app independently and contact the organisation using a website or phone number you obtained separately.",
            High: "Treat this as suspicious. Do not open links or share an OTP, password, UPI PIN, or payment details. Verify through the official app or a known trusted contact.",
            Medium: "Pause before acting. Do not open links or share an OTP, password, UPI PIN, or payment details. Independently open the official app or contact the organisation through a known trusted channel.",
            Low: "No major warning patterns were detected by these rule-based checks. This does not prove the message or sender is safe."
        };
        recommendationText.textContent = analysis.recommendation || recommendations[analysis.risk] || "Verify the message independently before taking action.";
        challengeResult.href = `feedback.html?scan_id=${encodeURIComponent(result.scan_id)}`;
        challengeResult.hidden = false;
        emptyResult.hidden = true;
        analysisResult.hidden = false;
        resultStatus.textContent = `SAVED · SCAN #${result.scan_id}`;
        document.getElementById("resultPanel").scrollIntoView({
            behavior: "smooth",
            block: "nearest"
        });
    } catch (error) {
        const isNetworkError = error instanceof TypeError;
        showFailure(
            isNetworkError ? "Backend unavailable" : "Could not analyse message",
            isNetworkError
                ? "Could not connect to TRUSTLENS. Check that the Flask server is running, then try again."
                : error.message
        );
        resultStatus.textContent = "ANALYSIS FAILED";
    } finally {
        scanButton.disabled = false;
        scanButton.innerHTML = "âŒ• &nbsp; Analyse Message";
    }
});
