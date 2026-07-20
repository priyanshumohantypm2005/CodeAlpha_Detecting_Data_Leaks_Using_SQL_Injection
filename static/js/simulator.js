/**
 * SQL Injection Attack Detection Simulator Logic
 */
document.addEventListener("DOMContentLoaded", () => {
    const queryInput = document.getElementById("simulatorQueryInput");
    const executeBtn = document.getElementById("btnExecuteSimulator");
    const terminalOutput = document.getElementById("terminalOutputBox");
    const presetBtns = document.querySelectorAll(".pill-btn[data-payload]");

    // Fill query from preset buttons
    presetBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            const payload = btn.getAttribute("data-payload");
            if (queryInput && payload) {
                queryInput.value = payload;
            }
        });
    });

    if (executeBtn) {
        executeBtn.addEventListener("click", runSimulatorTest);
    }
});

function runSimulatorTest() {
    const queryInput = document.getElementById("simulatorQueryInput");
    const outputBox = document.getElementById("terminalOutputBox");
    const statusPill = document.getElementById("simulatorStatusPill");

    const query = queryInput.value.strip ? queryInput.value.strip() : queryInput.value.trim();
    if (!query) {
        alert("Please enter a SQL query payload to test.");
        return;
    }

    outputBox.innerHTML = `<div style="color:var(--text-sub);">[SYS_FIREWALL] Scanning payload against 12 SQL Injection signature vectors...</div>`;

    fetch("/api/simulator/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: query })
    })
    .then(res => res.json())
    .then(data => {
        let statusBadgeClass = "badge-allowed";
        if (data.status === "BLOCKED") statusBadgeClass = "badge-critical";
        
        statusPill.className = `badge ${statusBadgeClass}`;
        statusPill.innerText = `STATUS: ${data.status}`;

        let outputHTML = ``;
        
        if (data.is_malicious) {
            outputHTML = `
                <div style="color:var(--alert-red); font-weight:700; font-size:1.1rem; margin-bottom:12px;">
                    🚨 ATTACK INTERCEPTED & BLOCKED BY WAF FIREWALL
                </div>
                <div style="margin-bottom:8px;"><strong>Attack Classification:</strong> <span style="color:var(--primary-cyan);">${escapeHtml(data.attack_type)}</span></div>
                <div style="margin-bottom:8px;"><strong>Threat Severity:</strong> <span class="badge badge-critical">${data.severity}</span></div>
                <div style="margin-bottom:8px;"><strong>Matched Signature Pattern:</strong> <code class="code-snippet" style="color:#ef4444;">${escapeHtml(data.matched_pattern)}</code></div>
                <div style="margin-bottom:8px;"><strong>Detection Rule Rationale:</strong> ${escapeHtml(data.reason)}</div>
                <div style="margin-bottom:8px; color:var(--text-sub);"><strong>Audit Log Created:</strong> Log Reference #${data.log_id} recorded in security_logs database.</div>
            `;
        } else {
            outputHTML = `
                <div style="color:var(--shield-green); font-weight:700; font-size:1.1rem; margin-bottom:12px;">
                    🛡️ QUERY PERMITTED & EXECUTED SECURELY
                </div>
                <div style="margin-bottom:8px;"><strong>Security Assessment:</strong> Clean payload. Zero malicious patterns detected.</div>
                <div style="margin-bottom:8px;"><strong>Execution Protection:</strong> Executed using SQLite Parameterized Prepared Statements (DB-API 2.0).</div>
                <div style="margin-bottom:12px;"><strong>Simulated Results Output:</strong></div>
                <pre class="code-snippet" style="color:var(--primary-cyan); white-space:pre-wrap; max-height:200px; overflow-y:auto;">${JSON.stringify(data.results, null, 2)}</pre>
            `;
        }

        outputBox.innerHTML = outputHTML;
    })
    .catch(err => {
        outputBox.innerHTML = `<div style="color:var(--alert-red);">Error processing simulation request: ${err}</div>`;
    });
}

function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
