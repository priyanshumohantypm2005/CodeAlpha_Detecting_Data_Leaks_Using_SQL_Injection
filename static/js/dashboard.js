/**
 * Security Operations Dashboard Logic & Chart.js Integration
 */
let timelineChart = null;
let severityChart = null;

document.addEventListener("DOMContentLoaded", () => {
    loadDashboardStats();
    loadSecurityLogs(1);
    loadDataVaultComparison();

    // Attach Log Filter Listeners
    const searchInput = document.getElementById("logSearchInput");
    const severitySelect = document.getElementById("severityFilterSelect");

    if (searchInput) {
        let debounceTimer;
        searchInput.addEventListener("input", () => {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(() => loadSecurityLogs(1), 300);
        });
    }

    if (severitySelect) {
        severitySelect.addEventListener("change", () => loadSecurityLogs(1));
    }
});

function loadDashboardStats() {
    fetch("/api/security-stats")
        .then(res => res.json())
        .then(data => {
            // Update Summary Counters
            document.getElementById("statTotalUsers").innerText = data.total_users;
            document.getElementById("statTotalBlocked").innerText = data.total_blocked_attacks;
            document.getElementById("statTodayAttacks").innerText = data.today_attacks;
            document.getElementById("statCapabilityUsers").innerText = data.capability_users;

            renderCharts(data);
        })
        .catch(err => console.error("Error loading dashboard stats:", err));
}

function renderCharts(data) {
    // 1. Attack Timeline Line Chart
    const timelineCtx = document.getElementById("timelineChart");
    if (timelineCtx) {
        const labels = data.attack_timeline.map(item => item.attack_date || "Today");
        const counts = data.attack_timeline.map(item => item.count);

        if (timelineChart) timelineChart.destroy();
        timelineChart = new Chart(timelineCtx, {
            type: "line",
            data: {
                labels: labels.length ? labels : ["No Data"],
                datasets: [{
                    label: "Incidents Blocked",
                    data: counts.length ? counts : [0],
                    borderColor: "#00f2fe",
                    backgroundColor: "rgba(0, 242, 254, 0.15)",
                    fill: true,
                    tension: 0.4,
                    pointBackgroundColor: "#00f2fe",
                    pointRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: "rgba(255, 255, 255, 0.05)" }, ticks: { color: "#94a3b8" } },
                    y: { grid: { color: "rgba(255, 255, 255, 0.05)" }, ticks: { color: "#94a3b8", stepSize: 1 } }
                }
            }
        });
    }

    // 2. Threat Severity Doughnut Chart
    const severityCtx = document.getElementById("severityChart");
    if (severityCtx) {
        const severities = data.severity_counts || {};
        const labels = Object.keys(severities);
        const values = Object.values(severities);

        if (severityChart) severityChart.destroy();
        severityChart = new Chart(severityCtx, {
            type: "doughnut",
            data: {
                labels: labels.length ? labels : ["SAFE"],
                datasets: [{
                    data: values.length ? values : [1],
                    backgroundColor: ["#ef4444", "#f59e0b", "#3b82f6", "#10b981"],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: "right", labels: { color: "#94a3b8", font: { family: "Inter" } } }
                }
            }
        });
    }
}

function loadSecurityLogs(page = 1) {
    const search = document.getElementById("logSearchInput")?.value || "";
    const severity = document.getElementById("severityFilterSelect")?.value || "ALL";

    fetch(`/api/security-logs?search=${encodeURIComponent(search)}&severity=${encodeURIComponent(severity)}&page=${page}&per_page=8`)
        .then(res => res.json())
        .then(data => {
            const tbody = document.getElementById("logsTableBody");
            if (!tbody) return;

            tbody.innerHTML = "";
            if (!data.logs || data.logs.length === 0) {
                tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:#94a3b8; padding: 24px;">No security logs matched your query.</td></tr>`;
                renderPagination(1, 1);
                return;
            }

            data.logs.forEach(log => {
                const tr = document.createElement("tr");
                
                let sevBadge = "badge-low";
                if (log.severity === "CRITICAL") sevBadge = "badge-critical";
                else if (log.severity === "HIGH") sevBadge = "badge-high";
                else if (log.severity === "MEDIUM") sevBadge = "badge-medium";

                tr.innerHTML = `
                    <td>#${log.id}</td>
                    <td><span class="badge ${sevBadge}">${log.severity}</span></td>
                    <td style="font-weight:600;">${escapeHtml(log.attack_type)}</td>
                    <td><code class="code-snippet">${escapeHtml(log.ip_address)}</code></td>
                    <td><code class="code-snippet">${escapeHtml(log.attempted_input)}</code></td>
                    <td><span class="badge badge-blocked">${log.status}</span></td>
                    <td style="color:#94a3b8; font-size:0.82rem;">${log.timestamp}</td>
                `;
                tbody.appendChild(tr);
            });

            renderPagination(data.page, data.total_pages);
        })
        .catch(err => console.error("Error loading logs:", err));
}

function renderPagination(currentPage, totalPages) {
    const container = document.getElementById("logsPagination");
    if (!container) return;

    container.innerHTML = "";
    if (totalPages <= 1) return;

    for (let i = 1; i <= totalPages; i++) {
        const btn = document.createElement("button");
        btn.innerText = i;
        btn.className = `pill-btn ${i === currentPage ? 'active' : ''}`;
        if (i === currentPage) {
            btn.style.borderColor = "var(--primary-cyan)";
            btn.style.color = "var(--primary-cyan)";
        }
        btn.addEventListener("click", () => loadSecurityLogs(i));
        container.appendChild(btn);
    }
}

function loadDataVaultComparison() {
    fetch("/api/vault")
        .then(res => res.json())
        .then(data => {
            const tbody = document.getElementById("vaultTableBody");
            if (!tbody) return;

            tbody.innerHTML = "";
            data.vault_records.forEach(user => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td style="font-weight:600; color:var(--primary-cyan);">${escapeHtml(user.username)}</td>
                    <td><code class="code-snippet" style="color:#ef4444;">${escapeHtml(user.raw_encrypted_email.substring(0, 24))}...</code></td>
                    <td><span style="color:#10b981; font-weight:500;">🔒 ${escapeHtml(user.decrypted_email)}</span></td>
                    <td><span class="badge badge-medium">${escapeHtml(user.capability_tier)}</span></td>
                `;
                tbody.appendChild(tr);
            });
        })
        .catch(err => console.error("Error loading vault comparison:", err));
}

function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
