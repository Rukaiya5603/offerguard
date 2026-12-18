const ctx = document.getElementById("severityChart");
const initialCounts = (window.INITIAL_STATS && window.INITIAL_STATS.counts) || { High: 0, Medium: 0, Low: 0 };

const chart = new Chart(ctx, {
  type: "doughnut",
  data: {
    labels: ["High", "Medium", "Low"],
    datasets: [{
      data: [initialCounts.High || 0, initialCounts.Medium || 0, initialCounts.Low || 0],
      backgroundColor: ["#ef4444", "#f59e0b", "#22c55e"],
      borderWidth: 0
    }]
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { position: "right", labels: { color: "#e6edf3" } } }
  }
});

function renderReport(scan) {
  const box = document.getElementById("latest-report");
  const sevClass = (scan.severity || "Low").toLowerCase();
  const flagsHtml = (scan.flags || []).length
    ? scan.flags.map(f => `
        <div class="flag-item">
          <div class="meta">${escapeHtml(f.mitre || "")} · ${escapeHtml(f.cwe || "")} · +${f.points} pts</div>
          <strong>${escapeHtml(f.label)}</strong>
          <p class="muted" style="margin:4px 0;">${escapeHtml(f.why_risky)}</p>
          <div style="font-size:0.82rem;">Next step: ${escapeHtml(f.next_steps)}</div>
        </div>
      `).join("")
    : `<p class="muted" style="margin-top:8px;">No red-flag patterns matched.</p>`;

  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
      <strong>${escapeHtml(scan.title)}</strong>
      <span class="pill ${sevClass}">${escapeHtml(scan.severity)} (${scan.risk_score}/100)</span>
    </div>
    <p class="muted" style="margin:6px 0 8px;font-size:0.84rem;">${escapeHtml(scan.summary)}</p>
    ${flagsHtml}
  `;
}

function renderTable(scans) {
  const tbody = document.getElementById("scans-tbody");
  if (!scans.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No scans match the current filter.</td></tr>`;
    return;
  }
  tbody.innerHTML = scans.map(s => `
    <tr data-id="${s.id}" class="scan-row">
      <td>#${s.id}</td>
      <td>${escapeHtml(s.title)}</td>
      <td>${escapeHtml(s.sender_email || "—")}</td>
      <td><strong>${s.risk_score}</strong></td>
      <td><span class="pill ${(s.severity || "Low").toLowerCase()}">${escapeHtml(s.severity)}</span></td>
      <td>${(s.flags || []).length}</td>
      <td class="summary-cell">${escapeHtml(s.summary)}</td>
    </tr>
  `).join("");
}

function updateStats(stats) {
  if (!stats) return;
  document.getElementById("kpi-total").textContent = stats.total ?? 0;
  document.getElementById("kpi-high").textContent = stats.counts?.High ?? 0;
  document.getElementById("kpi-med").textContent = stats.counts?.Medium ?? 0;
  document.getElementById("kpi-low").textContent = stats.counts?.Low ?? 0;
  document.getElementById("kpi-avg").textContent = stats.avg_score ?? 0;
  chart.data.datasets[0].data = [
    stats.counts?.High ?? 0,
    stats.counts?.Medium ?? 0,
    stats.counts?.Low ?? 0
  ];
  chart.update();
}

async function refreshScans() {
  const q = encodeURIComponent(document.getElementById("search-input").value.trim());
  const severity = encodeURIComponent(document.getElementById("severity-filter").value);
  const res = await fetch(`/api/scans?q=${q}&severity=${severity}`);
  if (!res.ok) return;
  const data = await res.json();
  updateStats(data.stats);
  renderTable(data.scans);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

document.getElementById("scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    title: document.getElementById("title").value,
    sender_email: document.getElementById("sender_email").value,
    offer_text: document.getElementById("offer_text").value
  };
  const res = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  if (!res.ok) return;
  const scan = await res.json();
  renderReport(scan);
  await refreshScans();
});

document.getElementById("btn-sample-high").addEventListener("click", () => {
  document.getElementById("title").value = "Cloud Intern Offer - Urgent Onboarding";
  document.getElementById("sender_email").value = "hr-cloudcorp@gmail.com";
  document.getElementById("offer_text").value =
    "Congratulations! Direct selection with no interview and stipend of 1,00,000 per month. " +
    "Pay registration fee of Rs 1500 and training kit deposit via UPI within 2 hours to lock limited seats. " +
    "Share identity verification details, bank account, and OTP at https://bit.ly/demo-verify";
});

document.getElementById("btn-sample-low").addEventListener("click", () => {
  document.getElementById("title").value = "Software Engineering Intern - Campus Drive";
  document.getElementById("sender_email").value = "recruiting@example-org.edu";
  document.getElementById("offer_text").value =
    "Thank you for completing the technical assessment. Our hiring panel would like to schedule " +
    "a 45-minute interview next week. Please confirm your availability on our official careers portal.";
});

document.getElementById("btn-refresh").addEventListener("click", refreshScans);
document.getElementById("search-input").addEventListener("input", refreshScans);
document.getElementById("severity-filter").addEventListener("change", refreshScans);

document.getElementById("scans-tbody").addEventListener("click", async (e) => {
  const row = e.target.closest("tr.scan-row");
  if (!row) return;
  const id = row.dataset.id;
  const res = await fetch(`/api/scans/${id}`);
  if (!res.ok) return;
  const scan = await res.json();
  renderReport(scan);
});
