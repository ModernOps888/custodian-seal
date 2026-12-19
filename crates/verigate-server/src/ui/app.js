"use strict";

// Custodian Seal — Precision Verification Cockpit Controller
// Strictly uses textContent / DOM construction (zero innerHTML with untrusted data -> XSS-proof).

const state = {
  health: null,
  csrfToken: "",
  currentCert: null,
  currentDsse: null,
  currentMarkdown: "",
  currentSarif: null,
  incidentCatalog: [],
  incidentResults: new Map(),
};

function postHeaders() {
  const h = { "Content-Type": "application/json" };
  if (state.csrfToken) {
    h["X-Custodian-Token"] = state.csrfToken;
  }
  return h;
}

function $(id) {
  return document.getElementById(id);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function setGauge(arcId, needleId, pct, strokeColor) {
  const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
  const arcLen = 145;
  const arc = $(arcId);
  const needle = $(needleId);
  if (arc) {
    arc.setAttribute("stroke-dashoffset", String(arcLen - (arcLen * clamped) / 100));
    if (strokeColor) arc.setAttribute("stroke", strokeColor);
  }
  if (needle) {
    const angleRad = Math.PI - (clamped / 100) * Math.PI;
    const x2 = 60 + 38 * Math.cos(angleRad);
    const y2 = 62 - 38 * Math.sin(angleRad);
    needle.setAttribute("x2", x2.toFixed(1));
    needle.setAttribute("y2", y2.toFixed(1));
  }
}

function toneForDecision(decision) {
  if (decision === "auto_approve" || decision === "AUTO_APPROVE") return "pass";
  if (decision === "human_evidence_review" || decision === "HUMAN_EVIDENCE_REVIEW") return "warn";
  if (decision === "block" || decision === "BLOCK") return "block";
  return "neutral";
}

function formatDecisionLabel(decision) {
  return String(decision || "AWAITING").toUpperCase().replace(/_/g, " ");
}

function switchView(viewName) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const active = b.dataset.view === viewName;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".view-pane").forEach((p) => {
    p.classList.toggle("active", p.id === `view-${viewName}`);
  });
  if (viewName === "ledger") {
    loadLedger();
  }
}

function renderCertificate(cert, markdown, sarif, dsse) {
  state.currentCert = cert;
  state.currentDsse = dsse || null;
  state.currentMarkdown = markdown || "";
  state.currentSarif = sarif || null;

  const b = cert.bundle;
  const tone = toneForDecision(b.decision);

  // Dial 1: Trust Index & Verdict
  const trustCard = $("card-verdict");
  trustCard.className = `dial-card tone-${tone}`;
  $("metric-trust").textContent = `${b.trust_score}/100`;
  const stamp = $("metric-decision");
  stamp.textContent = formatDecisionLabel(b.decision);
  stamp.className = `verdict-stamp ${tone}`;
  const trustStroke = tone === "pass" ? "#176a45" : tone === "warn" ? "#b36812" : "#be2e1e";
  setGauge("gauge-trust-arc", "gauge-trust-needle", b.trust_score, trustStroke);

  // Dial 2: Poison Kill Rate
  const ap = b.autopoison;
  const killCard = $("card-killrate");
  if (ap) {
    const kr = Number(ap.kill_rate_bps || 0) / 100;
    const kt = ap.critical_survivors > 0 || ap.tautological_oracle_suspected
      ? "block"
      : kr >= 90
      ? "pass"
      : "warn";
    killCard.className = `dial-card tone-${kt}`;
    $("metric-kill").textContent = `${kr.toFixed(1)}%`;
    $("metric-kill-detail").textContent =
      `${ap.poisons_killed} killed / ${ap.poisons_survived} survived (${ap.critical_survivors} crit)`;
    const killStroke = kt === "pass" ? "#176a45" : kt === "warn" ? "#b36812" : "#be2e1e";
    setGauge("gauge-kill-arc", "gauge-kill-needle", kr, killStroke);
  } else {
    killCard.className = "dial-card";
    $("metric-kill").textContent = "N/A";
    $("metric-kill-detail").textContent = "Static / Docs-only run";
    setGauge("gauge-kill-arc", "gauge-kill-needle", 0, "#5c584f");
  }

  // Dial 3: Blind-Spot Coverage
  const om = b.oracle;
  const bsCard = $("card-blindspot");
  if (om) {
    const cov = Number(om.obligation_coverage_bps || 0) / 100;
    const bt = om.tautology_warnings > 0 ? "block" : cov >= 80 ? "pass" : "warn";
    bsCard.className = `dial-card tone-${bt}`;
    $("metric-oracle").textContent = `${cov.toFixed(0)}%`;
    $("meter-oracle").style.width = `${cov}%`;
    $("meter-oracle").style.background = bt === "pass" ? "#176a45" : bt === "warn" ? "#b36812" : "#be2e1e";
    const missing = om.missing_obligations && om.missing_obligations.length
      ? `Missing: ${om.missing_obligations.join(", ")}`
      : "All BlindSpotEval obligation axes satisfied";
    $("metric-oracle-detail").textContent =
      om.tautology_warnings > 0 ? `${om.tautology_warnings} tautology warning(s) | ${missing}` : missing;
  } else {
    bsCard.className = "dial-card";
    $("metric-oracle").textContent = "N/A";
    $("meter-oracle").style.width = "0%";
    $("metric-oracle-detail").textContent = "Tier 0 docs-only (no test suite required)";
  }

  // Dial 4: Isolation & Seal
  $("metric-tier").textContent = formatTierShort(b.risk_tier);
  const secretsStripped = ap ? ap.stripped_secret_entries : 0;
  const tamperText = ap && ap.test_tamper_detected ? "TAMPERED" : "SEAL INTACT";
  $("metric-isolation-detail").textContent =
    `${tamperText} | Stripped secrets: ${secretsStripped} | Biases: ${b.framing_biases_stripped}`;
  $("metric-digest").textContent = `SHA-256: ${(cert.bundle_sha256 || "").slice(0, 18)}...`;

  // Show export buttons (hide SARIF/DSSE if not returned for ledger/incident view)
  $("export-group").hidden = false;
  $("btn-download-sarif").hidden = !state.currentSarif;
  if ($("btn-download-dsse")) $("btn-download-dsse").hidden = !state.currentDsse;

  // Populate Kill Ledger
  const tbodyP = $("tbody-poisons");
  tbodyP.replaceChildren();
  const ledger = (ap && ap.poison_ledger) || [];
  $("poison-hint-box").hidden = true;
  if (ledger.length === 0) {
    const tr = el("tr");
    const td = el("td", "empty-row", ap ? "Zero poisons executed." : "Autopoisoning did not run for this certificate.");
    td.colSpan = 5;
    tr.appendChild(td);
    tbodyP.appendChild(tr);
  } else {
    ledger.forEach((p) => {
      const tr = el("tr", "clickable");
      const outTone = p.outcome === "KILLED" ? "pass" : p.outcome === "SURVIVED" ? "block" : "warn";
      const tdOut = el("td");
      tdOut.appendChild(el("span", `verdict-stamp ${outTone}`, p.outcome));
      const tdRule = el("td", "mono", p.rule_id);
      const tdLoc = el("td", "mono", `${p.file}:${p.line}`);
      const tdMut = el("td");
      tdMut.appendChild(el("span", "code-chip", p.original_snippet));
      tdMut.appendChild(document.createTextNode(" → "));
      tdMut.appendChild(el("span", "code-chip", p.poisoned_snippet));
      const tdTime = el("td", "mono", `${p.duration_ms} ms`);
      tr.append(tdOut, tdRule, tdLoc, tdMut, tdTime);
      tr.addEventListener("click", () => {
        $("poison-hint-box").hidden = false;
        $("hint-title").textContent = `${p.poison_id} — ${p.outcome} (${p.file}:${p.line})`;
        $("hint-rationale").textContent = p.rationale;
        $("hint-fix-text").textContent = p.killing_test_hint;
      });
      tbodyP.appendChild(tr);
    });
  }

  // Populate Claim -> Obligation -> Evidence DAG
  const tbodyDag = $("tbody-dag");
  tbodyDag.replaceChildren();
  const claims = b.claim_dag || [];
  let rowCount = 0;
  claims.forEach((c) => {
    (c.obligations || []).forEach((o) => {
      rowCount += 1;
      const tr = el("tr");
      const st = String(o.status || "unverified").toUpperCase();
      const sTone = st === "VERIFIED" ? "pass" : st === "FALSIFIED" ? "block" : "warn";
      const tdS = el("td");
      tdS.appendChild(el("span", `verdict-stamp ${sTone}`, st));
      const tdO = el("td");
      tdO.appendChild(el("div", "mono", `${c.claim_id} / ${o.obligation_id}`));
      tdO.appendChild(el("div", null, c.source === "spec_firewall" ? c.statement : o.description));
      const tdE = el("td", "mono", o.counterexample || o.evidence_ref || "—");
      tr.append(tdS, tdO, tdE);
      tbodyDag.appendChild(tr);
    });
  });
  if (rowCount === 0) {
    const tr = el("tr");
    const td = el("td", "empty-row", "No obligations recorded.");
    td.colSpan = 3;
    tr.appendChild(td);
    tbodyDag.appendChild(tr);
  }

  // Populate Actionable Findings
  const fList = $("findings-list");
  fList.replaceChildren();
  const findings = b.findings || [];
  if (findings.length === 0) {
    fList.appendChild(el("div", "empty-row", "Zero security, vacuity, or oracle findings."));
  } else {
    findings.forEach((f) => {
      const card = el("div", `finding-card sev-${f.severity}`);
      const top = el("div", "finding-top");
      top.appendChild(el("span", null, `[${String(f.severity).toUpperCase()}] ${f.rule_id}`));
      top.appendChild(el("span", null, `${f.file}:${f.line}`));
      card.appendChild(top);
      card.appendChild(el("div", null, f.message));
      card.appendChild(el("div", "finding-fix", `Fix: ${f.remediation}`));
      fList.appendChild(card);
    });
  }
}

function formatTierShort(tier) {
  const map = {
    tier0_trivial: "TIER 0 · DOCS",
    tier1_standard: "TIER 1 · LOGIC",
    tier2_full_stack: "TIER 2 · API/DB/CI",
    tier3_security_stateful: "TIER 3 · AUTHZ/MONEY",
    tier4_critical_formal: "TIER 4 · FORMAL/UNSAFE",
  };
  return map[tier] || String(tier || "TIER --").toUpperCase();
}

async function fetchHealth() {
  const res = await fetch("/api/health");
  const data = await res.json();
  state.health = data;
  state.csrfToken = data.csrf_token || "";
  const grade = data.isolation_grade ? ` (${data.isolation_grade})` : "";
  $("pill-sandbox").textContent = `SANDBOX: ${data.sandbox_backend}`;
  $("pill-sandbox").title = `Active execution isolation backend${grade}`;
  const keyTag = data.ephemeral_session_key ? "DEV KEY" : "PINNED KEY";
  $("pill-pubkey").textContent = `${keyTag}: ${data.pinned_public_key_hex.slice(0, 14)}...`;
  const pkInput = $("seal-pubkey-input");
  pkInput.value = data.pinned_public_key_hex;
  pkInput.readOnly = !data.ephemeral_session_key;
  const ephCb = $("seal-allow-ephemeral");
  if (ephCb && !data.ephemeral_session_key) {
    ephCb.checked = false;
    ephCb.disabled = true;
  }
  if (data.workspace_roots && data.workspace_roots.length > 0 && !$("input-repo-path").value) {
    $("input-repo-path").value = data.workspace_roots[0];
  }
}

async function loadIncidentCatalog() {
  const res = await fetch("/api/incidents");
  const data = await res.json();
  state.incidentCatalog = data.incidents || [];
  renderIncidentsGrid();
}

function renderIncidentsGrid() {
  const grid = $("incidents-grid");
  grid.replaceChildren();
  state.incidentCatalog.forEach((item) => {
    const result = state.incidentResults.get(item.id);
    const cardCls = result ? (result.passed ? "incident-card proven" : "incident-card failed") : "incident-card";
    const card = el("article", cardCls);

    const top = el("div");
    const meta = el("div", "incident-meta");
    meta.appendChild(el("span", null, item.id));
    meta.appendChild(el("span", null, item.language));
    top.appendChild(meta);
    top.appendChild(el("div", "incident-title", item.title));
    top.appendChild(el("div", "incident-ref", item.incident_reference));
    top.appendChild(el("p", "incident-desc", item.enterprise_failure));
    card.appendChild(top);

    const mid = el("div");
    if (result) {
      const badgeTone = result.passed ? "pass" : "block";
      const badge = el("span", `verdict-stamp ${badgeTone}`, result.passed ? `PROVEN · ${result.actual_decision}` : `FAILED · ${result.actual_decision}`);
      mid.appendChild(badge);
      mid.appendChild(el("div", "incident-evidence", `${result.hard_evidence} (${result.duration_ms} ms)`));
    } else {
      mid.appendChild(el("div", "incident-evidence", `Expected: ${item.expected_proof}`));
    }
    card.appendChild(mid);

    const actions = el("div", "incident-actions");
    const runBtn = el("button", "btn-ghost", result ? "Re-Run Proof" : "Run Live Proof");
    runBtn.addEventListener("click", () => runSingleIncident(item.id, runBtn));
    actions.appendChild(runBtn);

    if (result && result.certificate) {
      const inspectBtn = el("button", "btn-secondary", "Inspect Evidence →");
      inspectBtn.addEventListener("click", () => {
        renderCertificate(result.certificate, "", null);
        switchView("workbench");
      });
      actions.appendChild(inspectBtn);
    }
    card.appendChild(actions);
    grid.appendChild(card);
  });
}

async function runSingleIncident(id, btn) {
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Executing...";
  }
  try {
    const res = await fetch("/api/incidents/run", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({ incident_id: id }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Incident failed");
    state.incidentResults.set(id, data.result);
    renderIncidentsGrid();
  } catch (err) {
    alert(`Incident execution error: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runAllIncidents() {
  const btn = $("btn-run-all-incidents");
  const banner = $("incidents-summary-banner");
  btn.disabled = true;
  btn.textContent = "Executing 9 Live Proofs...";
  banner.className = "proof-banner";
  banner.textContent = "Running real Python, TypeScript (Node), Rust (cargo test), Lean 4, Eq@DFuzz, Sandbox & Ed25519 forgery proofs...";
  try {
    const res = await fetch("/api/incidents/run", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Proof suite failed");
    const s = data.summary;
    s.results.forEach((r) => state.incidentResults.set(r.id, r));
    renderIncidentsGrid();
    banner.className = s.passed === s.total ? "proof-banner all-pass" : "proof-banner";
    banner.textContent =
      `LIVE PROOF COMPLETE: ${s.passed}/${s.total} Enterprise Incidents Proven | False Positives: ${s.false_positives} | False Negatives: ${s.false_negatives} | Total Elapsed: ${s.total_duration_ms} ms`;
    // Automatically load the hardened Tier-3 control or first blocked cert into dials
    const firstCert = s.results.find((r) => r.certificate);
    if (firstCert) renderCertificate(firstCert.certificate, "", null);
  } catch (err) {
    banner.textContent = `Error: ${err.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Execute All 9 Live Proofs";
  }
}

async function loadDogfoodMetrics() {
  try {
    const res = await fetch("/api/metrics");
    if (!res.ok) return;
    const m = await res.json();
    if ($("sc-runs")) {
      $("sc-runs").textContent = String(m.real_runs_total);
      $("sc-runs-sub").textContent = `MCP ${m.mcp_runs} · CLI ${m.cli_runs} · GUI ${m.gui_runs} (${m.unique_repos_verified} repos)`;
      $("sc-catches").textContent = String(m.real_catches_total);
      $("sc-catches-sub").textContent = `${m.surviving_poisons_caught} poisons · ${m.oracle_or_silent_failure_catches} oracle · ${m.security_or_secret_catches} sec`;
      $("sc-kill").textContent = `${Number(m.true_assertion_kill_rate_pct || 0).toFixed(1)}%`;
      $("sc-kill-sub").textContent = `${m.total_poisons_killed} killed / ${m.total_poisons_survived} survived`;
      $("sc-stillborn").textContent = `${Number(m.ast_stillborn_rate_pct || 0).toFixed(1)}%`;
      $("sc-stillborn-sub").textContent = `${m.total_stillborn_compile_errors} compile err / ${m.total_poisons_executed} exec`;
      $("sc-integrity").textContent = `${Number(m.pinned_cert_ratio_pct || 0).toFixed(0)}% / ${Number(m.strong_sandbox_ratio_pct || 0).toFixed(0)}%`;
      $("sc-integrity-sub").textContent = `Pinned Ed25519 / Strong sandbox`;
    }
  } catch (err) {
    if ($("sc-runs-sub")) {
      $("sc-runs-sub").textContent = `Metrics unavailable: ${err.message}`;
    }
  }
}

async function loadLedger() {
  loadDogfoodMetrics();
  const tbody = $("tbody-ledger");
  tbody.replaceChildren();
  try {
    const res = await fetch("/api/runs");
    const data = await res.json();
    const runs = data.runs || [];
    if (runs.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-row", "No persisted runs yet. Execute an Assay or Enterprise Proof to record signed certificates.");
      td.colSpan = 8;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    runs.forEach((entry) => {
      const b = entry.certificate.bundle;
      const tr = el("tr");
      tr.appendChild(el("td", "mono", (entry.recorded_at_utc || "").slice(0, 19).replace("T", " ")));
      tr.appendChild(el("td", "mono", entry.source));
      tr.appendChild(el("td", "mono", b.target_name));
      tr.appendChild(el("td", null, formatTierShort(b.risk_tier)));
      const tdDec = el("td");
      tdDec.appendChild(el("span", `verdict-stamp ${toneForDecision(b.decision)}`, formatDecisionLabel(b.decision)));
      tr.appendChild(tdDec);
      tr.appendChild(el("td", "mono", `${b.trust_score}/100`));
      const kr = b.autopoison ? `${(b.autopoison.kill_rate_bps / 100).toFixed(1)}%` : "N/A";
      tr.appendChild(el("td", "mono", kr));
      const tdAct = el("td");
      const btn = el("button", "btn-ghost", "Inspect");
      btn.addEventListener("click", () => {
        renderCertificate(entry.certificate, "", null);
        switchView("workbench");
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  } catch (err) {
    const tr = el("tr");
    const td = el("td", "empty-row", `Failed to load ledger: ${err.message}`);
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

async function runAssaySubmit(ev) {
  ev.preventDefault();
  const btn = $("btn-run-assay");
  const status = $("workbench-status");
  btn.disabled = true;
  status.textContent = "Running hermetic sandbox assay & autopoisoning...";
  try {
    const payload = {
      repo_path: $("input-repo-path").value.trim(),
      max_poisons: Number($("input-max-poisons").value) || 16,
      skip_autopoison: $("input-skip-poison").checked,
      spec_text: $("input-spec").value,
      pr_metadata: $("input-pr-meta").value,
      diff_text: $("input-diff") ? $("input-diff").value : "",
    };
    const res = await fetch("/api/verify", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Verification failed");
    renderCertificate(data.certificate, data.markdown, data.sarif, data.dsse);
    status.textContent = `Completed (${data.certificate.bundle.decision.toUpperCase()}, Trust ${data.certificate.bundle.trust_score}/100).`;
  } catch (err) {
    status.textContent = `Error: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

async function verifySeal() {
  const out = $("seal-verify-output");
  out.hidden = false;
  out.className = "seal-result";
  out.textContent = "Verifying Ed25519 envelope & SHA-256 digest...";
  try {
    const res = await fetch("/api/cert/verify", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({
        certificate_json: $("seal-json-input").value,
        trusted_public_key_hex: $("seal-pubkey-input").value.trim(),
        allow_ephemeral_unsafe: Boolean($("seal-allow-ephemeral") && $("seal-allow-ephemeral").checked),
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Verify error");
    out.className = data.valid ? "seal-result ok" : "seal-result bad";
    out.textContent =
      `VALID: ${data.valid} | DIGEST_OK: ${data.digest_matches} | SIG_OK: ${data.signature_valid} | KEY_TRUSTED: ${data.key_trusted} | NOT_EXPIRED: ${data.not_expired}\n${data.reason}`;
  } catch (err) {
    out.className = "seal-result bad";
    out.textContent = `Verification error: ${err.message}`;
  }
}

function simulateTamper() {
  try {
    const parsed = JSON.parse($("seal-json-input").value);
    if (parsed && parsed.bundle) {
      parsed.bundle.decision = "auto_approve";
      parsed.bundle.trust_score = 100;
      $("seal-json-input").value = JSON.stringify(parsed, null, 2);
      verifySeal();
    }
  } catch (err) {
    alert("Paste or load a valid certificate JSON first.");
  }
}

function buildFallbackMarkdown(cert) {
  const b = cert.bundle;
  const kr = b.autopoison ? `${(b.autopoison.kill_rate_bps / 100).toFixed(1)}%` : "N/A";
  const lines = [
    `# Custodian Seal Evidence Packet — ${b.target_name}`,
    `- **Decision:** \`${formatDecisionLabel(b.decision)}\``,
    `- **Trust Index:** ${b.trust_score}/100`,
    `- **Risk Tier:** ${formatTierShort(b.risk_tier)}`,
    `- **Poison Kill Rate:** ${kr}`,
    `- **Bundle SHA-256:** \`${cert.bundle_sha256}\``,
    `- **Findings:** ${(b.findings || []).length}`,
  ];
  return lines.join("\n");
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("btn-jump-incidents").addEventListener("click", () => switchView("incidents"));
  $("verify-form").addEventListener("submit", runAssaySubmit);
  $("btn-run-all-incidents").addEventListener("click", runAllIncidents);
  $("btn-refresh-ledger").addEventListener("click", loadLedger);
  $("btn-verify-seal").addEventListener("click", verifySeal);
  $("btn-tamper-test").addEventListener("click", simulateTamper);

  $("btn-copy-md").addEventListener("click", async () => {
    const btn = $("btn-copy-md");
    const text = state.currentMarkdown || (state.currentCert ? buildFallbackMarkdown(state.currentCert) : "");
    if (text && navigator.clipboard) {
      await navigator.clipboard.writeText(text);
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = orig; }, 1400);
    }
  });
  $("btn-download-cert").addEventListener("click", () => {
    if (state.currentCert) downloadJson("custodian-seal-cert.json", state.currentCert);
  });
  if ($("btn-download-dsse")) {
    $("btn-download-dsse").addEventListener("click", () => {
      if (state.currentDsse) downloadJson("custodian-seal-in-toto.dsse.json", state.currentDsse);
    });
  }
  $("btn-download-sarif").addEventListener("click", () => {
    if (state.currentSarif) downloadJson("custodian-seal.sarif", state.currentSarif);
  });
  $("btn-open-in-verifier").addEventListener("click", () => {
    if (state.currentCert) {
      $("seal-json-input").value = JSON.stringify(state.currentCert, null, 2);
      switchView("seal");
      verifySeal();
    }
  });

  fetchHealth();
  loadIncidentCatalog();
});
