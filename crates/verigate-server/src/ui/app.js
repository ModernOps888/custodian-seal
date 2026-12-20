"use strict";

// Custodian Seal: Native Precision Verification Cockpit Controller
// Strictly uses textContent / DOM construction (zero innerHTML with untrusted data -> XSS-proof).

const VIEW_META = {
  workbench: {
    title: "Assay Workbench",
    subtitle: "Inspect repository integrity, test-suite honesty, and signed proof obligations.",
  },
  incidents: {
    title: "Enterprise Proof Lab",
    subtitle: "Run 9 real-world 2025/2026 AI failure scenarios live on this machine.",
  },
  ledger: {
    title: "Run Ledger & Dogfood Scorecard",
    subtitle: "Track longitudinal real catches, true assertion kill rate, and AST stillborn precision.",
  },
  seal: {
    title: "Cryptographic Seal Verifier",
    subtitle: "Verify pinned Ed25519 certificates and standard in-toto v1 DSSE envelopes offline.",
  },
};

const BLINDSPOT_AXES = [
  { key: "STRONG_VALUE_ASSERTION", label: "Value" },
  { key: "ERROR_EXCEPTION_PATH", label: "Errors" },
  { key: "NEGATIVE_ZERO_BOUNDARY", label: "Zero/Neg" },
  { key: "NULL_NONE_BOUNDARY", label: "Null" },
  { key: "EMPTY_INPUT_BOUNDARY", label: "Empty" },
  { key: "AUTHZ_DENIAL_CHECK", label: "Authz" },
];

const state = {
  health: null,
  csrfToken: "",
  targetMode: "local", // "local" | "github"
  workspaces: [],
  approvalsByCertSha: {},
  currentCert: null,
  currentDsse: null,
  currentApprovalRecord: null,
  signOffDrawerOpen: false,
  currentMarkdown: "",
  currentSarif: null,
  currentSource: "",
  currentTimestamp: "",
  poisonFilter: "all",
  ledgerRuns: [],
  ledgerSourceFilter: "all",
  ledgerSearch: "",
  incidentCatalog: [],
  incidentResults: new Map(),
  progressTimer: null,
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

function repoBaseName(fullPath) {
  const normalized = String(fullPath || "").replace(/[\\/]+$/, "");
  const parts = normalized.split(/[\\/]/);
  return parts[parts.length - 1] || normalized;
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
  if (decision === "auto_approve" || decision === "AUTO_APPROVE") return "AUTO-APPROVED";
  if (decision === "human_evidence_review" || decision === "HUMAN_EVIDENCE_REVIEW") return "HUMAN REVIEW";
  if (decision === "block" || decision === "BLOCK") return "MERGE BLOCKED";
  return "AWAITING ASSAY";
}

function formatTierShort(tier) {
  const map = {
    tier0_trivial: "TIER 0: DOCS",
    tier1_standard: "TIER 1: LOGIC",
    tier2_full_stack: "TIER 2: API / CI",
    tier3_security_stateful: "TIER 3: AUTHZ / MONEY",
    tier4_critical_formal: "TIER 4: FORMAL / UNSAFE",
  };
  return map[tier] || String(tier || "TIER --").toUpperCase();
}

function formatIsolationLabel(grade, backend) {
  if (grade === "STRONG_CONTAINER_NO_NET") return "Docker No-Net Container";
  if (grade === "BOUNDED_WIN32_JOB_OBJECT") return "Win32 Job Object";
  if (grade === "BASIC_ENV_STRIPPED_PROCESS") return "Env-Stripped Process";
  return backend || "Local Sandbox";
}

function switchView(viewName) {
  document.querySelectorAll(".nav-item").forEach((b) => {
    const active = b.dataset.view === viewName;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".view-pane").forEach((p) => {
    p.classList.toggle("active", p.id === `view-${viewName}`);
  });
  const meta = VIEW_META[viewName];
  if (meta) {
    $("active-view-title").textContent = meta.title;
    $("context-subtitle").textContent = meta.subtitle;
  }
  if (viewName === "ledger") {
    loadLedger(false);
  }
}

function setAssayMode(skipExec) {
  $("input-skip-poison").checked = Boolean(skipExec);
  $("mode-full").classList.toggle("active", !skipExec);
  $("mode-fast").classList.toggle("active", Boolean(skipExec));
  $("field-max-poisons").hidden = Boolean(skipExec);
}

function setTargetMode(mode) {
  if (mode === "github" && state.health && state.health.workspaces_locked) {
    $("workbench-status").textContent = "Remote GitHub verification is disabled when --lock-workspaces is active.";
    return;
  }
  state.targetMode = mode === "github" ? "github" : "local";
  const isGh = state.targetMode === "github";
  $("target-local").classList.toggle("active", !isGh);
  $("target-github").classList.toggle("active", isGh);
  $("field-local-path").hidden = isGh;
  $("field-github-url").hidden = !isGh;
  const ghExecBox = $("field-github-allow-exec");
  if (ghExecBox) {
    const isProc = !state.health || state.health.sandbox_backend === "hermetic_process_allowlist";
    ghExecBox.hidden = !(isGh && isProc);
  }
  $("input-repo-path").required = !isGh;
  $("input-github-url").required = isGh;
  $("target-mode-hint").textContent = isGh
    ? "Shallow-clones any public GitHub URL (repo, branch, or PR) into a temporary directory with hooks, fsmonitor, LFS filters, and submodules disabled, then deletes it immediately."
    : "Pick a local workspace folder on the left or add one with + Add. Runs completely offline on this machine.";
}

function highlightSelectedRepo(repoPath) {
  document.querySelectorAll(".repo-btn").forEach((btn) => {
    btn.classList.toggle("selected", btn.dataset.path === repoPath);
  });
}

function showWorkspaceMsg(text, kind) {
  const box = $("workspace-add-msg");
  box.hidden = !text;
  box.textContent = text || "";
  box.className = kind ? `ws-drawer-msg ${kind}` : "ws-drawer-msg";
}

function renderSidebarRepos(workspaces) {
  state.workspaces = Array.isArray(workspaces) ? workspaces : [];
  const container = $("sidebar-repo-list");
  container.replaceChildren();
  if (state.workspaces.length === 0) {
    container.appendChild(el("div", "repo-empty", "No workspaces configured yet. Click + Add above."));
    return;
  }
  state.workspaces.forEach((ws, idx) => {
    const rootPath = typeof ws === "string" ? ws : ws.path;
    const label = typeof ws === "string" ? repoBaseName(ws) : ws.label || repoBaseName(ws.path);
    const removable = typeof ws === "object" && Boolean(ws.removable);
    const tagText = typeof ws === "object" && ws.source === "registry"
      ? "saved"
      : idx === 0
      ? "default"
      : "cli";

    const row = el("div", "repo-row");
    const btn = el("button", "repo-btn");
    btn.type = "button";
    btn.dataset.path = rootPath;
    btn.title = rootPath;
    btn.appendChild(el("span", null, label));
    btn.appendChild(el("span", "repo-tag", tagText));
    btn.addEventListener("click", () => {
      setTargetMode("local");
      $("input-repo-path").value = rootPath;
      highlightSelectedRepo(rootPath);
      switchView("workbench");
      const matchingRun = state.ledgerRuns.find(
        (r) =>
          r.source !== "incident_lab" &&
          r.certificate &&
          r.certificate.bundle &&
          String(r.certificate.bundle.target_name || "").toLowerCase() === label.toLowerCase()
      );
      if (matchingRun) {
        renderCertificate(matchingRun.certificate, "", null, null, {
          source: matchingRun.source,
          timestamp: matchingRun.recorded_at_utc,
        });
      }
      $("workbench-status").textContent = `Selected ${label}. Click Run Precision Assay or press Ctrl+Enter.`;
    });
    row.appendChild(btn);

    if (removable && !(state.health && state.health.workspaces_locked)) {
      const rmBtn = el("button", "repo-remove-btn", "x");
      rmBtn.type = "button";
      rmBtn.title = `Remove ${label} from saved workspaces`;
      rmBtn.setAttribute("aria-label", `Remove ${label}`);
      rmBtn.addEventListener("click", () => removeWorkspacePath(rootPath, label));
      row.appendChild(rmBtn);
    }
    container.appendChild(row);
  });
  highlightSelectedRepo($("input-repo-path").value.trim());
}

async function addWorkspacePath(rawPath) {
  const path = String(rawPath || "").trim();
  if (!path) {
    showWorkspaceMsg("Enter a local folder path or click Choose Local Folder.", "err");
    return;
  }
  if (/^https?:\/\//i.test(path) || /^github:/i.test(path) || /^git@/i.test(path)) {
    showWorkspaceMsg("That is a remote URL, not a local folder. Use the GitHub URL tab in Run Verification instead.", "err");
    return;
  }
  showWorkspaceMsg("Validating local folder...", "");
  try {
    const res = await fetch("/api/workspaces", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({ path }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Could not add workspace");
    renderSidebarRepos(data.workspaces || []);
    $("input-add-workspace-path").value = "";
    showWorkspaceMsg(`Added ${data.added.label}. Shared with CLI & MCP.`, "ok");
    setTargetMode("local");
    $("input-repo-path").value = data.added.path;
    highlightSelectedRepo(data.added.path);
  } catch (err) {
    showWorkspaceMsg(err.message, "err");
  }
}

async function browseWorkspaceNative() {
  const btn = $("btn-browse-workspace");
  btn.disabled = true;
  btn.textContent = "Waiting for OS folder picker...";
  showWorkspaceMsg("Select a local repository folder in the system dialog.", "");
  try {
    const res = await fetch("/api/workspaces/browse", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Folder picker unavailable");
    if (data.cancelled || !data.path) {
      showWorkspaceMsg("Folder selection cancelled.", "");
      return;
    }
    $("input-add-workspace-path").value = data.path;
    await addWorkspacePath(data.path);
  } catch (err) {
    showWorkspaceMsg(err.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Choose Local Folder...";
  }
}

async function removeWorkspacePath(path, label) {
  try {
    const res = await fetch("/api/workspaces/remove", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({ path }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Remove failed");
    renderSidebarRepos(data.workspaces || []);
    $("workbench-status").textContent = `Removed ${label} from saved workspaces.`;
  } catch (err) {
    showWorkspaceMsg(err.message, "err");
  }
}

function renderHumanReviewPanel(cert) {
  const panel = $("human-review-panel");
  const formWrap = $("human-review-form-wrap");
  const receiptWrap = $("human-review-receipt-wrap");
  const statusBox = $("hr-status-msg");
  const toggleBtn = $("btn-toggle-signoff");
  statusBox.hidden = true;
  statusBox.textContent = "";

  if (!cert || !cert.bundle) {
    panel.hidden = true;
    if (toggleBtn) toggleBtn.hidden = true;
    return;
  }

  const b = cert.bundle;
  const approvalRec = state.approvalsByCertSha[cert.bundle_sha256] || null;
  state.currentApprovalRecord = approvalRec;

  if (approvalRec && approvalRec.approval) {
    const a = approvalRec.approval;
    const isApproved = a.decision === "approved";
    if (toggleBtn) toggleBtn.hidden = true;
    panel.hidden = false;
    panel.className = `human-review-panel ${isApproved ? "approved" : "rejected"}`;
    formWrap.hidden = true;
    receiptWrap.hidden = false;

    const badge = $("hr-receipt-badge");
    badge.textContent = isApproved ? "HUMAN APPROVED" : "HUMAN REJECTED";
    badge.className = `verdict-stamp ${isApproved ? "pass" : "block"}`;
    const when = (a.reviewed_at_utc || "").slice(0, 19).replace("T", " ");
    $("hr-receipt-headline").textContent = `${isApproved ? "Approved" : "Rejected"} by ${a.reviewer} on ${when} UTC (${a.approval_id})`;
    $("hr-receipt-note").textContent = `Note: "${a.rationale}" | Bound to Cert ${(a.certificate_sha256 || "").slice(0, 16)}...`;

    // Reflect signed human sign-off directly in top Verdict Banner too
    const vb = $("verdict-banner");
    vb.className = `verdict-banner ${isApproved ? "pass" : "block"}`;
    const bStamp = $("banner-stamp");
    bStamp.textContent = isApproved ? "HUMAN APPROVED" : "HUMAN REJECTED";
    bStamp.className = `verdict-stamp ${isApproved ? "pass" : "block"}`;
    $("banner-headline").textContent = isApproved
      ? `Human-Approved ${b.target_name} (${b.trust_score}/100): Signed by ${a.reviewer} with pinned Ed25519 DSSE attestation.`
      : `Human-Rejected ${b.target_name} (${b.trust_score}/100): Rejected by ${a.reviewer}; changes required before merge.`;
    return;
  }

  if (b.decision === "human_evidence_review" || b.decision === "HUMAN_EVIDENCE_REVIEW") {
    if (toggleBtn) {
      toggleBtn.hidden = false;
      toggleBtn.setAttribute("aria-expanded", state.signOffDrawerOpen ? "true" : "false");
      toggleBtn.textContent = state.signOffDrawerOpen ? "Hide Sign-Off" : "Human Sign-Off";
    }
    panel.hidden = !state.signOffDrawerOpen;
    panel.className = "human-review-panel";
    formWrap.hidden = false;
    receiptWrap.hidden = true;
    $("hr-bound-sha").textContent = `Cert: ${(cert.bundle_sha256 || "").slice(0, 14)}...`;
    const reviewerInput = $("input-reviewer");
    if (!reviewerInput.value && state.health && state.health.default_reviewer) {
      reviewerInput.value = state.health.default_reviewer;
    }
    return;
  }

  if (toggleBtn) toggleBtn.hidden = true;
  panel.hidden = true;
}

async function submitHumanDecision(decision) {
  if (!state.currentCert) return;
  const reviewer = $("input-reviewer").value.trim();
  const rationale = $("input-review-note").value.trim();
  const statusBox = $("hr-status-msg");
  statusBox.hidden = true;

  if (!reviewer) {
    statusBox.hidden = false;
    statusBox.textContent = "Enter your reviewer name or handle before signing.";
    return;
  }
  if (rationale.length < 4) {
    statusBox.hidden = false;
    statusBox.textContent = "Enter a brief review note (at least 4 characters) explaining the sign-off basis.";
    return;
  }

  const btnA = $("btn-human-approve");
  const btnR = $("btn-human-reject");
  btnA.disabled = true;
  btnR.disabled = true;
  try {
    const res = await fetch("/api/approve", {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify({
        certificate_sha256: state.currentCert.bundle_sha256,
        reviewer,
        decision,
        rationale,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Sign-off failed");
    state.approvalsByCertSha[state.currentCert.bundle_sha256] = data.record;
    $("input-review-note").value = "";
    renderHumanReviewPanel(state.currentCert);
    renderLedgerTable();
    $("workbench-status").textContent = `Signed ${decision.toUpperCase()} in-toto DSSE attestation (${data.approval.approval_id}).`;
  } catch (err) {
    statusBox.hidden = false;
    statusBox.textContent = `Sign-off rejected: ${err.message}`;
  } finally {
    btnA.disabled = false;
    btnR.disabled = false;
  }
}

function renderPoisonTable() {
  const tbodyP = $("tbody-poisons");
  tbodyP.replaceChildren();
  const ap = state.currentCert && state.currentCert.bundle ? state.currentCert.bundle.autopoison : null;
  const ledger = (ap && ap.poison_ledger) || [];
  $("poison-hint-box").hidden = true;

  const filtered = ledger.filter((p) => {
    if (state.poisonFilter === "all") return true;
    return p.outcome === state.poisonFilter;
  });

  if (filtered.length === 0) {
    const tr = el("tr");
    const msg = !ap
      ? "Fast Static + Oracle mode ran (no mutants injected). Switch to Full Autopoisoning to test mutation kill rate."
      : ledger.length === 0
      ? "Zero poisons executed for this repository."
      : `No poisons match filter "${state.poisonFilter}".`;
    const td = el("td", "empty-row", msg);
    td.colSpan = 5;
    tr.appendChild(td);
    tbodyP.appendChild(tr);
    return;
  }

  filtered.forEach((p, idx) => {
    const tr = el("tr", "clickable");
    const outTone = p.outcome === "KILLED" ? "pass" : p.outcome === "SURVIVED" ? "block" : "warn";
    const outLabel = p.outcome === "KILLED" ? "CAUGHT" : p.outcome === "SURVIVED" ? "MISSED" : p.outcome;
    const tdOut = el("td");
    tdOut.appendChild(el("span", `verdict-stamp ${outTone}`, outLabel));
    const tdRule = el("td", "mono", p.rule_id);
    const tdLoc = el("td", "mono", `${p.file}:${p.line}`);
    const tdMut = el("td");
    tdMut.appendChild(el("span", "code-chip", p.original_snippet));
    tdMut.appendChild(document.createTextNode(" -> "));
    tdMut.appendChild(el("span", "code-chip", p.poisoned_snippet));
    const tdTime = el("td", "mono", `${p.duration_ms} ms`);
    tr.append(tdOut, tdRule, tdLoc, tdMut, tdTime);

    const openDrawer = () => {
      tbodyP.querySelectorAll("tr").forEach((r) => r.classList.remove("row-selected"));
      tr.classList.add("row-selected");
      $("poison-hint-box").hidden = false;
      $("hint-title").textContent = `${p.poison_id} (${p.file}:${p.line})`;
      const hb = $("hint-badge");
      hb.textContent = outLabel;
      hb.className = `verdict-stamp ${outTone}`;
      $("hint-orig").textContent = p.original_snippet;
      $("hint-mut").textContent = p.poisoned_snippet;
      $("hint-rationale").textContent = p.rationale;
      $("hint-fix-text").textContent = p.killing_test_hint;
    };

    tr.addEventListener("click", openDrawer);
    tbodyP.appendChild(tr);
    if (idx === 0 && p.outcome === "SURVIVED") {
      openDrawer();
    }
  });
}

function renderCertificate(cert, markdown, sarif, dsse, meta) {
  state.currentCert = cert;
  state.signOffDrawerOpen = Boolean(meta && meta.openSignOff);
  state.currentDsse = dsse || null;
  state.currentMarkdown = markdown || "";
  state.currentSarif = sarif || null;
  state.currentSource = (meta && meta.source) || "cockpit";
  state.currentTimestamp = (meta && meta.timestamp) || (cert.bundle && cert.bundle.timestamp_utc) || "";

  const b = cert.bundle;
  const tone = toneForDecision(b.decision);
  const findings = b.findings || [];
  const ap = b.autopoison;
  const om = b.oracle;

  // Top Plain-English Verdict Banner
  const vb = $("verdict-banner");
  vb.className = `verdict-banner ${tone}`;
  const bStamp = $("banner-stamp");
  bStamp.textContent = formatDecisionLabel(b.decision);
  bStamp.className = `verdict-stamp ${tone}`;
  const firstReason = (b.decision_reasons && b.decision_reasons[0]) || "Verification complete.";
  $("banner-headline").textContent =
    tone === "block"
      ? `Blocked ${b.target_name} (${b.trust_score}/100): ${findings.length} finding(s) require fixes before merge (blocked runs cannot be human-approved).`
      : tone === "pass"
      ? `Approved ${b.target_name} (${b.trust_score}/100): All static, oracle, and autopoisoning gates passed.`
      : `Zero blockers on ${b.target_name} (${b.trust_score}/100): Safe for normal PR review; optional DSSE sign-off available.`;
  $("banner-explain").textContent = firstReason;
  const commitTag = b.git_commit_sha ? ` | Commit: ${b.git_commit_sha.slice(0, 8)}` : "";
  $("banner-target").textContent = `Target: ${b.target_name}${commitTag} | Source: ${state.currentSource.toUpperCase()}`;
  $("banner-timestamp").textContent = state.currentTimestamp ? state.currentTimestamp.slice(0, 19).replace("T", " ") + " UTC" : "";
  $("context-run-chip").textContent = `${b.target_name}: ${b.trust_score}/100`;
  $("nav-badge-findings").textContent = String(findings.length);
  renderHumanReviewPanel(cert);

  // Dial 1: Merge Gate & Trust Score
  const trustCard = $("card-verdict");
  trustCard.className = `dial-card tone-${tone}`;
  $("metric-trust").textContent = `${b.trust_score}/100`;
  const stamp = $("metric-decision");
  stamp.textContent = formatDecisionLabel(b.decision);
  stamp.className = `verdict-stamp ${tone}`;
  const trustStroke = tone === "pass" ? "#176a45" : tone === "warn" ? "#a85f10" : "#b92b1c";
  setGauge("gauge-trust-arc", "gauge-trust-needle", b.trust_score, trustStroke);

  const sevCounts = { critical: 0, high: 0, medium: 0 };
  findings.forEach((f) => {
    if (f.severity === "critical") sevCounts.critical += 1;
    else if (f.severity === "high") sevCounts.high += 1;
    else if (f.severity === "medium") sevCounts.medium += 1;
  });
  const sevPills = $("metric-severity-pills");
  sevPills.replaceChildren();
  sevPills.appendChild(el("span", sevCounts.critical > 0 ? "mini-pill crit" : "mini-pill ok", `${sevCounts.critical} Crit`));
  sevPills.appendChild(el("span", sevCounts.high > 0 ? "mini-pill high" : "mini-pill", `${sevCounts.high} High`));
  sevPills.appendChild(el("span", sevCounts.medium > 0 ? "mini-pill warn" : "mini-pill", `${sevCounts.medium} Med`));

  // Dial 2: Sleeper-Bug Catch Rate
  const killCard = $("card-killrate");
  const poisonPills = $("metric-poison-pills");
  poisonPills.replaceChildren();
  if (ap) {
    const kr = Number(ap.kill_rate_bps || 0) / 100;
    const kt = ap.critical_survivors > 0 || ap.tautological_oracle_suspected
      ? "block"
      : kr >= 90
      ? "pass"
      : "warn";
    killCard.className = `dial-card tone-${kt}`;
    $("metric-kill").textContent = `${kr.toFixed(1)}%`;
    $("metric-kill-detail").textContent = `${ap.poisons_killed} caught, ${ap.poisons_survived} missed (${ap.critical_survivors} crit)`;
    const killStroke = kt === "pass" ? "#176a45" : kt === "warn" ? "#a85f10" : "#b92b1c";
    setGauge("gauge-kill-arc", "gauge-kill-needle", kr, killStroke);

    const eff = ap.poisons_killed + ap.poisons_survived;
    const caughtPct = eff > 0 ? (ap.poisons_killed / eff) * 100 : 0;
    const missedPct = eff > 0 ? (ap.poisons_survived / eff) * 100 : 0;
    $("bar-caught").style.width = `${caughtPct}%`;
    $("bar-missed").style.width = `${missedPct}%`;
    poisonPills.appendChild(el("span", "mini-pill ok", `Caught: ${ap.poisons_killed}`));
    poisonPills.appendChild(el("span", ap.poisons_survived > 0 ? "mini-pill crit" : "mini-pill", `Missed: ${ap.poisons_survived}`));
    poisonPills.appendChild(el("span", "mini-pill", `Stillborn: ${ap.poisons_compile_error || 0}`));
  } else {
    killCard.className = "dial-card";
    $("metric-kill").textContent = "N/A";
    $("metric-kill-detail").textContent = "Static + Oracle only (no execution)";
    setGauge("gauge-kill-arc", "gauge-kill-needle", 0, "#5c584f");
    $("bar-caught").style.width = "0%";
    $("bar-missed").style.width = "0%";
    poisonPills.appendChild(el("span", "mini-pill", "Execution skipped"));
  }

  // Dial 3: Test Edge-Case Coverage (6 Visual Axis Pills)
  const bsCard = $("card-blindspot");
  const axisWrap = $("metric-axis-pills");
  axisWrap.replaceChildren();
  if (om) {
    const cov = Number(om.obligation_coverage_bps || 0) / 100;
    const bt = om.tautology_warnings > 0 ? "block" : cov >= 80 ? "pass" : "warn";
    bsCard.className = `dial-card tone-${bt}`;
    $("metric-oracle").textContent = `${cov.toFixed(0)}%`;
    $("metric-tautology-badge").textContent = om.tautology_warnings > 0
      ? `${om.tautology_warnings} tautology warning(s)`
      : "0 tautologies";
    $("meter-oracle").style.width = `${cov}%`;
    $("meter-oracle").style.background = bt === "pass" ? "#176a45" : bt === "warn" ? "#a85f10" : "#b92b1c";

    const missingSet = new Set(om.missing_obligations || []);
    BLINDSPOT_AXES.forEach((ax) => {
      const isMissing = missingSet.has(ax.key);
      axisWrap.appendChild(
        el("span", isMissing ? "axis-pill miss" : "axis-pill ok", `${isMissing ? "x" : "+"} ${ax.label}`)
      );
    });
  } else {
    bsCard.className = "dial-card";
    $("metric-oracle").textContent = "N/A";
    $("metric-tautology-badge").textContent = "Tier 0 docs";
    $("meter-oracle").style.width = "0%";
    axisWrap.appendChild(el("span", "axis-pill", "No executable test suite required"));
  }

  // Dial 4: Isolation & Seal Proof
  $("metric-tier").textContent = formatTierShort(b.risk_tier);
  const secretsStripped = ap ? ap.stripped_secret_entries : 0;
  const tamperText = ap && ap.test_tamper_detected ? "TEST TAMPERED" : "Tests sealed";
  $("metric-isolation-detail").textContent =
    `${tamperText} | Secrets stripped: ${secretsStripped} | Biases stripped: ${b.framing_biases_stripped}`;
  $("metric-digest").textContent = `SHA-256: ${(cert.bundle_sha256 || "").slice(0, 18)}...`;
  $("btn-copy-digest").hidden = !cert.bundle_sha256;

  // Export Actions
  $("export-group").hidden = false;
  $("btn-download-sarif").hidden = !state.currentSarif;
  $("btn-download-dsse").hidden = !state.currentDsse;

  // Update Kill Ledger filter labels & table
  const allP = (ap && ap.poison_ledger) || [];
  const survCount = allP.filter((p) => p.outcome === "SURVIVED").length;
  const killCount = allP.filter((p) => p.outcome === "KILLED").length;
  document.querySelectorAll("#poison-filters .filter-pill").forEach((btn) => {
    const f = btn.dataset.filter;
    if (f === "all") btn.textContent = `All (${allP.length})`;
    if (f === "SURVIVED") btn.textContent = `Missed (${survCount})`;
    if (f === "KILLED") btn.textContent = `Caught (${killCount})`;
  });
  renderPoisonTable();

  // Populate Actionable Findings
  const fList = $("findings-list");
  fList.replaceChildren();
  $("findings-count-chip").textContent = `${findings.length} finding${findings.length === 1 ? "" : "s"}`;
  if (findings.length === 0) {
    fList.appendChild(el("div", "empty-row", "Zero security, vacuity, oracle, or surviving-bug findings."));
  } else {
    findings.forEach((f) => {
      const card = el("div", `finding-card sev-${f.severity}`);
      const top = el("div", "finding-top");
      top.appendChild(el("span", null, `[${String(f.severity).toUpperCase()}] ${f.rule_id}`));
      top.appendChild(el("span", null, `${f.file}:${f.line}`));
      card.appendChild(top);
      card.appendChild(el("div", null, f.message));
      card.appendChild(el("div", "finding-fix", `Recommended Fix: ${f.remediation}`));
      fList.appendChild(card);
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
      const tdE = el("td", "mono", o.counterexample || o.evidence_ref || "none");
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
}

async function fetchHealth() {
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    state.health = data;
    state.csrfToken = data.csrf_token || "";
    $("brand-version").textContent = `Local Instrument v${data.version || "0.3.1"}`;
    $("pill-sandbox").textContent = formatIsolationLabel(data.isolation_grade, data.sandbox_backend);
    $("pill-sandbox").title = `Backend: ${data.sandbox_backend} (${data.isolation_grade || ""})`;
    $("pill-sandbox-grade").textContent = data.isolation_grade || data.sandbox_backend;
    const keyTag = data.ephemeral_session_key ? "DEV" : "PINNED";
    $("pill-pubkey").textContent = `${keyTag} ${data.pinned_public_key_hex.slice(0, 10)}...`;
    $("pill-pubkey").title = `Ed25519 public key: ${data.pinned_public_key_hex}`;
    $("pill-key-mode").textContent = data.ephemeral_session_key
      ? "Ephemeral session key (dev mode)"
      : "Pinned Ed25519 key (CI strict)";
    $("nav-badge-incidents").textContent = String(data.incident_count || 9);

    const pkInput = $("seal-pubkey-input");
    pkInput.value = data.pinned_public_key_hex;
    pkInput.readOnly = !data.ephemeral_session_key;
    const ephCb = $("seal-allow-ephemeral");
    if (ephCb && !data.ephemeral_session_key) {
      ephCb.checked = false;
      ephCb.disabled = true;
    }
    const addBtn = $("btn-toggle-add-workspace");
    if (addBtn) {
      addBtn.hidden = Boolean(data.workspaces_locked);
    }
    const ghTabBtn = $("target-github");
    if (ghTabBtn) {
      ghTabBtn.disabled = Boolean(data.workspaces_locked);
      if (data.workspaces_locked) {
        ghTabBtn.title = "Disabled when --lock-workspaces is active";
      }
    }
    const reviewerInput = $("input-reviewer");
    if (reviewerInput && !reviewerInput.value && data.default_reviewer) {
      reviewerInput.value = data.default_reviewer;
    }
    const wsList = Array.isArray(data.workspaces) && data.workspaces.length > 0
      ? data.workspaces
      : (data.workspace_roots || []);
    renderSidebarRepos(wsList);
    if (wsList.length > 0 && !$("input-repo-path").value) {
      const firstPath = typeof wsList[0] === "string" ? wsList[0] : wsList[0].path;
      $("input-repo-path").value = firstPath;
      highlightSelectedRepo(firstPath);
    }
  } catch (err) {
    $("workbench-status").textContent = `Health check failed: ${err.message}`;
  }
}

async function loadIncidentCatalog() {
  try {
    const res = await fetch("/api/incidents");
    const data = await res.json();
    state.incidentCatalog = data.incidents || [];
    renderIncidentsGrid();
  } catch (err) {
    $("incidents-summary-banner").textContent = `Failed to load incidents: ${err.message}`;
  }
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
    meta.appendChild(
      el(
        "span",
        result ? `verdict-stamp ${result.passed ? "pass" : "block"}` : "verdict-stamp neutral",
        result ? (result.passed ? "PROVEN" : "FAILED") : item.language
      )
    );
    top.appendChild(meta);
    top.appendChild(el("div", "incident-title", item.title));
    top.appendChild(el("div", "incident-ref", item.incident_reference || ""));
    card.appendChild(top);

    const evText = result
      ? `${result.hard_evidence} (${result.duration_ms} ms)`
      : `${item.enterprise_failure || ""} ${item.expected_proof ? `| ${item.expected_proof}` : ""}`.trim();
    card.appendChild(el("div", "incident-evidence", evText));

    const actions = el("div", "incident-actions");
    const runBtn = el("button", "btn-ghost", result ? "Re-run Proof" : "Run Proof");
    runBtn.addEventListener("click", () => runSingleIncident(item.id, runBtn));
    actions.appendChild(runBtn);

    if (result && result.certificate) {
      const inspectBtn = el("button", "btn-secondary btn-sm", "Inspect Evidence ->");
      inspectBtn.addEventListener("click", () => {
        renderCertificate(result.certificate, "", null, null, { source: "incident_lab" });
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
    loadLedger(false);
  } catch (err) {
    $("incidents-summary-banner").textContent = `Incident error (${id}): ${err.message}`;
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
  banner.textContent = "Running Python, TypeScript (Node), Rust (cargo test), Lean 4, Eq@DFuzz, Sandbox & Ed25519 forgery proofs...";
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
    const firstCert = s.results.find((r) => r.certificate);
    if (firstCert) renderCertificate(firstCert.certificate, "", null, null, { source: "incident_lab" });
    loadLedger(false);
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
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const m = await res.json();
    $("sc-runs").textContent = String(m.real_runs_total);
    $("sc-runs-sub").textContent = `MCP ${m.mcp_runs} | CLI ${m.cli_runs} | GUI ${m.gui_runs} (${m.unique_repos_verified} repos)`;
    $("sc-catches").textContent = String(m.real_catches_total);
    $("sc-catches-sub").textContent = `${m.surviving_poisons_caught} poisons | ${m.oracle_or_silent_failure_catches} oracle | ${m.security_or_secret_catches} sec`;
    $("sc-kill").textContent = `${Number(m.true_assertion_kill_rate_pct || 0).toFixed(1)}%`;
    $("sc-kill-sub").textContent = `${m.total_poisons_killed} caught / ${m.total_poisons_survived} missed`;
    $("sc-stillborn").textContent = `${Number(m.ast_stillborn_rate_pct || 0).toFixed(1)}%`;
    $("sc-stillborn-sub").textContent = `${m.total_stillborn_compile_errors} compile err / ${m.total_poisons_executed} exec`;
    $("sc-integrity").textContent = `${Number(m.pinned_cert_ratio_pct || 0).toFixed(0)}% / ${Number(m.strong_sandbox_ratio_pct || 0).toFixed(0)}%`;
    $("sc-integrity-sub").textContent = "Pinned Ed25519 / Strong sandbox";
  } catch (err) {
    $("sc-runs-sub").textContent = `Metrics unavailable: ${err.message}`;
  }
}

function renderLedgerTable() {
  const tbody = $("tbody-ledger");
  tbody.replaceChildren();
  const q = state.ledgerSearch.trim().toLowerCase();
  const filtered = state.ledgerRuns.filter((entry) => {
    if (state.ledgerSourceFilter !== "all") {
      if (state.ledgerSourceFilter === "gui") {
        if (entry.source !== "gui" && entry.source !== "gui_github") return false;
      } else if (state.ledgerSourceFilter === "cli") {
        if (entry.source !== "cli" && entry.source !== "cli_github") return false;
      } else if (entry.source !== state.ledgerSourceFilter) {
        return false;
      }
    }
    if (q) {
      const name = (entry.certificate && entry.certificate.bundle && entry.certificate.bundle.target_name) || "";
      if (!name.toLowerCase().includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    const tr = el("tr");
    const td = el("td", "empty-row", "No runs match the selected filter.");
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach((entry) => {
    const b = entry.certificate.bundle;
    const tr = el("tr");
    tr.appendChild(el("td", "mono", (entry.recorded_at_utc || "").slice(0, 19).replace("T", " ")));
    tr.appendChild(el("td", "mono", entry.source));
    tr.appendChild(el("td", "mono", b.target_name));
    tr.appendChild(el("td", null, formatTierShort(b.risk_tier)));
    const tdDec = el("td");
    const appRec = state.approvalsByCertSha[entry.certificate.bundle_sha256];
    if (appRec && appRec.approval) {
      const approved = appRec.approval.decision === "approved";
      tdDec.appendChild(
        el("span", `verdict-stamp ${approved ? "pass" : "block"}`, approved ? "HUMAN APPROVED" : "HUMAN REJECTED")
      );
    } else {
      tdDec.appendChild(el("span", `verdict-stamp ${toneForDecision(b.decision)}`, formatDecisionLabel(b.decision)));
    }
    tr.appendChild(tdDec);
    tr.appendChild(el("td", "mono", `${b.trust_score}/100`));
    const kr = b.autopoison ? `${(b.autopoison.kill_rate_bps / 100).toFixed(1)}%` : "N/A";
    tr.appendChild(el("td", "mono", kr));
    const tdAct = el("td");
    const needsHuman = !appRec && (b.decision === "human_evidence_review" || b.decision === "HUMAN_EVIDENCE_REVIEW");
    const btn = el("button", needsHuman ? "btn-secondary btn-xs" : "btn-ghost", needsHuman ? "Review" : "Inspect");
    btn.addEventListener("click", () => {
      renderCertificate(entry.certificate, "", null, null, {
        source: entry.source,
        timestamp: entry.recorded_at_utc,
        openSignOff: needsHuman,
      });
      switchView("workbench");
    });
    tdAct.appendChild(btn);
    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

async function loadLedger(hydrateLatestIfEmpty) {
  loadDogfoodMetrics();
  try {
    const res = await fetch("/api/runs");
    const data = await res.json();
    state.ledgerRuns = data.runs || [];
    state.approvalsByCertSha = data.approvals || {};
    $("nav-badge-runs").textContent = String(state.ledgerRuns.length);
    renderLedgerTable();
    if (state.currentCert) {
      renderHumanReviewPanel(state.currentCert);
    }

    if (hydrateLatestIfEmpty && !state.currentCert && state.ledgerRuns.length > 0) {
      const latestReal = state.ledgerRuns.find((r) => r.source !== "incident_lab") || state.ledgerRuns[0];
      renderCertificate(latestReal.certificate, "", null, null, {
        source: latestReal.source,
        timestamp: latestReal.recorded_at_utc,
      });
    }
  } catch (err) {
    const tbody = $("tbody-ledger");
    tbody.replaceChildren();
    const tr = el("tr");
    const td = el("td", "empty-row", `Failed to load ledger: ${err.message}`);
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

async function runAssaySubmit(ev) {
  if (ev) ev.preventDefault();
  const btn = $("btn-run-assay");
  const status = $("workbench-status");
  const progress = $("assay-progress");
  const progressText = $("assay-progress-text");
  const isGh = state.targetMode === "github";
  const repoPath = $("input-repo-path").value.trim();
  const githubUrl = $("input-github-url").value.trim();
  const skipExec = $("input-skip-poison").checked;

  if (isGh && !githubUrl) {
    status.textContent = "Enter a public GitHub URL (e.g. https://github.com/owner/repo).";
    return;
  }
  if (!isGh && !repoPath) {
    status.textContent = "Select a workspace from the sidebar or enter an allowed local path.";
    return;
  }

  btn.disabled = true;
  progress.hidden = false;
  const t0 = performance.now();
  const allowGhProcExec = Boolean($("input-github-allow-exec") && $("input-github-allow-exec").checked);
  const isProcBackend = !state.health || state.health.sandbox_backend === "hermetic_process_allowlist";
  const effectiveGhSkip = skipExec || (isProcBackend && !allowGhProcExec);
  const targetLabel = isGh ? githubUrl : repoBaseName(repoPath);
  const labelPrefix = isGh
    ? (effectiveGhSkip ? "Shallow-cloning GitHub repo & running safe static + oracle audit" : "Shallow-cloning GitHub repo & running sandboxed autopoisoning")
    : (skipExec ? "Running static + oracle audit" : "Running isolated tests + AST autopoisoning");
  progressText.textContent = `${labelPrefix} (0.0s)...`;
  status.textContent = `Verifying ${targetLabel}...`;

  if (state.progressTimer) clearInterval(state.progressTimer);
  state.progressTimer = setInterval(() => {
    const sec = ((performance.now() - t0) / 1000).toFixed(1);
    progressText.textContent = `${labelPrefix} (${sec}s)...`;
  }, 150);

  try {
    const endpoint = isGh ? "/api/verify/github" : "/api/verify";
    const payload = isGh
      ? {
          github_url: githubUrl,
          max_poisons: Number($("input-max-poisons").value) || 16,
          skip_autopoison: skipExec,
          allow_process_execution: allowGhProcExec,
          spec_text: $("input-spec").value,
          pr_metadata: $("input-pr-meta").value,
        }
      : {
          repo_path: repoPath,
          max_poisons: Number($("input-max-poisons").value) || 16,
          skip_autopoison: skipExec,
          spec_text: $("input-spec").value,
          pr_metadata: $("input-pr-meta").value,
          diff_text: $("input-diff").value,
        };
    const res = await fetch(endpoint, {
      method: "POST",
      headers: postHeaders(),
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Verification failed");
    renderCertificate(data.certificate, data.markdown, data.sarif, data.dsse, {
      source: isGh ? "gui_github" : "gui",
    });
    const elapsedSec = ((performance.now() - t0) / 1000).toFixed(2);
    status.textContent = `Completed in ${elapsedSec}s (${formatDecisionLabel(data.certificate.bundle.decision)}, Trust ${data.certificate.bundle.trust_score}/100).`;
    loadLedger(false);
  } catch (err) {
    status.textContent = `Error: ${err.message}`;
  } finally {
    if (state.progressTimer) {
      clearInterval(state.progressTimer);
      state.progressTimer = null;
    }
    progress.hidden = true;
    btn.disabled = false;
  }
}

async function verifySeal() {
  const out = $("seal-verify-output");
  const grid = $("seal-checks-grid");
  out.hidden = false;
  grid.hidden = true;
  out.className = "seal-result";
  out.textContent = "Verifying Ed25519 signature, SHA-256 digest, and pinned key trust...";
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

    grid.replaceChildren();
    [
      ["SHA-256 Digest", data.digest_matches],
      ["Ed25519 Signature", data.signature_valid],
      ["Pinned Key Trust", data.key_trusted],
      ["Freshness / Expiry", data.not_expired],
    ].forEach(([label, ok]) => {
      const card = el("div", `seal-check-card ${ok ? "ok" : "bad"}`);
      card.appendChild(el("span", null, label));
      card.appendChild(el("span", null, ok ? "PASS" : "FAIL"));
      grid.appendChild(card);
    });
    grid.hidden = false;

    out.className = data.valid ? "seal-result ok" : "seal-result bad";
    out.textContent = data.reason || (data.valid ? "VERIFIED" : "REJECTED");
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
    } else if (parsed && parsed.payloadType && parsed.payload) {
      parsed.payloadType = "application/json";
      $("seal-json-input").value = JSON.stringify(parsed, null, 2);
      verifySeal();
    } else {
      throw new Error("Paste a signed certificate or in-toto DSSE JSON first.");
    }
  } catch (err) {
    const out = $("seal-verify-output");
    out.hidden = false;
    out.className = "seal-result bad";
    out.textContent = `Tamper test error: ${err.message}`;
  }
}

function buildFallbackMarkdown(cert) {
  const b = cert.bundle;
  const kr = b.autopoison ? `${(b.autopoison.kill_rate_bps / 100).toFixed(1)}%` : "N/A";
  return [
    `# Custodian Seal Evidence Packet: ${b.target_name}`,
    `- **Decision:** \`${formatDecisionLabel(b.decision)}\``,
    `- **Trust Score:** ${b.trust_score}/100`,
    `- **Risk Tier:** ${formatTierShort(b.risk_tier)}`,
    `- **Sleeper-Bug Catch Rate:** ${kr}`,
    `- **Bundle SHA-256:** \`${cert.bundle_sha256}\``,
    `- **Findings:** ${(b.findings || []).length}`,
  ].join("\n");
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

function flashButton(btn, label) {
  const orig = btn.textContent;
  btn.textContent = label;
  setTimeout(() => { btn.textContent = orig; }, 1300);
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("btn-jump-incidents").addEventListener("click", () => switchView("incidents"));
  $("target-local").addEventListener("click", () => setTargetMode("local"));
  $("target-github").addEventListener("click", () => setTargetMode("github"));
  $("mode-full").addEventListener("click", () => setAssayMode(false));
  $("mode-fast").addEventListener("click", () => setAssayMode(true));
  $("btn-toggle-add-workspace").addEventListener("click", () => {
    const drawer = $("workspace-add-drawer");
    drawer.hidden = !drawer.hidden;
    showWorkspaceMsg("", "");
    if (!drawer.hidden) $("input-add-workspace-path").focus();
  });
  $("btn-browse-workspace").addEventListener("click", browseWorkspaceNative);
  $("btn-confirm-add-workspace").addEventListener("click", () => addWorkspacePath($("input-add-workspace-path").value));
  $("input-add-workspace-path").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      addWorkspacePath($("input-add-workspace-path").value);
    }
  });
  $("btn-toggle-signoff").addEventListener("click", () => {
    state.signOffDrawerOpen = !state.signOffDrawerOpen;
    renderHumanReviewPanel(state.currentCert);
    if (state.signOffDrawerOpen) {
      $("input-review-note").focus();
    }
  });
  $("btn-human-approve").addEventListener("click", () => submitHumanDecision("approved"));
  $("btn-human-reject").addEventListener("click", () => submitHumanDecision("rejected"));
  $("btn-copy-approval-dsse").addEventListener("click", async () => {
    if (state.currentApprovalRecord && state.currentApprovalRecord.dsse && navigator.clipboard) {
      try {
        await navigator.clipboard.writeText(JSON.stringify(state.currentApprovalRecord.dsse, null, 2));
        flashButton($("btn-copy-approval-dsse"), "Copied!");
      } catch (err) {
        $("workbench-status").textContent = `Clipboard copy failed: ${err.message}`;
      }
    }
  });
  $("btn-verify-approval-dsse").addEventListener("click", () => {
    if (state.currentApprovalRecord && state.currentApprovalRecord.dsse) {
      $("seal-json-input").value = JSON.stringify(state.currentApprovalRecord.dsse, null, 2);
      switchView("seal");
      verifySeal();
    }
  });
  $("input-repo-path").addEventListener("input", (e) => highlightSelectedRepo(e.target.value.trim()));
  $("verify-form").addEventListener("submit", runAssaySubmit);
  $("btn-run-all-incidents").addEventListener("click", runAllIncidents);
  $("btn-refresh-ledger").addEventListener("click", () => loadLedger(false));
  $("btn-verify-seal").addEventListener("click", verifySeal);
  $("btn-tamper-test").addEventListener("click", simulateTamper);

  // Keyboard shortcut: Ctrl+Enter runs assay from anywhere on Workbench
  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter" && $("view-workbench").classList.contains("active")) {
      if (!$("btn-run-assay").disabled) runAssaySubmit();
    }
  });

  // Kill Ledger outcome filters
  document.querySelectorAll("#poison-filters .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.poisonFilter = btn.dataset.filter;
      document.querySelectorAll("#poison-filters .filter-pill").forEach((b) => b.classList.toggle("active", b === btn));
      renderPoisonTable();
    });
  });

  // Run Ledger source filters & search
  document.querySelectorAll("#ledger-source-filters .filter-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.ledgerSourceFilter = btn.dataset.source;
      document.querySelectorAll("#ledger-source-filters .filter-pill").forEach((b) => b.classList.toggle("active", b === btn));
      renderLedgerTable();
    });
  });
  $("ledger-search").addEventListener("input", (e) => {
    state.ledgerSearch = e.target.value || "";
    renderLedgerTable();
  });

  $("btn-copy-digest").addEventListener("click", async () => {
    if (state.currentCert && state.currentCert.bundle_sha256 && navigator.clipboard) {
      try {
        await navigator.clipboard.writeText(state.currentCert.bundle_sha256);
        flashButton($("btn-copy-digest"), "Copied");
      } catch (err) {
        $("workbench-status").textContent = `Clipboard copy failed: ${err.message}`;
      }
    }
  });

  $("btn-copy-md").addEventListener("click", async () => {
    const text = state.currentMarkdown || (state.currentCert ? buildFallbackMarkdown(state.currentCert) : "");
    if (text && navigator.clipboard) {
      try {
        await navigator.clipboard.writeText(text);
        flashButton($("btn-copy-md"), "Copied!");
      } catch (err) {
        $("workbench-status").textContent = `Clipboard copy failed: ${err.message}`;
      }
    }
  });
  $("btn-download-cert").addEventListener("click", () => {
    if (state.currentCert) {
      downloadJson("custodian-seal-cert.json", state.currentCert);
      flashButton($("btn-download-cert"), "Saved!");
    }
  });
  $("btn-download-dsse").addEventListener("click", () => {
    if (state.currentDsse) {
      downloadJson("custodian-seal-in-toto.dsse.json", state.currentDsse);
      flashButton($("btn-download-dsse"), "Saved!");
    }
  });
  $("btn-download-sarif").addEventListener("click", () => {
    if (state.currentSarif) {
      downloadJson("custodian-seal.sarif", state.currentSarif);
      flashButton($("btn-download-sarif"), "Saved!");
    }
  });
  $("btn-open-in-verifier").addEventListener("click", () => {
    if (state.currentCert) {
      const targetObj = state.currentDsse || state.currentCert;
      $("seal-json-input").value = JSON.stringify(targetObj, null, 2);
      switchView("seal");
      verifySeal();
    }
  });

  fetchHealth();
  loadIncidentCatalog();
  loadLedger(true);
});
