import {ApiClient} from "./api-client.js";
import {TopologyView} from "./topology.js";

const api = new ApiClient();
const $ = id => document.getElementById(id);
const node = (tag, cls = "", value = null) => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (value !== null) el.textContent = String(value);
  return el;
};
const put = (id, value) => { $(id).textContent = String(value); };
const hide = (id, yes = true) => { $(id).hidden = yes; };
const button = (label, cls, action) => {
  const el = node("button", "button " + cls, label);
  el.type = "button";
  el.addEventListener("click", action);
  return el;
};
const STATES = ["DETECTED", "ANALYZING", "ANALYSIS_FAILED", "AWAITING_HUMAN_APPROVAL",
  "APPROVED", "REJECTED", "APPROVAL_EXPIRED", "ESCALATED", "EXECUTING", "EXECUTION_SUBMITTED",
  "EXECUTION_FAILED", "EXECUTION_UNKNOWN", "EXECUTION_BLOCKED", "RESOLVED", "RECOVERY_ESCALATED"];
const TITLES = {overview: "Operations overview", topology: "Cluster topology", incidents: "Incident management", review: "Human review queue",
  recovery: "Execution & recovery", audit: "Audit history"};
const pretty = v => v == null ? "—" : String(v).replaceAll("_", " ").toLowerCase().replace(/^./, c => c.toUpperCase());
const date = v => Number.isFinite(v) && v > 0 ? new Date(v * 1000).toLocaleString([], {dateStyle: "medium", timeStyle: "short"}) : "—";
const tone = v => ["RESOLVED", "APPROVED", "LOW", "OK"].includes(v) ? "green" :
  ["AWAITING_HUMAN_APPROVAL", "MEDIUM", "APPROVAL_EXPIRED", "HIGH"].includes(v) ? "amber" :
  ["EXECUTING", "EXECUTION_SUBMITTED", "ANALYZING"].includes(v) ? "purple" :
  ["CRITICAL", "REJECTED", "ANALYSIS_FAILED", "ESCALATED", "RECOVERY_ESCALATED", "EXECUTION_FAILED", "EXECUTION_UNKNOWN", "EXECUTION_BLOCKED"].includes(v) ? "red" : "blue";
const badge = v => node("span", "badge " + tone(String(v).toUpperCase()), pretty(v));
const textError = e => ({
  0: "Unable to reach the API. Check your connection and refresh.",
  401: "Your session has expired. Sign in again.",
  403: "Your account is not authorized for this operation.",
  404: "The incident was not found in your assigned workload.",
  409: "The incident changed. Refresh and review the current state before trying again.",
  422: "The request was rejected. Check the supplied information.",
  429: "Too many attempts. Wait a few minutes before trying again."
}[e.status] || "The service could not complete the request. Try again later.");
let user = null, epoch = 0, expiry = 0, expiryTimer = null, signingIn = false;
let view = "overview", pages = [null], next = null, auditPages = [null], auditNext = null;
let refreshVersion = 0, refreshing = false, detailVersion = 0, detailId = null, detail = null, pending = null, writing = false;
const active = generation => user !== null && generation === epoch;
const notice = (value, style = "") => {
  $("app-notice").className = "notice app-notice" + (style ? " " + style : "");
  put("app-notice", value); hide("app-notice", !value);
};
function connection(state, label) {
  $("connection").className = "connection" + (state ? " " + state : "");
  put("connection-label", label);
}
function closeNavigation() {
  $("sidebar").classList.remove("open");
  $("mobile-menu").setAttribute("aria-expanded", "false");
}
const topology = new TopologyView(id => openDetail(id));
function clearSession(message = "") {
  topology.clear();
  epoch++; user = null; api.clear(); clearTimeout(expiryTimer); expiry = 0;
  signingIn = false; refreshing = false; writing = false; pending = null;
  detail = null; detailId = null; detailVersion++; refreshVersion++;
  if ($("confirm-dialog").open) $("confirm-dialog").close();
  if ($("incident-dialog").open) $("incident-dialog").close();
  for (const id of ["incident-rows", "audit-rows", "detail-content", "confirm-summary", "severity-bars"]) $(id).replaceChildren();
  for (const id of ["total-count", "review-count", "holds-count", "resolved-count", "stage-detection", "stage-review", "stage-execution", "stage-recovery", "escalated-count", "scope-service", "scope-namespace", "user-name", "user-role", "user-avatar", "nav-review-count"]) put(id, "—");
  put("detail-title", "Incident"); put("updated-at", "Waiting for data"); put("page-label", "No incidents loaded");
  put("confirm-description", ""); put("confirm-title", "Confirm decision");
  $("find-id").value = ""; $("password").value = ""; $("password").type = "password";
  $("password-toggle").setAttribute("aria-pressed", "false"); put("password-toggle", "Show");
  $("login-submit").disabled = false; put("login-submit", "Sign in →");
  hide("console-view"); hide("login-view", false); hide("audit-nav"); hide("nav-review-count");
  hide("incident-table-wrap"); hide("audit-table-wrap"); hide("incident-empty"); hide("audit-empty");
  notice(""); closeNavigation();
  put("login-message", message); hide("login-message", !message);
  $("username").focus();
}
function handleError(error) {
  if (error.status === 401) clearSession(textError(error));
  else notice(textError(error));
}
$("password-toggle").addEventListener("click", () => {
  const show = $("password").type === "password";
  $("password").type = show ? "text" : "password";
  $("password-toggle").setAttribute("aria-pressed", String(show));
  put("password-toggle", show ? "Hide" : "Show");
});
$("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (signingIn) return;
  const generation = ++epoch;
  signingIn = true; $("login-submit").disabled = true; put("login-submit", "Signing in…");
  hide("login-message");
  const username = $("username").value, password = $("password").value;
  $("password").value = ""; // No password left in DOM or persistent storage.
  try {
    const lifetime = await api.login(username, password);
    const who = await api.me();
    if (generation !== epoch) return;
    user = who; expiry = Date.now() + lifetime * 1000;
    expiryTimer = setTimeout(() => clearSession("Your session expired. Sign in again."), lifetime * 1000);
    put("scope-service", who.service); put("scope-namespace", who.namespace);
    put("user-avatar", who.username.slice(0, 2).toUpperCase()); put("user-name", who.username); put("user-role", pretty(who.role));
    hide("audit-nav", who.role !== "admin");
    hide("login-view"); hide("console-view", false); setView("overview");
  } catch (error) {
    if (generation === epoch) clearSession(error.status === 401 ? "Incorrect username or password." : textError(error));
  } finally {
    if (generation === epoch) { signingIn = false; $("login-submit").disabled = false; put("login-submit", "Sign in →"); }
  }
});
$("logout").addEventListener("click", async () => {
  if (!user) return;
  const generation = epoch;
  $("logout").disabled = true;
  try { await api.logout(); if (generation === epoch) clearSession("Signed out."); }
  catch (error) { if (generation === epoch) clearSession(error.status === 401 ? "Signed out." : "Signed out locally. Server revocation could not be confirmed; the session will expire automatically."); }
  finally { $("logout").disabled = false; }
});
for (const state of STATES) {
  const option = node("option", "", pretty(state)); option.value = state; $("state-filter").append(option);
}
function setView(target, filter) {
  if (!user || !(target in TITLES) || target === "audit" && user.role !== "admin") return;
  view = target; pages = [null]; auditPages = [null]; next = null; auditNext = null;
  $("state-filter").value = filter ?? (target === "review" ? "AWAITING_HUMAN_APPROVAL" : "");
  put("page-title", TITLES[target]);
  put("queue-title", target === "review" ? "Incident review queue" : target === "recovery" ? "Execution & recovery incidents" : "Incident queue");
  put("queue-caption", target === "recovery" ? "Inspect remediation claims, workload holds, and recovery checks. Filter by any lifecycle state." : "Select an incident to inspect its evidence and lifecycle.");
  hide("overview-view", target !== "overview"); hide("topology-view", target !== "topology"); hide("incident-section", ["audit", "topology"].includes(target)); hide("audit-section", target !== "audit");
  for (const el of document.querySelectorAll(".nav-link[data-view]")) {
    el.classList.toggle("active", el.dataset.view === target);
    if (el.dataset.view === target) el.setAttribute("aria-current", "page");
    else el.removeAttribute("aria-current");
  }
  closeNavigation(); notice(""); refresh(true);
}
document.querySelectorAll("[data-view]").forEach(el => el.addEventListener("click", () => setView(el.dataset.view)));
document.querySelectorAll("[data-filter]").forEach(el => el.addEventListener("click", () => setView("incidents", el.dataset.filter)));
$("mobile-menu").addEventListener("click", () => {
  const open = $("sidebar").classList.toggle("open"); $("mobile-menu").setAttribute("aria-expanded", String(open));
});
$("main-content").addEventListener("click", e => { if (!e.target.closest("#mobile-menu")) closeNavigation(); });
$("state-filter").addEventListener("change", () => { pages = [null]; next = null; refresh(true); });
$("prev-page").addEventListener("click", () => { if (pages.length > 1) { pages.pop(); refresh(true); } });
$("next-page").addEventListener("click", () => { if (next) { pages.push(next); next = null; refresh(true); } });
$("audit-prev").addEventListener("click", () => { if (auditPages.length > 1) { auditPages.pop(); refresh(true); } });
$("audit-next").addEventListener("click", () => { if (auditNext) { auditPages.push(auditNext); auditNext = null; refresh(true); } });
$("refresh").addEventListener("click", () => refresh());
function renderOverview(data) {
  const count = state => data.state_counts[state] || 0;
  const values = {"total-count": data.total, "review-count": count("AWAITING_HUMAN_APPROVAL"),
    "holds-count": data.active_holds, "resolved-count": count("RESOLVED"), "stage-detection": count("DETECTED"),
    "stage-review": count("AWAITING_HUMAN_APPROVAL"), "stage-execution": count("EXECUTION_SUBMITTED"),
    "stage-recovery": count("RESOLVED"), "escalated-count": count("RECOVERY_ESCALATED")};
  for (const [id, val] of Object.entries(values)) put(id, val);
  put("nav-review-count", values["review-count"]); hide("nav-review-count", values["review-count"] === 0);
  const bars = $("severity-bars"); bars.replaceChildren();
  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const extra = Object.keys(data.severity_counts).filter(s => !severities.includes(s.toUpperCase()));
  for (const severity of [...severities, ...extra]) {
    const n = Object.entries(data.severity_counts).filter(([k]) => k.toUpperCase() === severity.toUpperCase()).reduce((sum, [, v]) => sum + v, 0);
    const row = node("div", "severity-row severity-" + (severities.includes(severity) ? severity.toLowerCase() : "low"));
    const label = node("div", "severity-label"), labelName = node("span", "severity-name");
    labelName.append(node("span", "severity-dot"), node("span", "", pretty(severity)));
    label.append(labelName, node("strong", "", n));
    const progress = node("progress"); progress.max = Math.max(1, data.total); progress.value = n;
    progress.setAttribute("aria-label", pretty(severity) + " incidents");
    row.append(label, progress); bars.append(row);
  }
  put("updated-at", "Updated " + new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"}));
}
function cell(row, value) {
  const td = node("td");
  if (value instanceof Node) td.append(value); else td.textContent = String(value ?? "—");
  row.append(td);
}
function renderIncidents(data) {
  const tbody = $("incident-rows"); tbody.replaceChildren();
  for (const item of data.items) {
    const tr = node("tr"), title = node("button", "incident-link");
    title.type = "button"; title.append(node("strong", "", item.incident_id), node("small", "", pretty(item.failure_type)));
    title.addEventListener("click", () => openDetail(item.incident_id));
    cell(tr, title); cell(tr, badge(item.severity)); cell(tr, badge(item.state)); cell(tr, date(item.updated_at));
    const details = button("View →", "secondary small", () => openDetail(item.incident_id));
    details.setAttribute("aria-label", "View " + item.incident_id); cell(tr, details); tbody.append(tr);
  }
  next = data.next_cursor;
  hide("incident-loading"); hide("incident-empty", data.items.length !== 0); hide("incident-table-wrap", data.items.length === 0);
  put("page-label", "Page " + pages.length + " · " + data.items.length + " incidents");
  $("prev-page").disabled = pages.length === 1; $("next-page").disabled = !next;
}
function renderAudit(data) {
  const tbody = $("audit-rows"); tbody.replaceChildren();
  for (const item of data.items) {
    const tr = node("tr"); cell(tr, date(item.changed_at)); cell(tr, item.username);
    cell(tr, pretty(item.event)); cell(tr, badge(item.outcome)); cell(tr, item.incident_id); tbody.append(tr);
  }
  auditNext = data.next_cursor;
  hide("audit-loading"); hide("audit-empty", data.items.length !== 0); hide("audit-table-wrap", data.items.length === 0);
  put("audit-page-label", "Page " + auditPages.length + " · " + data.items.length + " events");
  $("audit-prev").disabled = auditPages.length === 1; $("audit-next").disabled = !auditNext;
}
async function refresh(reset = false) {
  if (!user || refreshing && !reset) return;
  if (Date.now() >= expiry) { clearSession("Your session expired. Sign in again."); return; }
  const generation = epoch, version = ++refreshVersion, auditMode = view === "audit", topologyMode = view === "topology";
  const valid = () => active(generation) && refreshVersion === version;
  refreshing = true; $("refresh").disabled = true; connection("loading", "Refreshing");
  if (reset && !topologyMode) {
    hide(auditMode ? "audit-table-wrap" : "incident-table-wrap");
    hide(auditMode ? "audit-empty" : "incident-empty"); hide(auditMode ? "audit-loading" : "incident-loading", false);
  }
  for (const id of ["prev-page", "next-page", "audit-prev", "audit-next"]) $(id).disabled = true;
  try {
    if (topologyMode) {
      const data = await api.topology();
      if (!valid()) return;
      topology.render(data);
      connection("", "API connected");
      return;
    }
    const [summary, data] = await Promise.all([api.overview(), auditMode ? api.audit(auditPages.at(-1)) : api.incidents($("state-filter").value, pages.at(-1))]);
    if (!valid()) return;
    renderOverview(summary); if (auditMode) renderAudit(data); else renderIncidents(data);
    connection("", "API connected");
  } catch (error) {
    if (!valid()) return;
    connection("offline", "Refresh failed");
    if (topologyMode) topology.disconnected();
    hide("incident-loading"); hide("audit-loading");
    handleError(error);
  } finally {
    if (valid()) { refreshing = false; $("refresh").disabled = false; }
  }
}
setInterval(() => { if (user && !document.hidden && !writing && view !== "topology") refresh(); }, 30000);
setInterval(() => { if (user && !document.hidden && !writing && view === "topology") refresh(); }, 10000);
document.addEventListener("visibilitychange", () => { if (!document.hidden && user && Date.now() >= expiry) clearSession("Your session expired. Sign in again."); });
$("find-form").addEventListener("submit", e => {
  e.preventDefault(); const id = $("find-id").value.trim();
  if (/^INC-[A-Za-z0-9-]{1,124}$/.test(id)) openDetail(id);
  else notice("Enter a complete incident ID beginning with INC-.");
});
function section(title) {
  const sec = node("section", "detail-section"); sec.append(node("h3", "", title)); $("detail-content").append(sec); return sec;
}
function fields(parent, data) {
  const grid = node("div", "detail-grid");
  for (const [label, value] of Object.entries(data)) {
    const field = node("div", "detail-field");
    field.append(node("span", "", label), node("strong", label.includes("digest") ? "mono" : "", value ?? "—")); grid.append(field);
  }
  parent.append(grid);
}
function paragraph(parent, value) { parent.append(node("p", "", value)); }
function renderHistory(parent, data, generation, version) {
  if (!data.items.length) paragraph(parent, "No further recorded transitions.");
  const list = node("div", "history-list");
  for (const h of data.items) {
    const entry = node("div", "timeline-item");
    entry.append(node("strong", "", pretty(h.from_state) + " → " + pretty(h.to_state)),
      node("span", "", date(h.changed_at) + " · " + pretty(h.detail.event || h.detail.code)));
    list.append(entry);
  }
  parent.append(list);
  if (data.next_cursor) {
    const more = button("Load older transitions", "secondary small", async () => {
      more.disabled = true;
      try {
        const older = await api.history(detailId, data.next_cursor);
        if (active(generation) && version === detailVersion) { more.remove(); renderHistory(parent, older, generation, version); }
      } catch (e) { if (active(generation) && version === detailVersion) { more.disabled = false; handleError(e); } }
    });
    parent.append(more);
  }
}
function reviewForm(parent, item, isStop) {
  const form = node("div", "review-form");
  paragraph(parent, isStop ? "Stop an eligible incident before execution and escalate to an operator. This does not cancel any dispatched action." :
    "Review the complete evidence using your trusted local workflow before approving. The browser intentionally omits raw logs and untrusted AI text.");
  const label = node("label", "", "Reason for decision"); label.htmlFor = "decision-reason";
  const reason = node("textarea"); reason.id = "decision-reason"; reason.rows = 3; reason.maxLength = isStop ? 200 : 500;
  reason.placeholder = "Document the reason for this decision"; reason.required = true;
  form.append(label, reason);
  const ack = node("input"); ack.type = "checkbox"; ack.id = "evidence-confirmed";
  if (!isStop) { const line = node("label", "checkline"); line.append(ack, node("span", "", "I reviewed the complete evidence through an authorized workflow.")); form.append(line); }
  const feedback = node("div", "notice"); feedback.hidden = true; feedback.setAttribute("role", "alert");
  form.append(feedback);
  const actions = node("div", "review-actions");
  const start = action => {
    if (writing || detail !== item) return;
    const body = {reason: reason.value.trim()};
    if (!body.reason || action === "approve" && !ack.checked) {
      feedback.textContent = !body.reason ? "A reason is required." : "Confirm that you reviewed the complete evidence.";
      feedback.hidden = false; return;
    }
    if (!isStop) { body.proposal_digest = item.review.proposal_digest; body.reviewed_full_evidence = ack.checked; }
    pending = {id: item.incident_id, action, body, version: detailVersion};
    put("confirm-title", action === "approve" ? "Approve recommendation?" : action === "reject" ? "Reject recommendation?" : "Escalate incident?");
    put("confirm-description", action === "approve" ? "Authorize this exact proposal. Separate execution safeguards still apply." : "This is a persistent, audited decision.");
    $("confirm-summary").replaceChildren(node("strong", "", item.incident_id), node("p", "", body.reason));
    put("submit-confirm", action === "approve" ? "Confirm approval" : action === "reject" ? "Confirm rejection" : "Confirm escalation");
    $("confirm-dialog").showModal();
  };
  if (isStop) actions.append(button("Escalate / safety stop", "danger", () => start("escalate")));
  else actions.append(button("Approve", "primary", () => start("approve")), button("Reject", "danger", () => start("reject")));
  form.append(actions); parent.append(form);
}
function renderDetail(item, history, generation, version) {
  $("detail-content").replaceChildren(); detail = item;
  const summary = section("Incident snapshot");
  const badges = node("div", "detail-summary"); badges.append(badge(item.state), badge(item.severity)); summary.append(badges);
  fields(summary, {"Failure": pretty(item.failure_type), "Service": item.service, "Namespace": item.namespace, "Detected": date(item.created_at), "Updated": date(item.updated_at), "Analysis attempts": item.attempts});
  const evidence = section("Structured evidence");
  const pod = item.evidence.pod;
  if (pod) {
    fields(evidence, {"Pod": pod.name, "Phase": pod.phase, "Affected container": item.evidence.affected_container});
    for (const c of pod.containers || []) {
      const card = node("div", "container-card"); card.append(node("h4", "", c.name || "Container"));
      fields(card, {"Ready": c.ready, "Restarts": c.restart_count, "Waiting reason": c.waiting_reason, "Last terminated": c.last_terminated_reason}); evidence.append(card);
    }
  }
  fields(evidence, Object.fromEntries(Object.entries(item.evidence.metrics || {}).map(([k,v]) => [pretty(k),v])));
  paragraph(evidence, "Raw evidence is intentionally omitted from the HTTP API.");
  const proposal = section("AI-assisted recommendation");
  if (item.proposal) {
    const p = item.proposal;
    fields(proposal, {"Proposed action": pretty(p.action), "Target": p.target, "Risk": pretty(p.risk)});
    const confidence = Math.max(0, Math.min(100, p.confidence * 100));
    const l = node("div", "confidence"); l.append(node("span", "", "Model confidence"), node("strong", "", confidence.toFixed(0) + "%"));
    const bar = node("progress", "confidence-progress"); bar.max = 100; bar.value = confidence; bar.setAttribute("aria-label", "Model confidence");
    proposal.append(l, bar); paragraph(proposal, p.policy_reason);
  } else paragraph(proposal, "No validated recommendation is currently available.");
  if (item.review) fields(proposal, {"Proposal digest": item.review.proposal_digest, "Review deadline": date(item.review.review_expires_at),
    "Decision": pretty(item.review.decision), "Approval expiry": date(item.review.approval_expires_at)});
  if (user.role === "reviewer" && item.state === "AWAITING_HUMAN_APPROVAL" && item.proposal && item.review)
    reviewForm(section("Human decision"), item, false);
  if (user.role === "admin" && ["DETECTED", "ANALYSIS_FAILED", "AWAITING_HUMAN_APPROVAL", "APPROVED"].includes(item.state))
    reviewForm(section("Administrator safety stop"), item, true);
  const execution = section("Remediation execution"), ex = item.execution;
  fields(execution, {"Workload hold": item.workload_hold_active ? "Active — protected" : "Not active"});
  if (ex) fields(execution, {"Status": pretty(ex.status), "Claimed": date(ex.claimed_at), "Dispatched": date(ex.dispatch_at), "Completed": date(ex.completed_at), "Outcome": pretty(ex.outcome_code), "Released": date(ex.released_at)});
  else paragraph(execution, "No execution claim has been recorded.");
  const recovery = section("Recovery verification"), r = item.recovery;
  if (r) fields(recovery, {"Status": pretty(r.status), "Deadline": date(r.deadline), "Next check": date(r.next_check_at), "Attempts": r.attempts, "Healthy streak": r.healthy_streak, "Last outcome": pretty(r.last_code), "Completed": date(r.completed_at)});
  else paragraph(recovery, "No recovery monitor has been recorded.");
  renderHistory(section("Lifecycle history"), history, generation, version);
  if (user.role === "admin") {
    const audit = section("Incident audit streams");
    const load = button("Load scoped audit history", "secondary small", async () => {
      load.disabled = true;
      try {
        const streams = await api.incidentAudit(item.incident_id);
        if (!active(generation) || detailVersion !== version) return;
        load.remove();
        for (const [name, rows] of Object.entries(streams)) {
          const card = node("div", "container-card"); card.append(node("h4", "", pretty(name)));
          if (!rows.length) paragraph(card, "No entries.");
          for (const record of rows) paragraph(card, [date(record.changed_at ?? record.attempted_at), pretty(record.event ?? record.requested_decision), record.outcome, record.username, record.detail?.code].filter(Boolean).join(" · "));
          audit.append(card);
        }
      } catch (e) { if (active(generation) && detailVersion === version) { load.disabled = false; handleError(e); } }
    }); audit.append(load);
  }
}
async function openDetail(id) {
  if (!user || writing) return;
  const generation = epoch, version = ++detailVersion;
  detailId = id; detail = null; pending = null;
  put("detail-title", id); $("detail-content").replaceChildren(node("p", "muted", "Loading incident…"));
  if (!$("incident-dialog").open) $("incident-dialog").showModal();
  $("detail-content").scrollTop = 0;
  $("detail-refresh").disabled = true;
  try {
    const [item, history] = await Promise.all([api.incident(id), api.history(id)]);
    if (active(generation) && version === detailVersion) renderDetail(item, history, generation, version);
  } catch (error) {
    if (active(generation) && version === detailVersion) {
      if (error.status === 401) handleError(error);
      else $("detail-content").replaceChildren(node("div", "notice", textError(error)));
    }
  } finally {
    if (active(generation) && version === detailVersion) $("detail-refresh").disabled = false;
  }
}
$("close-detail").addEventListener("click", () => { if (!writing) $("incident-dialog").close(); });
$("incident-dialog").addEventListener("cancel", event => { if (writing) event.preventDefault(); });
$("incident-dialog").addEventListener("close", () => { detailVersion++; detail = null; detailId = null; pending = null; $("detail-content").replaceChildren(); });
$("detail-refresh").addEventListener("click", () => { if (detailId) openDetail(detailId); });
$("cancel-confirm").addEventListener("click", () => { if (!writing) $("confirm-dialog").close(); });
$("confirm-dialog").addEventListener("cancel", event => { if (writing) event.preventDefault(); });
$("confirm-dialog").addEventListener("close", () => { pending = null; $("confirm-summary").replaceChildren(); });
$("confirm-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!user || writing || !pending || pending.version !== detailVersion) return;
  const action = pending, generation = epoch;
  let outcome = "", outcomeStyle = "";
  writing = true; $("submit-confirm").disabled = true; $("cancel-confirm").disabled = true;
  try {
    await api.decide(action.id, action.action, action.body);
    if (active(generation)) {
      outcome = "Decision recorded. Inspect the refreshed incident state.";
      outcomeStyle = "success";
      notice(outcome, outcomeStyle);
    }
  } catch (error) {
    if (active(generation)) {
      if (error.status === 401) handleError(error);
      else {
        outcome = error.status === 0 ? "The operation outcome is uncertain. Inspect the refreshed state and audit before attempting any other decision." : textError(error);
        notice(outcome);
      }
    }
  } finally {
    $("submit-confirm").disabled = false; $("cancel-confirm").disabled = false;
    if (active(generation)) {
      writing = false; $("confirm-dialog").close();
      await Promise.all([openDetail(action.id), refresh(true)]);
      if (active(generation) && detailId === action.id && outcome) {
        const feedback = node("div", "notice" + (outcomeStyle ? " " + outcomeStyle : ""), outcome);
        feedback.setAttribute("role", "status");
        $("detail-content").prepend(feedback);
        $("detail-content").scrollTop = 0;
      }
    }
  }
});
