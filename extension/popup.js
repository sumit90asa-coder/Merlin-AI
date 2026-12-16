const API_BASE = "http://127.0.0.1:8001";

const apiDot = document.getElementById("apiDot");
const apiState = document.getElementById("apiState");
const sourceTitle = document.getElementById("sourceTitle");
const sourceSub = document.getElementById("sourceSub");
const scanBtn = document.getElementById("scanBtn");
const moreBtn = document.getElementById("moreBtn");
const errorBox = document.getElementById("errorBox");
const resultCard = document.getElementById("resultCard");
const openAppLink = document.getElementById("openAppLink");

let extractedPayload = null;
let showMore = false;
let lastReport = null;

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.classList.remove("hidden");
}

function clearError() {
  errorBox.textContent = "";
  errorBox.classList.add("hidden");
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function cleanHeader(str) {
  return String(str ?? "").replace(/[\r\n]+/g, " ").trim();
}

// Runs inside the active browser tab (Gmail, Outlook Web, or any page selection)
function extractEmailFromPage() {
  const selection = window.getSelection()?.toString().trim() || "";
  if (selection.length >= 15) {
    return {
      mode: "selection",
      title: "Selected text",
      sub: `${selection.length} characters highlighted`,
      rawText: selection.slice(0, 25000),
    };
  }

  const host = location.hostname;
  if (host === "mail.google.com") {
    const msgs = Array.from(document.querySelectorAll("[data-message-id]")).filter(
      (el) => el.querySelector(".a3s")
    );
    const activeMsg = msgs[msgs.length - 1] || document;
    const subjectEl = document.querySelector("h2.hP") || document.querySelector("h2[data-thread-perm-id]");
    const senderEl = activeMsg.querySelector("span.gD") || document.querySelector("span.gD");
    const bodyEl = activeMsg.querySelector(".a3s.aiL") || activeMsg.querySelector(".a3s");

    if (bodyEl) {
      const subject = (subjectEl?.textContent || "(No Subject)").trim();
      const emailAddr = (senderEl?.getAttribute("email") || "").trim();
      const displayName = (senderEl?.getAttribute("name") || senderEl?.textContent || "").trim();
      const bodyHtml = bodyEl.innerHTML.slice(0, 180000);

      const safeName = displayName.replace(/["\r\n<>]/g, "").trim();
      const safeAddr = emailAddr.replace(/[\r\n<> ]/g, "").trim();
      const fromLine = safeAddr
        ? safeName && safeName.toLowerCase() !== safeAddr.toLowerCase()
          ? `"${safeName}" <${safeAddr}>`
          : `<${safeAddr}>`
        : safeName;

      const lines = [];
      if (fromLine) lines.push(`From: ${fromLine}`);
      lines.push(`Subject: ${subject.replace(/[\r\n]+/g, " ")}`);
      lines.push("MIME-Version: 1.0");
      lines.push('Content-Type: text/html; charset="utf-8"');
      lines.push("");
      lines.push(`<html><body>${bodyHtml}</body></html>`);

      return {
        mode: "gmail",
        title: subject,
        sub: safeAddr ? `${safeName ? safeName + " " : ""}<${safeAddr}>` : "Gmail message",
        rawText: lines.join("\r\n"),
      };
    }
  }

  // Outlook Web or general page fallback
  const outlookBody = document.querySelector('[aria-label="Message body"], [role="document"]');
  if (outlookBody) {
    const text = outlookBody.innerText.trim().slice(0, 25000);
    if (text) {
      return {
        mode: "webmail",
        title: document.title || "Webmail message",
        sub: `${text.length} chars extracted`,
        rawText: text,
      };
    }
  }

  const pageText = (document.body?.innerText || "").trim().slice(0, 12000);
  return {
    mode: "page",
    title: document.title || location.hostname,
    sub: pageText ? "Page text fallback (open an email in Gmail for full check)" : "No readable text found",
    rawText: pageText,
  };
}

function shortTitle(raw) {
  return String(raw || "")
    .replace(/Punycode \/ IDN Confusable Hostname/i, "Lookalike domain")
    .replace(/Anchor Text vs\. Destination Mismatch/i, "Hidden link mismatch")
    .replace(/Redirect Wrapper Parameter Detected/i, "Redirect link")
    .replace(/Display-Name Spoofing/i, "Fake sender name")
    .replace(/Sender Domain Brand Impersonation/i, "Fake sender domain")
    .replace(/Brand Impersonation/i, "Fake website")
    .replace(/DistilBERT Neural Phishing Classifier Alert/i, "Suspicious message")
    .replace(/Psychological Cue:\s*/i, "")
    .replace(/Missing SMTP Transport Headers/i, "Missing headers");
}

function buildPieSvg(riskPct, isHigh, isMed) {
  const safePct = 100 - riskPct;
  const riskColor = isHigh ? "#f43f5e" : "#f59e0b";
  const slices = [
    { label: "Risk", value: riskPct, color: riskColor },
    { label: "Safe", value: safePct, color: "#10b981" },
  ];
  const r = 36;
  const c = 2 * Math.PI * r;
  let offset = 0;

  const circles = slices
    .filter((s) => s.value > 0)
    .map((s) => {
      const seg = Math.min(c, Math.max(0, (s.value / 100) * c));
      const dashOffset = -offset;
      offset += seg;
      return `<circle cx="48" cy="48" r="${r}" fill="none" stroke="${s.color}" stroke-width="14" stroke-dasharray="${seg} ${Math.max(0, c - seg)}" stroke-dashoffset="${dashOffset}" />`;
    })
    .join("");

  const centerVal = isHigh || isMed ? `${riskPct}%` : `${safePct}%`;
  const centerLbl = isHigh || isMed ? "Risk" : "Safe";

  const legend = slices
    .map(
      (s) =>
        `<div class="legend-item"><span class="legend-swatch" style="background:${s.color}"></span><span>${s.label}</span><strong style="margin-left:auto">${s.value}%</strong></div>`
    )
    .join("");

  return `
    <div class="pie-row">
      <div class="pie-box">
        <svg viewBox="0 0 96 96" width="96" height="96" style="transform:rotate(-90deg)">
          <circle cx="48" cy="48" r="${r}" fill="none" stroke="#232730" stroke-width="14" />
          ${circles}
        </svg>
        <div class="pie-center">${escapeHtml(centerVal)}<small>${centerLbl}</small></div>
      </div>
      <div class="legend" style="flex:1">${legend}</div>
    </div>
  `;
}

function renderReport(report) {
  lastReport = report;
  const isHigh = report.risk_score >= 60;
  const isMed = report.risk_score >= 25 && report.risk_score < 60;
  const pillCls = isHigh ? "high" : isMed ? "warn" : "safe";
  const pillText = isHigh ? "High Risk" : isMed ? "Be Careful" : "Looks Safe";

  const { headers, urls, attachments, content_intent } = report;
  const senderIssues = report.evidence.filter((e) => e.pillar === "headers" && e.weight > 0).length;
  const senderState = !headers.has_transport_headers ? "warn" : senderIssues > 0 ? "fail" : "pass";
  const senderVal = !headers.has_transport_headers ? "No headers" : senderIssues > 0 ? "Failed" : "OK";

  const riskyUrls = urls.filter(
    (u) => u.risk_reasons.length > 0 || u.anchor_mismatch || u.impersonated_brand || u.redirect_targets.length > 0
  );
  const urlState = riskyUrls.length > 0 ? "fail" : "pass";
  const urlVal = urls.length === 0 ? "None" : riskyUrls.length > 0 ? `${riskyUrls.length} Risky` : "OK";

  const cues = content_intent.highlighted_spans.length;
  const msgState = isHigh || cues >= 2 ? "fail" : isMed || cues > 0 ? "warn" : "pass";
  const msgVal = msgState === "fail" ? "Risky" : msgState === "warn" ? "Caution" : "OK";

  const vtItems = [
    ...urls.filter((u) => u.vt_reputation).map((u) => u.vt_reputation),
    ...attachments.filter((a) => a.vt_reputation).map((a) => a.vt_reputation),
  ];
  const vtMal = vtItems.reduce((s, r) => s + Number(r?.malicious ?? 0), 0);
  const vtSusp = vtItems.reduce((s, r) => s + Number(r?.suspicious ?? 0), 0);
  const vtState = vtMal > 0 ? "fail" : vtSusp > 0 ? "warn" : "pass";
  const vtVal = vtMal > 0 ? `${vtMal} Unsafe` : vtSusp > 0 ? "Caution" : vtItems.length > 0 ? "Clean" : "None";

  const checks = [
    { label: "Sender", value: senderVal, state: senderState },
    { label: "Links", value: urlVal, state: urlState },
    { label: "Message", value: msgVal, state: msgState },
    ...(report.vt_enabled ? [{ label: "VirusTotal", value: vtVal, state: vtState }] : []),
  ];

  const riskPct = Math.max(0, Math.min(100, Math.round(report.risk_score)));

  const issues = [...report.evidence]
    .filter((e) => e.weight > 0)
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 4);

  const tagsHtml = issues.length
    ? `<div class="tags">${issues
        .map((e) => {
          const cls = e.severity === "critical" || e.severity === "high" ? "error" : "warning";
          return `<span class="tag ${cls}">${escapeHtml(shortTitle(e.title))}</span>`;
        })
        .join("")}</div>`
    : "";

  const moreHtml = showMore
    ? `<div class="more-box">
        <div><strong>From:</strong> ${escapeHtml(cleanHeader(headers.from_address || headers.from_display || "Not included"))}</div>
        ${
          urls.length
            ? `<div><strong>Links (${urls.length}):</strong></div>${urls
                .slice(0, 5)
                .map((u) => `<div class="url-row">${escapeHtml(u.normalized_url)}</div>`)
                .join("")}`
            : "<div>No links found.</div>"
        }
      </div>`
    : "";

  resultCard.innerHTML = `
    <div class="verdict-row">
      <span class="pill ${pillCls}">${pillText}</span>
      <span style="font-size:11px; color:#8b909c">${escapeHtml(report.investigation_id)}</span>
    </div>
    ${buildPieSvg(riskPct, isHigh, isMed)}
    <div class="checks">
      ${checks
        .map(
          (c) => `
          <div class="check-tile ${c.state}">
            <div class="check-k">${escapeHtml(c.label)}</div>
            <div class="check-v">${escapeHtml(c.value)}</div>
          </div>`
        )
        .join("")}
    </div>
    ${tagsHtml}
    ${moreHtml}
  `;

  resultCard.classList.remove("hidden");
  moreBtn.classList.remove("hidden");
  moreBtn.textContent = showMore ? "Hide Info" : "More Info";
}

async function runScan() {
  if (!extractedPayload?.rawText) {
    showError("Nothing to scan. Open a Gmail message or highlight text first.");
    return;
  }
  clearError();
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  try {
    const res = await fetch(`${API_BASE}/api/analyze/raw`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_text: extractedPayload.rawText }),
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `HTTP ${res.status}`);
    }
    const report = await res.json();
    showMore = false;
    renderReport(report);
  } catch (err) {
    showError(err instanceof Error ? err.message : "Could not reach Merlin-AI server.");
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Re-scan";
  }
}

async function init() {
  // Check local server health
  try {
    const h = await fetch(`${API_BASE}/api/health`);
    if (h.ok) {
      apiDot.classList.add("ok");
      apiState.textContent = "Connected";
    } else {
      throw new Error();
    }
  } catch {
    apiDot.classList.add("bad");
    apiState.textContent = "Server offline";
    showError("Merlin-AI server is not running on 127.0.0.1:8001.");
  }

  // Extract active Gmail email or selection
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || tab.url?.startsWith("chrome://") || tab.url?.startsWith("edge://")) {
      sourceTitle.textContent = "Open Gmail or any webpage";
      sourceSub.textContent = "Browser internal pages cannot be scanned";
      scanBtn.disabled = true;
      return;
    }

    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractEmailFromPage,
    });
    extractedPayload = result;
    sourceTitle.textContent = result?.title || "Page ready";
    sourceSub.textContent = result?.sub || "";

    // Auto-scan immediately when an email or text selection is detected
    if (result && (result.mode === "gmail" || result.mode === "selection" || result.mode === "webmail")) {
      await runScan();
    }
  } catch (err) {
    sourceTitle.textContent = "Cannot read this tab";
    sourceSub.textContent = err instanceof Error ? err.message : "Reload Gmail tab and try again";
    scanBtn.disabled = true;
  }
}

async function copyToClipboard(text) {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  }
}

scanBtn.addEventListener("click", runScan);
moreBtn.addEventListener("click", () => {
  showMore = !showMore;
  if (lastReport) renderReport(lastReport);
});
openAppLink.addEventListener("click", async (e) => {
  e.preventDefault();
  if (extractedPayload?.rawText) {
    await Promise.allSettled([
      copyToClipboard(extractedPayload.rawText),
      chrome.storage.local.set({
        merlin_ext_draft: { text: extractedPayload.rawText, ts: Date.now() },
      }),
    ]);
    openAppLink.textContent = "Copied! Opening...";
  }
  chrome.tabs.create({ url: openAppLink.href });
});

init();
