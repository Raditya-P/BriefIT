"use strict";

/* BriefIT Operator UI — Strictly DOM-constructed (zero HTML string injection) */

(function () {
  const state = {
    lastMarkdown: "",
    lastQuery: "",
    activeTab: "documents",
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function createEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function formatPct(value) {
    const num = Number(value);
    if (!Number.isFinite(num)) {
      return "0.0%";
    }
    return (num * 100).toFixed(1) + "%";
  }

  function formatFloat(value, digits) {
    const num = Number(value);
    if (!Number.isFinite(num)) {
      return "0.000";
    }
    return num.toFixed(digits === undefined ? 3 : digits);
  }

  function shortHash(hash) {
    if (!hash) {
      return "n/a";
    }
    return String(hash).slice(0, 12);
  }

  async function apiRequest(url, options) {
    const resp = await fetch(url, options);
    let data = null;
    try {
      data = await resp.json();
    } catch (_err) {
      data = null;
    }
    if (!resp.ok) {
      const msg =
        (data && (data.detail || data.error)) ||
        "Request failed with HTTP " + String(resp.status);
      throw new Error(msg);
    }
    return data;
  }

  function setFeedback(el, message, variant) {
    el.textContent = message;
    el.className = "feedback-line";
    if (variant === "ok") {
      el.classList.add("feedback-ok");
    } else if (variant === "warn") {
      el.classList.add("feedback-warn");
    } else if (variant === "error") {
      el.classList.add("feedback-error");
    }
    el.classList.remove("is-hidden");
  }

  function clearFeedback(el) {
    el.textContent = "";
    el.classList.add("is-hidden");
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    const tabs = ["documents", "quarantine", "audit"];
    for (const name of tabs) {
      const btn = byId("tab-btn-" + name);
      const pane = byId("pane-" + name);
      const active = name === tabName;
      if (btn) {
        btn.classList.toggle("is-active", active);
      }
      if (pane) {
        pane.classList.toggle("is-hidden", !active);
      }
    }
  }

  async function loadHealth() {
    try {
      const data = await apiRequest("/healthz");
      const synthPill = byId("synthesis-pill");
      const offlinePill = byId("offline-pill");
      if (synthPill && data.synthesis_mode) {
        synthPill.textContent = "Mode: " + String(data.synthesis_mode);
      }
      if (offlinePill) {
        offlinePill.textContent = data.offline_mode ? "100% Offline" : "Local";
      }
    } catch (_err) {
      const synthPill = byId("synthesis-pill");
      if (synthPill) {
        synthPill.textContent = "Status unavailable";
      }
    }
  }

  async function loadDocuments() {
    const container = byId("documents-list");
    const counter = byId("count-documents");
    try {
      const data = await apiRequest("/api/documents");
      const docs = Array.isArray(data.documents) ? data.documents : [];
      if (counter) {
        counter.textContent = String(docs.length);
      }
      container.replaceChildren();
      if (docs.length === 0) {
        container.appendChild(
          createEl("p", "rail-empty", "No documents indexed yet. Upload a PDF, MD, or TXT file.")
        );
        return;
      }

      for (const doc of docs) {
        const card = createEl("article", "rail-card");
        card.appendChild(createEl("h3", "rail-card-title", doc.filename));

        const meta = createEl("div", "rail-card-meta");
        meta.appendChild(createEl("span", "", String(doc.file_type || "").toUpperCase()));
        meta.appendChild(createEl("span", "", String(doc.page_count) + " pg"));
        meta.appendChild(createEl("span", "", String(doc.passage_count) + " passages"));
        meta.appendChild(createEl("span", "mono-text", "sha256:" + shortHash(doc.sha256)));
        card.appendChild(meta);

        const badges = createEl("div", "rail-card-badges");
        if (Number(doc.quarantined_count) > 0) {
          badges.appendChild(
            createEl(
              "span",
              "badge badge-alert",
              String(doc.quarantined_count) + " quarantined"
            )
          );
        } else {
          badges.appendChild(createEl("span", "badge badge-verified", "Clean scan"));
        }
        if (doc.has_pdf_js) {
          badges.appendChild(createEl("span", "badge badge-alert", "PDF JS detected"));
        }
        card.appendChild(badges);
        container.appendChild(card);
      }
    } catch (err) {
      container.replaceChildren(
        createEl("p", "rail-empty", "Failed to load documents: " + err.message)
      );
    }
  }

  async function loadQuarantine() {
    const container = byId("quarantine-list");
    const counter = byId("count-quarantine");
    try {
      const data = await apiRequest("/api/quarantine");
      const spans = Array.isArray(data.quarantined_spans) ? data.quarantined_spans : [];
      if (counter) {
        counter.textContent = String(spans.length);
      }
      container.replaceChildren();
      if (spans.length === 0) {
        container.appendChild(
          createEl("p", "rail-empty", "No hostile or prompt-injection spans quarantined.")
        );
        return;
      }

      for (const span of spans) {
        const card = createEl("article", "rail-card");
        card.appendChild(
          createEl(
            "h3",
            "rail-card-title",
            String(span.filename) + " · Page " + String(span.page_num)
          )
        );
        const badges = createEl("div", "rail-card-badges");
        badges.appendChild(createEl("span", "badge badge-alert", span.rule_id));
        badges.appendChild(createEl("span", "badge pill-neutral", span.reason));
        card.appendChild(badges);
        card.appendChild(createEl("pre", "rail-card-excerpt", span.excerpt));
        container.appendChild(card);
      }
    } catch (err) {
      container.replaceChildren(
        createEl("p", "rail-empty", "Failed to load quarantine log: " + err.message)
      );
    }
  }

  async function loadAudit() {
    const container = byId("audit-list");
    const counter = byId("count-audit");
    try {
      const data = await apiRequest("/api/audit?limit=100");
      const events = Array.isArray(data.events) ? data.events : [];
      if (counter) {
        counter.textContent = String(events.length);
      }
      container.replaceChildren();
      if (events.length === 0) {
        container.appendChild(createEl("p", "rail-empty", "No audit events recorded yet."));
        return;
      }

      for (const ev of events) {
        const card = createEl("article", "rail-card");
        card.appendChild(
          createEl("h3", "rail-card-title", "#" + String(ev.seq) + " · " + String(ev.event_type))
        );
        const meta = createEl("div", "rail-card-meta");
        meta.appendChild(createEl("span", "", "actor:" + String(ev.actor)));
        meta.appendChild(createEl("span", "mono-text", String(ev.timestamp)));
        card.appendChild(meta);

        const hashRow = createEl("div", "rail-card-meta");
        hashRow.appendChild(createEl("span", "mono-text", "hash:" + shortHash(ev.entry_hash)));
        hashRow.appendChild(createEl("span", "mono-text", "prev:" + shortHash(ev.prev_hash)));
        card.appendChild(hashRow);

        container.appendChild(card);
      }
    } catch (err) {
      container.replaceChildren(
        createEl("p", "rail-empty", "Failed to load audit log: " + err.message)
      );
    }
  }

  async function verifyAuditChain(revealInRail) {
    const pill = byId("audit-pill");
    const banner = byId("audit-verify-banner");
    try {
      const data = await apiRequest("/api/audit/verify");
      if (data.valid) {
        const okText =
          "SHA-256 Chain Verified (" + String(data.checked_entries) + " entries)";
        if (pill) {
          pill.textContent = okText;
          pill.className = "pill pill-verified";
        }
        if (banner) {
          banner.textContent =
            "Chain integrity intact: " +
            String(data.checked_entries) +
            " sequential SHA-256 hash-linked entries verified from genesis.";
          banner.className = "verify-banner verify-banner-ok";
        }
      } else {
        const failText =
          "Tamper Detected at seq #" + String(data.first_corrupted_seq);
        if (pill) {
          pill.textContent = failText;
          pill.className = "pill pill-alert";
        }
        if (banner) {
          banner.textContent =
            failText + (data.error ? " — " + String(data.error) : "");
          banner.className = "verify-banner verify-banner-fail";
        }
      }
      if (revealInRail) {
        switchTab("audit");
        if (banner) {
          banner.classList.remove("is-hidden");
        }
      }
    } catch (err) {
      if (pill) {
        pill.textContent = "Audit verify error";
        pill.className = "pill pill-alert";
      }
      if (banner) {
        banner.textContent = "Audit verification failed: " + err.message;
        banner.className = "verify-banner verify-banner-fail";
      }
    }
  }

  function buildCitationCard(citation, index, isNearMiss) {
    const card = createEl(
      "article",
      isNearMiss ? "citation-card citation-card-nearmiss" : "citation-card"
    );

    const header = createEl("div", "citation-header");
    const sourceLabel =
      "[" +
      String(index + 1) +
      "] " +
      String(citation.filename) +
      " · Page " +
      String(citation.page_num);
    header.appendChild(createEl("span", "citation-source", sourceLabel));

    const badgeText = citation.verbatim_verified
      ? "Verbatim Verified"
      : "Unverified Excerpt";
    const badgeClass = citation.verbatim_verified
      ? "badge badge-verified"
      : "badge badge-abstain";
    header.appendChild(createEl("span", badgeClass, badgeText));
    card.appendChild(header);

    card.appendChild(createEl("blockquote", "citation-quote", citation.quote));

    const metaRow = createEl("div", "citation-meta-row");
    const offsetText =
      "Passage " +
      String(citation.passage_id) +
      " · chars " +
      String(citation.char_start) +
      "–" +
      String(citation.char_end);
    metaRow.appendChild(createEl("span", "mono-text", offsetText));

    const inspectBtn = createEl("button", "btn btn-ghost btn-xs", "Inspect Full Passage");
    inspectBtn.type = "button";
    const drawer = createEl("div", "passage-drawer is-hidden");
    let loaded = false;
    inspectBtn.addEventListener("click", async function () {
      if (!drawer.classList.contains("is-hidden")) {
        drawer.classList.add("is-hidden");
        inspectBtn.textContent = "Inspect Full Passage";
        return;
      }
      drawer.classList.remove("is-hidden");
      inspectBtn.textContent = "Hide Full Passage";
      if (loaded) {
        return;
      }
      drawer.textContent = "Loading stored passage...";
      try {
        const passage = await apiRequest(
          "/api/passages/" + encodeURIComponent(String(citation.passage_id))
        );
        drawer.replaceChildren();
        drawer.appendChild(
          createEl(
            "div",
            "mono-text",
            "trust=" +
              String(passage.trust_level) +
              " | doc=" +
              String(passage.doc_id) +
              " | paragraph=" +
              String(passage.paragraph_idx)
          )
        );
        drawer.appendChild(createEl("p", "", passage.text));
        loaded = true;
      } catch (err) {
        drawer.textContent = "Unable to load passage: " + err.message;
      }
    });
    metaRow.appendChild(inspectBtn);
    card.appendChild(metaRow);

    if (citation.scores) {
      const s = citation.scores;
      const table = createEl("table", "score-table");
      const thead = createEl("thead");
      const headRow = createEl("tr");
      const cols = [
        "Calibrated",
        "BM25",
        "TF-IDF Word",
        "TF-IDF Char",
        "RRF",
        "Coverage",
        "Exact Phrase",
        "Margin",
      ];
      for (const col of cols) {
        headRow.appendChild(createEl("th", "", col));
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = createEl("tbody");
      const valRow = createEl("tr");
      const vals = [
        formatPct(s.calibrated_confidence),
        formatFloat(s.bm25_norm),
        formatFloat(s.tfidf_word),
        formatFloat(s.tfidf_char),
        formatFloat(s.rrf_score),
        formatPct(s.term_coverage),
        formatFloat(s.exact_phrase_hit, 2),
        formatFloat(s.raw_margin),
      ];
      for (const val of vals) {
        valRow.appendChild(createEl("td", "", val));
      }
      tbody.appendChild(valRow);
      table.appendChild(tbody);
      card.appendChild(table);

      const terms = Array.isArray(s.top_matching_terms) ? s.top_matching_terms : [];
      if (terms.length > 0) {
        const termRow = createEl("div", "term-row");
        termRow.appendChild(createEl("span", "", "Matched terms:"));
        for (const term of terms) {
          termRow.appendChild(createEl("span", "term-chip", term));
        }
        card.appendChild(termRow);
      }
    }

    card.appendChild(drawer);
    return card;
  }

  function renderQueryResult(result) {
    const emptyState = byId("empty-state");
    const resultSection = byId("result-section");
    const statusBanner = byId("status-banner");
    const statusBadge = byId("status-badge");
    const statusMeta = byId("status-meta");
    const latencyReadout = byId("latency-readout");
    const confidenceNumbers = byId("confidence-numbers");
    const confidenceProgress = byId("confidence-progress");
    const summaryHeading = byId("summary-heading");
    const summaryText = byId("summary-text");
    const abstentionReason = byId("abstention-reason");
    const citationsBlock = byId("citations-block");
    const citationsCount = byId("citations-count");
    const citationsList = byId("citations-list");
    const nearMissBlock = byId("nearmiss-block");
    const nearMissCount = byId("nearmiss-count");
    const nearMissList = byId("nearmiss-list");

    emptyState.classList.add("is-hidden");
    resultSection.classList.remove("is-hidden");

    const isVerified = result.status === "VERIFIED_ANSWER";
    statusBanner.className = isVerified
      ? "status-banner status-banner-verified"
      : "status-banner status-banner-abstain";
    statusBadge.textContent = isVerified
      ? "VERIFIED ANSWER"
      : "ABSTAIN — INSUFFICIENT EVIDENCE";
    statusMeta.textContent =
      "Synthesis: " + String(result.synthesis_mode || "extractive");
    latencyReadout.textContent =
      formatFloat(result.latency_ms, 1) + " ms";

    const confPct = Math.max(0, Math.min(100, Number(result.calibrated_confidence || 0) * 100));
    confidenceProgress.value = confPct;
    confidenceProgress.className = isVerified
      ? "confidence-progress progress-verified"
      : "confidence-progress progress-abstain";
    confidenceNumbers.textContent =
      formatPct(result.calibrated_confidence) +
      " (threshold " +
      formatPct(result.abstain_threshold) +
      ")";

    summaryHeading.textContent = isVerified ? "Verified Summary" : "Abstention Summary";
    summaryText.textContent = result.summary || "";

    if (!isVerified && result.abstention_reason) {
      abstentionReason.textContent = "Reason: " + String(result.abstention_reason);
      abstentionReason.classList.remove("is-hidden");
    } else {
      abstentionReason.textContent = "";
      abstentionReason.classList.add("is-hidden");
    }

    const citations = Array.isArray(result.citations) ? result.citations : [];
    citationsList.replaceChildren();
    if (citations.length > 0) {
      citationsBlock.classList.remove("is-hidden");
      citationsCount.textContent = String(citations.length) + " verified";
      citations.forEach(function (cit, idx) {
        citationsList.appendChild(buildCitationCard(cit, idx, false));
      });
    } else {
      citationsBlock.classList.add("is-hidden");
    }

    const nearMisses = Array.isArray(result.near_miss_citations)
      ? result.near_miss_citations
      : [];
    nearMissList.replaceChildren();
    if (nearMisses.length > 0) {
      nearMissBlock.classList.remove("is-hidden");
      nearMissCount.textContent = String(nearMisses.length) + " near-miss";
      nearMisses.forEach(function (cit, idx) {
        nearMissList.appendChild(buildCitationCard(cit, idx, true));
      });
    } else {
      nearMissBlock.classList.add("is-hidden");
    }
  }

  function triggerMarkdownDownload(markdown) {
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "briefit-verified-brief.md";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function handleUpload(event) {
    event.preventDefault();
    const fileInput = byId("file-input");
    const uploadBtn = byId("upload-btn");
    const feedback = byId("upload-feedback");
    if (!fileInput.files || fileInput.files.length === 0) {
      setFeedback(feedback, "Select a .pdf, .md, or .txt file first.", "error");
      return;
    }

    const formData = new FormData();
    formData.append("file", fileInput.files[0]);

    uploadBtn.disabled = true;
    setFeedback(feedback, "Indexing and scanning document locally...", "");
    try {
      const data = await apiRequest("/api/upload", {
        method: "POST",
        body: formData,
      });
      const doc = data.document;
      const quarantined = Number(doc.quarantined_count || 0);
      const summary =
        "Indexed " +
        String(doc.filename) +
        " (" +
        String(doc.passage_count) +
        " passages" +
        (quarantined > 0 ? ", " + String(quarantined) + " spans quarantined" : "") +
        ").";
      setFeedback(
        feedback,
        summary,
        quarantined > 0 || doc.has_pdf_js ? "warn" : "ok"
      );
      fileInput.value = "";
      await Promise.all([
        loadDocuments(),
        loadQuarantine(),
        loadAudit(),
        verifyAuditChain(false),
      ]);
    } catch (err) {
      setFeedback(feedback, "Upload failed: " + err.message, "error");
    } finally {
      uploadBtn.disabled = false;
    }
  }

  async function handleQuerySubmit(event) {
    event.preventDefault();
    const input = byId("query-input");
    const searchBtn = byId("search-btn");
    const errEl = byId("query-error");
    const query = (input.value || "").trim();
    if (!query) {
      setFeedback(errEl, "Enter a question to search the indexed vault.", "error");
      return;
    }

    clearFeedback(errEl);
    searchBtn.disabled = true;
    searchBtn.textContent = "Searching...";
    try {
      const result = await apiRequest("/api/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: query }),
      });
      state.lastQuery = query;
      renderQueryResult(result);
      await Promise.all([loadAudit(), verifyAuditChain(false)]);
    } catch (err) {
      setFeedback(errEl, err.message, "error");
    } finally {
      searchBtn.disabled = false;
      searchBtn.textContent = "Search & Verify";
    }
  }

  async function handleExportBrief() {
    const input = byId("query-input");
    const exportBtn = byId("export-brief-btn");
    const errEl = byId("query-error");
    const query = (input.value || state.lastQuery || "").trim();
    if (!query) {
      setFeedback(errEl, "Enter a question before exporting a verified Markdown brief.", "error");
      return;
    }

    clearFeedback(errEl);
    exportBtn.disabled = true;
    try {
      const data = await apiRequest("/api/export-brief", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: query }),
      });
      state.lastQuery = query;
      state.lastMarkdown = String(data.markdown || "");
      if (data.result) {
        renderQueryResult(data.result);
      }
      const section = byId("markdown-export-section");
      const preview = byId("markdown-preview");
      preview.textContent = state.lastMarkdown;
      section.classList.remove("is-hidden");
      await Promise.all([loadAudit(), verifyAuditChain(false)]);
    } catch (err) {
      setFeedback(errEl, "Export failed: " + err.message, "error");
    } finally {
      exportBtn.disabled = false;
    }
  }

  function bindEvents() {
    const tabButtons = document.querySelectorAll(".rail-tab");
    tabButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.getAttribute("data-tab") || "documents");
      });
    });

    byId("upload-form").addEventListener("submit", handleUpload);
    byId("query-form").addEventListener("submit", handleQuerySubmit);
    byId("export-brief-btn").addEventListener("click", handleExportBrief);

    byId("query-input").addEventListener("input", function (e) {
      const len = (e.target.value || "").length;
      byId("query-char-count").textContent = String(len) + " / 500";
    });

    byId("verify-chain-top-btn").addEventListener("click", function () {
      verifyAuditChain(true);
    });
    byId("verify-chain-rail-btn").addEventListener("click", function () {
      verifyAuditChain(true);
    });
    byId("refresh-docs-btn").addEventListener("click", loadDocuments);
    byId("refresh-quarantine-btn").addEventListener("click", loadQuarantine);

    byId("download-md-btn").addEventListener("click", function () {
      if (state.lastMarkdown) {
        triggerMarkdownDownload(state.lastMarkdown);
      }
    });
    byId("copy-md-btn").addEventListener("click", async function () {
      if (!state.lastMarkdown || !navigator.clipboard) {
        return;
      }
      const btn = byId("copy-md-btn");
      try {
        await navigator.clipboard.writeText(state.lastMarkdown);
        btn.textContent = "Copied";
        window.setTimeout(function () {
          btn.textContent = "Copy Markdown";
        }, 1500);
      } catch (_err) {
        btn.textContent = "Copy unavailable";
      }
    });
    byId("close-md-btn").addEventListener("click", function () {
      byId("markdown-export-section").classList.add("is-hidden");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindEvents();
    loadHealth();
    loadDocuments();
    loadQuarantine();
    loadAudit();
    verifyAuditChain(false);
  });
})();
