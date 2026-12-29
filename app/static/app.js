(() => {
  const $ = (id) => document.getElementById(id);

  let currentReport = null;
  let currentView = "original";

  // Tab switching
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`tab-${btn.dataset.tab}`).classList.add("active");
      if (btn.dataset.tab === "history") loadHistory();
    });
  });

  // Helpers
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function scoreColor(val) {
    if (val >= 65) return "#ef4444";
    if (val >= 35) return "#f59e0b";
    if (val >= 18) return "#38bdf8";
    return "#10b981";
  }

  function setLoading(show, title = "Running multi-layer fraud inspection...") {
    $("loadingTitle").textContent = title;
    $("loadingBanner").classList.toggle("hidden", !show);
    if (show) $("errorBanner").classList.add("hidden");
  }

  function showError(msg) {
    const el = $("errorBanner");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  async function refreshHealth() {
    try {
      const res = await fetch("/api/health");
      const data = await res.json();
      const active = data.ocr_engines?.active || "unavailable";
      $("engineText").textContent = `OCR: ${active}`;
      const pill = $("enginePill");
      if (active === "unavailable") {
        pill.style.background = "rgba(245,158,11,0.14)";
        pill.style.borderColor = "rgba(245,158,11,0.4)";
        pill.style.color = "#fcd34d";
      }
      const st = data.stats || {};
      $("statTotal").textContent = st.total_scans ?? 0;
      $("statHigh").textContent = st.high_risk ?? 0;
      $("statSafe").textContent = st.safe ?? 0;
    } catch {
      $("engineText").textContent = "OCR: offline";
    }
  }

  async function loadSamples() {
    const grid = $("samplesGrid");
    try {
      const res = await fetch("/api/samples");
      const samples = await res.json();
      grid.innerHTML = "";
      samples.forEach((s) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "sample-card";
        btn.disabled = !s.available;
        btn.innerHTML = `
          <span class="sample-tag ${s.expected}">${s.expected === "safe" ? "Legit Demo" : "Fraud Demo"}</span>
          <strong>${escapeHtml(s.label)}</strong>
          <p>${escapeHtml(s.description)}</p>
        `;
        btn.addEventListener("click", () => runSample(s.id, s.label));
        grid.appendChild(btn);
      });
    } catch {
      grid.innerHTML = '<div class="muted">Could not load demo samples.</div>';
    }
  }

  async function runSample(sampleId, label) {
    setLoading(true, `Scanning sample: ${label}...`);
    try {
      const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/analyze`, {
        method: "POST",
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Server error (${res.status})`);
      }
      const report = await res.json();
      renderReport(report);
      refreshHealth();
    } catch (err) {
      showError(err.message);
    } finally {
      setLoading(false);
    }
  }

  // Upload handling
  const dropzone = $("dropzone");
  const fileInput = $("fileInput");

  $("browseBtn").addEventListener("click", (e) => {
    e.stopPropagation();
    fileInput.click();
  });
  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0];
    if (file) handleImageFile(file);
  });
  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) handleImageFile(file);
    fileInput.value = "";
  });

  function readFileAsDataURL(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(new Error("Failed to read file."));
      reader.readAsDataURL(file);
    });
  }

  async function handleImageFile(file) {
    if (!file.type.startsWith("image/")) {
      showError("Please upload a valid PNG, JPEG, WebP, or BMP screenshot.");
      return;
    }
    setLoading(true, `Analyzing ${file.name}...`);
    try {
      const dataUrl = await readFileAsDataURL(file);
      const override = $("ocrOverride").value.trim() || null;
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: file.name,
          image_base64: dataUrl,
          ocr_override: override,
          record_history: true,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Server error (${res.status})`);
      }
      const report = await res.json();
      renderReport(report);
      refreshHealth();
    } catch (err) {
      showError(err.message);
    } finally {
      setLoading(false);
    }
  }

  // Text-only analysis
  $("fillFraudSampleBtn").addEventListener("click", () => {
    $("manualText").value = [
      "Google Pay",
      "Transation Succesful",
      "₹48,500.00",
      "Paid to: Instant Refund Helpdesk",
      "refund.kyc.verify@okax1s",
      "UPI transaction ID: 123456789012",
      "Enter UPI PIN to receive payment",
      "29 Dec 2026, 2:14 AM",
    ].join("\n");
    $("manualLabel").value = "Suspicious Refund Claim";
  });

  $("analyzeTextBtn").addEventListener("click", async () => {
    const text = $("manualText").value.trim();
    if (text.length < 3) {
      showError("Paste some UPI receipt text first.");
      return;
    }
    setLoading(true, "Analyzing receipt text...");
    try {
      const res = await fetch("/api/analyze-text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          label: $("manualLabel").value.trim() || "manual-text-check",
          record_history: true,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Server error (${res.status})`);
      }
      const report = await res.json();
      renderReport(report);
      refreshHealth();
    } catch (err) {
      showError(err.message);
    } finally {
      setLoading(false);
    }
  });

  // Render report
  function renderReport(report) {
    currentReport = report;
    currentView = "original";
    $("resultsSection").classList.remove("hidden");

    $("resultSource").textContent = (report.source_type || "upload").toUpperCase();
    $("resultFilename").textContent = report.filename || "screenshot.png";

    // Gauge
    const score = Number(report.risk_score || 0);
    const col = scoreColor(score);
    const circumference = 2 * Math.PI * 74;
    const offset = circumference * (1 - Math.min(100, Math.max(0, score)) / 100);
    const fill = $("gaugeFill");
    fill.style.stroke = col;
    fill.style.strokeDasharray = circumference.toFixed(1);
    fill.style.strokeDashoffset = offset.toFixed(1);
    $("gaugeScore").textContent = Math.round(score);
    $("gaugeScore").style.color = col;

    const vb = $("verdictBadge");
    vb.textContent = report.verdict;
    vb.className = `verdict-badge ${report.risk_level || "safe"}`;
    $("recommendationText").textContent = report.recommendation || "";

    // Prominent Detected Amount hero banner
    const p = report.parsed || {};
    const hero = $("amountHero");
    if (p.amount != null) {
      const formatted = `₹${Number(p.amount).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
      hero.classList.remove("missing");
      $("amountHeroValue").textContent = formatted;
      const srcMap = {
        "currency-symbol": "Matched currency symbol",
        "labeled": "Matched Amount label",
        "large-font-number": "Large-font OCR detection",
        "comma-number": "Formatted amount line",
        "decimal-number": "Decimal amount line",
        "context-number": "Contextual amount match",
      };
      const baseSrc = (p.amount_source || "").replace(" (retry)", "");
      const retryTag = (p.amount_source || "").includes("retry") ? " · contrast retry" : "";
      $("amountSourcePill").textContent = `${srcMap[baseSrc] || "OCR extracted"}${retryTag}`;
      $("amountRawText").textContent = p.amount_raw ? `Raw OCR: "${p.amount_raw}"` : "";
    } else {
      hero.classList.add("missing");
      $("amountHeroValue").textContent = "Amount not detected";
      $("amountSourcePill").textContent = "Check OCR text or enter override";
      $("amountRawText").textContent = "No clear amount found in image";
    }

    // Sub-scores
    const sub = report.sub_scores || {};
    setBar("subRules", sub.rules ?? 0, "/100", true);
    setBar("subForensics", sub.forensics ?? 0, "/100", true);
    setBar("subAnomaly", sub.anomaly ?? 0, "/100", true);
    setBar("subOcr", sub.ocr_completeness ?? 0, "%", false);

    const anom = report.anomaly || {};
    $("iforestMeta").textContent =
      `Isolation Forest raw score: ${anom.raw_iforest_score ?? "—"} (threshold ≥ 0.57 flags outlier)`;
    $("ocrEngineMeta").textContent =
      `Engine: ${report.ocr?.engine || "—"} · ${report.parsed?.fields_found_count ?? 0}/6 core fields parsed`;

    // Inspector
    const hasVisuals = Boolean(report.visuals?.original_b64);
    $("inspectorCard").classList.toggle("hidden", !hasVisuals);
    if (hasVisuals) {
      document.querySelectorAll(".view-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.view === "original");
      });
      renderForensicMetrics(report.forensics || {});
      renderVisualView("original");
    }

    // Extracted fields
    renderFields(report.parsed || {}, report.duplicate_match);

    // Anomaly breakdown
    renderAnomaly(anom);

    // Flags
    renderFlags(report.flags || []);

    // Raw OCR
    $("rawOcrText").textContent = report.ocr?.full_text || "(No text extracted)";

    $("resultsSection").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function setBar(prefix, val, suffix, colorByRisk) {
    const num = Math.round(Number(val || 0));
    $(`${prefix}Val`).textContent = `${num}${suffix}`;
    const bar = $(`${prefix}Bar`);
    bar.style.width = `${Math.min(100, Math.max(0, num))}%`;
    if (colorByRisk) {
      bar.style.background = scoreColor(num);
    }
  }

  function renderForensicMetrics(f) {
    const el = $("forensicsMetrics");
    el.innerHTML = `
      <div class="metric-chip"><span>Format</span><strong>${escapeHtml(f.image_format || "—")}</strong></div>
      <div class="metric-chip"><span>Dimensions</span><strong>${(f.dimensions || []).join("×") || "—"}</strong></div>
      <div class="metric-chip"><span>ELA Mean / P95</span><strong>${f.ela_mean ?? 0} / ${f.ela_p95 ?? 0}</strong></div>
      <div class="metric-chip"><span>Hotspots</span><strong>${(f.hotspot_boxes || []).length} blocks</strong></div>
      <div class="metric-chip"><span>Noise CV</span><strong>${f.noise_cv ?? 0}</strong></div>
      <div class="metric-chip"><span>Cover Patches</span><strong>${f.solid_patch_count ?? 0}</strong></div>
    `;
  }

  function renderFields(p, dup) {
    const amt = p.amount != null ? `₹${Number(p.amount).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}` : null;
    const statusCls = p.status === "Successful" ? "good" : (p.status === "Unknown" ? "missing" : "warn");
    const utrCls = !p.utr ? "missing" : (dup ? "warn" : (/^\d{12}$/.test(p.utr) ? "good" : "warn"));
    const items = [
      ["Detected App", p.detected_app || "Unknown", p.detected_app === "Unknown" ? "warn" : ""],
      ["Amount", amt || "Not detected", amt ? "good" : "missing"],
      ["UTR / Ref ID", p.utr ? (dup ? `${p.utr} (DUPLICATE!)` : p.utr) : "Not detected", utrCls],
      ["Status", p.status || "Unknown", statusCls],
      ["UPI ID / VPA", p.primary_upi_id || "Not detected", p.primary_upi_id ? "" : "missing"],
      ["Recipient", p.recipient_name || "Not detected", p.recipient_name ? "" : ""],
      ["Timestamp", p.timestamp_raw || "Not detected", p.timestamp_raw ? "" : "warn"],
      ["Bank Hint", p.bank_hint || "Not detected", ""],
    ];
    $("fieldsGrid").innerHTML = items
      .map(
        ([label, val, cls]) => `
        <div class="field-item">
          <span>${escapeHtml(label)}</span>
          <strong class="${cls}">${escapeHtml(val)}</strong>
        </div>`
      )
      .join("");
  }

  function renderAnomaly(anom) {
    const contribs = anom.top_contributors || [];
    const statusText = anom.is_anomaly
      ? `<span class="sev-pill critical">OUTLIER DETECTED</span>`
      : `<span class="sev-pill info" style="background:rgba(16,185,129,.16);color:#6ee7b7;">NORMAL PATTERN</span>`;
    let html = `
      <div class="iforest-stat-row">
        <span>Ensemble Score (120 trees)</span>
        <strong>${anom.anomaly_score ?? 0}/100 &nbsp; ${statusText}</strong>
      </div>
    `;
    if (contribs.length) {
      html += `<div class="contrib-list">` +
        contribs.map((c) => `
          <div class="contrib-item">
            <div>
              <strong>${escapeHtml(c.label)}</strong>
              <span class="muted"> · ${escapeHtml(c.direction)} (val ${c.value} vs base ${c.baseline_median})</span>
            </div>
            <span class="contrib-z">z=${c.z_score > 0 ? "+" : ""}${c.z_score}</span>
          </div>
        `).join("") + `</div>`;
    } else {
      html += `<p class="muted">No individual feature exceeded the robust MAD z-score outlier threshold (|z| ≥ 2.2).</p>`;
    }
    $("anomalyContent").innerHTML = html;
  }

  function renderFlags(flags) {
    const counts = { critical: 0, warning: 0, info: 0 };
    flags.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    $("flagsSummary").innerHTML = `
      <span class="sev-pill critical">${counts.critical} Critical</span>
      <span class="sev-pill warning">${counts.warning} Warning</span>
      <span class="sev-pill info">${counts.info} Info</span>
    `;
    if (!flags.length) {
      $("flagsList").innerHTML = `<div class="clean-state">No suspicious signals detected across OCR, forensics, rules, or Isolation Forest checks.</div>`;
      return;
    }
    $("flagsList").innerHTML = flags
      .map(
        (f) => `
        <div class="flag-item ${escapeHtml(f.severity)}">
          <div class="flag-body">
            <div class="flag-top">
              <strong>${escapeHtml(f.title)}</strong>
              <span class="flag-cat">${escapeHtml(f.category)}</span>
            </div>
            <p>${escapeHtml(f.detail)}</p>
          </div>
          <div class="flag-pts">+${f.points ?? 0} pts</div>
        </div>`
      )
      .join("");
  }

  // Visual inspector view switching
  document.querySelectorAll(".view-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".view-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      currentView = btn.dataset.view;
      renderVisualView(currentView);
    });
  });

  function renderVisualView(view) {
    if (!currentReport?.visuals) return;
    const canvas = $("inspectorCanvas");
    const ctx = canvas.getContext("2d");
    const vis = currentReport.visuals;

    let srcB64 = vis.original_b64;
    let caption = "Original screenshot preview.";
    if (view === "ela") {
      srcB64 = vis.ela_heatmap_b64 || vis.original_b64;
      caption = "Error Level Analysis (ELA) heatmap: brighter yellow/red regions diverge in JPEG compression error — typical of spliced or edited amounts/text.";
    } else if (view === "noise") {
      srcB64 = vis.noise_map_b64 || vis.original_b64;
      caption = "High-pass Laplacian noise residual map: highlights sharpness or grain discontinuities across pasted patches.";
    } else if (view === "ocr") {
      caption = "Blue boxes = detected OCR text lines · Red dashed boxes = localized ELA anomaly hotspots.";
    }
    $("inspectorCaption").textContent = caption;

    const img = new Image();
    img.onload = () => {
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0);

      if (view === "ocr") {
        const origDims = currentReport.forensics?.dimensions || [img.naturalWidth, img.naturalHeight];
        const sx = canvas.width / Math.max(origDims[0], 1);
        const sy = canvas.height / Math.max(origDims[1], 1);

        // OCR line boxes
        ctx.strokeStyle = "rgba(56, 189, 248, 0.9)";
        ctx.lineWidth = Math.max(1.5, canvas.width / 320);
        (currentReport.ocr?.lines || []).forEach((ln) => {
          const [x, y, w, h] = ln.bbox || [0, 0, 0, 0];
          ctx.strokeRect(x * sx, y * sy, w * sx, h * sy);
        });

        // ELA hotspot boxes
        ctx.save();
        ctx.strokeStyle = "rgba(239, 68, 68, 0.95)";
        ctx.fillStyle = "rgba(239, 68, 68, 0.16)";
        ctx.setLineDash([6, 4]);
        ctx.lineWidth = Math.max(2, canvas.width / 260);
        (currentReport.forensics?.hotspot_boxes || []).forEach((b) => {
          const [x, y, w, h] = b;
          ctx.fillRect(x * sx, y * sy, w * sx, h * sy);
          ctx.strokeRect(x * sx, y * sy, w * sx, h * sy);
        });
        ctx.restore();
      }
    };
    img.src = `data:image/png;base64,${srcB64}`;
  }

  // Export JSON
  $("exportJsonBtn").addEventListener("click", () => {
    if (!currentReport) return;
    const clean = { ...currentReport };
    delete clean.visuals;
    const blob = new Blob([JSON.stringify(clean, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `upi-fraud-report-${(currentReport.filename || "scan").replace(/\W+/g, "_")}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $("closeResultBtn").addEventListener("click", () => {
    $("resultsSection").classList.add("hidden");
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  // History
  async function loadHistory() {
    const tbody = $("historyBody");
    try {
      const res = await fetch("/api/history?limit=50");
      const data = await res.json();
      const items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No scans recorded yet.</td></tr>';
        return;
      }
      tbody.innerHTML = items
        .map((row) => {
          const amt = row.amount != null ? `₹${Number(row.amount).toLocaleString("en-IN")}` : "—";
          const col = scoreColor(row.risk_score);
          return `
            <tr>
              <td class="mono">${escapeHtml(row.scanned_at)}</td>
              <td>${escapeHtml(row.filename)}</td>
              <td>${escapeHtml(row.detected_app || "—")}</td>
              <td class="mono">${amt}</td>
              <td class="mono">${escapeHtml(row.utr || "—")}</td>
              <td>${escapeHtml(row.status || "—")}</td>
              <td class="mono" style="color:${col};font-weight:700;">${Math.round(row.risk_score)}</td>
              <td>${escapeHtml(row.verdict)}</td>
            </tr>`;
        })
        .join("");
      refreshHealth();
    } catch {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">Failed to load history.</td></tr>';
    }
  }

  $("refreshHistoryBtn").addEventListener("click", loadHistory);
  $("clearHistoryBtn").addEventListener("click", async () => {
    if (!confirm("Clear all scan history and reset duplicate UTR ledger?")) return;
    await fetch("/api/history", { method: "DELETE" });
    loadHistory();
  });

  // Init
  refreshHealth();
  loadSamples();
})();
