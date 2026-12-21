/**
 * Modules 1-3 Dashboard Logic:
 * - Auth session guard & Logout
 * - Drag-and-drop .eml upload & validation
 * - Dynamic rendering of parsed fields, raw headers, URLs (non-clickable!), and threat verdict
 * - MySQL-backed scan history list (view & delete)
 *
 * Security: All untrusted email fields are inserted with textContent to prevent XSS.
 */
const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB

const state = {
    selectedFile: null,
    activeAnalysisId: null,
    currentDetail: null,
    history: []
};

document.addEventListener("DOMContentLoaded", async () => {
    wireEvents();
    const ok = await loadCurrentUser();
    if (ok) {
        await refreshHistory();
    }
});

function wireEvents() {
    document.getElementById("logoutBtn").addEventListener("click", handleLogout);

    // File selection & drag-and-drop
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("emlFileInput");
    const browseBtn = document.getElementById("browseBtn");

    browseBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
    });
    dropzone.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
        if (fileInput.files && fileInput.files[0]) {
            selectFile(fileInput.files[0]);
        }
    });

    ["dragenter", "dragover"].forEach((evt) => {
        dropzone.addEventListener(evt, (e) => {
            e.preventDefault();
            dropzone.classList.add("drag-over");
        });
    });
    ["dragleave", "drop"].forEach((evt) => {
        dropzone.addEventListener(evt, (e) => {
            e.preventDefault();
            dropzone.classList.remove("drag-over");
        });
    });
    dropzone.addEventListener("drop", (e) => {
        const files = e.dataTransfer ? e.dataTransfer.files : null;
        if (files && files[0]) {
            selectFile(files[0]);
        }
    });

    document.getElementById("clearFileBtn").addEventListener("click", clearSelectedFile);
    document.getElementById("analyzeBtn").addEventListener("click", handleAnalyze);
    document.getElementById("newScanBtn").addEventListener("click", () => {
        clearSelectedFile();
        clearUploadError();
        document.getElementById("dropzone").scrollIntoView({ behavior: "smooth", block: "center" });
    });

    // Tabs in Extracted Information panel
    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => activateTab(btn.getAttribute("data-tab")));
    });

    // Copy buttons
    document.getElementById("copyBodyBtn").addEventListener("click", () => {
        if (state.currentDetail) copyText(state.currentDetail.body || "", "Email body copied.");
    });
    document.getElementById("copyHeadersBtn").addEventListener("click", () => {
        if (state.currentDetail) copyText(state.currentDetail.rawHeaders || "", "Raw headers copied.");
    });

    document.getElementById("refreshHistoryBtn").addEventListener("click", async () => {
        await refreshHistory();
        showToast("Scan history refreshed.", "success");
    });
}

async function loadCurrentUser() {
    try {
        const user = await Api.get("/api/auth/me");
        document.getElementById("userDisplayName").textContent = user.fullName || user.email;
        return true;
    } catch (err) {
        if (err.status === 401) {
            window.location.href = "/login";
            return false;
        }
        showToast(err.message || "Unable to verify session.", "error");
        return false;
    }
}

async function handleLogout() {
    try {
        await Api.postJson("/api/auth/logout", {});
    } finally {
        window.location.href = "/login?logout=true";
    }
}

function selectFile(file) {
    clearUploadError();
    if (!file.name.toLowerCase().endsWith(".eml")) {
        clearSelectedFile();
        showUploadError("Invalid file type. Please choose a valid .eml email file.");
        return;
    }
    if (file.size === 0) {
        clearSelectedFile();
        showUploadError("The selected .eml file is empty.");
        return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
        clearSelectedFile();
        showUploadError("File exceeds the 5 MB upload limit.");
        return;
    }

    state.selectedFile = file;
    document.getElementById("selectedFileName").textContent = file.name;
    document.getElementById("selectedFileSize").textContent = formatBytes(file.size);
    document.getElementById("selectedFileBox").classList.remove("hidden");
    document.getElementById("analyzeBtn").disabled = false;
}

function clearSelectedFile() {
    state.selectedFile = null;
    document.getElementById("emlFileInput").value = "";
    document.getElementById("selectedFileBox").classList.add("hidden");
    document.getElementById("analyzeBtn").disabled = true;
}

function showUploadError(message) {
    const el = document.getElementById("uploadError");
    el.textContent = message;
    el.classList.remove("hidden");
}

function clearUploadError() {
    const el = document.getElementById("uploadError");
    el.textContent = "";
    el.classList.add("hidden");
}

async function handleAnalyze() {
    if (!state.selectedFile) {
        showUploadError("Please select an .eml file first.");
        return;
    }
    clearUploadError();

    const btn = document.getElementById("analyzeBtn");
    const label = document.getElementById("analyzeBtnLabel");
    const spinner = document.getElementById("analyzeSpinner");

    btn.disabled = true;
    spinner.classList.remove("hidden");
    label.textContent = "Parsing & Analyzing...";

    try {
        const formData = new FormData();
        formData.append("file", state.selectedFile);

        const result = await Api.postFile("/api/emails/analyze", formData);
        renderAnalysis(result);
        clearSelectedFile();
        await refreshHistory();
        showToast(`Analysis complete: ${result.threatLevel}`, result.threatLevel === "MALICIOUS" ? "error" : "success");
    } catch (err) {
        if (err.status === 401) {
            window.location.href = "/login";
            return;
        }
        showUploadError(err.message || "Failed to analyze the .eml file.");
    } finally {
        spinner.classList.add("hidden");
        label.textContent = "Analyze Email";
        btn.disabled = !state.selectedFile;
    }
}

function renderAnalysis(data) {
    state.currentDetail = data;
    state.activeAnalysisId = data.id;

    // 1. Module 3: Threat Result Panel
    document.getElementById("threatEmptyState").classList.add("hidden");
    document.getElementById("threatResultContent").classList.remove("hidden");

    const level = (data.threatLevel || "SAFE").toLowerCase();
    const banner = document.getElementById("verdictBanner");
    banner.className = `verdict-banner ${level}`;

    const badge = document.getElementById("verdictBadge");
    badge.className = `verdict-badge badge-${level}`;
    badge.textContent = data.threatLevel;

    document.getElementById("verdictFile").textContent = data.fileName;
    document.getElementById("scoreNumber").textContent = `${data.threatScore}/100`;

    const fill = document.getElementById("scoreFill");
    fill.className = `score-fill ${level}`;
    fill.style.width = `${Math.max(4, Math.min(100, data.threatScore))}%`;

    document.getElementById("detectorMeta").textContent =
        `Detector: ${data.detectorName} • Analyzed: ${formatDate(data.analyzedAt)}`;

    const reasonsList = document.getElementById("reasonsList");
    reasonsList.innerHTML = "";
    (data.reasons || []).forEach((reason) => {
        const li = document.createElement("li");
        li.textContent = reason;
        reasonsList.appendChild(li);
    });

    const indicatorsWrap = document.getElementById("indicatorsWrap");
    const chipList = document.getElementById("indicatorChips");
    chipList.innerHTML = "";
    if (data.matchedIndicators && data.matchedIndicators.length > 0) {
        data.matchedIndicators.forEach((tag) => {
            const chip = document.createElement("span");
            chip.className = "chip";
            chip.textContent = tag;
            chipList.appendChild(chip);
        });
        indicatorsWrap.classList.remove("hidden");
    } else {
        indicatorsWrap.classList.add("hidden");
    }

    // 2. Module 2: Extracted Email Information Panel
    document.getElementById("detailsEmptyState").classList.add("hidden");
    document.getElementById("detailsContent").classList.remove("hidden");

    document.getElementById("metaFrom").textContent = data.sender || "(Not Present)";
    document.getElementById("metaTo").textContent = data.receiver || "(Not Present)";
    document.getElementById("metaSubject").textContent = data.subject || "(No Subject)";
    document.getElementById("metaDate").textContent = data.emailDate || "(Not Present)";
    document.getElementById("metaFileSize").textContent = formatBytes(data.fileSizeBytes || 0);
    document.getElementById("emailBodyBox").textContent = data.body || "(Empty body)";
    document.getElementById("rawHeadersBox").textContent = data.rawHeaders || "(No headers extracted)";

    const urls = data.extractedUrls || [];
    document.getElementById("urlCountTab").textContent = `Extracted URLs (${urls.length})`;

    const urlList = document.getElementById("urlList");
    const urlEmpty = document.getElementById("urlEmptyState");
    urlList.innerHTML = "";

    if (urls.length === 0) {
        urlEmpty.classList.remove("hidden");
    } else {
        urlEmpty.classList.add("hidden");
        urls.forEach((url) => {
            const li = document.createElement("li");
            li.className = "url-row";

            // Render strictly as non-clickable text for analyst safety
            const span = document.createElement("span");
            span.className = "url-text";
            span.textContent = url;

            const copyBtn = document.createElement("button");
            copyBtn.type = "button";
            copyBtn.className = "btn btn-ghost btn-sm";
            copyBtn.textContent = "Copy";
            copyBtn.addEventListener("click", () => copyText(url, "URL copied safely as text."));

            li.appendChild(span);
            li.appendChild(copyBtn);
            urlList.appendChild(li);
        });
    }

    activateTab("overview");
    highlightActiveHistoryRow();
}

function activateTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
    });
    document.getElementById("tabOverview").classList.toggle("hidden", tabName !== "overview");
    document.getElementById("tabUrls").classList.toggle("hidden", tabName !== "urls");
    document.getElementById("tabHeaders").classList.toggle("hidden", tabName !== "headers");
}

async function refreshHistory() {
    try {
        const items = await Api.get("/api/emails");
        state.history = items || [];
        renderKpis(state.history);
        renderHistoryTable(state.history);
    } catch (err) {
        if (err.status === 401) {
            window.location.href = "/login";
            return;
        }
        showToast(err.message || "Could not load scan history.", "error");
    }
}

function renderKpis(items) {
    let safe = 0, suspicious = 0, malicious = 0;
    items.forEach((item) => {
        if (item.threatLevel === "SAFE") safe++;
        else if (item.threatLevel === "SUSPICIOUS") suspicious++;
        else if (item.threatLevel === "MALICIOUS") malicious++;
    });
    document.getElementById("kpiTotal").textContent = items.length;
    document.getElementById("kpiSafe").textContent = safe;
    document.getElementById("kpiSuspicious").textContent = suspicious;
    document.getElementById("kpiMalicious").textContent = malicious;
}

function renderHistoryTable(items) {
    const tbody = document.getElementById("historyTableBody");
    const empty = document.getElementById("historyEmptyState");
    const wrap = document.getElementById("historyTableWrap");
    tbody.innerHTML = "";

    if (items.length === 0) {
        empty.classList.remove("hidden");
        wrap.classList.add("hidden");
        return;
    }
    empty.classList.add("hidden");
    wrap.classList.remove("hidden");

    items.forEach((item) => {
        const tr = document.createElement("tr");
        tr.dataset.id = String(item.id);
        if (item.id === state.activeAnalysisId) {
            tr.classList.add("active-row");
        }

        const tdFile = document.createElement("td");
        tdFile.textContent = item.fileName;

        const tdSender = document.createElement("td");
        tdSender.textContent = item.sender || "(Unknown)";

        const tdSubject = document.createElement("td");
        tdSubject.textContent = item.subject || "(No Subject)";

        const tdVerdict = document.createElement("td");
        const badge = document.createElement("span");
        const lvl = (item.threatLevel || "SAFE").toLowerCase();
        badge.className = `verdict-badge badge-${lvl}`;
        badge.textContent = item.threatLevel;
        tdVerdict.appendChild(badge);

        const tdScore = document.createElement("td");
        tdScore.textContent = `${item.threatScore}/100`;

        const tdDate = document.createElement("td");
        tdDate.textContent = formatDate(item.analyzedAt);

        const tdActions = document.createElement("td");
        tdActions.className = "td-actions";

        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "btn btn-ghost btn-sm";
        viewBtn.textContent = "View";
        viewBtn.addEventListener("click", () => loadScanDetail(item.id));

        const deleteBtn = document.createElement("button");
        deleteBtn.type = "button";
        deleteBtn.className = "btn btn-danger-outline btn-sm";
        deleteBtn.textContent = "Delete";
        deleteBtn.addEventListener("click", () => handleDeleteScan(item.id, item.fileName));

        tdActions.appendChild(viewBtn);
        tdActions.appendChild(deleteBtn);

        tr.appendChild(tdFile);
        tr.appendChild(tdSender);
        tr.appendChild(tdSubject);
        tr.appendChild(tdVerdict);
        tr.appendChild(tdScore);
        tr.appendChild(tdDate);
        tr.appendChild(tdActions);
        tbody.appendChild(tr);
    });
}

function highlightActiveHistoryRow() {
    document.querySelectorAll("#historyTableBody tr").forEach((tr) => {
        tr.classList.toggle("active-row", Number(tr.dataset.id) === state.activeAnalysisId);
    });
}

async function loadScanDetail(id) {
    try {
        const detail = await Api.get(`/api/emails/${id}`);
        renderAnalysis(detail);
        document.getElementById("threatPanel").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
        showToast(err.message || "Could not load scan details.", "error");
    }
}

async function handleDeleteScan(id, fileName) {
    const confirmed = window.confirm(`Delete saved scan record "${fileName}" from MySQL?`);
    if (!confirmed) return;

    try {
        await Api.delete(`/api/emails/${id}`);
        if (state.activeAnalysisId === id) {
            state.activeAnalysisId = null;
            state.currentDetail = null;
            document.getElementById("threatResultContent").classList.add("hidden");
            document.getElementById("threatEmptyState").classList.remove("hidden");
            document.getElementById("detailsContent").classList.add("hidden");
            document.getElementById("detailsEmptyState").classList.remove("hidden");
        }
        await refreshHistory();
        showToast("Scan record deleted.", "success");
    } catch (err) {
        showToast(err.message || "Failed to delete scan record.", "error");
    }
}

async function copyText(text, successMsg) {
    try {
        await navigator.clipboard.writeText(text);
        showToast(successMsg, "success");
    } catch {
        showToast("Copy failed. Please select and copy manually.", "error");
    }
}

let toastTimer = null;
function showToast(message, type = "info") {
    const toast = document.getElementById("toast");
    toast.textContent = message;
    toast.className = `toast ${type}`;
    toast.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.add("hidden"), 3200);
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(isoString) {
    if (!isoString) return "-";
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return isoString;
    return d.toLocaleString();
}
