const TYPES = ["all", "ip", "domain", "email", "handle", "alias", "wallet", "url", "other"];
const PAGE_SIZE = 25;

const state = {
  q: "",
  type: "",
  caseId: "",
  quality: "",
  sort: "newest",
  offset: 0,
  selectedUid: null,
  items: [],
  summary: null,
};

const els = {
  tabFindings: document.getElementById("tab-findings"),
  tabCases: document.getElementById("tab-cases"),
  findingsView: document.getElementById("findings-view"),
  casesView: document.getElementById("cases-view"),
  casesList: document.getElementById("cases-list"),
  statsBar: document.getElementById("stats-bar"),
  form: document.getElementById("search-form"),
  qInput: document.getElementById("q-input"),
  clearBtn: document.getElementById("clear-btn"),
  typePills: document.getElementById("type-pills"),
  caseSelect: document.getElementById("case-select"),
  qualitySelect: document.getElementById("quality-select"),
  sortSelect: document.getElementById("sort-select"),
  resultsCount: document.getElementById("results-count"),
  pageInfo: document.getElementById("page-info"),
  prevBtn: document.getElementById("prev-btn"),
  nextBtn: document.getElementById("next-btn"),
  resultsList: document.getElementById("results-list"),
  detailPane: document.getElementById("detail-pane"),
};

function foldText(input) {
  return input.normalize("NFD").replace(/\p{Diacritic}/gu, "").toLowerCase();
}

/** Find merged [start, end) ranges in `text` matching any Estonian/ASCII folded word in `query`. */
function findHighlightRanges(text, query) {
  if (!text || !query) return [];
  const terms = [...new Set((query.match(/[\p{L}\p{N}_]+/gu) ?? []).map(foldText).filter(Boolean))];
  if (terms.length === 0) return [];

  let folded = "";
  const startOffsets = [];
  const endOffsets = [];
  for (let i = 0; i < text.length; ) {
    const width = text.codePointAt(i) > 0xffff ? 2 : 1;
    for (const ch of foldText(text.slice(i, i + width))) {
      folded += ch;
      startOffsets.push(i);
      endOffsets.push(i + width);
    }
    i += width;
  }

  const ranges = [];
  for (const term of terms) {
    let from = 0;
    while (from < folded.length) {
      const hit = folded.indexOf(term, from);
      if (hit === -1) break;
      ranges.push([startOffsets[hit], endOffsets[hit + term.length - 1]]);
      from = hit + term.length;
    }
  }
  if (ranges.length === 0) return [];

  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [ranges[0]];
  for (let i = 1; i < ranges.length; i++) {
    const [s, e] = ranges[i];
    const last = merged[merged.length - 1];
    if (s <= last[1]) last[1] = Math.max(last[1], e);
    else merged.push([s, e]);
  }
  return merged;
}

/** Render text with <mark> highlights via DOM TextNodes only (never innerHTML). */
function renderHighlighted(container, text, query) {
  container.replaceChildren();
  if (!text) return;
  const ranges = findHighlightRanges(text, query);
  if (ranges.length === 0) {
    container.appendChild(document.createTextNode(text));
    return;
  }

  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start > cursor) container.appendChild(document.createTextNode(text.slice(cursor, start)));
    const mark = document.createElement("mark");
    mark.textContent = text.slice(start, end);
    container.appendChild(mark);
    cursor = end;
  }
  if (cursor < text.length) container.appendChild(document.createTextNode(text.slice(cursor)));
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function inferredTypeBadge(type) {
  return el("span", "badge badge-inferred", `Inferred: ${type}`);
}

function formatDate(iso) {
  return iso ? iso.replace("T", " ").replace(".000Z", " UTC").replace("Z", " UTC") : "Unknown time";
}

function safeHttpUrl(raw) {
  const parsed = URL.parse(raw ?? "");
  return parsed && (parsed.protocol === "http:" || parsed.protocol === "https:") ? parsed : null;
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function loadInitialMetadata() {
  const [summary, casesData] = await Promise.all([
    fetchJson("/api/summary"),
    fetchJson("/api/cases"),
  ]);
  state.summary = summary;

  const flaggedBtn = el("button", "stat-chip clickable", `${summary.flaggedFindings} flagged anomalies`);
  flaggedBtn.type = "button";
  flaggedBtn.title = "Filter to records with data-quality anomalies";
  flaggedBtn.addEventListener("click", () => {
    state.quality = "any";
    els.qualitySelect.value = "any";
    state.offset = 0;
    void runSearch();
  });

  els.statsBar.replaceChildren(
    el("span", "stat-chip", `${summary.totalFindings} findings`),
    el("span", "stat-chip", `${casesData.items.length} cases`),
    flaggedBtn,
  );

  for (const c of casesData.items) {
    const opt = document.createElement("option");
    opt.value = c.caseId;
    opt.textContent = `${c.caseId} (${c.findingCount})`;
    els.caseSelect.appendChild(opt);
    els.casesList.appendChild(renderCaseRow(c));
  }
}

function renderCaseRow(c) {
  const li = document.createElement("li");
  const btn = el("button", "case-row");
  btn.type = "button";
  btn.append(el("span", "mono", c.caseId), el("span", "badge", `${c.findingCount} findings`));
  btn.addEventListener("click", () => {
    state.caseId = c.caseId;
    els.caseSelect.value = c.caseId;
    state.offset = 0;
    showTab("findings");
    void runSearch();
  });
  li.appendChild(btn);
  return li;
}

function showTab(name) {
  const showCases = name === "cases";
  els.casesView.hidden = !showCases;
  els.findingsView.hidden = showCases;
  els.tabCases.classList.toggle("active", showCases);
  els.tabFindings.classList.toggle("active", !showCases);
  els.tabCases.setAttribute("aria-pressed", String(showCases));
  els.tabFindings.setAttribute("aria-pressed", String(!showCases));
}

els.tabFindings.addEventListener("click", () => showTab("findings"));
els.tabCases.addEventListener("click", () => showTab("cases"));

function renderTypePills() {
  els.typePills.replaceChildren();
  const counts = state.summary?.typeCounts || {};

  for (const t of TYPES) {
    const count = t === "all" ? state.summary?.totalFindings : counts[t];
    if (t !== "all" && !count && state.type !== t) continue;

    const btn = document.createElement("button");
    btn.type = "button";
    const active = (t === "all" && state.type === "") || state.type === t;
    btn.className = `pill${active ? " active" : ""}`;
    const label = t === "all" ? "All types" : t;
    btn.textContent = count !== undefined ? `${label} (${count})` : label;
    btn.addEventListener("click", () => {
      state.type = t === "all" ? "" : t;
      state.offset = 0;
      void runSearch();
    });
    els.typePills.appendChild(btn);
  }
}

function renderResultsList(data) {
  els.resultsList.replaceChildren();
  state.items = data.items;

  if (data.total === 0) {
    els.resultsCount.textContent = "0 findings";
  } else {
    const start = state.offset + 1;
    const end = state.offset + data.items.length;
    els.resultsCount.textContent = `${start}–${end} of ${data.total} findings`;
  }

  const totalPages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
  const currentPage = Math.floor(state.offset / PAGE_SIZE) + 1;
  els.pageInfo.textContent = `Page ${currentPage} / ${totalPages}`;
  els.prevBtn.disabled = state.offset === 0;
  els.nextBtn.disabled = state.offset + PAGE_SIZE >= data.total;

  if (data.items.length === 0) {
    els.resultsList.appendChild(el("li", "result-item", "No matching findings found."));
    return;
  }

  for (const item of data.items) {
    const li = document.createElement("li");
    li.className = `result-item${item.uid === state.selectedUid ? " selected" : ""}`;
    li.tabIndex = 0;
    li.addEventListener("click", () => void selectFinding(item.uid));
    li.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        void selectFinding(item.uid);
      }
    });

    const top = el("div", "item-top");
    const entitySpan = el("span", "entity-title");
    renderHighlighted(entitySpan, item.entity, state.q);
    top.appendChild(entitySpan);

    const meta = el("div", "item-meta");
    meta.appendChild(el("span", "badge badge-type", item.type));
    if (item.inferredType) meta.appendChild(inferredTypeBadge(item.inferredType));
    meta.appendChild(el("span", "badge", item.id));
    meta.appendChild(el("span", "badge", item.caseIds.join(", ") || "UNASSIGNED"));
    if (item.qualityFlags.length > 0) {
      meta.appendChild(el("span", "badge badge-warn", `${item.qualityFlags.length} flag(s)`));
    }
    top.appendChild(meta);
    li.appendChild(top);

    const notesP = el("p", `item-notes${item.notes ? "" : " empty"}`);
    if (item.notes) renderHighlighted(notesP, item.notes, state.q);
    else notesP.textContent = "(no notes recorded)";
    li.appendChild(notesP);

    const sub = el("div", "item-meta");
    sub.style.marginTop = "6px";
    sub.appendChild(el("span", "", formatDate(item.observedAt)));
    const parsedUrl = safeHttpUrl(item.sourceUrl);
    if (parsedUrl) sub.appendChild(el("span", "", `· ${parsedUrl.hostname}`));
    li.appendChild(sub);

    els.resultsList.appendChild(li);
  }
}

function addDetailRow(grid, label, valueNode) {
  grid.appendChild(el("div", "detail-label", label));
  const val = el("div", "detail-value");
  if (typeof valueNode === "string") val.textContent = valueNode;
  else val.appendChild(valueNode);
  grid.appendChild(val);
}

function renderDetail(item, siblings = [], related = []) {
  els.detailPane.replaceChildren();

  const header = el("div", "detail-header");
  const badgeRow = el("div", "item-meta");
  badgeRow.appendChild(el("span", "badge badge-type", item.type));
  if (item.inferredType) badgeRow.appendChild(inferredTypeBadge(item.inferredType));
  badgeRow.appendChild(el("span", "badge", item.id));
  header.appendChild(badgeRow);

  const entityEl = el("div", "detail-entity");
  renderHighlighted(entityEl, item.entity, state.q);
  header.appendChild(entityEl);
  els.detailPane.appendChild(header);

  if (siblings.length > 0) {
    const warn = el("div", "notice-box");
    warn.appendChild(document.createTextNode(`Source ID "${item.id}" appears multiple times. Other record(s): `));
    for (const dup of siblings) {
      const btn = el("button", "case-link", `${dup.id} (${dup.entity})`);
      btn.type = "button";
      btn.addEventListener("click", () => void jumpToFinding(dup.uid));
      warn.appendChild(btn);
    }
    els.detailPane.appendChild(warn);
  }

  const grid = el("div", "detail-grid");
  addDetailRow(grid, "Record UID", el("span", "mono", item.uid));

  const caseWrap = el("div");
  if (item.caseIds.length === 0) {
    caseWrap.appendChild(el("span", "badge badge-warn", "UNASSIGNED"));
  } else {
    for (const cid of item.caseIds) {
      const btn = el("button", "case-link", cid);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.caseId = cid;
        els.caseSelect.value = cid;
        state.offset = 0;
        void runSearch();
      });
      caseWrap.appendChild(btn);
    }
  }
  addDetailRow(grid, "Case", caseWrap);

  addDetailRow(grid, "Type", item.type);
  addDetailRow(grid, "Observed at", formatDate(item.observedAt));

  const srcWrap = el("div");
  const safeUrl = safeHttpUrl(item.sourceUrl);
  if (safeUrl) {
    const a = document.createElement("a");
    a.href = safeUrl.href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = safeUrl.href;
    srcWrap.appendChild(a);
  } else if (item.qualityFlags.includes("invalid_source_url")) {
    srcWrap.appendChild(el("div", "notice-box danger", "Invalid or unsafe source URL blocked (not clickable)."));
  } else {
    srcWrap.appendChild(el("span", "item-notes empty", "No source URL recorded"));
  }
  addDetailRow(grid, "Source", srcWrap);

  const notesWrap = el("div");
  if (item.notes) renderHighlighted(notesWrap, item.notes, state.q);
  else notesWrap.appendChild(el("span", "item-notes empty", "(no notes recorded)"));
  addDetailRow(grid, "Notes", notesWrap);

  // Only show data quality when something was flagged; clean records stay uncluttered.
  if (item.qualityFlags.length > 0) {
    const flagsWrap = el("div", "flags-list");
    for (const flag of item.qualityFlags) {
      flagsWrap.appendChild(el("span", flag === "invalid_source_url" ? "badge badge-danger" : "badge badge-warn", flag));
    }
    addDetailRow(grid, "Data quality", flagsWrap);
  }

  if (related.length > 0) {
    const relWrap = el("div", "related-list");
    for (const rel of related) {
      const caseLabel = rel.caseIds.join(", ") || "UNASSIGNED";
      const btn = el("button", "case-link", `${rel.id} (${caseLabel})`);
      btn.type = "button";
      btn.title = `Inspect ${rel.entity} in ${caseLabel}`;
      btn.addEventListener("click", () => void jumpToFinding(rel.uid));
      relWrap.appendChild(btn);
    }
    addDetailRow(grid, "Same entity", relWrap);
  }

  els.detailPane.appendChild(grid);
}

/** Jump to a linked finding: narrow the list to it so the filters, list, and detail all agree. */
async function jumpToFinding(uid) {
  try {
    const target = await fetchJson(`/api/findings/uid/${encodeURIComponent(uid)}`);
    state.q = target.entity;
    state.type = target.type;
    state.caseId = "";
    state.quality = "";
    state.offset = 0;
    state.selectedUid = uid;
    els.qInput.value = target.entity;
    els.caseSelect.value = "";
    els.qualitySelect.value = "";
    showTab("findings");
    await runSearch();
    await selectFinding(uid);
    els.resultsList.querySelector(".result-item.selected")?.scrollIntoView({ block: "nearest" });
  } catch (err) {
    els.detailPane.replaceChildren(el("div", "notice-box danger", `Failed to load finding: ${err.message}`));
  }
}

async function selectFinding(uid) {
  state.selectedUid = uid;
  window.location.hash = `finding=${encodeURIComponent(uid)}`;

  for (let i = 0; i < els.resultsList.children.length; i++) {
    els.resultsList.children[i].classList.toggle("selected", state.items[i]?.uid === uid);
  }

  try {
    const [item, relatedRes] = await Promise.all([
      fetchJson(`/api/findings/uid/${encodeURIComponent(uid)}`),
      fetchJson(`/api/findings/related/${encodeURIComponent(uid)}`),
    ]);
    let siblings = [];
    if (item.qualityFlags.includes("duplicate_id")) {
      const sameId = await fetchJson(`/api/findings/id/${encodeURIComponent(item.id)}`);
      siblings = sameId.items.filter((other) => other.uid !== item.uid);
    }
    if (state.selectedUid === uid) renderDetail(item, siblings, relatedRes.items ?? []);
  } catch (err) {
    if (state.selectedUid === uid) {
      els.detailPane.replaceChildren(el("div", "notice-box danger", `Failed to load finding: ${err.message}`));
    }
  }
}

let latestSearch = 0;

async function runSearch() {
  const search = ++latestSearch;
  renderTypePills();
  const qs = new URLSearchParams();
  if (state.q) qs.set("q", state.q);
  if (state.type) qs.set("type", state.type);
  if (state.caseId) qs.set("caseId", state.caseId);
  if (state.quality) qs.set("quality", state.quality);
  qs.set("sort", state.sort);
  qs.set("limit", String(PAGE_SIZE));
  qs.set("offset", String(state.offset));

  const data = await fetchJson(`/api/findings?${qs.toString()}`);
  // A slow response from an earlier search must not replace the current results.
  if (search !== latestSearch) return;
  renderResultsList(data);
  if (data.items.length === 0) {
    state.selectedUid = null;
    if (window.location.hash.startsWith("#finding=")) {
      window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
    }
    els.detailPane.replaceChildren(el("div", "detail-empty", "No finding to display."));
    return;
  }
  if (!data.items.some((i) => i.uid === state.selectedUid)) {
    await selectFinding(data.items[0].uid);
  }
}

let debounceTimer = null;
els.qInput.addEventListener("input", () => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    state.q = els.qInput.value.trim();
    state.offset = 0;
    void runSearch();
  }, 160);
});

els.form.addEventListener("submit", (ev) => {
  ev.preventDefault();
  clearTimeout(debounceTimer);
  state.q = els.qInput.value.trim();
  state.offset = 0;
  void runSearch();
});

els.clearBtn.addEventListener("click", () => {
  state.q = "";
  state.type = "";
  state.caseId = "";
  state.quality = "";
  state.sort = "newest";
  state.offset = 0;
  els.qInput.value = "";
  els.caseSelect.value = "";
  els.qualitySelect.value = "";
  els.sortSelect.value = "newest";
  void runSearch();
});

els.caseSelect.addEventListener("change", () => {
  state.caseId = els.caseSelect.value;
  state.offset = 0;
  void runSearch();
});

els.qualitySelect.addEventListener("change", () => {
  state.quality = els.qualitySelect.value;
  state.offset = 0;
  void runSearch();
});

els.sortSelect.addEventListener("change", () => {
  state.sort = els.sortSelect.value;
  state.offset = 0;
  void runSearch();
});

els.prevBtn.addEventListener("click", () => {
  state.offset = Math.max(0, state.offset - PAGE_SIZE);
  void runSearch();
});

els.nextBtn.addEventListener("click", () => {
  state.offset += PAGE_SIZE;
  void runSearch();
});

async function init() {
  renderTypePills();
  await loadInitialMetadata();
  const hashMatch = window.location.hash.match(/^#finding=(.+)$/);
  if (hashMatch) state.selectedUid = decodeURIComponent(hashMatch[1]);
  await runSearch();
  if (hashMatch) await selectFinding(decodeURIComponent(hashMatch[1]));
}

init().catch((err) => {
  els.resultsCount.textContent = `Error: ${err.message}`;
});
