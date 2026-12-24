const $ = (s) => document.querySelector(s),
  root = document.documentElement;
function updateDiff() {
  const remote = $("#source").value !== "local";
  $("#diff-option").hidden = $("#base-option").hidden = remote;
  $("#diff-base").disabled = remote || !$("#diff").checked;
}
$("#source").addEventListener("change", updateDiff);
$("#diff").addEventListener("change", updateDiff);
updateDiff();

const labels = {
  noncore: "非核心檔案",
  test_file: "測試檔案",
  adjudicator: "裁決複核",
  specialists: "專家審查",
  adjudication: "逐筆裁決",
  confirmed: "確認",
  downgraded: "降級",
  rejected_false_positive: "誤報",
  unreviewed: "未複核",
  queued: "排隊中",
  cloning: "複製中",
  filtering: "過濾中",
  scanning: "分析中",
  summarizing: "整理中",
  completed: "完成",
  cancelled: "已取消",
  failed: "失敗",
  critical: "危急",
  high: "高",
  medium: "中",
  low: "低",
  info: "資訊",
  quality: "程式品質",
  security: "資安防禦",
  dependency_config: "相依與設定",
  git_hotspot: "Git 熱點",
  sensitive: "敏感檔案",
  ignored_dir: "忽略目錄",
  binary: "二進位",
  symlink: "連結",
  too_large: "檔案過大",
  minified: "壓縮內容",
  lockfile: "鎖定檔",
  unreadable: "無法讀取",
};
root.dataset.theme = window.matchMedia?.("(prefers-color-scheme: dark)").matches
  ? "dark"
  : "light";
try {
  const v = localStorage.getItem("rrs-theme");
  if (["light", "dark"].includes(v)) root.dataset.theme = v;
} catch {}
$("#theme").onclick = () => {
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("rrs-theme", root.dataset.theme);
  } catch {}
};
function add(parent, tag, text, icon = false) {
  const n = document.createElement(tag);
  n.textContent = text;
  if (icon) n.prepend($("template").content.cloneNode(true));
  parent.append(n);
  return n;
}
function flow(p = {}, status) {
  for (const box of document.querySelectorAll("[data-role]")) {
    const role = box.dataset.role;
    const state = (p.active_agents ?? [p.current_agent]).includes(role)
      ? "active"
      : p.failed_agents?.includes(role)
        ? "error"
        : status === "completed" || p.stage === "summarizing"
          ? "done"
          : "waiting";
    box.dataset.state = state;
    box.querySelector("small").textContent = {
      error: "錯誤",
      active: "進行中",
      done: "完成",
      waiting: "等待",
    }[state];
  }
}
function outcome(f) {
  return f.adjudication.verdict || "unreviewed";
}
function overview(r) {
  const chart = $("#distribution"),
    rect = chart.querySelector("rect").cloneNode();
  chart.replaceChildren(rect);
  rect.setAttribute("width", 0);
  let offset = 0;
  $("#counts").replaceChildren();
  for (const [key, count] of Object.entries(r.severity_counts)) {
    const card = add($("#counts"), "div", "");
    const badge = add(card, "span", labels[key]);
    badge.className = "severity";
    badge.style.background = "var(--sev-" + key + ")";
    add(card, "b", count);
    const bar = rect.cloneNode(),
      width = (count * 100) / (r.findings.length || 1);
    bar.setAttribute("x", offset);
    bar.setAttribute("width", width);
    bar.style.fill = "var(--sev-" + key + ")";
    chart.append(bar);
    offset += width;
  }
  chart.setAttribute(
    "aria-label",
    Object.entries(r.severity_counts)
      .map(([k, v]) => labels[k] + " " + v)
      .join("，"),
  );
  $("#stats").replaceChildren();
  const all = [...r.findings, ...r.rejected_findings].filter(
    (f) => f.specialist_agent,
  );
  for (const [role, stats] of Object.entries(r.agent_stats)) {
    const group = add($("#stats"), "div", "");
    add(group, "strong", labels[role]);
    add(group, "small", r.agent_models[role]);
    const rows = all.filter(
      (f) => role === "adjudicator" || f.specialist_agent === role,
    );
    add(
      group,
      "p",
      (role === "adjudicator" ? "收到 " : "提出 ") +
        stats.candidates +
        " / 失敗 " +
        stats.failed,
    );
    for (const key of [
      "confirmed",
      "downgraded",
      "rejected_false_positive",
      "unreviewed",
    ])
      add(
        group,
        "div",
        labels[key] + "　" + rows.filter((f) => outcome(f) === key).length,
      );
  }
}
function render(r, url) {
  $("article").hidden = false;
  $("#meta").textContent = [
    r.target.display_name,
    r.mode,
    r.model.name,
    r.model.version,
    r.finished_at,
  ].join(" / ");
  $("nav").replaceChildren();
  for (const ext of ["json", "md"])
    add($("nav"), "a", "匯出 " + ext.toUpperCase(), true).href =
      url + "/export?format=" + ext;
  overview(r);
  $("#rejected").checked = false;
  $("#rejected").onchange = filter;
  function filter() {
    const groups = new Map(),
      list = $("#list");
    list.replaceChildren();
    for (const f of $("#rejected").checked
      ? [...r.findings, ...r.rejected_findings]
      : r.findings) {
      if (
        ["severity", "category"].some(
          (k) => $("#" + k).value && $("#" + k).value !== f[k],
        )
      )
        continue;
      if (!groups.has(f.file)) groups.set(f.file, []);
      groups.get(f.file).push(f);
    }
    if (!groups.size) add(list, "p", "沒有符合的發現", true);
    for (const [file, items] of groups) {
      add(list, "h3", file);
      for (const f of items) {
        const range = "第 " + f.start_line + " 至 " + f.end_line + " 行";
        const detail = add(list, "details", "");
        const heading = add(detail, "summary", "", true);
        const severity = add(heading, "span", labels[f.severity]);
        severity.className = "severity";
        severity.style.background = "var(--sev-" + f.severity + ")";
        add(heading, "span", labels[f.category]).className = "expert";
        if (f.adjudication) {
          const key = outcome(f);
          add(heading, "span", labels[key]).className = key;
          add(
            detail,
            "p",
            "專家 " +
              labels[f.specialist_agent] +
              " / 原嚴重度 " +
              labels[f.specialist_severity],
          );
        }
        heading.append(range + "　" + f.title);
        add(detail, "pre", "證據　" + f.evidence);
        add(detail, "p", "修正建議　" + f.remediation);
        if (f.adjudication)
          add(
            detail,
            "p",
            "裁決　" +
              labels[outcome(f)] +
              " / 最終嚴重度 " +
              labels[f.severity] +
              "　" +
              f.adjudication.rationale,
          );
      }
    }
  }
  for (const k of ["category", "severity"]) {
    const el = $("#" + k);
    el.replaceChildren();
    add(el, "option", k === "category" ? "全部類別" : "全部嚴重度").value = "";
    for (const v of Object.keys(r[k + "_counts"]))
      add(el, "option", labels[v]).value = v;
    el.onchange = filter;
  }
  filter();
  $("#extra").replaceChildren();
  for (const [title, lines] of [
    [
      "Git 修改熱點",
      [
        r.git_hotspots.note,
        ...r.git_hotspots.files.map((x) =>
          [
            x.file,
            x.commits + " 次提交",
            x.last_changed,
            "新增 " + x.added,
            "刪除 " + x.deleted,
            "回復 " + x.reverts,
          ].join(" / "),
        ),
      ],
    ],
    [
      "略過清單",
      r.skipped.map((x) => x.path + " / " + (labels[x.reason] || x.reason)),
    ],
    [
      "錯誤清單",
      r.errors.map(
        (x) =>
          (labels[x.agent] || "") +
          " " +
          x.file +
          " " +
          x.start_line +
          "–" +
          x.end_line +
          " / " +
          x.reason,
      ),
    ],
  ]) {
    const section = add($("#extra"), "section", "");
    add(section, "h2", title);
    for (const line of lines.length ? lines : ["無資料"])
      add(section, "p", line);
  }
}
async function request(url, opts) {
  const res = await fetch(url, opts),
    data = await res.json();
  if (!res.ok) throw Error(data.error || "請求失敗");
  return data;
}
const target = $("#target");
let original, displayed;
function normalize() {
  if ($("#source").value !== "local") return target.value;
  if (target.value !== displayed) {
    original = target.value;
    let path = original.trim();
    if (
      path.length >= 2 &&
      ["'", '"'].includes(path[0]) &&
      path[0] === path.at(-1)
    )
      path = path.slice(1, -1).trim();
    displayed = target.value = path;
  }
  // Keep nested quotes intact across paste, blur, submit and server validation.
  return displayed.length >= 2 &&
    ["'", '"'].includes(displayed[0]) &&
    displayed.at(-1) === displayed[0]
    ? original
    : displayed;
}
target.addEventListener("input", () => {
  displayed = undefined;
});
target.addEventListener("paste", (event) => {
  if ($("#source").value !== "local") return;
  event.preventDefault();
  target.setRangeText(
    event.clipboardData.getData("text/plain"),
    target.selectionStart,
    target.selectionEnd,
    "end",
  );
  displayed = undefined;
  normalize();
});
target.addEventListener("blur", normalize);
$("form").onsubmit = async (event) => {
  event.preventDefault();
  const status = $("#status"),
    cancel = $("#cancel");
  $("#start").disabled = true;
  $("article").hidden = true;
  flow();
  status.textContent = "建立工作中";
  $("progress").value = 0;
  try {
    const body = {
      scan_profile: $("#profile").value,
      cache: !$("#no-cache").checked,
      target: normalize(),
      source_type: $("#source").value,
      scan_scope: $("#source").value === "local" && $("#diff").checked ? "diff" : "all",
      diff_base: $("#diff-base").value,
      exclude_noncore: $("#exclude-noncore").checked,
      exclude_tests: $("#exclude-tests").checked,
      static_prefilter: $("#prefilter").value === "auto" ? "auto" : $("#prefilter").value === "true",
      mode: $("#mode").value || undefined,
    };
    const job = await request("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const url = "/api/scans/" + job.job_id;
    cancel.hidden = false;
    cancel.onclick = () =>
      request(url + "/cancel", { method: "POST" }).catch(
        () => (status.textContent = "取消失敗"),
      );
    while (true) {
      const s = await request(url),
        p = s.progress;
      flow(p, s.status);
      $("#live").hidden = ["completed", "failed", "cancelled"].includes(s.status);
      const seconds = (ms) => ms == null ? "估算中" : Math.ceil(ms / 1000) + " 秒";
      $("#metrics").textContent = [
        "快取命中 " + p.cache_hits, "未命中 " + p.cache_misses,
        "粗篩跳過 " + p.triage_skipped, "已用時間 " + seconds(p.elapsed_ms),
        "預估剩餘時間 " + seconds(p.eta_ms),
      ].join(" / ");
      const list = document.createDocumentFragment();
      for (const row of s.partial_findings) {
        const item = document.createElement("li");
        item.textContent = [labels[row.severity], row.file + ":" + row.start_line, row.title].join(" · ");
        list.append(item);
      }
      $("#partial").replaceChildren(list);
      status.textContent = [
        labels[p.stage] !== labels[s.status] && labels[p.stage],
        [...new Set(p.active_agents ?? [p.current_agent])].map(role => labels[role]).join("、"),
        [...new Set(p.active_files)].join("、"),
        `在途 ${p.active_workers} / 上限 ${p.max_concurrent_llm_requests}`,
        "裁決模式 " + p.adjudication_mode_effective,
        "專家 " + p.specialists_steps_done + "/" + p.specialists_steps_total,
        "裁決 " + p.adjudication_steps_done + "/" + p.adjudication_steps_total,
        "代理人步驟 " + p.agent_steps_done + "/" + p.agent_steps_total,
        labels[s.status],
        "檔案 " + p.files_done + "/" + p.files_total,
        "分塊 " + p.chunks_done + "/" + p.chunks_total,
        "錯誤 " + p.errors,
        p.elapsed_seconds + " 秒",
        p.current_file,
        s.error,
        s.cleanup_error,
      ]
        .filter(Boolean)
        .join(" / ");
      $("progress").value =
        s.status === "completed" ? 1 : p.chunks_done / (p.chunks_total || 1);
      if (s.status === "completed") {
        const report = await request(url + "/report");
        render(report, url);
        if (report.diff_files === 0) status.textContent += " / 沒有變更檔案";
        break;
      }
      if (["failed", "cancelled"].includes(s.status)) break;
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  } catch (e) {
    status.textContent = "無法掃描。" + e.message;
  } finally {
    $("#live").hidden = true;
    $("#start").disabled = false;
    cancel.hidden = true;
  }
};
