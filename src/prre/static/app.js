const $ = (s) => document.querySelector(s),
  root = document.documentElement;
const labels = {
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
  $("#counts").replaceChildren();
  for (const [key, count] of Object.entries(r.severity_counts))
    add(add($("#counts"), "div", labels[key], true), "b", count);
  function filter() {
    const groups = new Map(),
      list = $("#list");
    list.replaceChildren();
    for (const f of r.findings) {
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
        const button = add(
          list,
          "button",
          [labels[f.severity], labels[f.category], range, f.title].join(" / "),
          true,
        );
        const detail = add(
          list,
          "pre",
          [file, range, "證據", f.evidence, "修正建議", f.remediation].join(
            "\n",
          ),
        );
        detail.hidden = true;
        button.onclick = () => (detail.hidden = !detail.hidden);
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
          x.file + " " + x.start_line + "–" + x.end_line + " / " + x.reason,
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
$("form").onsubmit = async (event) => {
  event.preventDefault();
  const status = $("#status"),
    cancel = $("#cancel");
  $("#start").disabled = true;
  $("article").hidden = true;
  status.textContent = "建立工作中";
  $("progress").value = 0;
  try {
    const body = {
      target: $("#target").value,
      source_type: $("#source").value,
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
      status.textContent = [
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
        render(await request(url + "/report"), url);
        break;
      }
      if (["failed", "cancelled"].includes(s.status)) break;
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  } catch (e) {
    status.textContent = "無法掃描。" + e.message;
  } finally {
    $("#start").disabled = false;
    cancel.hidden = true;
  }
};
