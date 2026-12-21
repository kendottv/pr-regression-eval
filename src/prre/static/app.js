"use strict";
const $ = (id) => document.getElementById(id);
const missing = "無資料";
const systems = { rag_multi_agent: "RAG 多代理", baseline_llm: "Baseline LLM" };
function node(tag, text, style) {
  const el = document.createElement(tag);
  if (text != null) el.textContent = text;
  if (style) el.className = style;
  return el;
}
async function api(url, options) {
  const response = await fetch(url, options);
  const data = await response.json();
  if (!response.ok)
    throw Error(
      data.message ||
        (typeof data.detail === "string" ? data.detail : "請確認輸入格式"),
    );
  return data;
}
function table(target, headers, rows) {
  const el = node("table");
  const head = el.createTHead().insertRow();
  headers.forEach((h) => head.append(node("th", h)));
  const body = el.createTBody();
  rows.forEach((cells) => {
    const tr = body.insertRow();
    cells.forEach((value) => tr.insertCell().append(value ?? missing));
  });
  target.replaceChildren(el);
  return body;
}
function documents(target, items) {
  target.append(node("h3", "檢索到的歷史文件"));
  if (!items?.length) target.append(items ? "沒有符合時間條件的文件" : missing);
  for (const d of items || []) {
    const box = node("details");
    box.append(
      node("summary", d.doc_type + " · " + d.doc_id),
      node("p", d.available_at),
      node("pre", JSON.stringify(d.metadata, null, 2)),
      node("pre", d.text || "無文字"),
    );
    target.append(box);
  }
}

let base,
  params,
  metrics,
  revision = 0;
const endpoint = (path, extra = {}) =>
  base + path + "?" + new URLSearchParams({ ...params, ...extra });
async function openEvent(id) {
  const panel = $("detail"),
    dialog = document.querySelector("dialog");
  panel.textContent = "讀取中…";
  dialog.showModal();
  dialog.scrollTop = 0;
  try {
    const data = await api(endpoint("events/" + encodeURIComponent(id)));
    const e = data.event,
      l = data.label;
    panel.replaceChildren(
      node("h2", "#" + e.pr_number + " " + e.title),
      node("pre", e.body),
      node(
        "p",
        e.files.join(", ") + "   +" + e.additions + " / −" + e.deletions,
      ),
      node("pre", e.diff_excerpt),
      node("h3", "真實標記 · " + l.label),
      node(
        "p",
        "原因：" +
          (l.positive_reason.join(", ") || "無") +
          "　確認時間：" +
          (l.known_at ?? missing),
      ),
    );
    for (const [key, name] of Object.entries(systems)) {
      const p = data.predictions[key];
      panel.append(node("h3", name));
      if (!p) {
        panel.append(missing);
        continue;
      }
      panel.append(
        node(
          "p",
          [p.risk_score, p.risk_label, p.latency_ms + " ms"].join(" · "),
        ),
        node("pre", p.rationale),
        node("p", "引用：" + (p.evidence_ids.join(", ") || "無")),
      );
    }
    documents(panel, data.documents);
  } catch (err) {
    panel.textContent = err.message;
  }
}

async function recalculate() {
  const token = ++revision;
  const threshold = $("threshold").value;
  $("score").textContent = Number(threshold).toFixed(2);
  $("stats").textContent = "計算中…";
  $("events").replaceChildren();
  try {
    const data = await api(
      endpoint("predictions", { system: $("system").value, threshold }),
    );
    if (token !== revision) return;
    const m = data.metrics;
    $("stats").textContent = m ? "" : missing;
    if (m)
      for (const key of ["precision", "recall", "f1", "tp", "fp", "fn", "tn"]) {
        const box = node("div", key.toUpperCase());
        const value = node("b", key.length > 2 ? m[key].toFixed(3) : m[key]);
        value.title = String(m[key]);
        box.append(value);
        $("stats").append(box);
      }
    $("count").textContent = "PR 清單 · " + data.events.length + " 筆";
    const body = table(
      $("events"),
      [
        "PR",
        "標題",
        "事件時間",
        "風險分數",
        "原始標記",
        "目前判定",
        "真實標記",
      ],
      data.events.map((e) => [
        node("button", "#" + e.pr_number),
        e.title,
        e.event_time,
        e.risk_score,
        e.risk_label,
        e.flagged == null
          ? missing
          : node(
              "span",
              e.invalid ? "無效 · 未標記" : e.flagged ? "高風險" : "未標記",
              e.flagged ? "high" : "ok",
            ),
        e.label,
      ]),
    );
    data.events.forEach(
      (e, i) => (body.rows[i].onclick = () => openEvent(e.event_id)),
    );
  } catch (err) {
    if (token === revision) $("stats").textContent = err.message;
  }
}
function switchSystem() {
  $("threshold").value = metrics[$("system").value].threshold;
  recalculate();
}
async function loadRun() {
  const token = ++revision;
  const path = $("path").value.trim();
  params = path ? { run_path: path } : {};
  base =
    "/api/runs/" + encodeURIComponent(path ? "custom" : $("runs").value) + "/";
  $("overview").hidden = true;
  $("status").textContent = "正在檢查資料洩漏…";
  try {
    const data = await api(endpoint("summary"));
    if (token !== revision) return;
    const { run, leakage } = data;
    metrics = data.metrics;
    $("audit").className = leakage.passed ? "" : "high";
    $("audit").textContent = leakage.passed
      ? "洩漏檢查通過 · " + leakage.count + " 筆"
      : "洩漏檢查失敗：" + leakage.reason;
    $("models").textContent = [run.llm, run.embedding]
      .filter(Boolean)
      .map((m) => m.model + " (" + m.version + ")")
      .join("　/　");
    $("report").textContent = data.report ?? "無報告";
    table(
      $("metrics"),
      ["原始指標", ...run.systems],
      Object.keys(metrics[run.systems[0]]).map((k) => [
        k,
        ...run.systems.map((s) => metrics[s][k]),
      ]),
    );
    for (const opt of $("system").options)
      opt.disabled = !run.systems.includes(opt.value);
    $("system").value = run.systems[0];
    $("overview").hidden = false;
    $("status").textContent = data.invalid_available
      ? ""
      : "無效預測紀錄：" + missing;
    switchSystem();
  } catch (err) {
    if (token === revision) $("status").textContent = err.message;
  }
}
async function dashboard() {
  $("picker").onsubmit = (e) => {
    e.preventDefault();
    loadRun();
  };
  $("runs").onchange = () => {
    $("path").value = "";
    loadRun();
  };
  $("threshold").oninput = recalculate;
  $("system").onchange = switchSystem;
  $("close").onclick = () => document.querySelector("dialog").close();
  try {
    const list = await api("/api/runs");
    for (const r of list)
      $("runs").add(
        new Option(
          [
            r.smoke ? "Smoke" : "評測",
            r.name,
            ...r.systems.map((s) => systems[s]),
          ].join(" · "),
          r.name,
        ),
      );
    if (list.length) loadRun();
    else $("status").textContent = "找不到評測紀錄，請輸入執行目錄的絕對路徑。";
  } catch (err) {
    $("status").textContent = err.message;
  }
}
async function sandbox() {
  const form = $("change"),
    result = $("result");
  form.onsubmit = async (e) => {
    e.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    result.textContent = "正在檢索與審查，首次建立索引可能需要較長時間…";
    try {
      const r = await api("/api/review", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(form))),
      });
      result.replaceChildren(
        node(
          "b",
          r.risk_score +
            " · " +
            (r.risk_label === "high" ? "高風險" : "低風險"),
        ),
        node(
          "p",
          [
            r.mode,
            r.dataset + " 資料",
            r.model,
            "門檻 " + r.threshold,
            r.latency_ms + " ms",
          ].join(" · "),
        ),
        node("h3", "判斷理由"),
        node("pre", r.rationale),
        node("p", "引用：" + (r.evidence_ids.join(", ") || "無")),
      );
      documents(result, r.documents);
    } catch (err) {
      result.textContent = "審查失敗：" + err.message;
    } finally {
      button.disabled = false;
    }
  };
  try {
    for (const sample of await api("/api/samples")) {
      const button = node("button", sample.title);
      button.onclick = () => {
        for (const [key, value] of Object.entries(sample))
          form.elements[key].value = value;
      };
      $("samples").append(button);
    }
  } catch (err) {
    result.textContent = err.message;
  }
}
document
  .querySelector('nav a[href="' + location.pathname + '"]')
  .setAttribute("aria-current", "page");
const testing = location.pathname === "/sandbox";
$(testing ? "sandbox" : "dashboard").hidden = false;
if (testing) sandbox();
else dashboard();
