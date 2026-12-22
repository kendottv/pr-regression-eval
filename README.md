# 專案風險掃描器 v5

以本機 Ollama 進行防禦性程式碼審查，涵蓋資安防禦（security）、相依與設定（dependency_config）及程式品質（quality）。Git 修改熱點由版本歷史統計。模型只應提供防禦性修補建議，結果需人工複核。送出片段前及匯出證據前會將符合憑證樣式的內容替換為 [REDACTED]。

## 快速開始

Python 3.10 以上。在專案根目錄執行以下指令。非 Windows 環境請先指定專案以外的可寫入資料夾。

    python -m pip install -e ".[test]"
    export PRRE_DATA_ROOT="$(mktemp -d)"
    python -m pytest -q
    python -m prre scan sample --mode mock --export-json "$PRRE_DATA_ROOT/out.json" --export-md "$PRRE_DATA_ROOT/out.md"
    python -m prre serve --mode mock

PowerShell 可用以下指令設定位置。

    $env:PRRE_DATA_ROOT = 'D:\repo-risk-scanner'

以瀏覽器開啟 http://127.0.0.1:8000 。服務沒有登入保護，可讀取本機資料夾，請只綁定可信的本機介面。可指定 --host、--port、--mode 和 --config。啟動不會開始掃描。

## 模型與輸入

先在本機安裝並啟動 Ollama，準備 qwen2.5-coder:7b。預設使用 http://localhost:11434 ，僅接受本機 HTTP 端點，不跟隨轉址或採用環境代理。先查詢 /api/tags 確認模型及版本，再逐塊請求 /api/generate。

    python -m prre scan sample --config configs/scanner.yaml --model qwen2.5-coder:7b --endpoint http://localhost:11434 --chunk-timeout 120 --num-ctx 8192
    python -m prre serve --config configs/scanner.yaml

掃描目標可為本機目錄或公開 GitHub 網址（https://github.com/owner/repo）。本機 mock 不需網路。遠端輸入需要 Git 和網路，使用無憑證的淺層部分複製，停用 checkout，按需取得未排除的檔案。Git 伺服器必須支援部分複製。Git 物件傳輸由 Git 管理，無法保證歷史物件不含敏感內容。掃描器不執行專案程式。僅掃描可信且靜止的目錄，避免掃描期間替換連結或修改檔案。一般原始碼若夾帶秘密，樣式遮蔽可能漏掉，請先移除。目標及匯出路徑不可重疊。

## 設定與結果

預設值見 configs/scanner.yaml。資料根目錄依序採用 PRRE_DATA_ROOT、data_root、D:\repo-risk-scanner。暫存位置為 tmp/<job_id>，工作結束清理。完成報告保留在 scans/<job_id>/report.json 與 report.md。敏感檔清單只能用 sensitive_patterns 新增檔名萬用樣式。鎖定檔與壓縮內容門檻為 lockfile_bytes 與 minified_bytes，單位為位元組。分塊以字元計算，空間不足時減少重疊，超長行分段。過大的上下文可能導致顯示記憶體不足。

POST /api/scans 接受 source_type（local 或 github）、target 及選填的 mode。取得 job_id 後以 GET /api/scans/{job_id} 輪詢。可 POST 至同一路徑下的 /cancel。取消後停止後續處理，執行中的 Git 或模型請求可能要等到返回或逾時才釋放資源。完成後 GET /report 或 /export?format=json 或 /export?format=md，皆接在工作路徑之後。重啟後仍可依編號讀取已完成的報告。

舊版 pandas 評測與 Demo 的原始碼、設定及測試封存於 legacy/pr-regression-eval/，不由新 CLI 或預設測試執行。

## 四角色審查

掃描器先清理本機目標前後空白，去掉一對相同的外層單引號或雙引號，再清理空白。網頁貼上、離開欄位和送出時都會更新路徑。GitHub 網址不去引號。只接受公開倉庫，私人專案請使用本機資料夾。

每個分塊按相對檔名分派，忽略大小寫。原始碼交給 security 和 quality，requirements*.txt、Dockerfile 與其變體、YAML、TOML、JSON、INI、CFG 交給 security 和 dependency_config。setup.py、文件和其他文字檔交給三位專家。各專家獨立審查後，adjudicator 用同一段編號內容逐筆複核。同一分塊的專家可並行，裁決依序執行，不合併重複候選。大型專案可能需要較長時間。

四角色預設共用 llm.model。可在 YAML 指定個別模型，例如：

    agents:
      security:
        model: qwen2.5-coder:7b
    agent_timeout_seconds: 90

掃描指令可重複指定模型，例如：

    prre scan sample --agent-model quality=qwen2.5-coder:7b --agent-model adjudicator=qwen2.5-coder:7b

優先順序由高至低為 scan 的 --agent-model、環境變數、agents.<role>.model、共用模型（--model 或 llm.model），預設 qwen2.5-coder:7b。四個環境變數為 PRRE_AGENT_MODEL_SECURITY、PRRE_AGENT_MODEL_DEPENDENCY_CONFIG、PRRE_AGENT_MODEL_QUALITY、PRRE_AGENT_MODEL_ADJUDICATOR。serve 使用設定檔與環境變數。只可指定本機模型。agent_timeout_seconds 省略時沿用 chunk_timeout_seconds（預設 120 秒），每個步驟失敗依 chunk_retries 重試（預設一次）。

進度的 stage 與 current_agent 顯示目前階段與角色。agent_steps_total 起初計入分派的專家，隨候選數增加裁決工作。agent_steps_done 計入已結束的步驟，每次重試仍屬同一步。任一角色失敗會留下錯誤，該分塊在 chunk_stats 只算失敗一次，其他角色繼續執行。

JSON schema_version 為 5。dispatch 記錄分派，agent_models 與 agent_stats 記錄角色模型、邏輯呼叫數、成功、失敗和候選數。裁決角色的候選數為收到的筆數。adjudication_summary 統計確認、降級、誤報和未複核。裁決失敗保留專家原級並標示 unreviewed。主統計只計 findings，包含未複核及不經裁決的 Git 熱點。rejected_findings 另存誤報，可在網頁勾選「顯示已判定誤報」查看。展開項目可比較原判與裁決理由。Markdown 也保留這些資訊。

mock 每個專家在首行標示一筆模擬候選，品質項降級，分派給相依專家的檔案中資安項判為誤報，其餘確認。此模式僅示範流程。模型可能受片段中的文字影響，也可能誤判，請人工核對證據。

## 全量與加速

預設 scan_profile 為 fast（加速）。先依遮蔽後的內容與 Git 歷史粗篩，依 high、normal、low、skip 排序，同級依提交數由多到少，再依相對路徑及分塊編號。風險訊號及熱點優先。fast 跳過空白、純註解或說明及空的套件初始化分塊。其餘低訊號文件只交給 security，requirements 類相依檔另交給 dependency_config。因此可能漏掉文件中的品質問題。full（全量）記錄相同粗篩資訊，所有分塊保留完整分派。兩種模式都逐筆裁決候選。

CLI 的 --scan-profile、--workers 與 --no-cache 可覆寫設定。網頁可選模式及停用快取。POST /api/scans 可傳 scan_profile、cache（布林）及 max_workers。輪詢的 partial_findings 僅列已完成分塊的保留項目，完成後包含 Git 熱點。進度包含快取命中、未命中、跳過數、耗時與預估剩餘時間。

cache.enabled 預設 true。資料根目錄下的 cache/chunk_cache.sqlite 使用 WAL，只存成功且通過驗證的遮蔽結果。遮蔽後的整檔內容、分塊編號、角色、模型、提示或輸出格式、分塊長度或重疊設定改變會失效。裁決另比對候選內容。mock 與實際推論分開儲存。--no-cache 完全停用讀寫。停止掃描並關閉服務後可刪除資料庫清空快取。

max_workers 預設 1，範圍 1 至 4。分塊可並行，但 Ollama 的 OLLAMA_NUM_PARALLEL 與可用顯示記憶體會限制效益，掃描器不調整伺服器設定。tiering.enabled 預設 false。開啟後僅 low 分塊的 quality 使用 tiering.light_model（預設 qwen2.5:3b）。llm.dynamic_num_ctx 預設 true，依提示字元數加 llm.num_predict（預設 1024）及 256 選擇 2048、4096、8192 或更高的設定上限，最多為 --num-ctx 或 llm.num_ctx。關閉時固定使用上限。
## v6 推論與檔案篩選

每次請求都帶整數 `num_predict`。首次以設定值為基準，受重試上限和上下文比例限制。JSON 因截斷無法解析時，依 `llm.truncation_retries` 重試（預設 1，可設 0 至 2）。重試（含外層重試）的上限取以下三者的最小值，向下取整且至少為 1。

- `llm.num_predict` 乘以 `llm.retry_multiplier`（預設 2）
- `llm.max_retry_num_predict`（預設 2048）
- 實際 `num_ctx` 乘以 `llm.retry_num_predict_ctx_ratio`（預設 0.5）

每步最多送出 `(chunk_retries + 1) × (llm.truncation_retries + 1)` 次。最後仍截斷時，報告在 errors 記錄 `truncated_after_retry`，並在 inference_stats 計數，繼續其他步驟。`llm.repeat_penalty` 預設 null，設為數字時每次請求都會傳送。

`specialist_workers`（`--specialist-workers`）預設 3，可設 1 至 3，設為 1 即依序審查。`max_concurrent_llm_requests`（`--max-concurrent-llm-requests`）預設 3，可設 1 至 4，同一程序內所有掃描共用在途上限，含裁決。不同模型不重疊。建議 Kendo 設定 `OLLAMA_NUM_PARALLEL=3`，掃描器不修改伺服器設定。設為 1 時請求會排隊，不會因排隊本身失敗。記憶體不足時可將請求上限降至 2。

`POST /api/scans` 可指定上述兩個並行設定及 `ignore_data_logs`。`GET /api/scans/{job_id}` 的 progress 依角色順序列出 `active_agents` 與對應的 `active_files`，`current_agent` 為第一項或 null。

本機與公開 GitHub 專案預設啟用 `ignore_data_logs: true`，略過 .csv、.tsv、.log、輪轉檔（如 app.log.1，保留 login.log.md 等 Markdown 文件）及 log/、logs/ 下的檔案。若資料檔也是審查依據，可設為 false 或使用 `scan --include-data-logs`。報告以 data_log 和 extra_ignore 分別計數，`file_stats.excluded_data_log_files` 為前者的數量。

樣式比對不分大小寫，使用 / 分隔的相對路徑。以下設定重新納入指定 CSV，另排除 generated 下的檔案。`include_patterns` 優先於 `extra_ignore_patterns` 及預設資料排除規則，無法覆寫敏感檔黑名單或其他既有安全限制。

```yaml
include_patterns: ["data/rules.csv"]
extra_ignore_patterns: ["generated/*"]
```

## RQ3 對照

固定專案版本、模型、硬體與 worker 數，將匯出檔放在專案外。兩次都關閉快取，避免第二次受益於第一次的結果。

    prre scan sample --scan-profile full --no-cache --workers 1 --export-json "$PRRE_DATA_ROOT/full.json" --export-md "$PRRE_DATA_ROOT/full.md"
    prre scan sample --scan-profile fast --no-cache --workers 1 --export-json "$PRRE_DATA_ROOT/fast.json" --export-md "$PRRE_DATA_ROOT/fast.md"

核對 acceleration、cache_stats 與 inference_stats，對照 timing 的總耗時、掃描耗時及實際模型生成請求數，再用 triage_stats、triage 與 finding_counts 檢查節省的呼叫與發現差異。請人工複核差異，發現數本身無法代表 Recall。加上 --mode mock 可離線驗證流程，無法量測推論效能。
