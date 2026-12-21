# 專案風險掃描器 v2

以本機 Ollama 進行防禦性程式碼審查，涵蓋資安防禦（security）、相依與設定（dependency_config）及程式品質（quality）。Git 修改熱點由版本歷史統計。模型只應提供防禦性修補建議，結果需人工複核。送出片段前及匯出證據前會將符合憑證樣式的內容替換為 [REDACTED]。

mock 依副檔名產生固定的模擬發現。sample 中的 Python 示範資安防禦，YAML 與套件清單示範相依與設定，JS 與 TS 示範程式品質。模擬結果僅供展示篩選與統計。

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
