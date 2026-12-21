# pr-regression-eval

`prre` 在本機重播 pandas-dev/pandas 的歷史 PR，比較使用檢索的三位審查代理與一位彙整代理，以及同一模型的單次 baseline。v1 只做離線評估。

## 安裝與離線驗證

使用 Python 3.10 以上版本。測試 Git 歷史需要本機 Git。建議建立虛擬環境，執行期只依賴 PyYAML。`.[test]` 和 `.[dev]` 都會安裝 pytest。

```sh
python -m venv .venv
# Linux
source .venv/bin/activate
# Windows PowerShell 請改用 .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
python -m pytest -q
python -m prre --help
python -m prre smoke --config configs/smoke.yaml
```

依賴安裝完成後，測試與 smoke 不需要網路、Ollama 或 GPU。smoke 的標準輸出是 run 路徑，代入下列指令即可獨立稽核。也可以用 shell 直接接收路徑。

```sh
run=$(python -m prre smoke --config configs/smoke.yaml)
python -m prre check-leakage --run "$run"
```

```powershell
$run = python -m prre smoke --config configs/smoke.yaml
python -m prre check-leakage --run "$run"
```

固定樣本有 2 筆正例、2 筆負例、3 筆排除。模擬分數僅供測試流程。smoke 預設使用 `.prre-smoke`，另以 `raw/smoke` 和 `processed/smoke` 隔離樣本，避免覆寫正式資料。

## Kendo 完整模式

資料位置的優先順序是環境變數 `PRRE_DATA_ROOT`、YAML 的 `data_root`、預設值 `D:\pr-regression-eval`。Linux 請指定本機路徑。模型由外部 Ollama 管理，在啟動 Ollama 與下載權重前設定其服務程序的環境變數。已啟動的服務需要帶入相同設定後重新啟動。

```powershell
$env:PRRE_DATA_ROOT = 'D:\pr-regression-eval'
$env:OLLAMA_MODELS = Join-Path $env:PRRE_DATA_ROOT 'models'
$env:OLLAMA_NO_CLOUD = '1'
ollama serve
```

```sh
export PRRE_DATA_ROOT="$HOME/prre-data"
export OLLAMA_MODELS="$PRRE_DATA_ROOT/models"
export OLLAMA_NO_CLOUD=1
ollama serve
```

在另一個終端機設定相同的 `PRRE_DATA_ROOT`，準備免費模型並執行下列指令。預設 Qwen2.5-Coder 7B 和 nomic-embed-text 以 12 GB VRAM 為選型目標，實際峰值以量測為準。程式只向設定的 loopback Ollama 端點呼叫本機已安裝的模型，預設為 `http://localhost:11434`。

```sh
ollama pull qwen2.5-coder:7b
ollama pull nomic-embed-text:latest
python -m prre fetch
python -m prre build-dataset
python -m prre evaluate --config configs/full.yaml
```

- `fetch` 建立 bare Git clone、快取 REST 回應並匯出五份 JSONL 和 `raw/manifest.json`。只有這個子指令向 GitHub 擷取資料。可透過環境變數 `GITHUB_TOKEN` 提高公開 API 流量上限。首次擷取需大量請求。中斷或達流量上限後重跑同一指令，沿用未完成快照的 HEAD、截止時間與已快取頁面。成功後再執行會建立新快照。
- `build-dataset` 驗證快照雜湊並寫出 `processed/` 的標註、事件、文件與筆數。若更換資料位置、期間或 diff 長度，對 `fetch` 和 `build-dataset` 也可加上 `--config configs/full.yaml`。改變期間、diff 長度或原始快照後需重建資料集。
- `evaluate` 預設比較兩系統，可指定 `--system rag_multi_agent`、`--system baseline_llm` 或 `--system all`。只跑 baseline 不需要 embedding 模型。SQLite 在 `index/` 依文字、模型與版本快取向量。完整搜尋在時間篩選後以純 Python 計算 cosine similarity，資料量大時會耗時。

## 重播與判讀

- 時間統一為 UTC。依 PR 建立時間選取已合併 PR，起點含、終點不含。預設從 2023-01-01 至快照截止，包含全部負例。更早資料只作歷史文件。
- 每個候選 commit 取內文第一個 `This reverts commit <sha>`。兩端都必須位於 main 第一父鏈，且來源標題以 `Revert` 開頭。以被還原的 merge SHA 標正例。排除原因見 `revert_links_excluded.jsonl`。若歷史包含參考版本 `4df45fc0`，會另外在該版本重算。
- 參考版本有 229 筆還原紀錄，其中 146 筆的目標可從 main 到達。這 146 筆中有 12 筆的目標不在 main 第一父鏈上，因此符合 AC-3 (a)(b) 的有 134 筆，符合全部條件的有 114 筆。報告會根據 Git 歷史計算這項差額。
- Regression 以首次加標事件定時。內文中的 regression from、caused by、introduced by、since 和明確 bisect 結果可歸因。其他引用、revert PR 與不合格 revert 指向的目標排除。確定的正例優先，保留全部依據，`known_at` 取最早確認時間。人工複核樣本列於報告。
- 事件時間 T 是 PR 建立時間。GitHub REST 提供現有版本與合併變更，無法完整重建初次送審內容。檔名、增刪行及依 `diff_max_chars` 截斷的 patch 採用 PR files API，二進位或過大檔案可能沒有 patch。PR 更新晚於合併、issue 更新晚於建立時，保守隱去相應標題及內文。標註仍使用快照中的 issue 內文。
- 歷史文件依 PR 合併、issue 建立、revert 合併及 Regression 加標時間分別生效。只檢索嚴格早於 T 的文件，排除自身和正例依據。每個 run 保存事件、檢索結果、可用時間目錄、標註、預測、模型版本、設定及快照資訊。若稽核發現時間、來源或引用違規，指令會以非零結束。
- 門檻固定為設定值，預設 0.5。輸出格式錯誤或引用未知 ID 的結果以低風險佔位並記入 `invalid.jsonl`，不給命中分數，正例仍列入 Recall 與 AP 分母。AP 依同分群組計算。延遲包括逐筆檢索及推論，排除建索引時間。完整模式每半秒以 nvidia-smi 取樣各 GPU 已用記憶體的最大值，取樣失敗時記為 null。結果見 `runs/<run_id>/metrics.json` 與 `report.md`。

## 本機互動 Demo

在專案根目錄執行下列指令即可離線試測（安裝相依套件後不需要網路或 GPU）。

```sh
python -m pip install -e ".[test,demo]"
python -m prre smoke --config configs/smoke.yaml
python -m prre demo --mode mock --config configs/smoke.yaml
```

開啟 [評測儀表板](http://127.0.0.1:8000/) 切換系統、調整門檻並點選 PR。展開「完整指標與原始報告」可查閱原始結果。
在 [即時試測](http://127.0.0.1:8000/sandbox) 選用範例或貼上 diff。Mock 分數僅供展示。

完整資料集建立後，啟動本機 Ollama 並確認設定中的模型已安裝，再執行
`python -m prre demo --config configs/full.yaml`。預設使用 Ollama，僅監聽
`127.0.0.1:8000`。可用 `--host`、`--port` 調整。服務沒有登入機制，允許讀取指定的本機評測路徑，請勿對外開放。

- `--runs-dir .prre-smoke` 會列出 `.prre-smoke/runs/` 下的評測紀錄。搜尋根目錄依序取 `--runs-dir`、 `PRRE_DATA_ROOT`、設定檔的 `data_root`、預設值 `D:\pr-regression-eval`。
- 試測每次都核對 `processed/dataset.json` 記載的文件 SHA256。只有 mock 模式在完整文件及其清單均不存在時才改用 `processed/smoke/`，並標示資料來源。
- 首次試測需在記憶體建立全部文件的向量索引，可能耗時且需要大量記憶體。重啟服務後會重新建立。試測不寫入向量快取或保存紀錄。
