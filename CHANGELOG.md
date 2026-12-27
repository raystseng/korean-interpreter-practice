# 更新日誌（Changelog）

本專案採用語意化版本控制，每次正式部署至 Google Cloud Run 均會同步更新系統版本號（`APP_VERSION`）並於 GitHub Releases 保存完整版本快照。

---

## [v3.1.0] - 2026-12-27

### 公開評分標準、韓語跟讀 AI 韻律語調評估與口譯提示詞優化
- **公開評分標準於使用說明 (`/guide`)**：新增 `#scoring-rubric` 區塊與頁首導覽連結，完整公開逐步口譯（中翻韓／韓翻中 50/30/20）與影子跟讀（Azure 準確度／流暢度／完整度＋AI 韓語韻律語調 40/30/30）之評分依據。
- **韓語影子跟讀補齊真實韻律語調評分**：因 Azure `EnableProsodyAssessment` 僅支援 `en-US`，`_run_shadowing_gemini_coach_core()` 新增支援傳入錄音音檔，改由 Gemini 依固定量表（語調起伏 40／停頓節奏 30／情緒自信 30）直接聽測給出 `prosody_score`（0–100）並回寫紀錄與 HTML 匯出報告（同步補上 `完整度` 與 `韻律語調` 顯示）；強化韓語音變規則歸納與純韓文 `[...]` 標音規範，覆蓋網頁版與桌面代理。
- **優化逐步口譯兩階段提示詞與型別防呆**：移除特定題目範例避免過度擬合，要求保留口吃與重複音節、逐句核對至最後一句、忽略中文同音錯別字、中翻韓禁用「拼寫錯誤」改以「疑似發音偏差」提醒、未出現否定詞幹切勿腦補否定語意，並以正式口譯用語為主；新增 `_normalize_feedback_text()` 防止模型回傳陣列／物件導致前端異常。

---

## [v3.0.2] - 2026-12-27

### 修復線上網頁版題庫可見度（`visibility`／`access_group`）權限隔離
- **補齊 `User.access_group` 與共用可見度輔助函式**：`User` 與 `load_user()` 正式載入 `access_group`，新增 `_allowed_visibilities_for_current_user()`、`_is_topic_visible_to_current_user()` 與 `_visibility_sql_clause()`，統一三級權限（未登入／`external` → 僅 `public`、`class` → `public` + `class`、`admin` → 全部）。
- **全面套用至網頁版與預載端點**：於大廳 `/`（含 `exam_stats` 進度統計）、`/api/interpreting/<topic_id>`、`/api/interpreting/segment/<segment_id>`、`/api/shadowing/<topic_id>`、`/api/shadowing/segment/<segment_id>`、`/api/navigate/<mode>/<topic_id>`、`/api/topic_note`、`/api/submit_interpreting`、`/api/submit_shadowing` 與 `/api/public/preload_audio_manifest` 全面補上可見度過濾，未授權存取一律回傳 `403` 或排除於清單外。
- **補齊回歸測試**：於 `tests/test_ui_and_quota_fixes.py` 新增 `external` / `class` / `admin` 三種身分的網頁端隔離測試。

---

## [v3.0.1] - 2026-12-27

### 後台跨日用量即時刷新、品牌更名與全站視覺／無障礙打磨
- **後台跨日用量即時刷新**：新增 `refresh_all_stale_user_quotas()` 並於 `admin_dashboard()` 呼叫，解決未於當日登入之帳號在後台仍顯示昨日 `credits_used_today` 的問題；手動重設額度（`reset_today`）同步更新 `last_reset_date`。
- **全站品牌與文案統一**：統一更名為「韓譯札記」，並將「口譯備考進度總覽」全面改為「口譯練習進度總覽」。
- **介面修復與按鍵微動效**：修復跨頁 `.form-select` 雙箭頭與文字折行、大廳 `#nav-back-btn` 誤顯與幽靈間距；依 Emil Kowalski 原則打磨全站按鍵懸停與按壓回饋（排除分段頁籤與按鈕群組 hover 上浮、補齊觸控按壓與 `prefers-reduced-motion`）。
- **使用教學、隱私權聲明與桌面版入口**：審查更新 `/guide` 與 `/privacy` 對齊 `v3.0.x` 雙端架構（無狀態代理與 30 天封存說明），並於教學頁及大廳補齊桌面版下載連結與雙端差異比較。
- **無障礙與視覺稽核修復**：依 `impeccable detect` 修正 `.credits-pill` 行高、`.btn-outline-danger`／`.btn-outline-teal` 對比度、`.hero-banner .btn-amber:hover` 權重，並修正後台與說明頁之標題階層、最小字級與表格內距（審查評分提升至 38/40）。

---

## [v3.0.0] - 2026-12-27

### 大版本升級：雙端整合架構、三級題庫權限、`.zip` 教材包互通與全站暖紙風格統一
- **補齊 12 條 `/api/desktop/*` 桌面版「韓譯札記」整合契約與對外防護**：
  - 新增 `GET /api/desktop/version`（版本相容與公告）、`POST /api/desktop/proxy_shadowing_coach`、`POST /api/desktop/proxy_learning_analysis`、`GET /api/desktop/catalog`、`GET /api/desktop/topic/<mode>/<topic_id>`、`GET /api/desktop/media/topic/<mode>/<topic_id>/<filename>`、`GET /api/desktop/my_submissions`、`GET /api/desktop/media/submission/<mode>/<sub_id>`。
  - 升級 `POST /api/desktop/proxy_interpreting` 與 `POST /api/desktop/proxy_shadowing`：統一改用兩階段隔離口譯評分引擎（`_grade_interpreting_two_stage`）與動態切分發音評測（`_evaluate_shadowing_adaptive`，支援 `analysis_mode=detailed` 深度講評），並保留舊版相容欄位。
  - 統一施加對外防濫用護欄：上傳音檔上限 15 MB（`413`）、時長與過短檢查（`400`）、學習分析主體上限 64 KB（`413`）、單帳號每分鐘 12 次速率限制（`429`）與額度歸零攔截（`402`）。
  - `POST /api/desktop/proxy_learning_analysis` 嚴格維持無狀態邊界：僅寫入 `api_usage_logs` 與扣減共用額度，絕不寫入線上 `learning_analysis_reports` 或任何成績表。
- **題庫三級權限分級與個人錄音隔離**：
  - 資料表新增並冪等遷移 `users.access_group`、`activation_codes.access_group`（`class` / `external`）與 `interpreting_topics.visibility`、`shadowing_topics.visibility`（`public` / `class` / `admin`），既有資料一律預設並回填為 `'class'` 防考題外流。
  - 對外題庫目錄與明細均含 `version_hash` 供桌面端增量比對更新，嚴格排除 `author_name`，音檔下載全面驗權並阻擋路徑穿越；`my_submissions` 與個人錄音下載嚴格隔離僅限本人且未刪除紀錄。
- **管理後台升級與 `.zip` 教材分享包互通**：
  - `/admin/import_topic_bundle` 同時支援 `sync_bundle.json` 與桌面版 `.zip` 教材分享包（防 ZipSlip／單檔 50 MB 與總檔數 500 上限／禁寫 `submissions/`／既有題保留原 `visibility`），並補齊後台可見度、帳號群組與桌面版本設定表單。
- **全站視覺系統統一對齊 Warm Paper & Studio Ink（零更動交互邏輯）**：
  - 全站前後台與公開頁面升級為 Warm Paper（淺色紙墨）與 Warm Obsidian（深色黑曜石）設計系統、56px 毛玻璃頂列、品牌圖示 `app-icon.svg` 與暖紙化管理後台側邊欄，完整保留大廳、口譯／跟讀訓練艙互動流程與行動端 RWD。
- **配套桌面版「韓譯札記」v1.1.0 下載節點**：
  - Apple Silicon Mac (`arm64`)：`https://github.com/raystseng/hanyeok-studio-releases/releases/download/v1.1.0/HanYeok-Studio-1.1.0-mac-arm64.dmg`
  - Intel Mac (`x64`)：`https://github.com/raystseng/hanyeok-studio-releases/releases/download/v1.1.0/HanYeok-Studio-1.1.0-mac-x64.dmg`
  - Windows (`x64`)：`https://github.com/raystseng/hanyeok-studio-releases/releases/download/v1.1.0/HanYeok-Studio-1.1.0-win-x64.exe`
  - Releases 總覽：`https://github.com/raystseng/hanyeok-studio-releases/releases/tag/v1.1.0`
- **文件與測試**：
  - 新增自動化整合測試 `tests/test_desktop_integration.py`、API 契約規格書 `docs/specs/desktop-integration-api.md` 與架構決策記錄 `docs/adr/0001-cloud-desktop-boundary.md`，並修正 `README.md` 閒置登出時間說明（10 分鐘 → 30 分鐘）。

---

## [v2.6.1] - 2026-12-27

### 桌面版代理帳務追蹤與跨日透支規則統一
- **補齊桌面版代理 API 用量與成本紀錄**：
  - `POST /api/desktop/proxy_interpreting`（`action_type: desktop_interpreting`）與 `POST /api/desktop/proxy_shadowing`（`action_type: desktop_shadowing`）現在會同步寫入 `api_usage_logs`，並累加使用者的 `tokens_used_today`／`ms_duration_used_today` 與扣除系統預估美元餘額，讓管理員後台能統一追蹤真實 API 成本。
  - 桌面版代理呼叫若遇上游 API 回傳 `402 / 403 / 429` 錯誤，同步寫入後台 API 異常警示。
- **統一跨日額度透支歸零邏輯**：
  - `/api/desktop/login` 與 `/api/desktop/me` 改為共用 `check_and_refresh_user_quota()`，與網頁版一致將前日超額透支結轉至隔日（無上限帳號則直接歸零）。

---

## [v2.6.0] - 2026-12-26

### 新增桌面版「韓譯札記」帳密登入與共用額度代理 API
- 新增 4 條 `/api/desktop/*` 輕量代理端點（不影響既有網頁路由與行為）：
  - `POST /api/desktop/login`：驗證既有線上版帳密（含失敗次數限制與跨日額度歸零），簽發 30 天有效憑證（改密碼自動失效）。
  - `GET /api/desktop/me`：驗證 `X-Desktop-Token` 並回傳最新額度資訊。
  - `POST /api/desktop/proxy_interpreting`：代為呼叫 Gemini 口譯講評並依用量扣除共用額度。
  - `POST /api/desktop/proxy_shadowing`：代為呼叫 Azure Speech 韓語發音評測並依秒數扣除共用額度。

---

## [v2.5.14] - 2026-12-15

### 逐句播放改用原生 HTML5 `<audio>` 同步播放
- **徹底解決 Safari 逐句練習原音播不出來的問題**：
  - 逐步口譯與影子跟讀的逐句播放改為直接以原生 HTML5 `<audio>` 同步呼叫 `play()`（搭配 `60fps` 時間監控於句尾自動暫停），完全繞開麥克風切換時 Safari `AudioContext` 易遭中斷與非同步手勢失效的限制。
  - 還原 `web-audio-player.js` 中會清除快取與關閉 `AudioContext` 的重建邏輯，維持穩定。

---

## [v2.5.13] - 2026-12-15

### 逐句練習音訊靜音修復
- **強化 `WebAudioSlicePlayer` 中斷自動恢復與備援播放**：
  - 錄音切換麥克風或手機／Safari 造成 `AudioContext` 進入 `interrupted`／`closed` 狀態時，自動嘗試喚醒或重建 `AudioContext`；若仍無法進入 `running` 則主動拋出錯誤觸發 HTML5 `<audio>` 備援播放，徹底消除逐句練習無聲的問題。
  - `mergeAudioBlobs()` 改為相容不支援自訂取樣率的瀏覽器，確保逐句合成正常運作。

---

## [v2.5.12] - 2026-12-15

### 停錄與音檔合成速度優化
- **移除停錄與合成時的阻擋式雲端暫存上傳**：
  - 逐步口譯與影子跟讀在停止錄音或合成全篇音檔時，改由本機即時產生 `blob:` URL 供試聽並存入 IndexedDB 草稿，不再卡住畫面等待暫存音檔上傳至雲端，停錄後 0.1 秒內即可立即試聽或錄下一句。
  - 實際音檔統一於使用者點擊「送出進行評估」時才正式上傳後端，同步避免雲端累積未送出的暫存孤兒檔。

---

## [v2.5.11] - 2026-12-15

### 登入後禁止退回上一頁保護
- **防止登入後按瀏覽器上一頁退回登入頁或跳離系統**：
  - 後端 `GET /login` 若偵測已登入則自動導回大廳／後台，並加上 `Cache-Control: no-store` 防止瀏覽器從快取還原登入頁。
  - 前台練習大廳與管理員後台加入 History API 雙層守衛（`lobby_guard` / `admin_guard`）：進入練習題目後按返回鍵可退回大廳，但在大廳或後台再按上一頁時會鎖定於原畫面，不再退回登入頁或離開網站。

---

## [v2.5.10] - 2026-12-15

### 瀏覽器返回鍵導覽支援
- **練習頁面支援瀏覽器／手機返回鍵返回大廳**：
  - 透過 History API（`pushState` / `replaceState` / `popstate`）將進入逐步口譯（`#interpreting/...`）與影子跟讀（`#shadowing/...`）記錄為獨立瀏覽狀態。
  - 在練習頁點擊瀏覽器上方返回鍵或手機右滑返回時，會自動停止錄音與播放並退回練習大廳，不再直接跳離網站；透過「上一題／下一題」切換題目後仍只需按一次返回即可回到大廳。

---

## [v2.5.9] - 2026-12-15

### 影子跟讀預設模式調整
- **預設啟用進階「詳細分析模式 (AI)」**：
  - 將前台影子跟讀分析模式切換開關預設為開啟（詳細分析模式 / AI 深度解讀），後端 `/api/submit_shadowing` 預設 `analysis_mode` 同步調整為 `detailed`。

---

## [v2.5.8] - 2026-12-14

### 後台系統日誌與時區統計修正
- **統一前後台練習紀錄時區為台灣時間（UTC+8）**：
  - 修正前台 `/history` 與後台系統日誌查詢，將原本以 UTC 儲存的 `created_at`、`deleted_at` 與 `purge_at` 統一以 `localtime` 轉換輸出，解決「全系統日誌」時間軸相差 8 小時與排序錯亂的問題。
- **修正閒置登出時長統計**：
  - `_close_user_session_log()` 遇 `idle_timeout` 時，`logout_at` 改為寫入最後實際活動時間 `last_seen_at`，不再將離開後的 30 分鐘閒置計入使用時長。
- **修正使用者累計統計截斷問題**：
  - 後台「使用者日誌（依帳號）」的累計登入次數與累計使用時長改為直接對 `user_sessions` 全表彙總，不受單頁 500 筆上限截斷，並將練習紀錄上限放寬至 300 筆。

---

## [v2.5.7] - 2026-12-14

### 工作階段閒置判定修正
- **同步前端操作心跳至後端，避免持續練習時遭誤判閒置登出**：
  - 前端 `initSessionGuard()` 於偵測到點擊、鍵盤、捲動、音訊播放或錄音等互動時，於每 30 秒輪詢帶上 `/api/session_status?active=1`。
  - 後端 `app.py` 僅於收到 `active=1` 時刷新 `last_activity_ts` 與使用時長，未操作時仍維持不刷新，確保真正閒置超過 30 分鐘仍會準時自動登出。

---

## [v2.5.6] - 2026-12-14

### 使用者錄音音質升級
- **前端錄音改為 24kHz 高清抗混疊收音**：
  - 關閉通話級回音消除（`echoCancellation: false`），避免手機與電腦進入通話低音質模式並壓低收音音量（保留 `noiseSuppression` 與 `autoGainControl`）。
  - 移除跳格降採樣，改用 `OfflineAudioContext` 進行抗混疊重採樣至 `24,000 Hz`（含逐句合併 `mergeAudioBlobs`），消除金屬混疊失真與悶感。
- **後端相容處理與壓縮提升**：
  - 新增 `_get_audio_duration_sec()`，改以 WAV 真實取樣率與總幀數計算音檔秒數與點數。
  - `_evaluate_shadowing_adaptive()` 於送交 Azure Speech 評測前自動轉換暫存 `16kHz` 單聲道 WAV，完整保留 `24kHz` 高清錄音檔供回放。
  - `prepare_gemini_audio_part()` 送交 Gemini 的音訊位元率由 `32k` 提升至 `64k`。

---

## [v2.5.5] - 2026-12-14

### 音訊錄製體驗修正
- **修復逐句錄音第一個字偶發被切掉的問題**：
  - 將 `ScriptProcessor` 緩衝區由 `4096` 縮小為 `1024`（延遲降至約 21ms），並於接線前啟用 `isRecording`，確保麥克風啟動後第一幀音訊不漏收。
  - 放寬 `trimSilence()` 開頭偵測門檻（`0.025 * peakRms`、下限 `0.005`），開頭緩衝由 `0.15s` 提高至 `0.35s`（若前 `0.4s` 內即開口則完全不裁切開頭）。
  - 逐句合成 `mergeAudioBlobs()` 開頭補上 `150ms` 靜音、句間間隔調為 `200ms`、淡入淡出縮短為 `5ms`，並於啟動麥克風時顯示「啟動麥克風中...」提示。

---

## [v2.5.4] - 2026-12-14

### 安全性與帳號隔離修正
- **防止同瀏覽器切換帳號後送出練習寫入錯誤帳號**：
  - 前端送出逐步口譯與影子跟讀時附帶 `expected_user_id`，後端 `/api/submit_interpreting` 與 `/api/submit_shadowing` 嚴格比對當前登入 `current_user.id`，若發現帳號已遭切換即回傳 `409` 攔截並保留原帳號本機錄音草稿。
  - `initSessionGuard()` 新增 `expectedUserId` 檢查（含每 30 秒輪詢與切換回分頁 `visibilitychange` 即時偵測），一旦偵測到其他分頁已切換帳號即自動提示並重新整理頁面同步狀態。

---

## [v2.5.3] - 2026-12-14

### 錯誤修正
- **修復「無法解析模型回傳之 JSON 格式」錯誤**：
  - 調高 Gemini 逐步口譯（階段一 `700 → 2048`、階段二 `900 → 4096`）與學習歷程分析（`1200 → 4096`）的 `maxOutputTokens` 上限，避免思考 tokens 與長篇講評合計超過上限導致 JSON 被中途截斷。
  - 強化 `extract_gemini_json()` 容錯解析（支援 `strict=False`、尾端多餘逗號清理與 `finishReason` 診斷日誌），並於逐步口譯階段一／二遭遇 JSON 解析失敗時自動以 `temperature: 0.0` 重試一次。

---

## [v2.5.2] - 2026-12-14

### 介面優化
- **歷史紀錄頁面顯示題目編號**：於「依題組總覽」卡片、「依單次紀錄檢視」表格與詳情彈窗標題補上題號標記（如 `#01`、`#02`），並支援直接以題號搜尋篩選。

---

## [v2.5.1] - 2026-12-13

### 系統調整
- **延長閒置自動登出時間至 30 分鐘**：
  - 將後端 `IDLE_TIMEOUT_SECONDS` 由 `600` 秒調整為 `1800` 秒（30 分鐘），同步更新前端 `ui-helpers.js`、前後台閒置計時器與使用教學／隱私權聲明說明文字。

---

## [v2.5.0] - 2026-12-13

### 新增功能
- **串接官方雲端帳單實支對照（GCP BigQuery + Azure Cost Management）**：
  - 後端新增 `/admin/api/official_billing_summary`（10 分鐘快取與手動立即重新同步），以純標準庫透過 Cloud Run Metadata Server 查詢 **GCP BigQuery Billing Export**（Gemini / Generative Language / Vertex AI 本月實支），並透過 OAuth2 Service Principal 查詢 **Azure Cost Management API**（Speech 服務本月實支）。
  - 後台系統總覽新增「**本月官方帳單實支 vs 系統即時估算**」雙欄對照卡片，並於系統設定新增對應串接欄位（`azure_billing_client_secret` 採對稱加密儲存）。
  - `deploy_gcp.sh` 同步啟用 `bigquery.googleapis.com` 並為 Cloud Run 執行服務帳號加上 BigQuery 唯讀查詢權限。

---

## [v2.4.3] - 2026-12-13

### 錯誤修正與穩定性強化
- **修復錄音停止鍵偶發無反應問題**：
  - 修正 `startRecordTimer()` 每 500ms 重建按鈕 `innerHTML` 導致 `mousedown`／`mouseup` 之間節點被替換而遺失 `click` 事件的根因，改為僅更新計時文字節點。
  - 於 `WavAudioRecorder.start()` 補上 `audioCtx.resume()` 防止 Safari 靜音空錄；`toggleInterpRecord()`／`toggleShadowRecord()` 加上防連點鎖與 `try / finally` 狀態必還原機制，並攔截無效空音檔提示重錄。
  - `uploadTempRecording()` 改為 15 秒逾時保護且失敗不中斷流程；逐句合成試聽優先使用本機 `Blob URL`。
- **強化送出評估 API 上傳穩定性**：
  - 新增 `postFormWithRetry()`（95 秒逾時、暫時性網路錯誤或 502/503/504 自動重試一次、401／登入逾時精準提示並保留本機錄音草稿、非 JSON 回應安全降級提示）。

---

## [v2.4.2] - 2026-12-13

### 錯誤修正與後台管理功能升級
- **修復「偷看參考譯文」跨句錯位問題**：
  - 後端改採「細粒度子句切分＋Gemini 語意索引配對」引擎（強制零 Fallback、100% 保留原文與參考譯文字元，不動任何時間軸），直接對齊線上真實資料庫之 `interpreting_sentences.target_text`。
- **修復時間軸微調清空參考譯文之問題**：
  - `/admin/segment_sentences/interpreting/<id>` 的 `GET` 與 `POST` 完整讀寫並保留 `target_text`。
- **後台新增單句譯文微調與 AI 重對齊工具**：
  - 於「單句時間軸微調」Modal 開放單句 `target_text` 編輯與「AI 重新對齊本段參考譯文」按鈕。
  - 於「題庫檔案管理 → 逐步口譯題庫清單」新增「AI 全部重對齊參考譯文」按鈕，可一鍵使用系統設定的 Gemini API Key 重算全庫段落配對。

---

## [v2.4.1] - 2026-12-13

### 使用體驗優化
- **逐步口譯「偷看參考譯文」跨句保留狀態**：於逐句口譯模式切換上一句／下一句或點擊句子圓點時，維持目前「偷看參考譯文」的開啟或關閉狀態，不再每次換句自動收合（僅於切換題目、段落、模式或開啟考場盲測模式時自動重設為隱藏）。

---

## [v2.4.0] - 2026-12-13

### 新增功能
- **逐步口譯「偷看參考譯文」（Apple Music 雙語歌詞樣式）**：
  - 於後端 `interpreting_sentences` 新增 `target_text` 欄位（保留原始 `source_text` 與 `full_target_text` 字元不變，亦不更動既有時間軸）。
  - 於口譯訓練艙原文框新增獨立「偷看參考譯文」切換按鈕，開啟後於每句原文正下方以較小、柔和字體顯示對應參考譯文；預設隱藏且受模糊遮罩保護，切換題目、段落、模式或切句時自動收合，考場盲測模式下完全隱藏並鎖定。

---

## [v2.3.1] - 2026-12-13

### 錯誤修正
- **修正點擊跟讀按鈕時頁面被自動拉回頂部**：改用僅捲動 `#lyrics-container` 內部的 `_scrollLyricInsideContainer()` 取代 `scrollIntoView()`，避免播放、錄音或切句時連帶捲動整個視窗；並同步修正整段點擊跳句的高亮樣式名稱（`active-lyric`）。

---

## [v2.3.0] - 2026-12-13

### 新增功能與安全性強化
- **單裝置同時登入限制**：同一帳號於新裝置登入時，自動產生新 `active_session_token` 並將舊裝置標記登出，背景每 30 秒偵測並自動跳轉登入頁。
- **閒置 10 分鐘自動跳轉登出**：前端於無錄音／播放活動且連續閒置 10 分鐘時自動導向 `/logout?reason=idle`（`/api/session_status` 輪詢不刷新閒置時間）。
- **本機 `IndexedDB` 錄音草稿保護**：未送出評分前之口譯／跟讀錄音自動暫存於瀏覽器 `IndexedDB`，即使因閒置或他處登入被自動登出，重新登入後仍可一鍵還原錄音草稿。

### 影子跟讀介面與音訊優化
- **逐句控制列移至台詞上方**：句號圓點列與「上一句／本句狀態／下一句」移至韓文台詞框上方，看詞與切句動線更順暢。
- **語音與速度整合至播放器**：將女聲／男聲切換與速度選單整合進 `.studio-player` 播放器卡片內。
- **修正變速時音調改變**：為 `shadowAudio` 強制啟用 `preservesPitch`，並於非 `1.0x` 語速（如 `0.75x`、`0.85x`）自動改用支援原調變速的 HTML5 Audio 搭配 `rAF` 句尾停播，放慢跟讀與錄音不再變低沉。

---

## [v2.2.0] - 2026-12-13

### 新增功能與介面優化
- **影子跟讀整段模式支援點擊跳句**：於整段跟讀模式點擊任一句韓文字幕，立即跳轉至該句起始時間播放並同步亮起當前句。
- **管理後台頁尾補齊版本號**：`/admin` 頁尾同步顯示 `{{ app_version }}`。
- **介面與文案細節修正**：移除大廳搜尋框「或出題者...」字樣、修正導覽列 `.btn-nav-teal` 於 focus 狀態下的文字對比度，並強制隱藏 `<select>` 原生重複下拉箭頭。

---

## [v2.1.1] - 2026-12-13

### 錯誤修正
- **修正修改密碼／帳號一致性與瀏覽器自動填入問題**：
  - 統一 `register()`、`update_username()`、`update_password()` 與 `login()` 的密碼前後空白處理（`.strip()`，並向下相容驗證舊雜湊）。
  - `#userSettingsModal` 新增「再次確認新密碼」欄位並補齊 `autocomplete="current-password"`／`autocomplete="new-password"`，同時於後端阻擋新舊密碼相同（防止瀏覽器自動填入舊密碼導致誤判更新）。
  - 前台 Flash 訊息依 `danger`／`success` 分類明確呈現紅／綠提示框，避免錯誤訊息被忽略。

---

## [v2.1.0] - 2026-12-13

### 新增與效能優化
- **全站統一版本號與自動破快取**：後端注入 `APP_VERSION`（`v2.1.0`），全站頁尾顯示目前版本並於站內 CSS／JS 自動附加 `?v={{ app_version }}` 查詢參數，`/healthz` 同步回傳版本資訊。
- **根治偶發白頁渲染阻塞**：將 Bootstrap 5.3 CSS／JS 收歸本機 `static/vendor/bootstrap/` 並設定長效快取（`max-age=31536000, immutable`）；Google Fonts 與 Bootstrap Icons 改為非阻塞背景載入。
- **交由 Cloud Run 原生壓縮**：移除 Flask 手動 Gzip 壓縮邏輯，統一由 Google Frontend 處理 Brotli／Gzip，避免 Safari HTTP/2 解碼衝突。

### 安全性與後台強化
- **API 金鑰資料庫加密儲存**：`system_settings` 內之 `gemini_api_key` 與 `ms_speech_key` 改以環境變數衍生金鑰進行 SHA-256 CTR + HMAC-SHA256 驗證加密儲存（向下相容舊版明文讀取）。
- **後台裝置／User-Agent 顯示與 IPv6 限流**：後台日誌新增簡潔「裝置・瀏覽器」標籤（支援滑鼠懸停檢視完整 `User-Agent`）；速率限制將 IPv6 來源位址自動歸一化至 `/64` 網段。

### 音訊體驗修正
- **修正跟讀錄音時音量暴衝**：`WavRecorder` 麥克風節點改接零增益靜音輸出以杜絕監聽回授；錄音開始前完整互斥停止其他播放器，並於錄音期間自動將跟讀播放音量調降至 `0.72`（結束時恢復 `1.0`）。

---

## [v2.0.0] - 2026-12-12

### 資安強化與公開查核首次發行
- 公開後端應用程式原始碼與 Google Cloud Run 部署設定供使用者檢視資料流向與資安實作。
- 實作 `/static/uploads/submissions/*` 登入驗證與帳號隔離（未登入回傳 HTTP 401、跨帳號回傳 HTTP 403）、同源（CSRF）驗證、滑動視窗速率限制、全站資安標頭與 10 分鐘閒置工作階段自動結案。
- 啟用 Cloud Run 常駐實例與 `--cpu-boost`、SQLite WAL + Litestream 即時備份與常用查詢索引。
