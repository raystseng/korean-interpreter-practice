# 更新日誌（Changelog）

本專案採用語意化版本控制，每次正式部署至 Google Cloud Run 均會同步更新系統版本號（`APP_VERSION`）並於 GitHub Releases 保存完整版本快照。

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
