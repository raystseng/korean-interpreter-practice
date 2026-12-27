# 桌面版「韓譯札記」整合 API 契約規格書（`/api/desktop/*`）

本文件為線上版（`ai_interpreter_test`，`interpreter.hangsin.info`）與桌面版「韓譯札記」（`ai_interpreter_desktop`）長期共用之單一 API 契約來源。

- **版本基線**：線上版 `v3.0.0` 起
- **驗證機制**：`X-Desktop-Token` HTTP Header（由 `itsdangerous.URLSafeTimedSerializer` 簽發，有效期 30 天，綁定使用者密碼雜湊前 16 碼；密碼變更後舊憑證立即失效回傳 `401`）
- **CSRF 與單裝置 Session**：`/api/desktop/*` 不依賴瀏覽器 Cookie Session，不受網頁端單裝置登入踢出影響，亦不放寬網頁端 CSRF 檢查。

---

## 1. 帳號權限群組與題庫三級可見度矩陣

- 帳號欄位 `users.access_group` 與開通碼欄位 `activation_codes.access_group`：`class`（班級成員，預設）或 `external`（外部試用）。
- 題庫欄位 `interpreting_topics.visibility` 與 `shadowing_topics.visibility`：`public`（公開示範）、`class`（班級專用，既有資料預設）或 `admin`（僅管理員）。

| 呼叫者身分 | 可存取之題庫 `visibility` | 存取未授權題組或音檔時之回應 |
| :--- | :--- | :--- |
| 未登入（無 `X-Desktop-Token`） | `{'public'}` | `401 Unauthorized` |
| 已登入但 Token 無效／過期／密碼已變更 | 禁止（不靜默降級） | `401 Unauthorized` |
| `external` 一般使用者 | `{'public'}` | `403 Forbidden` |
| `class` 一般使用者 | `{'public', 'class'}` | `403 Forbidden` |
| `admin` 管理員 | `{'public', 'class', 'admin'}` | 全部可存取 |

> **隱私紅線**：對外題庫目錄（`catalog`）與題組明細（`topic`）**嚴禁包含 `author_name` 欄位**。

---

## 2. 對外防護護欄（AI 代理端點統一適用）

| 防護項目 | 限制值 | 觸發時 HTTP 狀態碼 |
| :--- | :--- | :--- |
| 單一上傳音檔大小上限 | `15 MB`（`DESKTOP_MAX_AUDIO_BYTES = 15 * 1024 * 1024`） | `413 Payload Too Large` |
| 錄音過短／無效攔截 | `< 1024 bytes` | `400 Bad Request` |
| 單次錄音時長上限 | 口譯依 `audio_max_duration_sec`（預設 180 秒）；跟讀依 `ms_max_audio_sec`（預設 60 秒） | `400 Bad Request` |
| 學習分析請求主體上限 | `64 KB`（`DESKTOP_ANALYSIS_MAX_BODY_BYTES = 65536`） | `413 Payload Too Large` |
| 單帳號單端點頻率限制 | 每 `60` 秒最多 `12` 次（滑動視窗） | `429 Too Many Requests` |
| 每日共用點數額度不足 | `credit_limit >= 0` 且 `remaining_credits <= 0` | `402 Payment Required` |
| 憑證缺少／無效／過期／改密碼 | 驗證失敗 | `401 Unauthorized` |

---

## 3. 端點契約明細

### 3.1 `GET /api/desktop/version`（公開）
回傳桌面版最低相容版本、建議版本與系統公告。

- **回應 `200`**：
```json
{
  "status": "ok",
  "min_supported_version": "1.0.0",
  "recommended_version": "1.1.0",
  "release_repo": "raystseng/hanyeok-studio-releases",
  "notice": "",
  "server_app_version": "v3.0.0"
}
```

### 3.2 `POST /api/desktop/login`（帳密驗證）
- **請求 JSON**：`{"username": "...", "password": "..."}`
- **狀態碼**：`200` 成功、`400` 缺少帳密、`401` 帳密錯誤、`429` 登入失敗次數過多
- **回應 `200`**：
```json
{
  "status": "ok",
  "success": true,
  "token": "<signed-token>",
  "user": {
    "id": 2,
    "username": "student1",
    "role": "student",
    "access_group": "class",
    "credit_limit": 3000,
    "credits_used_today": 0,
    "remaining_credits": 3000
  }
}
```

### 3.3 `GET /api/desktop/me`（必填 Token）
- **狀態碼**：`200` / `401`
- **回應 `200`**：`{"status": "ok", "success": true, "user": { ...含 access_group 與最新即時額度... }}`

### 3.4 `POST /api/desktop/proxy_interpreting`（必填 Token）
使用與網頁版一致之**兩階段隔離口譯評分引擎**（`_grade_interpreting_two_stage`），同時保留舊版相容欄位。

- **請求**：`multipart/form-data`，含 `audio`（必填）、`direction`（`ko-to-zh` / `zh-to-ko`）、`source_text`、`target_text`。
- **狀態碼**：`200` / `400` / `401` / `402` / `413` / `429` / `503` / `500`
- **副作用**：寫入 `api_usage_logs`（`action_type = 'desktop_interpreting'`）並扣減共用額度（Dry Run 不扣點）；**不寫入 `interpreting_submissions`**。
- **回應 `200`**：
```json
{
  "status": "success",
  "success": true,
  "dry_run": false,
  "direction": "ko-to-zh",
  "score": 88,
  "translation_score": 88,
  "data": {
    "spoken_transcript": "...",
    "translation_score": 88,
    "omission_error": "...",
    "grammar_correction": "...",
    "better_vocabulary": "...",
    "prosody_feedback": "...",
    "polished_text": "..."
  },
  "feedback": {
    "spoken_transcript": "...",
    "transcript": "...",
    "translation_score": 88,
    "score": 88,
    "overall_comment": "...",
    "suggested_translation": "..."
  },
  "credits_cost": 120,
  "remaining_credits": 2880,
  "credits_used_today": 120,
  "credit_limit": 3000
}
```

### 3.5 `POST /api/desktop/proxy_shadowing`（必填 Token）
使用 `_evaluate_shadowing_adaptive`（支援長音檔動態切分與合併），並支援 `analysis_mode=detailed` 同步執行 Gemini 深度講評。

- **請求**：`multipart/form-data`，含 `audio`（必填）、`reference_text`、`analysis_mode`（`simple` 預設 / `detailed`）、選填 `sentences`（JSON 陣列）。
- **狀態碼**：`200` / `400` / `401` / `402` / `413` / `429` / `503` / `500`
- **副作用**：寫入 `api_usage_logs`（`desktop_shadowing`，若 `detailed` 併寫 `desktop_shadowing_coach`）並扣減共用額度；**不寫入 `shadowing_submissions`**。
- **回應 `200`**：同時回傳 `result` 與 `data`（皆為完整 `eval_data`，含 `pronunciation_score`、`accuracy_score`、`fluency_score`、`completeness_score`、`prosody_score`、`words`，`detailed` 模式下另含 `gemini_coaching`）。

### 3.6 `POST /api/desktop/proxy_shadowing_coach`（必填 Token）
- **請求 JSON**：`{"eval_data": {...}, "reference_text": "...", "topic_id": "..."}`
- **狀態碼**：`200` / `400` / `401` / `402` / `429` / `503` / `500`
- **副作用**：寫入 `api_usage_logs`（`desktop_shadowing_coach`）並扣減共用額度。
- **回應 `200`**：
```json
{
  "status": "success",
  "success": true,
  "dry_run": false,
  "coaching": {
    "overall_critique": "...",
    "weakness_diagnosis": "...",
    "action_plan": "..."
  },
  "credits_cost": 45,
  "remaining_credits": 2835,
  "credits_used_today": 165,
  "credit_limit": 3000
}
```

### 3.7 `POST /api/desktop/proxy_learning_analysis`（必填 Token，嚴格無狀態）
- **請求 JSON**（上限 `64 KB`，超過回 `413`）：`{"summary_payload": { "record_counts": {...}, "interpreting_stats": {...}, "shadowing_stats": {...} }}`
- **狀態碼**：`200` / `400` / `401` / `402` / `413` / `429` / `503` / `500`
- **嚴格無狀態邊界**：僅寫入 `api_usage_logs`（`desktop_learning_analysis`）與扣減共用額度，**絕對不寫入 `learning_analysis_reports` 或任何練習成績表**。
- **回應 `200`**：
```json
{
  "status": "success",
  "success": true,
  "dry_run": false,
  "analysis": {
    "overall_summary": "...",
    "strengths": [{"title": "...", "detail": "..."}],
    "weaknesses": [{"title": "...", "detail": "..."}],
    "attention_points": [{"title": "...", "detail": "..."}],
    "data_reliability_note": "..."
  },
  "credits_cost": 60,
  "remaining_credits": 2775,
  "credits_used_today": 225,
  "credit_limit": 3000
}
```

### 3.8 `GET /api/desktop/catalog`（可選 Token）
- **狀態碼**：`200` / `401`（僅當帶入無效或過期 Token）
- **回應 `200`**：依權限篩選之 `interpreting` 與 `shadowing` 清單，每項含 `topic_id`, `title`, `category`, `direction`, `question_no`, `visibility`, `segment_count`, `sentence_count`, `version_hash`, `created_at`（**不含 `author_name`**）。

### 3.9 `GET /api/desktop/topic/<mode>/<topic_id>`（可選 Token）
- **狀態碼**：`200` / `401`（需登入之受保護題組）/ `403`（已登入但權限不足）/ `404`（查無題組或無效 mode）
- **回應 `200`**：`{"status": "ok", "success": true, "mode": "...", "topic": { ...含 segments, sentences, version_hash 與 /api/desktop/media/topic/... 下載路徑，不含 author_name... }}`。

### 3.10 `GET /api/desktop/media/topic/<mode>/<topic_id>/<filename>`（可選 Token）
- **安全檢核**：驗證題組 `visibility` 權限（`401`/`403`/`404`）、驗證 `filename` 為純檔名無路徑穿越（否則 `403`）、驗證 `filename` 確屬該題組已登記之 `audio_path` 或 `male_audio_path`（否則 `404`），並禁止讀取 `submissions/` 子目錄。
- **回應 `200`**：串流音檔（支援 HTTP conditional GET / Range）。

### 3.11 `GET /api/desktop/my_submissions`（必填 Token）
- **查詢參數**：`?since=YYYY-MM-DD HH:MM:SS`（選填，增量拉取起點）、`?limit=200`（選填，預設 200，上限 500）。
- **行為**：先執行過期 30 天紀錄清理，僅回傳 `user_id == token_uid AND is_deleted == 0` 之口譯與跟讀紀錄，每筆附帶冪等鍵 `cloud_source_key`（`cloud:interpreting:<id>` / `cloud:shadowing:<id>`）與 `audio_download_url`。

### 3.12 `GET /api/desktop/media/submission/<mode>/<sub_id>`（必填 Token）
- **嚴格隔離**：查詢 `id = sub_id AND is_deleted = 0`（查無回 `404`），並嚴格驗證 `user_id == token_uid`（他人紀錄一律回 `403`）。

---

## 4. `.zip` 教材分享包互通規格（`POST /admin/import_topic_bundle`）

管理後台 `/admin/import_topic_bundle` 同時相容既有 `sync_bundle.json` 與桌面版 `services/bundle_io.py` 匯出之 `.zip` 教材分享包：

- **壓縮檔結構**：根目錄必含 `bundle_manifest.json`，關聯音檔置於 `audio/<filename>`。
- **安全檢核（違規即回傳 HTTP `400` 拒絕）**：
  - 拒絕任何含 `..`、`.`、反斜線 `\`、絕對路徑或指向 `submissions/` 之壓縮項目（防 ZipSlip）。
  - 總檔案數上限 `500` 個；單一檔案解壓上限 `50 MB`（防 Zip Bomb）。
  - 音檔僅允許常見音訊副檔名（`.mp3`, `.wav`, `.m4a`, `.ogg`, `.flac`, `.aac`, `.webm`, `.opus`），並寫入 `UPLOAD_FOLDER` 映射為 `/static/uploads/<safe_name>`，絕不寫入 `submissions/`。
- **可見度保留策略**：若匯入項未指定 `visibility`，既有題組保留原本 `visibility`，新題預設為 `'class'`；且全程驗證 `users`、作答紀錄、系統設定等保護資料表筆數零變動。
