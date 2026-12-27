# 韓譯札記 — 韓語口譯與影子跟讀練習系統（Korean Interpreter Practice）

本專案為「韓譯札記（韓語口譯與影子跟讀練習系統）」之後端應用程式原始碼與雲端部署設定，公開供使用者檢視資料流向、隱私權保護與資安實作細節（前端介面範本與靜態樣式檔未納入本儲存庫）。

## 桌面版「韓譯札記」下載（v1.1.0）
桌面版支援本機永久保存錄音與紀錄、自建教材與 `.zip` 教材分享包匯出入、登入線上帳號共用額度或自備 API 金鑰（BYOK）：

| 平台 | 架構 | 直接下載連結 |
| :--- | :--- | :--- |
| macOS（M1 / M2 / M3 / M4） | Apple Silicon (`arm64`) | [HanYeok-Studio-1.1.0-mac-arm64.dmg](https://github.com/raystseng/hanyeok-studio-releases/releases/download/v1.1.0/HanYeok-Studio-1.1.0-mac-arm64.dmg) |
| macOS（Intel） | `x64` | [HanYeok-Studio-1.1.0-mac-x64.dmg](https://github.com/raystseng/hanyeok-studio-releases/releases/download/v1.1.0/HanYeok-Studio-1.1.0-mac-x64.dmg) |
| Windows | `x64` | [HanYeok-Studio-1.1.0-win-x64.exe](https://github.com/raystseng/hanyeok-studio-releases/releases/download/v1.1.0/HanYeok-Studio-1.1.0-win-x64.exe) |

所有版本與自動更新檔（含 `.zip` / `.blockmap` / `latest-mac.yml` / `latest.yml`）：[hanyeok-studio-releases v1.1.0](https://github.com/raystseng/hanyeok-studio-releases/releases/tag/v1.1.0)

## 核心功能
- **逐步口譯練習（韓翻中／中翻韓）**：支援整段與逐句模式、考場盲測模式、Web Audio API 取樣級單句播放與暫停續播、Gemini 付費 API 聽寫與口譯講評。
- **韓語影子跟讀訓練**：支援男女雙聲切換、0.75x～1.25x 五段語速調整、字幕同步滾動、Azure AI 商業付費語音發音評測（單字／音節／音素級診斷）。
- **個人學習紀錄與 AI 學習分析**：30 天紀錄保存、單筆與整批 ZIP 匯出、高頻易錯單字追蹤與 AI 綜合強弱項報告。
- **管理後台**：獨立教材上傳頁面（支援 SRT 與 Azure STT 逐字時間軸對齊）、題庫管理、單句時間軸微調與試聽、點數與帳號權限控管。

## 資安與隱私設計
- **付費商業 API**：所有 AI 語音評測與講評均透過 Google Gemini 付費 API 及 Microsoft Azure AI 商業付費語音服務即時運算；依各該服務之付費商業條款，使用者之錄音與文字內容不納入供應商基礎模型訓練。
- **環境變數隔離**：機密金鑰與部署組態（`FLASK_SECRET_KEY`、`INITIAL_ADMIN_PASSWORD`、`DATABASE_PATH`、`LITESTREAM_BUCKET` 等）均透過環境變數注入，本原始碼儲存庫不含任何 API 金鑰、資料庫、使用者資料或音檔。
- **存取與傳輸防護**：
  - 使用者個人錄音檔（`/static/uploads/submissions/*`）採登入驗證與帳號隔離控管，僅限本人及系統管理員存取，未登入或跨帳號請求均予拒絕（回傳 HTTP 401／403）。
  - Cookie 啟用 `HttpOnly` 與 `SameSite=Lax` 屬性（HTTPS 環境併啟用 `Secure`）；HTTP 回應標頭配置 `X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`、`Permissions-Policy`（HTTPS 環境併啟用 `HSTS`）。
  - 狀態變更請求均執行同源（CSRF）驗證；登入、註冊與管理日誌解鎖皆設滑動視窗速率限制；連續閒置 30 分鐘自動登出並終止工作階段紀錄。

## 檔案結構與用途
| 檔案 | 用途說明 |
| :--- | :--- |
| `app.py` | 後端主程式（Flask），涵蓋身分驗證、帳號權限隔離、錄音檔存取控管、Google Gemini／Microsoft Azure 付費 API 串接、工作階段管理與各項資安防護機制。 |
| `schema.sql` | SQLite 資料庫結構定義檔，僅載明資料表與欄位設計，不含任何實際使用者資料或紀錄。 |
| `requirements.txt` | Python 第三方相依套件清單，供查核系統所使用之官方 SDK 與套件版本。 |
| `litestream.yml` | 資料庫即時備份組態檔，設定 Litestream 將 SQLite 異動同步至由環境變數指定之私密雲端儲存空間（不含任何寫死之憑證或公開路徑）。 |
| `start_cloudrun.sh` | 雲端容器啟動腳本，負責於服務啟動時還原資料庫、初始化資料表並透過 Gunicorn 啟動應用程式。 |
| `Dockerfile` | 容器映像建置檔，定義執行環境（Python 3.11、`ffmpeg`、`litestream` 與台灣時區 `Asia/Taipei`）。 |
| `.gitignore` | Git 版本控制排除規則，確保本機資料庫、使用者錄音檔、教材音檔、環境變數與私有腳本均不納入原始碼儲存庫。 |
| `README.md` | 專案說明文件，概述系統功能、資安與隱私設計及檔案用途。 |

## 本地開發啟動
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export FLASK_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export INITIAL_ADMIN_PASSWORD="your-strong-password"
python3 app.py
```
