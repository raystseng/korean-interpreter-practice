#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${DATABASE_PATH:-/data/database.db}"
PORT="${PORT:-8080}"

mkdir -p "$(dirname "$DB_PATH")" /app/static/uploads/submissions

if [[ -n "${LITESTREAM_BUCKET:-}" ]]; then
    echo "[CloudRun] 檢查並從 gs://${LITESTREAM_BUCKET}/db/database.db 還原最新 SQLite 資料庫..."
    litestream restore -if-db-not-exists -if-replica-exists -config /app/litestream.yml "$DB_PATH"

    # 若為首次遷移（GCS 尚無 Litestream 備份，但 deploy_gcp.sh 已上傳初始 seed/database.db）
    if [[ ! -f "$DB_PATH" ]]; then
        echo "[CloudRun] 尚未偵測到 Litestream 備份，嘗試檢查初始遷移檔 gs://${LITESTREAM_BUCKET}/seed/database.db ..."
        TOKEN=$(curl -fsS -H "Metadata-Flavor: Google" \
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" 2>/dev/null \
            | python3 -c "import sys, json; print(json.load(sys.stdin).get('access_token', ''))" 2>/dev/null || true)
        if [[ -n "$TOKEN" ]]; then
            HTTP_CODE=$(curl -sS -o "$DB_PATH" -w "%{http_code}" \
                -H "Authorization: Bearer ${TOKEN}" \
                "https://storage.googleapis.com/storage/v1/b/${LITESTREAM_BUCKET}/o/seed%2Fdatabase.db?alt=media" || echo "000")
            if [[ "$HTTP_CODE" == "200" && -s "$DB_PATH" ]]; then
                echo "[CloudRun] 已成功載入初始遷移資料庫（seed/database.db），Litestream 將自動接手持續同步。"
            else
                rm -f "$DB_PATH"
                echo "[CloudRun] 無初始遷移檔（HTTP ${HTTP_CODE}），將由 app.py 自動建立全新資料庫。"
            fi
        fi
    fi

    # 確保資料表與最新欄位遷移已就緒
    python3 -c "import app; app.init_db()"

    echo "[CloudRun] 啟動 Litestream 持續同步與 Gunicorn（Port ${PORT}）..."
    exec litestream replicate -config /app/litestream.yml -exec \
        "gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 16 --timeout 180 --access-logfile - --error-logfile - app:app"
else
    echo "[Local/Container] 未設定 LITESTREAM_BUCKET，直接啟動 Gunicorn（Port ${PORT}）..."
    python3 -c "import app; app.init_db()"
    exec gunicorn --bind "0.0.0.0:${PORT}" --workers 1 --threads 16 --timeout 180 --access-logfile - --error-logfile - app:app
fi
