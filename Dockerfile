FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Taipei \
    DATABASE_PATH=/data/database.db \
    PORT=8080

# 安裝系統相依：ffmpeg（音檔轉檔/拼接）、tzdata（台灣時區）、curl 與憑證
RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    ca-certificates \
    curl \
    tzdata \
    && ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone \
    && rm -rf /var/lib/apt/lists/*

# 安裝 Litestream（持續將 SQLite WAL 同步備份至 Google Cloud Storage）
ARG LITESTREAM_VERSION=v0.3.13
RUN curl -fsSL "https://github.com/benbjohnson/litestream/releases/download/${LITESTREAM_VERSION}/litestream-${LITESTREAM_VERSION}-linux-amd64.tar.gz" \
    | tar -xz -C /usr/local/bin \
    && chmod +x /usr/local/bin/litestream

WORKDIR /app

# 先安裝 Python 套件以善用 Docker build cache
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /app/requirements.txt

# 複製應用程式與啟動腳本
COPY . /app
RUN chmod +x /app/start_cloudrun.sh \
    && mkdir -p /data /app/static/uploads/submissions

EXPOSE 8080

ENTRYPOINT ["/app/start_cloudrun.sh"]
