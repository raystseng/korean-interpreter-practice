import sqlite3
import os
import re
import time
import json
import base64
import datetime
import zipfile
import io
import math
import wave
import struct
import secrets
import ssl
import socket
import subprocess
import tempfile
import shutil
import sys
import glob
import unicodedata
import ipaddress
import hashlib
import hmac
import urllib.request
import urllib.parse
import urllib.error
from xml.sax.saxutils import escape as xml_escape
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, g, jsonify, Response, send_file, send_from_directory, session
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.utils import secure_filename

def _build_ssl_context():
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        pass
    if os.path.exists('/etc/ssl/cert.pem'):
        try:
            return ssl.create_default_context(cafile='/etc/ssl/cert.pem')
        except Exception:
            pass
    try:
        ctx = ssl.create_default_context()
        if len(ctx.get_ca_certs()) > 0:
            return ctx
    except Exception:
        pass
    return ssl._create_unverified_context()

SSL_CONTEXT = _build_ssl_context()

APP_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
if os.environ.get('K_SERVICE') or os.environ.get('USE_PROXY_FIX') == '1':
    try:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    except Exception:
        pass
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or os.urandom(32)
_IS_PROD_HTTPS = bool(os.environ.get('K_SERVICE') or os.environ.get('FORCE_HTTPS_COOKIES') == '1')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = _IS_PROD_HTTPS
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_SECURE'] = _IS_PROD_HTTPS
DATABASE = os.environ.get('DATABASE_PATH', os.path.join(APP_DIR, 'database.db'))
if os.path.dirname(DATABASE):
    os.makedirs(os.path.dirname(DATABASE), exist_ok=True)

UPLOAD_FOLDER = os.path.join(APP_DIR, 'static', 'uploads')
SUBMISSION_FOLDER = os.path.join(APP_DIR, 'static', 'uploads', 'submissions')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['SUBMISSION_FOLDER'] = SUBMISSION_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(SUBMISSION_FOLDER, exist_ok=True)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

IDLE_TIMEOUT_SECONDS = 1800
APP_VERSION = os.environ.get('APP_VERSION', 'v3.1.0').strip() or 'v3.1.0'
DESKTOP_MAX_AUDIO_BYTES = 15 * 1024 * 1024
DESKTOP_PROXY_RATE_MAX_HITS = 12
DESKTOP_PROXY_RATE_WINDOW_SEC = 60
DESKTOP_ANALYSIS_MAX_BODY_BYTES = 65536
_VALID_TOPIC_VISIBILITIES = ('public', 'class', 'admin')
_VALID_ACCESS_GROUPS = ('class', 'external')
_ALLOWED_BUNDLE_AUDIO_EXTS = ('.mp3', '.wav', '.m4a', '.ogg', '.flac', '.aac', '.webm', '.opus')
_RATE_LIMIT_BUCKETS = {}


def _normalize_visibility(val, default='class'):
    v = (val or '').strip().lower()
    return v if v in _VALID_TOPIC_VISIBILITIES else default


def _normalize_access_group(val, default='class'):
    v = (val or '').strip().lower()
    return v if v in _VALID_ACCESS_GROUPS else default


def _allowed_visibilities_for_current_user():
    """依目前網頁登入身分回傳可見題庫範圍：未登入/external→public、class→public+class、admin→全部。"""
    if not current_user.is_authenticated:
        return ('public',)
    if (getattr(current_user, 'role', '') or '').lower() == 'admin':
        return ('public', 'class', 'admin')
    if _normalize_access_group(getattr(current_user, 'access_group', 'class')) == 'class':
        return ('public', 'class')
    return ('public',)


def _is_topic_visible_to_current_user(visibility):
    return _normalize_visibility(visibility) in _allowed_visibilities_for_current_user()


def _visibility_sql_clause(alias=''):
    col = f"{alias}.visibility" if alias else "visibility"
    allowed = list(_allowed_visibilities_for_current_user())
    placeholders = ','.join('?' for _ in allowed)
    return f"LOWER(IFNULL(NULLIF(TRIM({col}), ''), 'class')) IN ({placeholders})", allowed


@app.context_processor
def _inject_app_version():
    return {'app_version': APP_VERSION}
_LAST_CLEANUP_TS = 0.0


def _get_client_ip():
    """取得限流鍵用之來源 IP；IPv6 自動歸一化至 /64 網段，避免暫時性後 64 位元跳動繞過限流。"""
    fwd = (request.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
    raw_ip = (fwd or request.remote_addr or 'unknown').strip()
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            return str(ipaddress.ip_network(f"{ip_obj}/64", strict=False))
        return str(ip_obj)
    except ValueError:
        return raw_ip[:64]


def _summarize_user_agent(ua):
    """將原始 User-Agent 字串轉為後台易讀的「裝置・瀏覽器」標籤。"""
    s = (ua or '').strip()
    if not s:
        return '-'
    if 'iPhone' in s:
        os_name = 'iPhone'
    elif 'iPad' in s:
        os_name = 'iPad'
    elif 'Android' in s:
        os_name = 'Android'
    elif 'Macintosh' in s or 'Mac OS X' in s:
        os_name = 'macOS'
    elif 'Windows' in s:
        os_name = 'Windows'
    elif 'CrOS' in s:
        os_name = 'Chromebook'
    elif 'Linux' in s:
        os_name = 'Linux'
    else:
        os_name = '其他裝置'

    if 'Edg/' in s or 'EdgiOS' in s or 'EdgA' in s:
        browser = 'Edge'
    elif 'Line/' in s:
        browser = 'LINE 內建'
    elif 'Instagram' in s:
        browser = 'IG 內建'
    elif 'FBAN' in s or 'FBAV' in s:
        browser = 'FB 內建'
    elif 'OPR/' in s or 'Opera' in s:
        browser = 'Opera'
    elif 'Firefox/' in s or 'FxiOS' in s:
        browser = 'Firefox'
    elif 'CriOS' in s or 'Chrome/' in s:
        browser = 'Chrome'
    elif 'Safari/' in s:
        browser = 'Safari'
    else:
        browser = '其他瀏覽器'
    return f"{os_name}・{browser}"


def _is_rate_limited(bucket_key, max_hits=10, window_sec=300):
    now = time.time()
    hits = [t for t in _RATE_LIMIT_BUCKETS.get(bucket_key, []) if now - t < window_sec]
    _RATE_LIMIT_BUCKETS[bucket_key] = hits
    return len(hits) >= max_hits


def _record_rate_limit_hit(bucket_key, window_sec=300):
    now = time.time()
    hits = [t for t in _RATE_LIMIT_BUCKETS.get(bucket_key, []) if now - t < window_sec]
    hits.append(now)
    _RATE_LIMIT_BUCKETS[bucket_key] = hits


def _clear_rate_limit(bucket_key):
    _RATE_LIMIT_BUCKETS.pop(bucket_key, None)


def _close_stale_user_sessions():
    """自動將已超過 30 分鐘無活動且未登出的工作階段收尾，避免後台長期顯示「使用中」。"""
    try:
        db = get_db()
        db.execute("""
            UPDATE user_sessions
            SET logout_at = last_seen_at,
                logout_reason = 'idle_timeout'
            WHERE (logout_at IS NULL OR logout_at = '')
              AND (julianday('now', 'localtime') - julianday(last_seen_at)) * 86400 > ?
        """, (IDLE_TIMEOUT_SECONDS,))
        db.commit()
    except Exception:
        pass


def _close_user_session_log(session_log_id, reason='manual'):
    if not session_log_id:
        return
    try:
        db = get_db()
        if reason == 'idle_timeout':
            db.execute("""
                UPDATE user_sessions
                SET logout_at = last_seen_at,
                    logout_reason = ?
                WHERE id = ? AND (logout_at IS NULL OR logout_at = '')
            """, (reason, session_log_id))
        else:
            db.execute("""
                UPDATE user_sessions
                SET logout_at = datetime('now', 'localtime'),
                    last_seen_at = datetime('now', 'localtime'),
                    logout_reason = ?
                WHERE id = ? AND (logout_at IS NULL OR logout_at = '')
            """, (reason, session_log_id))
        db.commit()
    except Exception:
        pass


def _can_access_submission_audio(filename):
    """驗證目前使用者是否有權存取指定之學生錄音檔（僅限本人或管理員）。"""
    if not current_user.is_authenticated:
        return False
    if getattr(current_user, 'role', '') == 'admin':
        return True
    safe_name = os.path.basename(filename or '')
    if not safe_name or safe_name != filename or '..' in safe_name:
        return False
    if safe_name.startswith(f"rec_u{current_user.id}_"):
        return True
    audio_url = f"/static/uploads/submissions/{safe_name}"
    try:
        cur = get_db().cursor()
        row = cur.execute(
            "SELECT 1 FROM interpreting_submissions WHERE user_id = ? AND audio_path = ? LIMIT 1",
            (current_user.id, audio_url)
        ).fetchone()
        if row:
            return True
        row = cur.execute(
            "SELECT 1 FROM shadowing_submissions WHERE user_id = ? AND audio_path = ? LIMIT 1",
            (current_user.id, audio_url)
        ).fetchone()
        return bool(row)
    except Exception:
        return False


@app.before_request
def enforce_security_and_idle_timeout():
    req_path = request.path or ''

    # 1. 保護學生個人錄音檔：禁止未登入或跨帳號存取 /static/uploads/submissions/*
    if req_path.startswith('/static/uploads/submissions/'):
        rel_sub = req_path[len('/static/uploads/submissions/'):]
        if not current_user.is_authenticated:
            return jsonify({"success": False, "error": "請先登入以存取錄音檔案"}), 401
        if not _can_access_submission_audio(rel_sub):
            return jsonify({"success": False, "error": "權限不足，無法存取其他使用者的錄音檔案"}), 403
        return

    # 2. 同源檢查（CSRF 防護）：阻擋跨站狀態變更請求
    if request.method in ('POST', 'PUT', 'DELETE', 'PATCH'):
        origin = (request.headers.get('Origin') or '').strip()
        referer = (request.headers.get('Referer') or '').strip()
        req_host = (request.host or '').lower()
        if origin:
            orig_host = urllib.parse.urlparse(origin).netloc.lower()
            if orig_host and req_host and orig_host != req_host:
                return jsonify({"success": False, "error": "跨站來源請求已遭拒絕（CSRF 防護）"}), 403
        elif referer:
            ref_host = urllib.parse.urlparse(referer).netloc.lower()
            if ref_host and req_host and ref_host != req_host:
                return jsonify({"success": False, "error": "跨站來源請求已遭拒絕（CSRF 防護）"}), 403

    if request.endpoint == 'static':
        return
    if not current_user.is_authenticated:
        if req_path == '/api/session_status':
            return jsonify({"active": False, "reason": "unauthenticated"}), 401
        return
    if request.endpoint == 'logout':
        return

    # 3. 單裝置登入檢查（若帳號已在其他裝置登入，立刻登出本裝置）
    sess_token = session.get('active_session_token') or ''
    try:
        db = get_db()
        row_tok = db.execute("SELECT active_session_token FROM users WHERE id = ?", (current_user.id,)).fetchone()
        db_token = (row_tok['active_session_token'] or '') if row_tok else ''
        if db_token and db_token != sess_token:
            _close_user_session_log(session.get('session_log_id'), reason='kicked')
            logout_user()
            session.clear()
            if req_path.startswith('/api/') or req_path.startswith('/admin/list_gemini_models') or request.is_json:
                return jsonify({
                    "success": False,
                    "active": False,
                    "reason": "kicked",
                    "session_expired": True,
                    "error": "您的帳號已在其他裝置登入，本裝置已自動登出（未送出的錄音草稿已保留於本機）"
                }), 401
            flash('您的帳號已在其他裝置登入，本裝置已自動登出（未送出的錄音草稿已保留於本機）', 'warning')
            return redirect(url_for('login'))
    except Exception:
        pass

    now_ts = time.time()
    last_ts = session.get('last_activity_ts')
    if last_ts is not None and (now_ts - float(last_ts)) > IDLE_TIMEOUT_SECONDS:
        _close_user_session_log(session.get('session_log_id'), reason='idle_timeout')
        logout_user()
        session.clear()
        if req_path.startswith('/api/') or req_path.startswith('/admin/list_gemini_models') or request.is_json:
            return jsonify({
                "success": False,
                "active": False,
                "reason": "idle_timeout",
                "session_expired": True,
                "error": "閒置超過 30 分鐘，系統已自動登出，請重新登入"
            }), 401
        flash('閒置超過 30 分鐘，系統已自動登出，請重新登入')
        return redirect(url_for('login'))

    # 背景狀態輪詢 /api/session_status 僅在前端明確回報有互動/播音/錄音（active=1）時刷新閒置時間，
    # 否則不刷新，確保 30 分鐘真正無操作能準時自動登出
    if req_path == '/api/session_status' and request.args.get('active') != '1':
        return

    session['last_activity_ts'] = now_ts
    sess_log_id = session.get('session_log_id')
    last_ping = float(session.get('last_db_ping_ts') or 0)
    if sess_log_id and (now_ts - last_ping) >= 25:
        try:
            db = get_db()
            db.execute("UPDATE user_sessions SET last_seen_at = datetime('now', 'localtime') WHERE id = ?", (sess_log_id,))
            db.commit()
            session['last_db_ping_ts'] = now_ts
        except Exception:
            pass

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE, timeout=30.0)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA busy_timeout=5000")
        except Exception:
            pass
    return db

@app.route('/healthz')
def healthz():
    try:
        db = get_db()
        db.execute("SELECT 1").fetchone()
        return jsonify({"status": "ok", "version": APP_VERSION}), 200
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500


@app.route('/api/session_status')
def api_session_status():
    if not current_user.is_authenticated:
        return jsonify({"active": False, "reason": "unauthenticated"}), 401
    return jsonify({"active": True, "user_id": current_user.id, "username": current_user.username}), 200

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

class User(UserMixin):
    def __init__(self, id, username, role, token_limit, tokens_used_today=0, ms_duration_limit=600, ms_duration_used_today=0, credit_limit=3000, credits_used_today=0, last_reset_date='', access_group='class'):
        self.id = id
        self.username = username
        self.role = role
        self.token_limit = token_limit
        self.tokens_used_today = tokens_used_today
        self.ms_duration_limit = ms_duration_limit
        self.ms_duration_used_today = ms_duration_used_today
        self.credit_limit = credit_limit
        self.credits_used_today = credits_used_today
        self.last_reset_date = last_reset_date
        self.access_group = _normalize_access_group(access_group)

@login_manager.user_loader
def load_user(user_id):
    cur = get_db().cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    u = cur.fetchone()
    if u:
        keys = u.keys()
        return User(
            id=u['id'],
            username=u['username'],
            role=u['role'],
            token_limit=u['token_limit'],
            tokens_used_today=u['tokens_used_today'] or 0,
            ms_duration_limit=u['ms_duration_limit'] if 'ms_duration_limit' in keys and u['ms_duration_limit'] is not None else 600,
            ms_duration_used_today=u['ms_duration_used_today'] if 'ms_duration_used_today' in keys and u['ms_duration_used_today'] is not None else 0,
            credit_limit=u['credit_limit'] if 'credit_limit' in keys and u['credit_limit'] is not None else 3000,
            credits_used_today=u['credits_used_today'] if 'credits_used_today' in keys and u['credits_used_today'] is not None else 0,
            last_reset_date=u['last_reset_date'] or '',
            access_group=u['access_group'] if 'access_group' in keys and u['access_group'] else 'class'
        )
    return None

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def time_to_seconds(time_str):
    h, m, s_ms = time_str.split(':')
    s, ms = s_ms.split(',')
    return int(h) * 3600 + int(m) * 60 + int(s) + int(ms) / 1000.0

# 影子跟讀韓文 TTS 聲線與參數選項常數
KOREAN_TTS_FEMALE_VOICES = [
    {"id": "ko-KR-SunHiNeural", "label": "SunHi（標準女聲 · Edge/Azure）", "edge": True, "hd": False},
    {"id": "ko-KR-SunHi:DragonHDLatestNeural", "label": "SunHi HD（高階自然女聲 · HD · 僅 Azure API）", "edge": False, "hd": True},
    {"id": "ko-KR-JiMinNeural", "label": "JiMin（清亮女聲 · 僅 Azure API）", "edge": False, "hd": False},
    {"id": "ko-KR-SeoHyeonNeural", "label": "SeoHyeon（溫柔女聲 · 僅 Azure API）", "edge": False, "hd": False},
    {"id": "ko-KR-YuJinNeural", "label": "YuJin（自然女聲 · 僅 Azure API）", "edge": False, "hd": False},
]

KOREAN_TTS_MALE_VOICES = [
    {"id": "ko-KR-InJoonNeural", "label": "InJoon（標準男聲 · Edge/Azure）", "edge": True, "hd": False},
    {"id": "ko-KR-Hyunsu:DragonHDLatestNeural", "label": "Hyunsu HD（高階自然男聲 · HD · 僅 Azure API）", "edge": False, "hd": True},
    {"id": "ko-KR-HyunsuMultilingualNeural", "label": "Hyunsu Multilingual（多語男聲 · Edge/Azure）", "edge": True, "hd": False},
    {"id": "ko-KR-HyunsuNeural", "label": "Hyunsu（沉穩男聲 · 僅 Azure API）", "edge": False, "hd": False},
    {"id": "ko-KR-BongJinNeural", "label": "BongJin（播報男聲 · 僅 Azure API）", "edge": False, "hd": False},
    {"id": "ko-KR-GookMinNeural", "label": "GookMin（親切男聲 · 僅 Azure API）", "edge": False, "hd": False},
]

TTS_RATE_OPTIONS = [
    {"value": "-35%", "label": "-35%（極慢）"},
    {"value": "-25%", "label": "-25%（跟讀預設）"},
    {"value": "-15%", "label": "-15%（稍慢）"},
    {"value": "-10%", "label": "-10%（略慢）"},
    {"value": "+0%", "label": "0%（正常原速）"},
    {"value": "+10%", "label": "+10%（稍快）"},
    {"value": "+20%", "label": "+20%（快速）"},
]

TTS_PITCH_OPTIONS = [
    {"value": "-10Hz", "label": "-10Hz（低沉）"},
    {"value": "-5Hz", "label": "-5Hz（略低）"},
    {"value": "+0Hz", "label": "+0Hz（標準）"},
    {"value": "+5Hz", "label": "+5Hz（略高）"},
    {"value": "+10Hz", "label": "+10Hz（偏高）"},
]

_ALL_KOREAN_FEMALE_VOICE_IDS = {v["id"] for v in KOREAN_TTS_FEMALE_VOICES}
_ALL_KOREAN_MALE_VOICE_IDS = {v["id"] for v in KOREAN_TTS_MALE_VOICES}
_EDGE_SUPPORTED_VOICE_IDS = {v["id"] for v in (KOREAN_TTS_FEMALE_VOICES + KOREAN_TTS_MALE_VOICES) if v["edge"]}
_VALID_TTS_RATES = {r["value"] for r in TTS_RATE_OPTIONS}
_VALID_TTS_PITCHES = {p["value"] for p in TTS_PITCH_OPTIONS}

def _clamp_tts_pause_ms(val, default=350):
    try:
        ms = int(str(val).strip())
    except Exception:
        ms = default
    return max(0, min(2000, ms))

def _get_settings_cipher_keys():
    """從環境變數（SETTINGS_ENCRYPTION_KEY 或 FLASK_SECRET_KEY）衍生設定加密金鑰與 MAC 金鑰。"""
    master = os.environ.get('SETTINGS_ENCRYPTION_KEY') or app.secret_key
    if isinstance(master, str):
        master_bytes = master.encode('utf-8')
    else:
        master_bytes = bytes(master)
    enc_key = hashlib.sha256(b'settings-enc:' + master_bytes).digest()
    mac_key = hashlib.sha256(b'settings-mac:' + master_bytes).digest()
    return enc_key, mac_key


def _encrypt_setting_value(plaintext):
    """將敏感設定值以 SHA-256 CTR + HMAC-SHA256 加密，回傳 enc:v1:... 字串。"""
    val = (plaintext or '').strip()
    if not val:
        return ''
    if val.startswith('enc:v1:'):
        return val
    enc_key, mac_key = _get_settings_cipher_keys()
    nonce = os.urandom(16)
    raw = val.encode('utf-8')
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(raw):
        keystream.extend(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, 'big')).digest())
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(raw, keystream[:len(raw)]))
    tag = hmac.new(mac_key, b'v1' + nonce + cipher, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(nonce + cipher + tag).decode('ascii')
    return f"enc:v1:{token}"


def _decrypt_setting_value(stored):
    """解密 enc:v1:... 設定值；若為舊版未加密明文則原樣回傳，確保向下相容。"""
    val = (stored or '').strip()
    if not val or not val.startswith('enc:v1:'):
        return val
    try:
        blob = base64.urlsafe_b64decode(val[7:].encode('ascii'))
        if len(blob) < 48:
            return ''
        nonce, cipher, tag = blob[:16], blob[16:-32], blob[-32:]
        enc_key, mac_key = _get_settings_cipher_keys()
        expected_tag = hmac.new(mac_key, b'v1' + nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return ''
        keystream = bytearray()
        counter = 0
        while len(keystream) < len(cipher):
            keystream.extend(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, 'big')).digest())
            counter += 1
        plain = bytes(a ^ b for a, b in zip(cipher, keystream[:len(cipher)]))
        return plain.decode('utf-8')
    except Exception:
        return ''


def get_system_settings():
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT key, value FROM system_settings")
    settings = {row['key']: row['value'] for row in cur.fetchall()}
    tts_engine = (settings.get('tts_default_engine') or 'edge_tts').strip()
    if tts_engine not in ('edge_tts', 'azure_tts'):
        tts_engine = 'edge_tts'
    tts_voice_mode = (settings.get('tts_default_voice_mode') or 'dual').strip()
    if tts_voice_mode not in ('dual', 'female_only', 'male_only'):
        tts_voice_mode = 'dual'
    tts_female_voice = (settings.get('tts_default_female_voice') or 'ko-KR-SunHiNeural').strip()
    if tts_female_voice not in _ALL_KOREAN_FEMALE_VOICE_IDS:
        tts_female_voice = 'ko-KR-SunHiNeural'
    tts_male_voice = (settings.get('tts_default_male_voice') or 'ko-KR-InJoonNeural').strip()
    if tts_male_voice not in _ALL_KOREAN_MALE_VOICE_IDS:
        tts_male_voice = 'ko-KR-InJoonNeural'
    tts_rate = (settings.get('tts_default_rate') or '-25%').strip()
    if tts_rate not in _VALID_TTS_RATES:
        tts_rate = '-25%'
    tts_pitch = (settings.get('tts_default_pitch') or '+0Hz').strip()
    if tts_pitch not in _VALID_TTS_PITCHES:
        tts_pitch = '+0Hz'
    tts_pause_ms = _clamp_tts_pause_ms(settings.get('tts_default_pause_ms', '350'), default=350)

    return {
        'dry_run_mode': settings.get('dry_run_mode', '1') == '1',
        'max_interpreting_tokens': int(settings.get('max_interpreting_tokens', '5000')),
        'audio_max_duration_sec': int(settings.get('audio_max_duration_sec', '180')),
        'ms_max_audio_sec': int(settings.get('ms_max_audio_sec', '60')),
        'gemini_api_key': _decrypt_setting_value(settings.get('gemini_api_key')) or os.environ.get('GEMINI_API_KEY', ''),
        'gemini_model': (settings.get('gemini_model', 'gemini-3.8-flash') or 'gemini-3.8-flash').strip(),
        'ms_speech_key': _decrypt_setting_value(settings.get('ms_speech_key')) or os.environ.get('AZURE_SPEECH_KEY', ''),
        'ms_speech_region': settings.get('ms_speech_region', os.environ.get('AZURE_SPEECH_REGION', 'eastasia')),
        'gemini_input_rate_per_1k': float(settings.get('gemini_input_rate_per_1k', '75')),
        'gemini_output_rate_per_1k': float(settings.get('gemini_output_rate_per_1k', '375')),
        'ms_rate_per_sec': float(settings.get('ms_rate_per_sec', '36.11')),
        'gemini_balance_usd': float(settings.get('gemini_balance_usd', '10.00')),
        'gemini_alert_usd': float(settings.get('gemini_alert_usd', '2.00')),
        'ms_balance_usd': float(settings.get('ms_balance_usd', '10.00')),
        'ms_alert_usd': float(settings.get('ms_alert_usd', '2.00')),
        'gemini_api_error': settings.get('gemini_api_error', ''),
        'ms_api_error': settings.get('ms_api_error', ''),
        'tts_default_engine': tts_engine,
        'tts_default_voice_mode': tts_voice_mode,
        'tts_default_female_voice': tts_female_voice,
        'tts_default_male_voice': tts_male_voice,
        'tts_default_rate': tts_rate,
        'tts_default_pitch': tts_pitch,
        'tts_default_pause_ms': tts_pause_ms,
        'gcp_billing_bq_table': (settings.get('gcp_billing_bq_table') or '').strip(),
        'gcp_billing_project_id': (settings.get('gcp_billing_project_id') or os.environ.get('GOOGLE_CLOUD_PROJECT', '') or '').strip(),
        'azure_billing_tenant_id': (settings.get('azure_billing_tenant_id') or '').strip(),
        'azure_billing_client_id': (settings.get('azure_billing_client_id') or '').strip(),
        'azure_billing_client_secret': _decrypt_setting_value(settings.get('azure_billing_client_secret')) or '',
        'azure_billing_subscription_id': (settings.get('azure_billing_subscription_id') or '').strip(),
        'desktop_min_version': (settings.get('desktop_min_version') or '1.0.0').strip() or '1.0.0',
        'desktop_recommended_version': (settings.get('desktop_recommended_version') or '1.1.0').strip() or '1.1.0',
        'desktop_release_repo': (settings.get('desktop_release_repo') or 'raystseng/hanyeok-studio-releases').strip() or 'raystseng/hanyeok-studio-releases',
        'desktop_notice': (settings.get('desktop_notice') or '').strip(),
    }

def deduct_system_balance(service_name, credits_spent):
    if credits_spent <= 0:
        return
    key = 'gemini_balance_usd' if service_name == 'gemini' else 'ms_balance_usd'
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT value FROM system_settings WHERE key = ?", (key,))
    row = cur.fetchone()
    curr_bal = float(row['value']) if row and row['value'] else 10.0
    new_bal = round(curr_bal - (credits_spent * 0.00001), 6)
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (key, str(new_bal)))

def set_api_error_flag(service_name, err_msg):
    key = 'gemini_api_error' if service_name == 'gemini' else 'ms_api_error'
    db = get_db()
    cur = db.cursor()
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (key, err_msg or ''))

def check_and_refresh_user_quota(user_id):
    today_str = datetime.date.today().isoformat()
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT credit_limit, credits_used_today, last_reset_date FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    if not row:
        return 3000, 0, 3000
    
    keys = row.keys()
    credit_limit = row['credit_limit'] if 'credit_limit' in keys and row['credit_limit'] is not None else 3000
    used_credits = row['credits_used_today'] if 'credits_used_today' in keys and row['credits_used_today'] is not None else 0
    last_date = row['last_reset_date'] or ''
    
    if last_date != today_str:
        if credit_limit < 0:
            used_credits = 0
        else:
            overdraft = max(0, used_credits - credit_limit)
            used_credits = overdraft
        cur.execute(
            "UPDATE users SET credits_used_today = ?, tokens_used_today = 0, ms_duration_used_today = 0, last_reset_date = ? WHERE id = ?",
            (used_credits, today_str, user_id)
        )
        db.commit()
        
    rem_credits = -1 if credit_limit < 0 else (credit_limit - used_credits)
    return rem_credits, used_credits, credit_limit

def refresh_all_stale_user_quotas():
    """將所有 last_reset_date 非今日的帳號執行跨日歸零／透支結轉，避免後台顯示昨日舊用量。"""
    today_str = datetime.date.today().isoformat()
    db = get_db()
    cur = db.cursor()
    cur.execute(
        "SELECT id, credit_limit, credits_used_today FROM users WHERE IFNULL(last_reset_date, '') != ?",
        (today_str,)
    )
    stale_rows = cur.fetchall()
    if not stale_rows:
        return 0
    for row in stale_rows:
        credit_limit = row['credit_limit'] if row['credit_limit'] is not None else 3000
        used_credits = row['credits_used_today'] if row['credits_used_today'] is not None else 0
        if credit_limit < 0:
            new_used = 0
        else:
            new_used = max(0, used_credits - credit_limit)
        cur.execute(
            "UPDATE users SET credits_used_today = ?, tokens_used_today = 0, ms_duration_used_today = 0, last_reset_date = ? WHERE id = ?",
            (new_used, today_str, row['id'])
        )
    db.commit()
    return len(stale_rows)

def cleanup_expired_submissions_and_files(force=False):
    global _LAST_CLEANUP_TS
    now_ts = time.time()
    if not force and (now_ts - _LAST_CLEANUP_TS) < 600:
        return
    _LAST_CLEANUP_TS = now_ts
    db = get_db()
    cur = db.cursor()
    
    cur.execute("""
        UPDATE interpreting_submissions 
        SET is_deleted = 1, deleted_by = 'system_30days', deleted_at = datetime('now'), purge_at = datetime('now', '+7 days')
        WHERE is_deleted = 0 AND created_at < datetime('now', '-30 days')
    """)
    cur.execute("""
        UPDATE shadowing_submissions 
        SET is_deleted = 1, deleted_by = 'system_30days', deleted_at = datetime('now'), purge_at = datetime('now', '+7 days')
        WHERE is_deleted = 0 AND created_at < datetime('now', '-30 days')
    """)
    cur.execute("""
        UPDATE learning_analysis_reports
        SET is_deleted = 1, deleted_by = 'system_30days', deleted_at = datetime('now'), purge_at = datetime('now', '+7 days')
        WHERE IFNULL(is_deleted, 0) = 0 AND created_at < datetime('now', '-30 days')
    """)
    
    cur.execute("SELECT audio_path FROM interpreting_submissions WHERE is_deleted = 1 AND purge_at <= datetime('now')")
    p1 = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
    cur.execute("SELECT audio_path FROM shadowing_submissions WHERE is_deleted = 1 AND purge_at <= datetime('now')")
    p2 = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
    
    cur.execute("DELETE FROM interpreting_submissions WHERE is_deleted = 1 AND purge_at <= datetime('now')")
    cur.execute("DELETE FROM shadowing_submissions WHERE is_deleted = 1 AND purge_at <= datetime('now')")
    cur.execute("DELETE FROM learning_analysis_reports WHERE IFNULL(is_deleted, 0) = 1 AND purge_at <= datetime('now')")
    db.commit()
    
    for path in p1 + p2:
        delete_physical_audio_if_unreferenced(path)

def delete_physical_audio_if_unreferenced(audio_path):
    if not audio_path or not audio_path.startswith('/static/uploads/'):
        return
    # 防範目錄遍歷攻擊 (Directory Traversal)
    if '..' in audio_path or '\\' in audio_path:
        return
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT COUNT(*) FROM interpreting_segments WHERE audio_path = ?", (audio_path,))
    c1 = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM shadowing_segments WHERE audio_path = ? OR male_audio_path = ?", (audio_path, audio_path))
    c2 = cur.fetchone()[0]
    if c1 == 0 and c2 == 0:
        rel_path = audio_path.lstrip('/')
        full_path = os.path.abspath(os.path.join(app.root_path, rel_path))
        allowed_base = os.path.abspath(os.path.join(app.root_path, 'static', 'uploads'))
        if full_path.startswith(allowed_base) and os.path.exists(full_path):
            try:
                os.remove(full_path)
            except Exception as e:
                print(f"刪除實體檔案失敗 {full_path}: {e}")

# ==================== 音檔長效快取與登入頁背景預載 ====================
import mimetypes
mimetypes.add_type('audio/mp4', '.m4a')
mimetypes.add_type('audio/mpeg', '.mp3')
mimetypes.add_type('audio/wav', '.wav')
mimetypes.add_type('audio/ogg', '.ogg')
mimetypes.add_type('audio/aac', '.aac')

_AUDIO_MIME_MAP = {
    '.m4a': 'audio/mp4',
    '.mp3': 'audio/mpeg',
    '.wav': 'audio/wav',
    '.ogg': 'audio/ogg',
    '.aac': 'audio/aac',
}

import gzip as _gzip

@app.after_request
def _add_audio_cache_headers(response):
    """補齊 HTTP 資安標頭、音檔 MIME Type 與長效快取，並對文字類回應自動套用 Gzip 壓縮。"""
    try:
        # 1. 全站 HTTP 資安標頭
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        response.headers.setdefault('Permissions-Policy', 'microphone=(self)')
        if _IS_PROD_HTTPS:
            response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')

        req_path = request.path or ''
        # 2. 音檔正確 MIME Type 與快取
        if req_path.startswith('/static/uploads/') and response.status_code in (200, 206):
            ext = os.path.splitext(req_path.lower())[1]
            if ext in _AUDIO_MIME_MAP:
                response.headers['Content-Type'] = _AUDIO_MIME_MAP[ext]
                if not req_path.startswith('/static/uploads/submissions/'):
                    response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
                else:
                    response.headers['Cache-Control'] = 'private, no-store'
        elif req_path.startswith('/static/vendor/') and response.status_code == 200:
            response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
        elif (req_path.startswith('/static/css/') or req_path.startswith('/static/js/')) and response.status_code == 200:
            response.headers['Cache-Control'] = 'public, max-age=86400'
    except Exception:
        pass
    return response


@app.route('/api/public/preload_audio_manifest')
def public_preload_audio_manifest():
    """供登入頁面背景預快取教材音檔（僅回傳音檔路徑，不含題目文字、出題者或任何個資）。"""
    cur = get_db().cursor()
    urls = []
    seen = set()

    def _add(p):
        p = (p or '').strip()
        if p.startswith('/static/uploads/') and not p.startswith('/static/uploads/submissions/') and p not in seen:
            seen.add(p)
            urls.append(p)

    # 依題號優先排序，並嚴格過濾可見度（未登入與外部帳號僅預載 public 題目音檔）
    vis_sql, vis_params = _visibility_sql_clause('t')
    cur.execute(f"""
        SELECT s.audio_path
        FROM interpreting_segments s
        LEFT JOIN interpreting_topics t ON s.topic_id = t.topic_id
        WHERE {vis_sql}
        ORDER BY CASE WHEN IFNULL(t.question_no, 0) > 0 THEN 0 ELSE 1 END, IFNULL(t.question_no, 0) ASC, s.segment_index ASC
    """, tuple(vis_params))
    for r in cur.fetchall():
        _add(r['audio_path'])

    cur.execute(f"""
        SELECT s.audio_path, s.male_audio_path
        FROM shadowing_segments s
        LEFT JOIN shadowing_topics t ON s.topic_id = t.topic_id
        WHERE {vis_sql}
        ORDER BY CASE WHEN IFNULL(t.question_no, 0) > 0 THEN 0 ELSE 1 END, IFNULL(t.question_no, 0) ASC, s.segment_index ASC
    """, tuple(vis_params))
    for r in cur.fetchall():
        _add(r['audio_path'])
        _add(r['male_audio_path'])

    resp = jsonify({"success": True, "count": len(urls), "urls": urls})
    return resp


# ==================== 身分驗證與帳號設定 ====================

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET' and current_user.is_authenticated:
        return redirect(url_for('admin_dashboard') if getattr(current_user, 'role', '') == 'admin' else url_for('index'))
    if request.method == 'POST':
        rl_key = f"login:{_get_client_ip()}"
        if _is_rate_limited(rl_key, max_hits=10, window_sec=300):
            flash('嘗試登入失敗次數過多，請稍候 5 分鐘後再試')
            return render_template('login.html'), 429
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        cur = get_db().cursor()
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        u = cur.fetchone()
        
        valid = bool(u and check_password_hash(u['password_hash'], password))
                
        if valid and u:
            _clear_rate_limit(rl_key)
            _close_stale_user_sessions()
            u_keys = u.keys()
            user = User(
                id=u['id'],
                username=u['username'],
                role=u['role'],
                token_limit=u['token_limit'],
                tokens_used_today=u['tokens_used_today'] or 0,
                ms_duration_limit=u['ms_duration_limit'] if 'ms_duration_limit' in u_keys and u['ms_duration_limit'] is not None else 600,
                ms_duration_used_today=u['ms_duration_used_today'] if 'ms_duration_used_today' in u_keys and u['ms_duration_used_today'] is not None else 0,
                credit_limit=u['credit_limit'] if 'credit_limit' in u_keys and u['credit_limit'] is not None else 3000,
                credits_used_today=u['credits_used_today'] if 'credits_used_today' in u_keys and u['credits_used_today'] is not None else 0,
                last_reset_date=u['last_reset_date'] or ''
            )
            login_user(user)
            now_ts = time.time()
            new_sess_token = secrets.token_hex(24)
            session.pop('admin_logs_unlocked_at', None)
            session['active_session_token'] = new_sess_token
            session['last_activity_ts'] = now_ts
            session['last_db_ping_ts'] = now_ts
            try:
                db = get_db()
                s_cur = db.cursor()
                s_cur.execute("UPDATE users SET active_session_token = ? WHERE id = ?", (new_sess_token, user.id))
                s_cur.execute("""
                    UPDATE user_sessions
                    SET logout_at = last_seen_at,
                        logout_reason = 'kicked'
                    WHERE user_id = ? AND (logout_at IS NULL OR logout_at = '')
                """, (user.id,))
                s_cur.execute("""
                    INSERT INTO user_sessions (user_id, login_at, last_seen_at, ip_address, user_agent)
                    VALUES (?, datetime('now', 'localtime'), datetime('now', 'localtime'), ?, ?)
                """, (
                    user.id,
                    (request.headers.get('X-Forwarded-For') or request.remote_addr or '')[:64],
                    (request.headers.get('User-Agent') or '')[:200],
                ))
                db.commit()
                session['session_log_id'] = s_cur.lastrowid
            except Exception:
                pass
            if user.role == 'admin':
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('index'))
        _record_rate_limit_hit(rl_key, window_sec=300)
        flash('帳號或密碼錯誤，請確認後重新輸入')
    resp = app.make_response(render_template('login.html'))
    resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    resp.headers['Pragma'] = 'no-cache'
    return resp

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        rl_key = f"register:{_get_client_ip()}"
        if _is_rate_limited(rl_key, max_hits=10, window_sec=300):
            flash('嘗試註冊次數過多，請稍候 5 分鐘後再試', 'danger')
            return render_template('register.html'), 429
        code_input = request.form.get('activation_code', '').strip().upper()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        confirm_password = request.form.get('confirm_password', '').strip()

        if not code_input or not username or not password:
            flash('請完整填寫開通碼、帳號與密碼', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        if len(password) < 4:
            flash('密碼長度至少需要 4 碼', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        if password != confirm_password:
            flash('兩次輸入的密碼不一致，請重新確認', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM activation_codes WHERE code = ?", (code_input,))
        ac = cur.fetchone()

        if not ac:
            _record_rate_limit_hit(rl_key, window_sec=300)
            flash('開通碼無效，請確認後重新輸入', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        if not ac['is_active']:
            flash('此開通碼已停用，請聯繫管理員', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        if ac['max_uses'] > 0 and ac['used_count'] >= ac['max_uses']:
            flash('此開通碼已達使用次數上限，請聯繫管理員取得新開通碼', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        cur.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cur.fetchone():
            flash('該帳號名稱已被使用，請更換其他帳號名稱', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        cur.execute("""
            UPDATE activation_codes
            SET used_count = used_count + 1
            WHERE id = ? AND is_active = 1 AND (max_uses = 0 OR used_count < max_uses)
        """, (ac['id'],))
        if cur.rowcount != 1:
            flash('此開通碼已無法使用，請聯繫管理員', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        hashed_pw = generate_password_hash(password)
        note_text = f"開通碼：{ac['code']}（{ac['label']}）" if ac['label'] else f"開通碼：{ac['code']}"
        now_str = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        try:
            ac_keys = ac.keys()
            ac_credit_limit = ac['credit_limit'] if 'credit_limit' in ac_keys and ac['credit_limit'] is not None else 3000
            ac_access_group = (ac['access_group'] if 'access_group' in ac_keys and ac['access_group'] else 'class').strip().lower()
            if ac_access_group not in ('class', 'external'):
                ac_access_group = 'class'
            cur.execute("""
                INSERT INTO users (username, password_hash, role, token_limit, tokens_used_today, ms_duration_limit, ms_duration_used_today, credit_limit, credits_used_today, last_reset_date, admin_note, activation_code, access_group, created_at)
                VALUES (?, ?, 'student', ?, 0, ?, 0, ?, 0, ?, ?, ?, ?, ?)
            """, (
                username,
                hashed_pw,
                ac['token_limit'] or 50000,
                ac['ms_duration_limit'] or 600,
                ac_credit_limit,
                datetime.date.today().isoformat(),
                note_text,
                ac['code'],
                ac_access_group,
                now_str
            ))
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            flash('該帳號名稱已被使用，請更換其他帳號名稱', 'danger')
            return render_template('register.html', prefill_code=code_input, prefill_username=username)

        flash('帳號註冊成功，請使用新帳號登入系統', 'success')
        return redirect(url_for('login'))

    prefill_code = request.args.get('code', '').strip().upper()
    return render_template('register.html', prefill_code=prefill_code, prefill_username='')

@app.route('/logout')
def logout():
    reason = request.args.get('reason', 'manual')
    if current_user.is_authenticated:
        db_reason = 'idle_timeout' if reason == 'idle' else ('kicked' if reason == 'kicked' else 'manual')
        _close_user_session_log(session.get('session_log_id'), reason=db_reason)
        logout_user()
    session.clear()
    if reason == 'idle':
        flash('閒置超過 30 分鐘，系統已自動登出，請重新登入（未送出的錄音草稿已保留於本機）', 'warning')
    elif reason == 'kicked':
        flash('您的帳號已在其他裝置登入，本裝置已自動登出（未送出的錄音草稿已保留於本機）', 'warning')
    return redirect(url_for('login'))

@app.route('/update_username', methods=['POST'])
@login_required
def update_username():
    new_username = request.form.get('new_username', '').strip()
    current_raw = request.form.get('current_password', '')
    current_password = current_raw.strip()

    if not new_username or not current_password:
        flash('請輸入新的帳號名稱與目前的驗證密碼', 'danger')
        return redirect(request.referrer or url_for('index'))

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,))
    user_row = cur.fetchone()

    if not user_row or not (
        check_password_hash(user_row['password_hash'], current_password)
        or check_password_hash(user_row['password_hash'], current_raw)
    ):
        flash('驗證密碼錯誤，變更帳號失敗', 'danger')
        return redirect(request.referrer or url_for('index'))

    try:
        cur.execute("UPDATE users SET username = ? WHERE id = ?", (new_username, current_user.id))
        db.commit()
        current_user.username = new_username
        flash('帳號名稱變更成功', 'success')
    except sqlite3.IntegrityError:
        flash('該帳號名稱已存在，請使用其他名稱', 'danger')

    return redirect(request.referrer or url_for('index'))

@app.route('/update_password', methods=['POST'])
@login_required
def update_password():
    old_raw = request.form.get('old_password', '')
    old_password = old_raw.strip()
    new_password = request.form.get('new_password', '').strip()
    confirm_password = request.form.get('confirm_password', '').strip()

    if len(new_password) < 4:
        flash('新密碼長度至少需要 4 碼', 'danger')
        return redirect(request.referrer or url_for('index'))

    if confirm_password != new_password:
        flash('兩次輸入的新密碼不一致，請重新確認', 'danger')
        return redirect(request.referrer or url_for('index'))

    if new_password == old_password:
        flash('新密碼不可與目前舊密碼相同（請留意瀏覽器是否自動填入了舊密碼）', 'danger')
        return redirect(request.referrer or url_for('index'))

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,))
    user_row = cur.fetchone()

    if not user_row or not (
        check_password_hash(user_row['password_hash'], old_password)
        or check_password_hash(user_row['password_hash'], old_raw)
    ):
        flash('目前舊密碼輸入錯誤，密碼未變更', 'danger')
        return redirect(request.referrer or url_for('index'))

    new_hash = generate_password_hash(new_password)
    cur.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, current_user.id))
    db.commit()
    flash('密碼修改成功，下次登入請使用新密碼', 'success')
    return redirect(request.referrer or url_for('index'))

# ==================== 前台主頁、使用教學與 30 天紀錄打包下載 ====================

@app.route('/guide')
def guide():
    return render_template('guide.html')

@app.route('/privacy')
def privacy():
    return render_template('privacy.html')

@app.route('/')
@login_required
def index():
    cleanup_expired_submissions_and_files()
    db = get_db()
    cur = db.cursor()
    
    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    settings = get_system_settings()
    
    vis_sql, vis_params = _visibility_sql_clause('t')
    cur.execute(f"""
        SELECT t.*,
               (SELECT COUNT(*) FROM interpreting_segments s WHERE s.topic_id = t.topic_id) AS segment_count,
               (SELECT COUNT(*) FROM interpreting_submissions sub WHERE sub.topic_id = t.topic_id AND sub.user_id = ? AND sub.is_deleted = 0) AS attempt_count,
               (SELECT MAX(sub.translation_score) FROM interpreting_submissions sub WHERE sub.topic_id = t.topic_id AND sub.user_id = ? AND sub.is_deleted = 0) AS raw_best_score,
               (SELECT sub.translation_score FROM interpreting_submissions sub WHERE sub.topic_id = t.topic_id AND sub.user_id = ? AND sub.is_deleted = 0 ORDER BY sub.created_at DESC, sub.id DESC LIMIT 1) AS latest_score,
               IFNULL(n.is_bookmarked, 0) AS is_bookmarked,
               IFNULL(n.note, '') AS user_note
        FROM interpreting_topics t
        LEFT JOIN user_topic_notes n ON n.topic_id = t.topic_id AND n.user_id = ?
        WHERE {vis_sql}
        ORDER BY CASE WHEN IFNULL(t.question_no, 0) > 0 THEN 0 ELSE 1 END, t.question_no ASC, t.created_at ASC
    """, (current_user.id, current_user.id, current_user.id, current_user.id, *vis_params))
    interpreting_topics = []
    for r in cur.fetchall():
        d = dict(r)
        d.pop('author_name', None)
        interpreting_topics.append(d)

    # 依題組與段落計算：多段題組必須以各段最高分的平均作為整題分數，且所有段落皆完成才算已完練
    cur.execute("""
        SELECT topic_id, segment_id, MAX(translation_score) AS seg_best
        FROM interpreting_submissions
        WHERE user_id = ? AND is_deleted = 0 AND translation_score IS NOT NULL
        GROUP BY topic_id, segment_id
    """, (current_user.id,))
    seg_best_map = {}
    for row in cur.fetchall():
        seg_best_map.setdefault(row['topic_id'], []).append(float(row['seg_best']))

    for t in interpreting_topics:
        seg_cnt = int(t.get('segment_count') or 0)
        seg_bests = seg_best_map.get(t['topic_id'], [])
        practiced_segs = len(seg_bests)
        t['practiced_segments'] = practiced_segs
        if seg_cnt > 1:
            t['is_complete'] = (practiced_segs >= seg_cnt)
            t['best_score'] = round(sum(seg_bests) / practiced_segs, 1) if practiced_segs > 0 else None
        else:
            t['is_complete'] = (int(t.get('attempt_count') or 0) > 0)
            t['best_score'] = round(float(t['raw_best_score']), 1) if t.get('raw_best_score') is not None else None

    ko_to_zh_topics = [t for t in interpreting_topics if (t.get('direction') or 'ko-to-zh').lower() != 'zh-to-ko']
    zh_to_ko_topics = [t for t in interpreting_topics if (t.get('direction') or '').lower() == 'zh-to-ko']
    def calc_dir_stats(items):
        total = len(items)
        practiced = [x for x in items if x.get('is_complete')]
        scores = [float(x['best_score']) for x in practiced if x.get('best_score') is not None]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0
        pct = round((len(practiced) / total) * 100) if total > 0 else 0
        return {'total': total, 'practiced': len(practiced), 'avg_score': avg_score, 'pct': pct}

    exam_stats = {
        'ko_to_zh': calc_dir_stats(ko_to_zh_topics),
        'zh_to_ko': calc_dir_stats(zh_to_ko_topics),
        'overall': calc_dir_stats(interpreting_topics)
    }
    
    cur.execute(f"""
        SELECT t.*, (SELECT COUNT(*) FROM shadowing_segments s WHERE s.topic_id = t.topic_id) AS segment_count
        FROM shadowing_topics t
        WHERE {vis_sql}
        ORDER BY CASE WHEN t.question_no > 0 THEN 0 ELSE 1 END, t.question_no ASC, t.created_at DESC
    """, tuple(vis_params))
    shadowing_topics = []
    for r in cur.fetchall():
        d = dict(r)
        d.pop('author_name', None)
        shadowing_topics.append(d)
    
    return render_template('index.html',
                           current_user=current_user,
                           interpreting_topics=interpreting_topics,
                           exam_stats=exam_stats,
                           shadowing_topics=shadowing_topics,
                           remaining_credits=rem_credits,
                           used_credits=used_credits,
                           credit_limit=credit_limit,
                           settings=settings)

@app.route('/history')
@login_required
def history():
    cleanup_expired_submissions_and_files()
    db = get_db()
    cur = db.cursor()

    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    settings = get_system_settings()

    cur.execute("""
        SELECT * FROM (
            SELECT s.id, 'interpreting' AS mode, s.topic_id, s.segment_id, s.mode_type, s.audio_path, s.translation_score AS score, s.ai_feedback, IFNULL(s.credits_cost, 0) AS credits_cost, s.is_dry_run, datetime(s.created_at, 'localtime') AS created_at,
                   IFNULL(t.title, s.topic_id) AS topic_title,
                   IFNULL(t.question_no, 0) AS question_no,
                   IFNULL(t.direction, 'ko-to-zh') AS direction,
                   seg.segment_index,
                   IFNULL(seg.segment_title, '') AS segment_title,
                   (SELECT COUNT(*) FROM interpreting_segments iseg WHERE iseg.topic_id = s.topic_id) AS total_segments
            FROM interpreting_submissions s
            LEFT JOIN interpreting_topics t ON s.topic_id = t.topic_id
            LEFT JOIN interpreting_segments seg ON s.segment_id = seg.id
            WHERE s.user_id = ? AND s.is_deleted = 0
            UNION ALL
            SELECT s.id, 'shadowing' AS mode, s.topic_id, s.segment_id, 'shadowing' AS mode_type, s.audio_path, s.pronunciation_score AS score, word_details AS ai_feedback, IFNULL(s.credits_cost, 0) AS credits_cost, s.is_dry_run, datetime(s.created_at, 'localtime') AS created_at,
                   IFNULL(t.title, s.topic_id) AS topic_title,
                   IFNULL(t.question_no, 0) AS question_no,
                   'shadowing' AS direction,
                   seg.segment_index,
                   IFNULL(seg.segment_title, '') AS segment_title,
                   (SELECT COUNT(*) FROM shadowing_segments sseg WHERE sseg.topic_id = s.topic_id) AS total_segments
            FROM shadowing_submissions s
            LEFT JOIN shadowing_topics t ON s.topic_id = t.topic_id
            LEFT JOIN shadowing_segments seg ON s.segment_id = seg.id
            WHERE s.user_id = ? AND s.is_deleted = 0
        )
        ORDER BY created_at DESC, id DESC
        LIMIT 100
    """, (current_user.id, current_user.id))
    my_submissions = cur.fetchall()

    grouped_map = {}
    grouped_submissions = []
    for sub in my_submissions:
        g_key = (sub['mode'], sub['topic_id'])
        if g_key not in grouped_map:
            grp = {
                'mode': sub['mode'],
                'topic_id': sub['topic_id'],
                'topic_title': sub['topic_title'],
                'question_no': int(sub['question_no'] or 0),
                'direction': sub['direction'],
                'total_segments': int(sub['total_segments'] or 1),
                'latest_at': sub['created_at'],
                'total_credits': 0,
                'items': [],
                'seg_latest_scores': {}
            }
            grouped_map[g_key] = grp
            grouped_submissions.append(grp)
        grp = grouped_map[g_key]
        grp['items'].append(sub)
        if not sub['is_dry_run']:
            grp['total_credits'] += int(sub['credits_cost'] or 0)
        seg_key = sub['segment_id'] or f"single_{sub['id']}"
        if seg_key not in grp['seg_latest_scores'] and sub['score'] is not None:
            grp['seg_latest_scores'][seg_key] = float(sub['score'])

    for grp in grouped_submissions:
        seg_scores = list(grp['seg_latest_scores'].values())
        grp['practiced_segments'] = len(grp['seg_latest_scores'])
        grp['avg_score'] = round(sum(seg_scores) / len(seg_scores), 1) if seg_scores else None
        grp['is_complete'] = (grp['practiced_segments'] >= grp['total_segments']) if grp['total_segments'] > 1 else (len(grp['items']) > 0)

    # 彙整近 30 天保留紀錄中的高頻易錯單字（曾低於 50 分，且最近一次尚未達 80 分以上；若最新已達 80+ 則歸入已克服）
    word_stats = {}
    cur.execute("""
        SELECT s.id, s.topic_id, s.word_details, s.created_at, IFNULL(t.title, s.topic_id) AS topic_title
        FROM shadowing_submissions s
        LEFT JOIN shadowing_topics t ON s.topic_id = t.topic_id
        WHERE s.user_id = ? AND s.is_deleted = 0
        ORDER BY s.created_at ASC, s.id ASC
    """, (current_user.id,))
    for srow in cur.fetchall():
        try:
            raw_wd = json.loads(srow['word_details'] or '[]')
        except Exception:
            raw_wd = []
        w_list = raw_wd.get('words', []) if isinstance(raw_wd, dict) else (raw_wd if isinstance(raw_wd, list) else [])
        w_list = enrich_shadowing_words_labels(w_list)
        for w in w_list:
            if not isinstance(w, dict):
                continue
            if (w.get('error_type') or 'None') == 'Insertion':
                continue
            raw_word = (w.get('word') or '').strip()
            clean_key = re.sub(r'[?.,!~"\'「」『』()\[\]\s]', '', raw_word)
            if not clean_key:
                continue
            score_val = float(w.get('score') or 0)
            st = word_stats.setdefault(clean_key, {
                'word': raw_word,
                'attempts': 0,
                'low_count': 0,
                'latest_score': round(score_val),
                'min_score': round(score_val),
                'best_score': round(score_val),
                'last_topic_title': srow['topic_title'],
                'last_sub_id': srow['id'],
                'weak_phonemes': {},
            })
            st['attempts'] += 1
            st['latest_score'] = round(score_val)
            st['min_score'] = min(st['min_score'], round(score_val))
            st['best_score'] = max(st['best_score'], round(score_val))
            st['last_topic_title'] = srow['topic_title']
            st['last_sub_id'] = srow['id']
            if score_val < 50:
                st['low_count'] += 1
                for p in (w.get('phonemes') or []):
                    p_lbl = (p.get('phoneme') or '').strip()
                    if p_lbl and float(p.get('score') or 100) < 50:
                        st['weak_phonemes'][p_lbl] = st['weak_phonemes'].get(p_lbl, 0) + 1

    weak_words_list = []
    mastered_words_list = []
    for st in word_stats.values():
        if st['low_count'] <= 0:
            continue
        top_phos = [k for k, _ in sorted(st['weak_phonemes'].items(), key=lambda x: -x[1])[:4]]
        item = {
            'word': st['word'],
            'attempts': st['attempts'],
            'low_count': st['low_count'],
            'latest_score': st['latest_score'],
            'min_score': st['min_score'],
            'best_score': st['best_score'],
            'last_topic_title': st['last_topic_title'],
            'last_sub_id': st['last_sub_id'],
            'weak_phonemes': top_phos,
        }
        if st['latest_score'] >= 80:
            mastered_words_list.append(item)
        else:
            weak_words_list.append(item)
    weak_words_list.sort(key=lambda x: (-x['low_count'], x['latest_score'], x['min_score']))
    mastered_words_list.sort(key=lambda x: (-x['latest_score'], -x['low_count']))

    cur.execute("SELECT COUNT(*) FROM interpreting_submissions WHERE user_id = ? AND is_deleted = 0", (current_user.id,))
    interp_count = int(cur.fetchone()[0] or 0)
    cur.execute("SELECT COUNT(*) FROM shadowing_submissions WHERE user_id = ? AND is_deleted = 0", (current_user.id,))
    shadow_count = int(cur.fetchone()[0] or 0)
    history_stats = {
        'interp_count': interp_count,
        'shadow_count': shadow_count,
        'total_count': interp_count + shadow_count,
    }
    history_estimate = None
    if history_stats['total_count'] > 0:
        ana_ctx = _build_learning_history_prompt_and_stats(cur, current_user.id)
        history_estimate = _calc_history_credit_estimate(ana_ctx['estimated_in_tokens'], settings)

    cur.execute("""
        SELECT id, total_count, interp_count, shadow_count, sufficiency_level, sufficiency_label,
               report_json, IFNULL(credits_cost, 0) AS credits_cost, is_dry_run, created_at
        FROM learning_analysis_reports
        WHERE user_id = ? AND IFNULL(is_deleted, 0) = 0
        ORDER BY created_at DESC, id DESC
        LIMIT 20
    """, (current_user.id,))
    saved_analyses = []
    for r in cur.fetchall():
        try:
            rep = json.loads(r['report_json'] or '{}')
        except Exception:
            rep = {}
        saved_analyses.append({
            'id': r['id'],
            'total_count': r['total_count'],
            'interp_count': r['interp_count'],
            'shadow_count': r['shadow_count'],
            'sufficiency_level': r['sufficiency_level'],
            'sufficiency_label': r['sufficiency_label'],
            'analysis': rep,
            'credits_cost': r['credits_cost'],
            'dry_run': bool(r['is_dry_run']),
            'created_at': r['created_at'],
        })

    return render_template('history.html',
                           current_user=current_user,
                           my_submissions=my_submissions,
                           grouped_submissions=grouped_submissions,
                           weak_words_list=weak_words_list,
                           mastered_words_list=mastered_words_list,
                           history_stats=history_stats,
                           history_estimate=history_estimate,
                           saved_analyses=saved_analyses,
                           remaining_credits=rem_credits,
                           used_credits=used_credits,
                           credit_limit=credit_limit,
                           settings=settings)

@app.route('/api/user_delete_submission', methods=['POST'])
@login_required
def user_delete_submission():
    mode = request.form.get('mode')
    sub_id = request.form.get('id')
    
    db = get_db()
    cur = db.cursor()
    table = 'interpreting_submissions' if mode == 'interpreting' else 'shadowing_submissions'
    
    cur.execute(f"""
        UPDATE {table}
        SET is_deleted = 1, deleted_by = 'user', deleted_at = datetime('now'), purge_at = datetime('now', '+7 days')
        WHERE id = ? AND user_id = ?
    """, (sub_id, current_user.id))
    db.commit()
    
    return jsonify({"success": True, "message": "練習紀錄已刪除"})

@app.route('/api/submission_detail/<string:mode>/<int:sub_id>')
@login_required
def get_submission_detail(mode, sub_id):
    if mode not in ('interpreting', 'shadowing'):
        return jsonify({"success": False, "error": "無效的練習模式"}), 400
    db = get_db()
    cur = db.cursor()
    table = 'interpreting_submissions' if mode == 'interpreting' else 'shadowing_submissions'
    if current_user.role == 'admin':
        cur.execute(f"SELECT * FROM {table} WHERE id = ?", (sub_id,))
    else:
        cur.execute(f"SELECT * FROM {table} WHERE id = ? AND user_id = ? AND is_deleted = 0", (sub_id, current_user.id))
    rec = cur.fetchone()
    if not rec:
        return jsonify({"success": False, "error": "找不到該筆練習紀錄或無權限檢視"}), 404

    topic_title = rec['topic_id']
    question_no = 0
    direction = 'ko-to-zh'
    source_text = ''
    target_text = ''
    segment_index = None
    segment_title = ''
    shadowing_context = None
    if mode == 'interpreting':
        cur.execute("SELECT title, direction, IFNULL(question_no, 0) AS question_no FROM interpreting_topics WHERE topic_id = ?", (rec['topic_id'],))
        trow = cur.fetchone()
        if trow:
            topic_title = trow['title'] or topic_title
            question_no = int(trow['question_no'] or 0)
            direction = (trow['direction'] or 'ko-to-zh').lower()
        if rec['segment_id']:
            cur.execute("SELECT segment_index, segment_title, full_target_text FROM interpreting_segments WHERE id = ?", (rec['segment_id'],))
            srow = cur.fetchone()
            if srow:
                segment_index = srow['segment_index']
                segment_title = srow['segment_title'] or ''
                target_text = srow['full_target_text'] or ''
            cur.execute("SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (rec['segment_id'],))
            source_text = " ".join([r['source_text'] for r in cur.fetchall() if r['source_text']])
        try:
            eval_data = json.loads(rec['ai_feedback'] or '{}')
            if not isinstance(eval_data, dict):
                eval_data = {}
        except Exception:
            eval_data = {}
        if eval_data.get('translation_score') is None and rec['translation_score'] is not None:
            eval_data['translation_score'] = round(float(rec['translation_score']))
    else:
        cur.execute("SELECT title, IFNULL(question_no, 0) AS question_no FROM shadowing_topics WHERE topic_id = ?", (rec['topic_id'],))
        trow = cur.fetchone()
        if trow:
            if trow['title']:
                topic_title = trow['title']
            question_no = int(trow['question_no'] or 0)
        if rec['segment_id']:
            cur.execute("SELECT * FROM shadowing_segments WHERE id = ?", (rec['segment_id'],))
            srow = cur.fetchone()
            seg_sentences = []
            cur.execute("SELECT order_index, start_time, end_time, source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY start_time ASC, order_index ASC", (rec['segment_id'],))
            seg_sentences = [dict(r) for r in cur.fetchall()]
            source_text = " ".join([r['source_text'] for r in seg_sentences if r.get('source_text')])
            if srow:
                s_enriched = _enrich_shadowing_segment_dict(srow)
                segment_index = s_enriched.get('segment_index')
                segment_title = s_enriched.get('segment_title') or ''
                shadowing_context = {
                    "native_audio_path": s_enriched.get('audio_path') or '',
                    "native_male_audio_path": s_enriched.get('male_audio_path') or '',
                    "word_timings": s_enriched.get('word_timings') or [],
                    "male_word_timings": s_enriched.get('male_word_timings') or [],
                    "male_sentence_timings": s_enriched.get('male_sentence_timings') or [],
                    "sentences": seg_sentences,
                }
        try:
            raw_wd = json.loads(rec['word_details'] or '[]')
        except Exception:
            raw_wd = []
        if isinstance(raw_wd, dict):
            words_list = raw_wd.get('words', [])
            gemini_coaching = raw_wd.get('gemini_coaching')
            comp_score = raw_wd.get('completeness_score', '-')
            pros_score = raw_wd.get('prosody_score', '-')
        else:
            words_list = raw_wd if isinstance(raw_wd, list) else []
            gemini_coaching = None
            comp_score = '-'
            pros_score = '-'
        words_list = enrich_shadowing_words_labels(words_list)
        eval_data = {
            "pronunciation_score": round(float(rec['pronunciation_score'] or 0)),
            "accuracy_score": round(float(rec['accuracy_score'] or 0)),
            "fluency_score": round(float(rec['fluency_score'] or 0)),
            "completeness_score": comp_score,
            "prosody_score": pros_score,
            "words": words_list,
            "gemini_coaching": gemini_coaching
        }

    rec_keys = rec.keys()
    credits_cost = rec['credits_cost'] if 'credits_cost' in rec_keys and rec['credits_cost'] is not None else 0
    return jsonify({
        "success": True,
        "submission": {
            "id": rec['id'],
            "mode": mode,
            "topic_id": rec['topic_id'],
            "topic_title": topic_title,
            "question_no": question_no,
            "segment_index": segment_index,
            "segment_title": segment_title,
            "direction": direction,
            "audio_path": rec['audio_path'] or '',
            "credits_cost": credits_cost,
            "is_dry_run": bool(rec['is_dry_run']),
            "created_at": rec['created_at'],
            "source_text": source_text,
            "target_text": target_text,
            "eval_data": eval_data,
            "shadowing_context": shadowing_context
        }
    })

def _build_learning_analysis_prompt(learning_summary_payload):
    return f"""你是一位專業的韓語教學與逐步口譯期末考指導顧問。
以下提供使用者的「逐步口譯（韓翻中／中翻韓）」與「影子跟讀（發音評測）」學習紀錄彙整數據（JSON 格式）。
請你根據這些真實數據，客觀分析使用者的**擅長項目**、**不擅長／弱點項目**，以及**考前與後續練習最應該注意的地方**。

【使用者學習數據彙整】：
{json.dumps(learning_summary_payload, ensure_ascii=False)}

【分析與防呆原則】：
1. 只能依據上方數據中實際出現的題型、分類、分數、講評摘要與易錯韓文單字／音素進行分析，切勿憑空捏造未出現的弱點或題目。
2. 若資料筆數偏少（例如 total < 5，或缺少口譯／跟讀其中一類），請在 `data_reliability_note` 誠實說明目前樣本數有限，並明確建議使用者補足哪一類練習（例如：建議至少累積 5 筆以上，含 3 筆口譯 + 2 筆跟讀；累積 10 筆以上涵蓋韓翻中與中翻韓最為準確）。
3. 說明中若有引用韓文單字或音素，請直接標註並給予具體口型或詞彙／文法改善做法。

【輸出 JSON 結構規範】：
請務必回傳合法的 JSON 物件，全部使用**繁體中文**撰寫，包含下列欄位：
- overall_summary (字串，2-3 句整體表現總評)
- strengths (陣列，2-4 個物件，每個物件含 `title` 與 `detail` 兩個字串欄位，說明擅長的領域、語言方向或發音指標)
- weaknesses (陣列，2-4 個物件，每個物件含 `title` 與 `detail` 兩個字串欄位，說明不擅長的地方、常漏譯或失分之文法／詞彙／音素模式)
- attention_points (陣列，3-5 個物件，每個物件含 `title` 與 `detail` 兩個字串欄位，說明考前與練習時最該注意的關鍵事項與可執行練習策略)
- data_reliability_note (字串，說明本次分析之資料量評估與建議累積筆數)
"""


def _run_learning_analysis_gemini(learning_summary_payload, settings, is_dry_run=0):
    """無狀態執行 AI 學習強弱項分析，回傳 (analysis_dict, in_tokens, out_tokens)。"""
    prompt_text = _build_learning_analysis_prompt(learning_summary_payload)
    estimated_in_tokens = max(500, len(prompt_text) // 2)
    counts = (learning_summary_payload.get('record_counts') or {}) if isinstance(learning_summary_payload, dict) else {}
    total_count = int(counts.get('total') or 0)
    interp_count = int(counts.get('interpreting') or 0)
    shadow_count = int(counts.get('shadowing') or 0)

    if is_dry_run:
        ist = (learning_summary_payload.get('interpreting_stats') or {}) if isinstance(learning_summary_payload, dict) else {}
        sst = (learning_summary_payload.get('shadowing_stats') or {}) if isinstance(learning_summary_payload, dict) else {}
        ko_avg = ist.get('ko_to_zh_avg')
        zh_avg = ist.get('zh_to_ko_avg')
        pron_avg = sst.get('pronunciation_avg')
        weak_list = sst.get('frequent_weak_words') or []
        top_weak = weak_list[0].get('word') if weak_list and isinstance(weak_list[0], dict) else "（暫無低於 50 分單字）"
        analysis_dict = {
            "overall_summary": f"目前共彙整 {total_count} 筆有效紀錄（口譯 {interp_count} 筆、跟讀 {shadow_count} 筆）。" + (
                f"韓翻中平均 {ko_avg} 分、中翻韓平均 {zh_avg} 分，" if (ko_avg is not None and zh_avg is not None) else ""
            ) + (f"跟讀發音綜合平均 {pron_avg} 分。" if pron_avg is not None else "整體練習方向明確，可透過針對性複習再拉高穩定度。"),
            "strengths": [
                {
                    "title": "基礎架構與語意掌握穩定",
                    "detail": "從近期練習得分來看，你對主要句意與段落邏輯的掌握具備一定基礎，能順利完成多數段落的錄音輸出。"
                },
                {
                    "title": "持續複習與雙軌練習習慣",
                    "detail": "能結合逐步口譯與影子跟讀紀錄累積數據，有助於同時強化聽解反應與韓語發音流暢度。"
                }
            ],
            "weaknesses": [
                {
                    "title": "高頻易錯單字與細部音素穩定度",
                    "detail": f"目前紀錄中需要優先留意如「{top_weak}」等易失分詞彙，建議搭配原檔男／女聲做單字對照回放，修正收音與連音細節。"
                },
                {
                    "title": "長句訊息完整度與目標語自然度",
                    "detail": "在資訊密度較高的段落中，容易出現次要修飾語漏譯或敬語句尾切換不夠果斷的情況。"
                }
            ],
            "attention_points": [
                {
                    "title": "考前優先複習高頻易錯單字清單",
                    "detail": "先針對低於 50 分的韓文單字反覆聽原檔並跟讀，直到最新得分穩定突破 80 分。"
                },
                {
                    "title": "口譯筆記聚焦「動詞句尾與轉折詞」",
                    "detail": "聽題時優先記下關鍵動詞、數字與語氣轉折，避免因為卡在單一專有名詞而漏掉後半句主旨。"
                },
                {
                    "title": "均衡練習韓翻中與中翻韓",
                    "detail": "若某個翻譯方向紀錄較少，考前建議補齊練習次數，確保雙向切換都能維持穩定語速與敬語準確度。"
                }
            ],
            "data_reliability_note": (
                f"目前共有 {total_count} 筆紀錄。" +
                ("樣本數仍偏少，建議至少累積 5 筆以上（含 3 筆口譯 + 2 筆跟讀），達 10 筆以上涵蓋不同主題時分析會最準確。" if total_count < 5 else "已達基本分析門檻；若持續累積至 10 筆以上並涵蓋雙向口譯與跟讀，趨勢判斷會更加精準。")
            )
        }
        return analysis_dict, estimated_in_tokens, 480

    gemini_key = (settings.get('gemini_api_key') or '').strip()
    payload = {
        "contents": [{"parts": [{"text": prompt_text}]}],
        "generationConfig": {
            "temperature": 0.25,
            "responseMimeType": "application/json",
            "maxOutputTokens": 4096,
            "thinkingConfig": {"thinkingLevel": "low"}
        }
    }
    resp_json = call_gemini_generate_content(
        gemini_key, payload, timeout=60, preferred_model=settings.get('gemini_model', 'gemini-3.8-flash')
    )
    analysis_dict = extract_gemini_json(resp_json)
    usage_meta = resp_json.get('usageMetadata', {})
    in_tokens = int(usage_meta.get('promptTokenCount') or estimated_in_tokens)
    out_tokens = int(usage_meta.get('candidatesTokenCount') or 0) + int(usage_meta.get('thoughtsTokenCount') or 0)
    if out_tokens == 0:
        out_tokens = 480
    return analysis_dict, in_tokens, out_tokens


def _build_learning_history_prompt_and_stats(cur, user_id):
    cur.execute("""
        SELECT s.id, s.topic_id, s.mode_type, s.translation_score AS score, s.ai_feedback, s.created_at,
               IFNULL(t.title, s.topic_id) AS topic_title,
               IFNULL(t.category, '未分類') AS category,
               IFNULL(t.direction, 'ko-to-zh') AS direction
        FROM interpreting_submissions s
        LEFT JOIN interpreting_topics t ON s.topic_id = t.topic_id
        WHERE s.user_id = ? AND s.is_deleted = 0
        ORDER BY s.created_at DESC, s.id DESC
        LIMIT 50
    """, (user_id,))
    interp_rows = cur.fetchall()

    cur.execute("""
        SELECT s.id, s.topic_id, s.pronunciation_score, s.accuracy_score, s.fluency_score, s.word_details, s.created_at,
               IFNULL(t.title, s.topic_id) AS topic_title,
               IFNULL(t.category, '未分類') AS category
        FROM shadowing_submissions s
        LEFT JOIN shadowing_topics t ON s.topic_id = t.topic_id
        WHERE s.user_id = ? AND s.is_deleted = 0
        ORDER BY s.created_at DESC, s.id DESC
        LIMIT 50
    """, (user_id,))
    shadow_rows = cur.fetchall()

    cur.execute("SELECT COUNT(*) FROM interpreting_submissions WHERE user_id = ? AND is_deleted = 0", (user_id,))
    interp_count = int(cur.fetchone()[0] or 0)
    cur.execute("SELECT COUNT(*) FROM shadowing_submissions WHERE user_id = ? AND is_deleted = 0", (user_id,))
    shadow_count = int(cur.fetchone()[0] or 0)
    total_count = interp_count + shadow_count

    ko_to_zh_scores = []
    zh_to_ko_scores = []
    interp_cat_stats = {}
    interp_excerpts = []
    for idx, r in enumerate(interp_rows):
        sc = float(r['score']) if r['score'] is not None else None
        d_key = (r['direction'] or 'ko-to-zh').lower()
        if sc is not None:
            if d_key == 'zh-to-ko':
                zh_to_ko_scores.append(sc)
            else:
                ko_to_zh_scores.append(sc)
            c_stat = interp_cat_stats.setdefault(r['category'], [])
            c_stat.append(sc)
        if idx < 12:
            try:
                fb = json.loads(r['ai_feedback'] or '{}')
                if not isinstance(fb, dict):
                    fb = {}
            except Exception:
                fb = {}
            interp_excerpts.append({
                "title": r['topic_title'],
                "category": r['category'],
                "direction": "中翻韓" if d_key == 'zh-to-ko' else "韓翻中",
                "score": round(sc, 1) if sc is not None else None,
                "omission": (fb.get('omission_error') or '')[:140],
                "grammar": (fb.get('grammar_correction') or '')[:140],
                "vocab": (fb.get('better_vocabulary') or '')[:100],
                "prosody": (fb.get('prosody_feedback') or '')[:100],
            })

    pron_scores, acc_scores, flu_scores, comp_scores, pros_scores = [], [], [], [], []
    shadow_cat_stats = {}
    word_freq = {}
    shadow_coach_notes = []
    for idx, r in enumerate(shadow_rows):
        if r['pronunciation_score'] is not None:
            pron_scores.append(float(r['pronunciation_score']))
            shadow_cat_stats.setdefault(r['category'], []).append(float(r['pronunciation_score']))
        if r['accuracy_score'] is not None:
            acc_scores.append(float(r['accuracy_score']))
        if r['fluency_score'] is not None:
            flu_scores.append(float(r['fluency_score']))
        try:
            raw_wd = json.loads(r['word_details'] or '[]')
        except Exception:
            raw_wd = []
        if isinstance(raw_wd, dict):
            w_list = raw_wd.get('words', [])
            if isinstance(raw_wd.get('completeness_score'), (int, float)):
                comp_scores.append(float(raw_wd['completeness_score']))
            if isinstance(raw_wd.get('prosody_score'), (int, float)):
                pros_scores.append(float(raw_wd['prosody_score']))
            gc = raw_wd.get('gemini_coaching')
            if isinstance(gc, dict) and len(shadow_coach_notes) < 5:
                shadow_coach_notes.append({
                    "title": r['topic_title'],
                    "weakness": (gc.get('weakness_diagnosis') or '')[:160]
                })
        else:
            w_list = raw_wd if isinstance(raw_wd, list) else []

        w_list = enrich_shadowing_words_labels(w_list)
        for w in w_list:
            if not isinstance(w, dict) or (w.get('error_type') or 'None') == 'Insertion':
                continue
            w_txt = (w.get('word') or '').strip()
            clean_w = re.sub(r'[?.,!~"\'「」『』()\[\]\s]', '', w_txt)
            if not clean_w:
                continue
            w_sc = float(w.get('score') or 0)
            st = word_freq.setdefault(clean_w, {"word": w_txt, "scores": [], "low_phonemes": {}})
            st["scores"].append(w_sc)
            if w_sc < 65:
                for p in (w.get('phonemes') or []):
                    pl = (p.get('phoneme') or '').strip()
                    if pl and float(p.get('score') or 100) < 60:
                        st["low_phonemes"][pl] = st["low_phonemes"].get(pl, 0) + 1

    weak_words_summary = []
    for st in word_freq.values():
        low_cnt = sum(1 for x in st["scores"] if x < 50)
        avg_w = round(sum(st["scores"]) / len(st["scores"]), 1)
        if low_cnt > 0 or avg_w < 65:
            top_ph = [k for k, _ in sorted(st["low_phonemes"].items(), key=lambda x: -x[1])[:3]]
            weak_words_summary.append({
                "word": st["word"],
                "attempts": len(st["scores"]),
                "low_50_count": low_cnt,
                "avg_score": avg_w,
                "weak_phonemes": top_ph
            })
    weak_words_summary.sort(key=lambda x: (-x["low_50_count"], x["avg_score"]))
    weak_words_summary = weak_words_summary[:18]

    def _avg(arr):
        return round(sum(arr) / len(arr), 1) if arr else None

    if total_count < 5:
        sufficiency_level = "low"
        sufficiency_label = "資料量偏少（僅供初步參考）"
    elif total_count >= 10 and interp_count >= 3 and shadow_count >= 2:
        sufficiency_level = "high"
        sufficiency_label = "資料量充足（分析具高參考價值）"
    else:
        sufficiency_level = "medium"
        sufficiency_label = "資料量已達基本門檻"

    learning_summary_payload = {
        "record_counts": {
            "total": total_count,
            "interpreting": interp_count,
            "shadowing": shadow_count,
            "ko_to_zh": len(ko_to_zh_scores),
            "zh_to_ko": len(zh_to_ko_scores),
            "sufficiency_level": sufficiency_level
        },
        "interpreting_stats": {
            "overall_avg": _avg(ko_to_zh_scores + zh_to_ko_scores),
            "ko_to_zh_avg": _avg(ko_to_zh_scores),
            "zh_to_ko_avg": _avg(zh_to_ko_scores),
            "by_category": {k: {"count": len(v), "avg": _avg(v)} for k, v in interp_cat_stats.items()},
            "recent_excerpts": interp_excerpts
        },
        "shadowing_stats": {
            "pronunciation_avg": _avg(pron_scores),
            "accuracy_avg": _avg(acc_scores),
            "fluency_avg": _avg(flu_scores),
            "completeness_avg": _avg(comp_scores),
            "prosody_avg": _avg(pros_scores),
            "by_category": {k: {"count": len(v), "avg": _avg(v)} for k, v in shadow_cat_stats.items()},
            "frequent_weak_words": weak_words_summary,
            "recent_coach_notes": shadow_coach_notes
        }
    }

    prompt_text = _build_learning_analysis_prompt(learning_summary_payload)
    estimated_in_tokens = max(500, len(prompt_text) // 2)
    return {
        "total_count": total_count,
        "interp_count": interp_count,
        "shadow_count": shadow_count,
        "sufficiency_level": sufficiency_level,
        "sufficiency_label": sufficiency_label,
        "learning_summary_payload": learning_summary_payload,
        "weak_words_summary": weak_words_summary,
        "prompt_text": prompt_text,
        "estimated_in_tokens": estimated_in_tokens,
    }

def _calc_history_credit_estimate(estimated_in_tokens, settings):
    out_min = 450
    out_max = 850
    in_rate = settings['gemini_input_rate_per_1k'] / 1000.0
    out_rate = settings['gemini_output_rate_per_1k'] / 1000.0
    est_min = math.ceil(estimated_in_tokens * in_rate + out_min * out_rate)
    est_max = math.ceil(estimated_in_tokens * in_rate + out_max * out_rate)
    return {
        "estimated_in_tokens": estimated_in_tokens,
        "estimated_out_tokens_min": out_min,
        "estimated_out_tokens_max": out_max,
        "estimated_credits_min": est_min,
        "estimated_credits_max": est_max,
    }

@app.route('/api/history/analyze_estimate')
@login_required
def estimate_learning_history_analysis():
    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    settings = get_system_settings()
    is_dry_run = bool(settings['dry_run_mode'])
    db = get_db()
    cur = db.cursor()
    ctx = _build_learning_history_prompt_and_stats(cur, current_user.id)
    if ctx["total_count"] == 0:
        return jsonify({"success": False, "error": "目前近 30 天內尚無任何口譯或跟讀練習紀錄"}), 400
    est = _calc_history_credit_estimate(ctx["estimated_in_tokens"], settings)
    return jsonify({
        "success": True,
        "dry_run": is_dry_run,
        "total_count": ctx["total_count"],
        "interp_count": ctx["interp_count"],
        "shadow_count": ctx["shadow_count"],
        "sufficiency_level": ctx["sufficiency_level"],
        "sufficiency_label": ctx["sufficiency_label"],
        "estimated_in_tokens": est["estimated_in_tokens"],
        "estimated_out_tokens_min": est["estimated_out_tokens_min"],
        "estimated_out_tokens_max": est["estimated_out_tokens_max"],
        "estimated_credits_min": est["estimated_credits_min"],
        "estimated_credits_max": est["estimated_credits_max"],
        "charged_credits_min": 0 if is_dry_run else est["estimated_credits_min"],
        "charged_credits_max": 0 if is_dry_run else est["estimated_credits_max"],
        "remaining_credits": rem_credits,
        "used_credits": used_credits,
        "credit_limit": credit_limit,
    })

@app.route('/api/history/analyze', methods=['POST'])
@login_required
def analyze_learning_history():
    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    settings = get_system_settings()
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    gemini_key = settings.get('gemini_api_key', '').strip()

    if not is_dry_run and not gemini_key:
        err_msg = (
            "目前已關閉 Dry Run 模擬測試模式，但管理員尚未在後台設定大型語言模型 API Key，無法執行 AI 學習分析。請至後台「系統總覽與設定」填入 API Key，或先開啟 Dry Run 模式。"
            if current_user.role == 'admin' else
            "系統目前暫時無法進行 AI 學習分析，請聯繫管理員協助處理。"
        )
        return jsonify({"success": False, "error": err_msg}), 400

    if not is_dry_run and credit_limit >= 0 and rem_credits <= 0:
        return jsonify({"success": False, "error": f"今日剩餘點數不足（目前剩餘 {rem_credits} 點），已暫停使用，隔日將自動恢復額度。"}), 403

    db = get_db()
    cur = db.cursor()

    ctx = _build_learning_history_prompt_and_stats(cur, current_user.id)
    total_count = ctx["total_count"]
    interp_count = ctx["interp_count"]
    shadow_count = ctx["shadow_count"]
    sufficiency_level = ctx["sufficiency_level"]
    sufficiency_label = ctx["sufficiency_label"]
    learning_summary_payload = ctx["learning_summary_payload"]
    weak_words_summary = ctx["weak_words_summary"]
    prompt_text = ctx["prompt_text"]
    estimated_in_tokens = ctx["estimated_in_tokens"]

    if total_count == 0:
        return jsonify({
            "success": False,
            "error": "目前近 30 天內尚無任何口譯或跟讀練習紀錄，無法進行 AI 分析。建議先完成至少 5 筆練習（含口譯與跟讀）後再使用此功能。"
        }), 400

    try:
        analysis_dict, in_tokens, out_tokens = _run_learning_analysis_gemini(
            learning_summary_payload, settings, is_dry_run=is_dry_run
        )
        if not is_dry_run:
            set_api_error_flag('gemini', '')
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        try:
            err_msg = json.loads(err_body).get('error', {}).get('message', str(e))
        except Exception:
            err_msg = err_body[:200] or str(e)
        if e.code in (402, 403, 429):
            set_api_error_flag('gemini', f"HTTP {e.code}: {err_msg[:160]}")
            db.commit()
        user_err = f"大型語言模型 API 呼叫失敗 ({e.code})：{err_msg}" if current_user.role == 'admin' else "系統目前暫時無法進行 AI 學習分析，請聯繫管理員協助處理。"
        return jsonify({"success": False, "error": user_err}), 400
    except Exception as e:
        user_err = f"AI 學習分析失敗：{str(e)}" if current_user.role == 'admin' else "系統目前暫時無法進行 AI 學習分析，請聯繫管理員協助處理。"
        return jsonify({"success": False, "error": user_err}), 400

    total_tokens = in_tokens + out_tokens
    actual_credits = math.ceil(
        in_tokens * (settings['gemini_input_rate_per_1k'] / 1000.0) +
        out_tokens * (settings['gemini_output_rate_per_1k'] / 1000.0)
    )
    charged_credits = 0 if is_dry_run else actual_credits

    if not is_dry_run and charged_credits > 0:
        cur.execute(
            "UPDATE users SET credits_used_today = credits_used_today + ?, tokens_used_today = tokens_used_today + ? WHERE id = ?",
            (charged_credits, total_tokens, current_user.id)
        )
        deduct_system_balance('gemini', charged_credits)

    action_label = "history_learning_analysis" + ("_dry_run" if is_dry_run else "")
    cur.execute("""
        INSERT INTO api_usage_logs (user_id, service_name, action_type, cost_units, credits_cost, status, is_dry_run)
        VALUES (?, 'gemini', ?, ?, ?, 'success', ?)
    """, (current_user.id, action_label, total_tokens, charged_credits, is_dry_run))

    cur.execute("""
        INSERT INTO learning_analysis_reports
            (user_id, total_count, interp_count, shadow_count, sufficiency_level, sufficiency_label, report_json, credits_cost, is_dry_run, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', 'localtime'))
    """, (
        current_user.id,
        total_count,
        interp_count,
        shadow_count,
        sufficiency_level,
        sufficiency_label,
        json.dumps(analysis_dict, ensure_ascii=False),
        charged_credits,
        is_dry_run,
    ))
    report_id = cur.lastrowid
    cur.execute("SELECT created_at FROM learning_analysis_reports WHERE id = ?", (report_id,))
    created_row = cur.fetchone()
    report_created_at = created_row['created_at'] if created_row else datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    db.commit()

    new_rem, new_used, new_lim = check_and_refresh_user_quota(current_user.id)
    return jsonify({
        "success": True,
        "report_id": report_id,
        "created_at": report_created_at,
        "dry_run": bool(is_dry_run),
        "credits_cost": charged_credits,
        "used_credits": new_used,
        "remaining_credits": new_rem,
        "credit_limit": new_lim,
        "data_stats": {
            "total_count": total_count,
            "interp_count": interp_count,
            "shadow_count": shadow_count,
            "sufficiency_level": sufficiency_level,
            "sufficiency_label": sufficiency_label,
        },
        "analysis": analysis_dict
    })

@app.route('/api/history/delete_analysis/<int:report_id>', methods=['POST'])
@login_required
def delete_learning_analysis_report(report_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("""
        UPDATE learning_analysis_reports
        SET is_deleted = 1, deleted_by = 'user', deleted_at = datetime('now'), purge_at = datetime('now', '+7 days')
        WHERE id = ? AND user_id = ?
    """, (report_id, current_user.id))
    db.commit()
    return jsonify({"success": True})

@app.route('/api/export_single_submission')
@login_required
def export_single_submission():
    mode = request.args.get('mode')
    sub_id = request.args.get('id')
    
    db = get_db()
    cur = db.cursor()
    table = 'interpreting_submissions' if mode == 'interpreting' else 'shadowing_submissions'
    
    if current_user.role == 'admin':
        cur.execute(f"SELECT * FROM {table} WHERE id = ?", (sub_id,))
    else:
        cur.execute(f"SELECT * FROM {table} WHERE id = ? AND user_id = ?", (sub_id, current_user.id))
    rec = cur.fetchone()
    if not rec:
        return "找不到該筆練習紀錄或無權限存取", 404
        
    source_texts = []
    target_text = ""
    topic_title = rec['topic_id']
    
    if mode == 'interpreting':
        cur.execute("SELECT title FROM interpreting_topics WHERE topic_id = ?", (rec['topic_id'],))
        trow = cur.fetchone()
        if trow and trow['title']: topic_title = trow['title']
        
        cur.execute("SELECT full_target_text FROM interpreting_segments WHERE id = ?", (rec['segment_id'],))
        seg = cur.fetchone()
        if seg: target_text = seg['full_target_text'] or "免譯文"
        cur.execute("SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (rec['segment_id'],))
        source_texts = [r['source_text'] for r in cur.fetchall()]
    else:
        cur.execute("SELECT title FROM shadowing_topics WHERE topic_id = ?", (rec['topic_id'],))
        trow = cur.fetchone()
        if trow and trow['title']: topic_title = trow['title']
        
        cur.execute("SELECT source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY start_time ASC", (rec['segment_id'],))
        source_texts = [r['source_text'] for r in cur.fetchall()]
        
    audio_base64 = ""
    if rec['audio_path']:
        full_audio_path = os.path.join(app.root_path, rec['audio_path'].lstrip('/'))
        if os.path.exists(full_audio_path):
            with open(full_audio_path, 'rb') as af:
                audio_base64 = base64.b64encode(af.read()).decode('utf-8')
                
    feedback_display = ""
    raw_fb = rec['ai_feedback'] if mode == 'interpreting' else rec['word_details']
    try:
        fb = json.loads(raw_fb or '{}')
        if isinstance(fb, dict):
            if 'gemini_coaching' in fb and fb['gemini_coaching']:
                gc = fb['gemini_coaching']
                feedback_display = f"<strong>AI 深度講評：</strong><br>{gc.get('overall_critique', '')}<br><br><strong>弱點口型診斷：</strong><br>{gc.get('weakness_diagnosis', '')}<br><br><strong>跟讀練習方針：</strong><br>{gc.get('action_plan', '')}"
            else:
                feedback_display = f"漏譯審查: {fb.get('omission_error', '-')}<br>文法建議: {fb.get('grammar_correction', '-')}<br>佳選詞彙: {fb.get('better_vocabulary', '-')}<br>語調評價: {fb.get('prosody_feedback', '-')}"
        elif isinstance(fb, list):
            words_str = " ".join([f"{w.get('word')}({w.get('score')}分)" for w in fb])
            feedback_display = f"單字發音詳情: {words_str}"
    except Exception:
        feedback_display = raw_fb or "無詳細講評"
        
    score_html = ""
    if mode == 'interpreting':
        score_html = f"<span class='score'>{rec['translation_score']} 分</span>"
    else:
        comp_disp = '-'
        pros_disp = '-'
        try:
            _wd = json.loads(rec['word_details'] or '{}')
            if isinstance(_wd, dict):
                comp_disp = _wd.get('completeness_score', '-')
                pros_disp = _wd.get('prosody_score', '-')
        except Exception:
            pass
        score_html = f"<span class='score'>{rec['pronunciation_score']} 分</span> <span style='font-size:15px; color:#64748b; margin-left:15px;'>準確度: {rec['accuracy_score']} 分 | 流暢度: {rec['fluency_score']} 分 | 完整度: {comp_disp} 分 | 韻律語調: {pros_disp}{' 分' if isinstance(pros_disp, (int, float)) else ''}</span>"
        
    audio_player_html = f'<audio controls src="data:audio/wav;base64,{audio_base64}" style="width: 100%; margin-top: 10px;"></audio>' if audio_base64 else '<p style="color:#888;">無錄音音檔</p>'
    
    html_content = f"""<!DOCTYPE html>
    <html lang="zh-Hant">
    <head>
        <meta charset="UTF-8">
        <title>韓譯札記 HanYeok Studio - 練習成果存檔 ({topic_title})</title>
        <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #E8ECEB; padding: 25px; color: #2D3E4E; }}
            .container {{ max-width: 780px; margin: 0 auto; background: #fff; padding: 30px; border-radius: 12px; border: 1px solid #8CBDB9; box-shadow: 0 4px 14px rgba(45,62,78,0.08); }}
            h2 {{ margin-top: 0; color: #2D3E4E; border-bottom: 2px solid #8CBDB9; padding-bottom: 10px; }}
            .section {{ margin-top: 20px; padding: 15px; background: #E8ECEB; border-radius: 8px; }}
            .label {{ font-weight: bold; color: #2D3E4E; display: block; margin-bottom: 5px; }}
            .score {{ font-size: 26px; font-weight: bold; color: #E09E50; }}
            footer {{ text-align: center; margin-top: 24px; font-size: 13px; color: #2D3E4E; opacity: 0.8; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h2>韓譯札記 HanYeok Studio — 練習成果存檔報告</h2>
            <p><strong>使用者:</strong> {current_user.username} | <strong>教材主題:</strong> {topic_title} | <strong>提交時間:</strong> {rec['created_at']}</p>
            <div class="section">
                <span class="label">AI 評估得分:</span>
                {score_html}
            </div>
            <div class="section">
                <span class="label">使用者錄音回放 (離線可播):</span>
                {audio_player_html}
            </div>
            <div class="section">
                <span class="label">段落原文文檔:</span>
                <p style="white-space: pre-wrap; margin: 0;">{" ".join(source_texts) or '無原文文檔'}</p>
            </div>
            {f'<div class="section"><span class="label">標準參考譯文:</span><p style="white-space: pre-wrap; margin: 0;">{target_text}</p></div>' if mode == 'interpreting' else ''}
            <div class="section">
                <span class="label">AI 評估講評與反饋:</span>
                <div style="line-height: 1.6;">{feedback_display}</div>
            </div>
            <footer>© 2026 韓譯札記 HanYeok Studio（hangsin.info）All Rights Reserved.</footer>
        </div>
    </body>
    </html>"""
    
    # 支援 RFC 5987 / RFC 6266 標準 HTTP 標頭，徹底解決 Safari 與中文檔名下載相容性問題
    safe_ascii = f"practice_{rec['id']}_{datetime.date.today().strftime('%Y%m%d')}.html"
    safe_utf8 = urllib.parse.quote(f"練習成果_{topic_title}_{datetime.date.today().strftime('%Y%m%d')}.html")
    headers = {
        "Content-Disposition": f'attachment; filename="{safe_ascii}"; filename*=UTF-8\'\'{safe_utf8}'
    }
    return Response(html_content, mimetype="text/html; charset=utf-8", headers=headers)

@app.route('/api/export_my_history_zip')
@login_required
def export_my_history_zip():
    cleanup_expired_submissions_and_files()
    db = get_db()
    cur = db.cursor()
    
    cur.execute("""
        SELECT '口譯' AS mode_title, 'interpreting' AS mode, id, topic_id, segment_id, audio_path, translation_score AS score, ai_feedback, created_at
        FROM interpreting_submissions WHERE user_id = ? AND is_deleted = 0
        UNION ALL
        SELECT '跟讀' AS mode_title, 'shadowing' AS mode, id, topic_id, segment_id, audio_path, pronunciation_score AS score, word_details AS ai_feedback, created_at
        FROM shadowing_submissions WHERE user_id = ? AND is_deleted = 0
        ORDER BY created_at DESC
    """, (current_user.id, current_user.id))
    records = cur.fetchall()
    
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        index_lines = [f"# {current_user.username} 的練習總成果清單\n匯出時間: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"]
        
        for idx, r in enumerate(records):
            folder_name = f"record_{idx+1}_{r['topic_id']}"
            index_lines.append(f"{idx+1}. [{r['mode_title']}] 題組: {r['topic_id']} | 分數: {r['score']} | 提交時間: {r['created_at']}")
            
            if r['audio_path']:
                phys_path = os.path.join(app.root_path, r['audio_path'].lstrip('/'))
                if os.path.exists(phys_path):
                    ext = os.path.splitext(phys_path)[1] or '.wav'
                    zf.write(phys_path, arcname=f"{folder_name}/student_recording{ext}")
                    
            source_text = ""
            target_text = ""
            if r['mode'] == 'interpreting':
                cur.execute("SELECT full_target_text FROM interpreting_segments WHERE id = ?", (r['segment_id'],))
                srow = cur.fetchone()
                if srow: target_text = srow['full_target_text'] or ""
                cur.execute("SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (r['segment_id'],))
                source_text = " ".join([row['source_text'] for row in cur.fetchall()])
            else:
                cur.execute("SELECT source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY start_time ASC", (r['segment_id'],))
                source_text = " ".join([row['source_text'] for row in cur.fetchall()])
                
            info_txt = f"""題組代號: {r['topic_id']}
練習模式: {r['mode_title']}
提交時間: {r['created_at']}
得分: {r['score']} 分

[段落原文文檔]
{source_text}

[標準參考譯文]
{target_text}

[AI 講評詳細]
{r['ai_feedback']}
"""
            zf.writestr(f"{folder_name}/details.txt", info_txt)
            
        zf.writestr("summary.txt", "\n".join(index_lines))
        
    zip_buffer.seek(0)
    zip_filename = f"records_bundle_{current_user.username}_{datetime.date.today().strftime('%Y%m%d')}.zip"
    return send_file(zip_buffer, mimetype="application/zip", as_attachment=True, download_name=zip_filename)

@app.route('/api/cleanup_temp_sentences', methods=['POST'])
@login_required
def cleanup_temp_sentences():
    payload = request.get_json(silent=True) or {}
    paths = payload.get('audio_urls') or []
    if not isinstance(paths, list):
        return jsonify({"success": False, "error": "無效的參數"}), 400
    sub_dir = os.path.abspath(app.config['SUBMISSION_FOLDER'])
    prefix = f"rec_u{current_user.id}_"
    db = get_db()
    cur = db.cursor()
    for p in paths[:50]:
        if not isinstance(p, str) or not p.startswith('/static/uploads/submissions/'):
            continue
        rel = p[len('/static/uploads/submissions/'):]
        fname = os.path.basename(rel)
        # 僅允許刪除本人暫存檔，嚴格防範路徑穿越與跨帳號刪檔
        if not fname or fname != rel or '..' in fname or '/' in rel or '\\' in rel or not fname.startswith(prefix):
            continue
        phys_path = os.path.abspath(os.path.join(sub_dir, fname))
        if not phys_path.startswith(sub_dir + os.sep):
            continue
        # 若已被正式提交引用則不得刪除
        audio_url = f"/static/uploads/submissions/{fname}"
        ref1 = cur.execute("SELECT 1 FROM interpreting_submissions WHERE audio_path = ? LIMIT 1", (audio_url,)).fetchone()
        ref2 = cur.execute("SELECT 1 FROM shadowing_submissions WHERE audio_path = ? LIMIT 1", (audio_url,)).fetchone()
        if ref1 or ref2:
            continue
        if os.path.exists(phys_path):
            try:
                os.remove(phys_path)
            except Exception:
                pass
    return jsonify({"success": True})

# ==================== 16kHz WAV 即時暫存 API ====================

@app.route('/api/save_temp_recording', methods=['POST'])
@login_required
def save_temp_recording():
    audio_file = request.files.get('audio')
    if not audio_file:
        return jsonify({"success": False, "error": "未接收到音訊資料"}), 400
        
    timestamp = time.strftime('%Y%m%d_%H%M%S')
    rand_str = os.urandom(3).hex()
    filename = f"rec_u{current_user.id}_{timestamp}_{rand_str}.wav"
    filepath = os.path.join(app.config['SUBMISSION_FOLDER'], filename)
    audio_file.save(filepath)
    
    file_size = os.path.getsize(filepath)
    audio_url = f"/static/uploads/submissions/{filename}"
    
    return jsonify({
        "success": True,
        "audio_url": audio_url,
        "file_size": file_size,
        "filename": filename
    })

# ==================== 前台教材與段落資料 API ====================

@app.route('/api/interpreting/<path:topic_id>')
@login_required
def get_interpreting_topic(topic_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM interpreting_topics WHERE topic_id = ?", (topic_id,))
    topic = cur.fetchone()
    if not topic:
        return jsonify({"success": False, "error": "找不到該口譯題組"}), 404
    if not _is_topic_visible_to_current_user(topic['visibility'] if 'visibility' in topic.keys() else 'class'):
        return jsonify({"success": False, "error": "您目前的帳號群組無權限檢視此題目"}), 403
    
    cur.execute("SELECT * FROM interpreting_segments WHERE topic_id = ? ORDER BY segment_index ASC", (topic_id,))
    segments = cur.fetchall()
    
    initial_segment = None
    sentences = []
    if segments:
        initial_segment = dict(segments[0])
        cur.execute("SELECT * FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (initial_segment['id'],))
        sentences = [dict(s) for s in cur.fetchall()]
        
    cur.execute("SELECT is_bookmarked, note FROM user_topic_notes WHERE user_id = ? AND topic_id = ?", (current_user.id, topic_id))
    note_row = cur.fetchone()

    topic_dict = dict(topic)
    topic_dict.pop('author_name', None)
    return jsonify({
        "success": True,
        "topic": topic_dict,
        "segments": [dict(seg) for seg in segments],
        "current_segment": initial_segment,
        "sentences": sentences,
        "is_bookmarked": bool(note_row['is_bookmarked']) if note_row else False,
        "user_note": note_row['note'] if note_row else ''
    })

@app.route('/api/topic_note', methods=['POST'])
@login_required
def save_topic_note():
    data = request.get_json(silent=True) or request.form
    topic_id = (data.get('topic_id') or '').strip()
    if not topic_id:
        return jsonify({"success": False, "error": "缺少題組代號"}), 400

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT visibility FROM interpreting_topics WHERE topic_id = ?", (topic_id,))
    t_vis_row = cur.fetchone()
    if not t_vis_row:
        cur.execute("SELECT visibility FROM shadowing_topics WHERE topic_id = ?", (topic_id,))
        t_vis_row = cur.fetchone()
    if t_vis_row and not _is_topic_visible_to_current_user(t_vis_row['visibility']):
        return jsonify({"success": False, "error": "您目前的帳號群組無權限檢視此題目"}), 403
    cur.execute("SELECT is_bookmarked, note FROM user_topic_notes WHERE user_id = ? AND topic_id = ?", (current_user.id, topic_id))
    existing = cur.fetchone()

    if 'is_bookmarked' in data:
        val = data.get('is_bookmarked')
        is_bookmarked = 1 if (val is True or str(val).lower() in ('1', 'true', 'on')) else 0
    elif data.get('toggle_bookmark'):
        is_bookmarked = 0 if (existing and existing['is_bookmarked']) else 1
    else:
        is_bookmarked = existing['is_bookmarked'] if existing else 0

    note = data.get('note') if 'note' in data else (existing['note'] if existing else '')
    note = (note or '').strip()

    cur.execute("""
        INSERT INTO user_topic_notes (user_id, topic_id, is_bookmarked, note, updated_at)
        VALUES (?, ?, ?, ?, datetime('now'))
        ON CONFLICT(user_id, topic_id) DO UPDATE SET
            is_bookmarked = excluded.is_bookmarked,
            note = excluded.note,
            updated_at = datetime('now')
    """, (current_user.id, topic_id, is_bookmarked, note))
    db.commit()
    return jsonify({"success": True, "is_bookmarked": bool(is_bookmarked), "note": note})

@app.route('/api/interpreting/segment/<int:segment_id>')
@login_required
def get_interpreting_segment(segment_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM interpreting_segments WHERE id = ?", (segment_id,))
    seg = cur.fetchone()
    if not seg:
        return jsonify({"success": False, "error": "找不到該段落"}), 404
    cur.execute("SELECT visibility FROM interpreting_topics WHERE topic_id = ?", (seg['topic_id'],))
    t_vis_row = cur.fetchone()
    if t_vis_row and not _is_topic_visible_to_current_user(t_vis_row['visibility']):
        return jsonify({"success": False, "error": "您目前的帳號群組無權限檢視此題目"}), 403
        
    cur.execute("SELECT * FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (segment_id,))
    sentences = cur.fetchall()
    return jsonify({
        "success": True,
        "segment": dict(seg),
        "sentences": [dict(s) for s in sentences]
    })

def _enrich_shadowing_segment_dict(seg_row):
    d = dict(seg_row)
    for key in ('word_timings', 'male_word_timings', 'male_sentence_timings'):
        raw_val = d.get(key)
        if isinstance(raw_val, str) and raw_val.strip():
            try:
                d[key] = json.loads(raw_val)
            except Exception:
                d[key] = []
        elif not isinstance(raw_val, list):
            d[key] = []
    d['male_audio_path'] = d.get('male_audio_path') or ''
    return d

@app.route('/api/shadowing/<path:topic_id>')
@login_required
def get_shadowing_topic(topic_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM shadowing_topics WHERE topic_id = ?", (topic_id,))
    topic = cur.fetchone()
    if not topic:
        return jsonify({"success": False, "error": "找不到該跟讀題組"}), 404
    if not _is_topic_visible_to_current_user(topic['visibility'] if 'visibility' in topic.keys() else 'class'):
        return jsonify({"success": False, "error": "您目前的帳號群組無權限檢視此題目"}), 403
        
    cur.execute("SELECT * FROM shadowing_segments WHERE topic_id = ? ORDER BY segment_index ASC", (topic_id,))
    segments = cur.fetchall()
    
    initial_segment = None
    sentences = []
    if segments:
        initial_segment = _enrich_shadowing_segment_dict(segments[0])
        cur.execute("SELECT * FROM shadowing_sentences WHERE segment_id = ? ORDER BY order_index ASC, start_time ASC", (initial_segment['id'],))
        sentences = [dict(s) for s in cur.fetchall()]
        
    topic_dict = dict(topic)
    topic_dict.pop('author_name', None)
    return jsonify({
        "success": True,
        "topic": topic_dict,
        "segments": [_enrich_shadowing_segment_dict(seg) for seg in segments],
        "current_segment": initial_segment,
        "sentences": sentences
    })

@app.route('/api/shadowing/segment/<int:segment_id>')
@login_required
def get_shadowing_segment(segment_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM shadowing_segments WHERE id = ?", (segment_id,))
    seg = cur.fetchone()
    if not seg:
        return jsonify({"success": False, "error": "找不到該段落"}), 404
    cur.execute("SELECT visibility FROM shadowing_topics WHERE topic_id = ?", (seg['topic_id'],))
    t_vis_row = cur.fetchone()
    if t_vis_row and not _is_topic_visible_to_current_user(t_vis_row['visibility']):
        return jsonify({"success": False, "error": "您目前的帳號群組無權限檢視此題目"}), 403
        
    cur.execute("SELECT * FROM shadowing_sentences WHERE segment_id = ? ORDER BY order_index ASC, start_time ASC", (segment_id,))
    sentences = cur.fetchall()
    return jsonify({
        "success": True,
        "segment": _enrich_shadowing_segment_dict(seg),
        "sentences": [dict(s) for s in sentences]
    })

@app.route('/api/navigate/<string:mode>/<path:current_topic_id>')
@login_required
def navigate_topic(mode, current_topic_id):
    direction = request.args.get('dir', 'next')
    table = 'interpreting_topics' if mode == 'interpreting' else 'shadowing_topics'
    
    db = get_db()
    cur = db.cursor()
    vis_sql, vis_params = _visibility_sql_clause()
    cur.execute(f"SELECT topic_id FROM {table} WHERE {vis_sql} ORDER BY rowid ASC", tuple(vis_params))
    all_topics = [row['topic_id'] for row in cur.fetchall()]
    
    if current_topic_id not in all_topics:
        return jsonify({"success": False, "error": "當前題組無效"}), 400
        
    curr_idx = all_topics.index(current_topic_id)
    target_idx = curr_idx - 1 if direction == 'prev' else curr_idx + 1
    
    if 0 <= target_idx < len(all_topics):
        return jsonify({"success": True, "target_topic_id": all_topics[target_idx]})
    return jsonify({"success": False, "has_more": False, "error": "已經是最後一題了"})

# ==================== AI 評估提交與乾模式終端機格式打印 ====================

def _get_ffmpeg_bin():
    p = shutil.which("ffmpeg")
    if p:
        return p
    try:
        import imageio_ffmpeg
        exe = imageio_ffmpeg.get_ffmpeg_exe()
        if exe and os.path.exists(exe) and os.access(exe, os.X_OK):
            return exe
    except Exception:
        pass
    for cand in [
        os.path.join(APP_DIR, "bin", "ffmpeg"),
        os.path.expanduser("~/bin/ffmpeg"),
        "/usr/bin/ffmpeg",
        "/usr/local/bin/ffmpeg",
    ]:
        for m in glob.glob(cand):
            if os.path.exists(m) and os.access(m, os.X_OK):
                return m
    return None

def _get_audio_duration_sec(file_path, fallback_bytes=0):
    if file_path and os.path.exists(file_path):
        try:
            with wave.open(file_path, 'rb') as wf:
                fr = wf.getframerate()
                if fr > 0:
                    return wf.getnframes() / float(fr)
        except Exception:
            pass
    return (fallback_bytes or 0) / 48000.0

def prepare_gemini_audio_part(wav_full_path):
    ffmpeg_bin = None if os.path.exists('/usr/bin/afconvert') else _get_ffmpeg_bin()
    if os.path.exists('/usr/bin/afconvert') or ffmpeg_bin:
        tmp_m4a = None
        try:
            fd, tmp_m4a = tempfile.mkstemp(suffix='.m4a')
            os.close(fd)
            if os.path.exists('/usr/bin/afconvert'):
                cmd = ['/usr/bin/afconvert', '-f', 'm4af', '-d', 'aac', '-b', '64000', '-c', '1', wav_full_path, tmp_m4a]
            else:
                cmd = [ffmpeg_bin, '-y', '-i', wav_full_path, '-c:a', 'aac', '-b:a', '64k', '-ac', '1', tmp_m4a]
            res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            if res.returncode == 0 and os.path.exists(tmp_m4a) and os.path.getsize(tmp_m4a) > 256:
                with open(tmp_m4a, 'rb') as mf:
                    return 'audio/mp4', base64.b64encode(mf.read()).decode('ascii')
        except Exception:
            pass
        finally:
            if tmp_m4a and os.path.exists(tmp_m4a):
                try:
                    os.remove(tmp_m4a)
                except Exception:
                    pass
    with open(wav_full_path, 'rb') as af:
        return 'audio/wav', base64.b64encode(af.read()).decode('ascii')

def call_gemini_generate_content(gemini_key, payload, timeout=60, preferred_model='gemini-3.8-flash'):
    primary = (preferred_model or 'gemini-3.8-flash').strip()
    models_to_try = [primary]
    for fallback in ['gemini-3.6-flash', 'gemini-3.5-flash-lite', 'gemini-4-hydrogen']:
        if fallback not in models_to_try:
            models_to_try.append(fallback)
    last_err = None
    retryable_codes = (404, 429, 500, 502, 503, 504)
    for idx, model_name in enumerate(models_to_try):
        model_payload = dict(payload)
        gen_cfg = dict(model_payload.get('generationConfig') or {})
        if 'thinkingConfig' in gen_cfg and 'flash-lite' in model_name:
            gen_cfg['thinkingConfig'] = {"thinkingLevel": "minimal"}
        model_payload['generationConfig'] = gen_cfg
        req_data = json.dumps(model_payload).encode('utf-8')

        attempt_timeout = min(timeout, 45) if (idx == 0 and len(models_to_try) > 1) else timeout
        gemini_url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={gemini_key}"
        max_attempts = 2 if idx == 0 else 1
        for attempt in range(max_attempts):
            req = urllib.request.Request(gemini_url, data=req_data, headers={'Content-Type': 'application/json'}, method='POST')
            try:
                with urllib.request.urlopen(req, timeout=attempt_timeout, context=SSL_CONTEXT) as response:
                    if idx > 0:
                        print(f"[Gemini Fallback] 主模型過載或無法使用，已自動切換至 {model_name}")
                    return json.loads(response.read().decode('utf-8'))
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code in (429, 503) and attempt < max_attempts - 1:
                    time.sleep(0.8)
                    continue
                if e.code in retryable_codes and idx < len(models_to_try) - 1:
                    print(f"[Gemini Fallback] 模型 {model_name} 回傳 HTTP {e.code}，自動嘗試下一個備援模型...")
                    break
                raise
            except (TimeoutError, socket.timeout, urllib.error.URLError) as e:
                last_err = e
                is_timeout = isinstance(e, (TimeoutError, socket.timeout)) or (
                    isinstance(e, urllib.error.URLError) and isinstance(getattr(e, 'reason', None), (TimeoutError, socket.timeout))
                ) or ('timed out' in str(e).lower())
                if is_timeout and idx < len(models_to_try) - 1:
                    print(f"[Gemini Fallback] 模型 {model_name} 連線/讀取逾時 ({e})，自動切換下一個備援模型...")
                    break
                raise
    if last_err:
        raise last_err

def extract_gemini_json(resp_json):
    candidates = resp_json.get('candidates') or []
    if not candidates:
        raise ValueError("模型未回傳有效的評分內容")
    finish_reason = candidates[0].get('finishReason', '')
    parts = (candidates[0].get('content') or {}).get('parts') or []
    text_candidates = []
    for p in parts:
        if not p.get('thought') and p.get('text'):
            text_candidates.append(p['text'])
    if not text_candidates:
        for p in parts:
            if p.get('text'):
                text_candidates.append(p['text'])
    for raw_text in reversed(text_candidates):
        cleaned = raw_text.strip()
        if cleaned.startswith('```'):
            cleaned = re.sub(r'^```(?:json)?\s*', '', cleaned, flags=re.IGNORECASE)
            cleaned = re.sub(r'\s*```$', '', cleaned)
        variants = [cleaned, re.sub(r',\s*([}\]])', r'\1', cleaned)]
        match = re.search(r'\{[\s\S]*\}', cleaned)
        if match:
            m_str = match.group(0)
            variants.append(m_str)
            variants.append(re.sub(r',\s*([}\]])', r'\1', m_str))
        for cand_str in variants:
            try:
                parsed = json.loads(cand_str, strict=False)
                if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                    return parsed[0]
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                continue
    raw_snippet = (text_candidates[-1][:300] if text_candidates else '').replace('\n', ' ')
    print(f"[GeminiJSONError] finishReason={finish_reason} raw_snippet={raw_snippet}")
    if finish_reason == 'MAX_TOKENS':
        raise ValueError("模型輸出超過長度上限導致 JSON 截斷")
    raise ValueError("無法解析模型回傳之 JSON 格式")

def _normalize_feedback_text(val):
    """將模型回傳的講評欄位正規化為單一純文字字串，避免 list/dict 造成前端或切片異常。"""
    if val is None:
        return ''
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, list):
        parts = []
        for idx, item in enumerate(val, start=1):
            if isinstance(item, dict):
                vals = [str(v).strip() for v in item.values() if v is not None and str(v).strip()]
                if vals:
                    parts.append(f"{idx}. " + " — ".join(vals))
            elif item is not None and str(item).strip():
                parts.append(str(item).strip())
        return "\n".join(parts)
    if isinstance(val, dict):
        vals = [f"{k}: {str(v).strip()}" for k, v in val.items() if v is not None and str(v).strip()]
        return "\n".join(vals)
    return str(val).strip()

def _grade_interpreting_two_stage(wav_full_path, direction, source_ref_text, target_ref_text, settings, is_dry_run=0, estimated_tokens=1000):
    """兩階段隔離口譯評分核心（階段一純音檔盲聽寫＋語調分析、階段二純文字對照評分），供網頁版與桌面代理共用。"""
    direction = 'zh-to-ko' if (direction or '').strip().lower() == 'zh-to-ko' else 'ko-to-zh'
    if direction == 'zh-to-ko':
        step1_prompt = """你是一位嚴謹的韓語語音聽寫與語調分析專家。
請仔細聆聽這段音檔，完成以下兩項任務，並嚴格以 JSON 回傳：
1. `spoken_transcript`（韓文逐字稿）：請**逐字誠實聽寫**說話者在音檔中實際說出的韓語內容，**務必完整保留所有口吃、卡頓、重複字、半截音節與自我修正**（不可自動平滑掉）；若夾雜中文詞彙請照實寫出。若某些音節有明顯口音偏差或發音不標準，請照實際聽感寫出。**絕對不可腦補未說出的句子**；若音檔為空白靜音、純雜音、或說話者只唸中文未口譯成韓語，請填「（未偵測到有效的韓語口譯內容）」。
2. `prosody_feedback`（繁體中文，語調與感情評價）：請直接依據音檔的聲音細節，誠實分析說話者的韓語語調高低起伏、抑揚頓挫、情緒態度與語氣張力、連音與音變自然度、語速與停頓節奏、疑似發音偏誤處（若有，請具體舉出聽到的音近表現），以及口說自信度。

請回傳合法 JSON 物件，包含 `spoken_transcript` 與 `prosody_feedback` 兩個欄位，兩個欄位值皆須為單一純文字字串。"""
    else:
        step1_prompt = """你是一位嚴謹的繁體中文語音聽寫與語調分析專家。
請仔細聆聽這段音檔，完成以下兩項任務，並嚴格以 JSON 回傳：
1. `spoken_transcript`（繁體中文逐字稿）：請**逐字誠實聽寫**說話者在音檔中實際說出的繁體中文內容，**務必完整保留所有猶豫贅詞、口吃、重複字、半截詞彙與自我修正**（不可自動平滑掉）。**在不改變實際發音語意的前提下，請依中文語境選擇正確用字，避免產生無意義的同音錯別字**。**絕對不可腦補未說出的句子**；若音檔為空白靜音、純雜音、或說話者只唸韓文未口譯成中文，請填「（未偵測到有效的中文口譯內容）」。
2. `prosody_feedback`（繁體中文，語調與感情評價）：請直接依據音檔的聲音細節，誠實分析說話者的聲音語調起伏、情感溫度、語氣轉折傳達、咬字清晰度、換氣斷句與專業自信度。

請回傳合法 JSON 物件，包含 `spoken_transcript` 與 `prosody_feedback` 兩個欄位，兩個欄位值皆須為單一純文字字串。"""

    def build_step2_grading_prompt(spoken_text):
        if direction == 'zh-to-ko':
            return f"""你是一位專業的韓文逐步口譯期末考評審考官。本場口譯方向為【中翻韓】。
以下提供「使用者口譯錄音的實測逐字稿」，請將其與【原音題目原文（中文）】及【標準參考譯文（韓文）】進行嚴格比對與評分。

【使用者實際口譯逐字稿（來自音檔盲聽寫）】：
{spoken_text}

【原音題目原文（中文）】：
{source_ref_text or '（未提供原文逐字稿）'}

【標準參考譯文（韓文）】：
{target_ref_text or '（未提供參考譯文，請依據中文原文評估並生成標準韓文示範譯文）'}

【防呆與誠信評分原則】：
1. 若逐字稿顯示「（未偵測到有效的韓語口譯內容）」、空白或僅有少數無關詞彙，`translation_score` 必須給予 0 至 20 分，並在 `omission_error` 明確指出未偵測到有效口譯。
2. **重要（口譯音檔限制）**：本逐字稿來自語音盲聽寫，**絕不可出現「拼寫錯誤」「拼寫筆誤」「打錯字」等字眼**。若逐字稿中出現異常韓字，請判斷是否為「疑似發音偏差／口音誤差」或「語音辨識轉寫誤差」，改以「疑似發音偏差（聽感接近 X，建議確認是否準確發出 Y）」提醒，**切勿將單純發音誤差或轉寫誤差重複當作文法錯誤或漏譯扣分**。
3. **勿腦補否定語意**：若異常詞彙未出現明確的韓語否定詞幹（如 `안`、`못`、`-지 않-`），切勿將不完整的詞尾或轉寫誤差解讀為否定語意，請直接歸類為語尾不完整或轉寫誤差。
4. 評分配比（滿分 100 分）：訊息完整度與關鍵詞精準度佔 50 分、韓語敬語格式體（하십시오체/해요체）與助詞語法正確度佔 30 分、表達自然度佔 20 分。

請務必以合法 JSON 物件回傳，**所有文字欄位皆須為單一純文字字串，禁止回傳陣列（array）或巢狀物件（object）**（多點建議請用 `1. ...`、`2. ...` 換行呈現）。除韓語示範詞句與 `polished_text` 使用韓文外，講評欄位一律使用**繁體中文**撰寫，包含下列 5 個欄位：
- translation_score (整數 0-100)
- omission_error (單一字串，**請從第一句逐句核對至最後一句**，特別留意時間、地點、動作詞與邏輯轉折之漏譯或誤譯；若無漏譯請填「原意傳達完整，無重大漏譯」)
- grammar_correction (單一字串，針對使用者逐字稿中的韓語敬語格式體、助詞搭配、連接詞尾、句尾時態與中式韓語提出具體修正；除單句外，請額外檢查整段是否有重複出現的句型、口吃停頓、半截重複音或過於鬆散的口語銜接。若僅有疑似發音偏差，請另標註「發音提醒」而勿稱為拼寫錯誤)
- better_vocabulary (單一字串，**請至少提供 4 組**高於基礎口語層次、符合正式口譯場合的高級韓語詞彙或慣用搭配（含正式書面語或精確動詞替換），**避免推薦網路流行語或縮略語**，並附繁體中文對照與簡短適用情境)
- polished_text (單一字串，符合正式場合之完整地道韓文示範譯文)"""
        return f"""你是一位專業的韓文逐步口譯期末考評審考官。本場口譯方向為【韓翻中】。
以下提供「使用者口譯錄音的實測逐字稿」，請將其與【原音題目原文（韓文）】及【標準參考譯文（繁體中文）】進行嚴格比對與評分。

【使用者實際口譯逐字稿（來自音檔盲聽寫）】：
{spoken_text}

【原音題目原文（韓文）】：
{source_ref_text or '（未提供原文逐字稿）'}

【標準參考譯文（繁體中文）】：
{target_ref_text or '（未提供參考譯文，請依據韓文原文評估並生成標準繁體中文示範譯文）'}

【防呆與誠信評分原則】：
1. 若逐字稿顯示「（未偵測到有效的中文口譯內容）」、空白或僅有少數無關詞彙，`translation_score` 必須給予 0 至 20 分，並在 `omission_error` 明確指出未偵測到有效口譯。
2. **重要（忽略聽寫同音錯字）**：本逐字稿來自語音盲聽寫，**請務必忽略明顯的中文同音錯別字**，**絕不可將同音錯字視為口誤、漏譯、誤譯或文法錯誤扣分，也不要在講評中糾正這些錯別字**。
3. 評分配比（滿分 100 分）：韓語原音聽解精確度與訊息完整度佔 50 分、中文母語語序通順度與修辭精煉度佔 30 分、語意準確與專業度佔 20 分。

請務必以合法 JSON 物件回傳，**所有文字欄位皆須為單一純文字字串，禁止回傳陣列（array）或巢狀物件（object）**（多點建議請用 `1. ...`、`2. ...` 換行呈現）。所有欄位一律使用**繁體中文**撰寫（分析韓文原文考點時可附上韓文詞彙對照），包含下列 5 個欄位：
- translation_score (整數 0-100)
- omission_error (單一字串，**請從第一句逐句核對至最後一句**，特別留意時間、地點、動作詞、專有名詞之聽解漏譯、誤譯與過度腦補增譯；若完整掌握請填「韓語原音要點完整掌握，無重大漏譯」)
- grammar_correction (單一字串，除單句修正外，**請務必檢查整段是否有重複出現的相同句型／詞彙**、過多口語贅詞、口吃卡頓或韓式中文語序，並提供更精煉的替代句型)
- better_vocabulary (單一字串，**請至少提供 4 組**更專業精確的繁體中文口譯術語、四字格成語或正式得體的在地表達對照，**避免網路流行語或縮略語**，並附韓文原詞與使用情境)
- polished_text (單一字串，潤飾後之典雅流暢繁體中文示範譯文)"""

    if is_dry_run:
        if direction == 'zh-to-ko':
            ai_feedback_dict = {
                "spoken_transcript": "안녕하십니까? 바쁘신 와중에 오늘 회의에 참석해 주셔서 감사합니다.",
                "translation_score": 88,
                "omission_error": "中文原意理解準確，專有名詞韓文轉換得當，無重大漏譯。",
                "grammar_correction": "韓語格式體尊稱（하십시오체）運用得宜，主格助詞與受格助詞使用精確，擺脫中式生硬直譯。",
                "better_vocabulary": "귀빈 여러분 (各位貴賓)、협력 관계를 공고히 하다 (深化合作關係)",
                "prosody_feedback": "韓語終結詞尾抑揚頓挫得宜，句尾敬語清晰明確，語氣誠懇且具現場感。",
                "polished_text": target_ref_text or "안녕하십니까? 바쁘신 가운데 오늘 회의에 참석해 주신 모든 분들께 감사드립니다."
            }
        else:
            ai_feedback_dict = {
                "spoken_transcript": "各位好，非常感謝各位在百忙之中出席今天的會議。",
                "translation_score": 88,
                "omission_error": "韓語原音數字、專有名詞與語氣轉折掌握完整，聽力理解精準。",
                "grammar_correction": "中文母語表達自然流暢，語序符合道地中文習慣，未出現生搬硬套之韓式中文。",
                "better_vocabulary": "齊聚一堂、深入交流、深化合作關係",
                "prosody_feedback": "中文咬字清晰，語速均勻，語調起伏能呼應原講者熱情與重視，展現專業口譯員台風。",
                "polished_text": target_ref_text or "各位好，非常感謝各位在百忙之中出席今天的會議。"
            }
        return ai_feedback_dict, int(estimated_tokens), 400

    gemini_key = (settings.get('gemini_api_key') or '').strip()
    preferred_model = settings.get('gemini_model', 'gemini-3.8-flash')
    audio_mime, audio_b64 = prepare_gemini_audio_part(wav_full_path)

    total_in_tokens = 0
    total_out_tokens = 0

    payload_step1 = {
        "contents": [{
            "parts": [
                {"text": step1_prompt},
                {"inline_data": {"mime_type": audio_mime, "data": audio_b64}}
            ]
        }],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
            "maxOutputTokens": 2048,
            "thinkingConfig": {"thinkingLevel": "low"}
        }
    }
    try:
        resp1 = call_gemini_generate_content(gemini_key, payload_step1, timeout=45, preferred_model=preferred_model)
        step1_json = extract_gemini_json(resp1)
    except ValueError:
        payload_step1["generationConfig"]["temperature"] = 0.0
        resp1 = call_gemini_generate_content(gemini_key, payload_step1, timeout=45, preferred_model=preferred_model)
        step1_json = extract_gemini_json(resp1)
    u1 = resp1.get('usageMetadata', {})
    total_in_tokens += int(u1.get('promptTokenCount') or estimated_tokens)
    total_out_tokens += int(u1.get('candidatesTokenCount') or 0) + int(u1.get('thoughtsTokenCount') or 0)

    spoken_transcript = (step1_json.get('spoken_transcript') or '').strip()
    prosody_feedback = (step1_json.get('prosody_feedback') or '').strip() or '發音與語調表現已記錄。'

    step2_prompt = build_step2_grading_prompt(spoken_transcript or '（未偵測到有效語音內容）')
    payload_step2 = {
        "contents": [{
            "parts": [{"text": step2_prompt}]
        }],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
            "maxOutputTokens": 4096,
            "thinkingConfig": {"thinkingLevel": "low"}
        }
    }
    try:
        resp2 = call_gemini_generate_content(gemini_key, payload_step2, timeout=35, preferred_model=preferred_model)
        step2_json = extract_gemini_json(resp2)
    except ValueError:
        payload_step2["generationConfig"]["temperature"] = 0.0
        resp2 = call_gemini_generate_content(gemini_key, payload_step2, timeout=35, preferred_model=preferred_model)
        step2_json = extract_gemini_json(resp2)
    u2 = resp2.get('usageMetadata', {})
    total_in_tokens += int(u2.get('promptTokenCount') or 0)
    total_out_tokens += int(u2.get('candidatesTokenCount') or 0) + int(u2.get('thoughtsTokenCount') or 0)

    raw_score = step2_json.get('translation_score', 0)
    try:
        score_val = float(str(raw_score).replace('分', '').strip())
    except Exception:
        score_val = 0.0
    score_val = round(max(0.0, min(100.0, score_val)), 1)
    if score_val.is_integer():
        score_val = int(score_val)

    ai_feedback_dict = {
        "spoken_transcript": _normalize_feedback_text(spoken_transcript),
        "translation_score": score_val,
        "omission_error": _normalize_feedback_text(step2_json.get('omission_error', '')),
        "grammar_correction": _normalize_feedback_text(step2_json.get('grammar_correction', '')),
        "better_vocabulary": _normalize_feedback_text(step2_json.get('better_vocabulary', '')),
        "prosody_feedback": _normalize_feedback_text(prosody_feedback),
        "polished_text": _normalize_feedback_text(step2_json.get('polished_text', ''))
    }
    return ai_feedback_dict, (total_in_tokens if total_in_tokens > 0 else int(estimated_tokens)), (total_out_tokens if total_out_tokens > 0 else 400)


@app.route('/api/submit_interpreting', methods=['POST'])
@login_required
def submit_interpreting():
    expected_user_id = (request.form.get('expected_user_id') or '').strip()
    if expected_user_id and str(current_user.id) != expected_user_id:
        return jsonify({
            "success": False,
            "account_switched": True,
            "error": f"偵測到瀏覽器目前登入帳號已切換為「{current_user.username}」，為避免資料寫入錯誤帳號已攔截本次送出（原帳號錄音仍保留於本機草稿）。請重新整理頁面確認帳號！"
        }), 409

    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    settings = get_system_settings()
    
    topic_id = request.form.get('topic_id') or request.form.get('group_id')
    segment_id = request.form.get('segment_id')
    if topic_id:
        _vis_cur = get_db().cursor()
        _vis_cur.execute("SELECT visibility FROM interpreting_topics WHERE topic_id = ?", (topic_id,))
        _vis_row = _vis_cur.fetchone()
        if _vis_row and not _is_topic_visible_to_current_user(_vis_row['visibility']):
            return jsonify({"success": False, "error": "您目前的帳號群組無權限提交此題目"}), 403
    mode_type = request.form.get('mode_type', 'full')
    audio_path = request.form.get('audio_path', '')
    audio_file = request.files.get('audio')
    
    audio_size_bytes = 0
    phys_audio_path = ''
    if audio_file:
        timestamp = time.strftime('%Y%m%d_%H%M%S')
        sub_filename = f"interp_{current_user.id}_{timestamp}_{os.urandom(3).hex()}.wav"
        file_save_path = os.path.join(app.config['SUBMISSION_FOLDER'], sub_filename)
        audio_file.save(file_save_path)
        audio_path = f"/static/uploads/submissions/{sub_filename}"
        phys_audio_path = file_save_path
        audio_size_bytes = os.path.getsize(file_save_path)
    elif audio_path and os.path.exists(os.path.join(app.root_path, audio_path.lstrip('/'))):
        phys_audio_path = os.path.join(app.root_path, audio_path.lstrip('/'))
        audio_size_bytes = os.path.getsize(phys_audio_path)
        
    if audio_size_bytes < 1024:
        return jsonify({"success": False, "error": "錄音音訊過短或收音無效，已自動攔截"}), 400
        
    estimated_audio_sec = _get_audio_duration_sec(phys_audio_path, audio_size_bytes)
    estimated_tokens = int(estimated_audio_sec * 32) + 600
    
    if estimated_tokens > settings['max_interpreting_tokens']:
        return jsonify({"success": False, "error": f"單次音訊預估輸入 {estimated_tokens} Tokens，超過單次上限 {settings['max_interpreting_tokens']} Tokens"}), 400
        
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    gemini_key = settings.get('gemini_api_key', '').strip()
    
    # 關閉 Dry Run 時若未給 API Key 立即回傳錯誤
    if not is_dry_run and not gemini_key:
        err_msg = (
            "目前已關閉 Dry Run 模擬測試模式，但管理員尚未在後台設定大型語言模型 API Key，無法發送真實評估請求。請至後台「系統總覽與設定」填入 API Key，或先開啟 Dry Run 模式。"
            if current_user.role == 'admin' else
            "系統目前暫時無法進行 AI 口譯評估，請聯繫管理員協助處理。"
        )
        return jsonify({"success": False, "error": err_msg}), 400
        
    if not is_dry_run and credit_limit >= 0 and rem_credits <= 0:
        return jsonify({"success": False, "error": f"今日剩餘點數不足（目前剩餘 {rem_credits} 點），已暫停使用，隔日將自動恢復額度。"}), 403
        
    db = get_db()
    cur = db.cursor()
    
    # 獲取題組方向 (zh-to-ko 或 ko-to-zh)
    cur.execute("SELECT direction, title FROM interpreting_topics WHERE topic_id = ?", (topic_id,))
    t_row = cur.fetchone()
    direction = (t_row['direction'] if t_row and t_row['direction'] else 'ko-to-zh').lower()
    topic_display_title = t_row['title'] if t_row and t_row['title'] else topic_id
    
    target_ref_text = ''
    source_ref_text = ''
    if segment_id:
        cur.execute("SELECT full_target_text FROM interpreting_segments WHERE id = ?", (segment_id,))
        seg_row = cur.fetchone()
        if seg_row:
            target_ref_text = seg_row['full_target_text'] or ''
        cur.execute("SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (segment_id,))
        sent_rows = cur.fetchall()
        if sent_rows:
            source_ref_text = " ".join([r['source_text'] for r in sent_rows if r['source_text']])
        
    try:
        wav_full_path = os.path.join(app.root_path, audio_path.lstrip('/')) if not is_dry_run else phys_audio_path
        ai_feedback_dict, in_tokens, out_tokens = _grade_interpreting_two_stage(
            wav_full_path,
            direction,
            source_ref_text,
            target_ref_text,
            settings,
            is_dry_run=is_dry_run,
            estimated_tokens=estimated_tokens,
        )
        if not is_dry_run:
            set_api_error_flag('gemini', '')
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        try:
            err_json = json.loads(err_body)
            err_msg = err_json.get('error', {}).get('message', str(e))
        except Exception:
            err_msg = err_body[:200] or str(e)
        if e.code in (402, 403, 429):
            set_api_error_flag('gemini', f"HTTP {e.code}: {err_msg[:160]}")
            db.commit()
        user_err = f"大型語言模型 API 呼叫失敗 ({e.code})：{err_msg}" if current_user.role == 'admin' else "系統目前暫時無法進行 AI 口譯評估，請聯繫管理員協助處理。"
        return jsonify({"success": False, "error": user_err}), 400
    except Exception as e:
        user_err = f"大型語言模型連線或評估失敗：{str(e)}" if current_user.role == 'admin' else "系統目前暫時無法進行 AI 口譯評估，請聯繫管理員協助處理。"
        return jsonify({"success": False, "error": user_err}), 400

    total_tokens = in_tokens + out_tokens
    actual_credits = math.ceil(in_tokens * (settings['gemini_input_rate_per_1k'] / 1000.0) + out_tokens * (settings['gemini_output_rate_per_1k'] / 1000.0))

    if not is_dry_run and actual_credits > 0:
        cur.execute("UPDATE users SET credits_used_today = credits_used_today + ?, tokens_used_today = tokens_used_today + ? WHERE id = ?", (actual_credits, total_tokens, current_user.id))
        deduct_system_balance('gemini', actual_credits)
        
    action_label = f"interpreting_{direction}_{mode_type}" + ("_dry_run" if is_dry_run else "")
    cur.execute("""
        INSERT INTO api_usage_logs (user_id, service_name, action_type, cost_units, credits_cost, status, is_dry_run)
        VALUES (?, 'gemini', ?, ?, ?, 'success', ?)
    """, (current_user.id, action_label, total_tokens, 0 if is_dry_run else actual_credits, is_dry_run))
    
    raw_score = ai_feedback_dict.get('translation_score', 85)
    try:
        score_val = float(str(raw_score).replace('分', '').strip())
    except Exception:
        score_val = 85.0
    score_val = round(max(0.0, min(100.0, score_val)), 1)
    if score_val.is_integer():
        score_val = int(score_val)
    ai_feedback_dict['translation_score'] = score_val
    sub_credits_cost = 0 if is_dry_run else actual_credits

    cur.execute("""
        INSERT INTO interpreting_submissions (user_id, group_id, topic_id, segment_id, mode_type, audio_path, translation_score, ai_feedback, credits_cost, is_dry_run)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (current_user.id, topic_id, topic_id, segment_id, mode_type, audio_path, float(score_val), json.dumps(ai_feedback_dict, ensure_ascii=False), sub_credits_cost, is_dry_run))
    db.commit()
    new_rem, new_used, new_lim = check_and_refresh_user_quota(current_user.id)
    
    return jsonify({
        "success": True,
        "dry_run": bool(is_dry_run),
        "direction": direction,
        "credits_cost": sub_credits_cost,
        "used_credits": new_used,
        "remaining_credits": new_rem,
        "credit_limit": new_lim,
        "data": ai_feedback_dict
    })

_HANGUL_CHOSUNG = ['ㄱ','ㄲ','ㄴ','ㄷ','ㄸ','ㄹ','ㅁ','ㅂ','ㅃ','ㅅ','ㅆ','ㅇ','ㅈ','ㅉ','ㅊ','ㅋ','ㅌ','ㅍ','ㅎ']
_HANGUL_JUNGSUNG = ['ㅏ','ㅐ','ㅑ','ㅒ','ㅓ','ㅔ','ㅕ','ㅖ','ㅗ','ㅘ','ㅙ','ㅚ','ㅛ','ㅜ','ㅝ','ㅞ','ㅟ','ㅠ','ㅡ','ㅢ','ㅣ']
_HANGUL_JONGSUNG = ['','ㄱ','ㄲ','ㄳ','ㄴ','ㄵ','ㄶ','ㄷ','ㄹ','ㄺ','ㄻ','ㄼ','ㄽ','ㄾ','ㄿ','ㅀ','ㅁ','ㅂ','ㅄ','ㅅ','ㅆ','ㅇ','ㅈ','ㅊ','ㅋ','ㅌ','ㅍ','ㅎ']
_HANGUL_ASPIRATED_MAP = {
    ('ㅂ', 'ㅎ'): 'ㅍ', ('ㅎ', 'ㅂ'): 'ㅍ',
    ('ㄷ', 'ㅎ'): 'ㅌ', ('ㅎ', 'ㄷ'): 'ㅌ',
    ('ㄱ', 'ㅎ'): 'ㅋ', ('ㅎ', 'ㄱ'): 'ㅋ',
    ('ㅈ', 'ㅎ'): 'ㅊ', ('ㅎ', 'ㅈ'): 'ㅊ',
}

def decompose_hangul_phonemes(word_str, target_count=None):
    syls = []
    for ch in (word_str or ''):
        code = ord(ch)
        if 0xAC00 <= code <= 0xD7A3:
            offset = code - 0xAC00
            cho = _HANGUL_CHOSUNG[offset // 588]
            jung = _HANGUL_JUNGSUNG[(offset % 588) // 28]
            jong = _HANGUL_JONGSUNG[offset % 28]
            syls.append([ch, cho, jung, jong])

    def _to_flat(s_list):
        out = []
        for ch, cho, jung, jong in s_list:
            if cho and cho != 'ㅇ':
                out.append(f"{cho}({ch})")
            if jung:
                out.append(f"{jung}({ch})")
            if jong:
                out.append(f"{jong}({ch})")
        return out

    base = _to_flat(syls)
    if target_count is None or len(base) == target_count:
        return base

    s_mod = [x[:] for x in syls]
    for i in range(len(s_mod) - 1):
        jong = s_mod[i][3]
        next_cho = s_mod[i + 1][1]
        if (jong, next_cho) in _HANGUL_ASPIRATED_MAP:
            s_mod[i][3] = ''
            s_mod[i + 1][1] = _HANGUL_ASPIRATED_MAP[(jong, next_cho)]
            cand = _to_flat(s_mod)
            if len(cand) == target_count:
                return cand
        elif next_cho == 'ㅎ' and jong in ('ㄴ', 'ㄹ', 'ㅁ', 'ㅇ'):
            s_mod[i + 1][1] = ''
            cand = _to_flat(s_mod)
            if len(cand) == target_count:
                return cand
        elif jong in ('ㅅ', 'ㅆ', 'ㄷ', 'ㅈ', 'ㅊ', 'ㅌ') and next_cho == 'ㄴ':
            s_mod[i][3] = ''
            cand = _to_flat(s_mod)
            if len(cand) == target_count:
                return cand
    return base

def enrich_shadowing_words_labels(words_list):
    if not isinstance(words_list, list):
        return []
    enriched = []
    for w in words_list:
        if not isinstance(w, dict):
            continue
        w_copy = dict(w)
        word_str = (w_copy.get('word') or '').strip()
        hangul_chars = [ch for ch in word_str if 0xAC00 <= ord(ch) <= 0xD7A3] or list(word_str)
        raw_syls = w_copy.get('syllables') or []
        raw_phos = w_copy.get('phonemes') or []
        dec_phos = decompose_hangul_phonemes(word_str, len(raw_phos)) if word_str else []

        new_syls = []
        for s_idx, s in enumerate(raw_syls):
            s_copy = dict(s) if isinstance(s, dict) else {"syllable": "", "score": 0}
            s_label = (s_copy.get('syllable') or '').strip()
            if (not s_label or s_label.startswith('音節')) and s_idx < len(hangul_chars):
                s_label = hangul_chars[s_idx]
            s_copy['syllable'] = s_label or f"音節{s_idx + 1}"
            new_syls.append(s_copy)

        new_phos = []
        for p_idx, p in enumerate(raw_phos):
            p_copy = dict(p) if isinstance(p, dict) else {"phoneme": "", "score": 0}
            p_label = (p_copy.get('phoneme') or '').strip()
            if (not p_label or p_label.startswith('音素')) and p_idx < len(dec_phos):
                p_label = dec_phos[p_idx]
            p_copy['phoneme'] = p_label or f"音素{p_idx + 1}"
            new_phos.append(p_copy)

        if not new_syls and hangul_chars and new_phos:
            for ch in hangul_chars:
                ch_scores = [p.get('score', 0) for p in new_phos if f"({ch})" in (p.get('phoneme') or '')]
                s_val = round(sum(ch_scores) / len(ch_scores)) if ch_scores else round(float(w_copy.get('score') or 0))
                new_syls.append({"syllable": ch, "score": s_val})

        w_copy['syllables'] = new_syls
        w_copy['phonemes'] = new_phos
        enriched.append(w_copy)
    return enriched

def parse_azure_speech_assessment(resp_json):
    n_best = resp_json.get('NBest', [{}])[0] if resp_json.get('NBest') else {}
    pron_result = n_best.get('PronunciationAssessment') or n_best or {}
    words_list = []
    for w in n_best.get('Words', []):
        w_assessment = w.get('PronunciationAssessment') or w or {}
        word_str = (w.get('Word') or '').strip()
        raw_syllables = w.get('Syllables', []) or []
        syllables_list = []
        for s_idx, s in enumerate(raw_syllables):
            s_assess = s.get('PronunciationAssessment') or s or {}
            s_acc = s_assess.get('AccuracyScore', 0)
            s_label = (s.get('Syllable') or '').strip()
            syllables_list.append({
                "syllable": s_label,
                "score": round(float(s_acc))
            })
        phonemes_list = []
        for p_idx, p in enumerate(w.get('Phonemes', []) or []):
            p_assess = p.get('PronunciationAssessment') or p or {}
            p_acc = p_assess.get('AccuracyScore', 0)
            p_label = (p.get('Phoneme') or '').strip()
            phonemes_list.append({
                "phoneme": p_label,
                "score": round(float(p_acc))
            })
        offset_ticks = w.get('Offset', 0)
        duration_ticks = w.get('Duration', 0)
        w_acc = w_assessment.get('AccuracyScore')
        if w_acc is None:
            w_acc = w.get('AccuracyScore', 0)
        w_err = w_assessment.get('ErrorType') or w.get('ErrorType') or 'None'
        words_list.append({
            "word": word_str,
            "score": round(float(w_acc or 0)),
            "error_type": w_err,
            "offset_sec": round(offset_ticks / 10000000.0, 3),
            "duration_sec": round(duration_ticks / 10000000.0, 3),
            "syllables": syllables_list,
            "phonemes": phonemes_list
        })
    words_list = enrich_shadowing_words_labels(words_list)

    def _pick_score(key):
        val = pron_result.get(key)
        if val is None:
            val = n_best.get(key)
        return val

    pron_score = _pick_score('PronScore')
    acc_score = _pick_score('AccuracyScore')
    flu_score = _pick_score('FluencyScore')
    comp_score = _pick_score('CompletenessScore')
    pros_score = _pick_score('ProsodyScore')

    return {
        "pronunciation_score": round(float(pron_score)) if pron_score is not None else 0,
        "accuracy_score": round(float(acc_score)) if acc_score is not None else 0,
        "fluency_score": round(float(flu_score)) if flu_score is not None else 0,
        "completeness_score": round(float(comp_score)) if comp_score is not None else 0,
        "prosody_score": round(float(pros_score)) if pros_score is not None else '-',
        "words": words_list
    }

def _run_shadowing_gemini_coach_core(eval_data, ref_text, settings, is_dry_run=0, audio_path=None):
    """純運算核心：依據 Azure 發音評測數據（若有提供音檔則同步進行韓語韻律語調評估）產出深度講評，回傳 (coaching_dict, in_tokens, out_tokens)。"""
    estimated_tokens = 600
    has_audio = bool(audio_path and os.path.exists(audio_path))
    words = eval_data.get('words', []) if isinstance(eval_data, dict) else []
    weak_words = [w for w in words if float(w.get('score', 100) or 100) < 80 or (w.get('error_type') or 'None') != 'None']
    weak_words_summary = []
    for w in weak_words:
        s_info = ", ".join([f"{s.get('syllable')}:{s.get('score')}分" for s in (w.get('syllables') or [])])
        p_info = ", ".join([f"/{p.get('phoneme')}/:{p.get('score')}分" for p in (w.get('phonemes') or [])])
        detail_bracket = f"音節: {s_info}" + (f" | 音素: {p_info}" if p_info else "")
        weak_words_summary.append(f"- 單字: {w.get('word')} (得分 {w.get('score')}分, 狀態: {w.get('error_type')}) [{detail_bracket}]")
    weak_words_text = "\n".join(weak_words_summary) if weak_words_summary else "所有單字發音準確度皆達 80 分以上，無漏讀或誤讀，整體發音表現優異。"

    prosody_raw = eval_data.get('prosody_score')
    prosody_line = (
        f"- 韻律語調 (Prosody): {prosody_raw} 分"
        if isinstance(prosody_raw, (int, float))
        else "- 韻律語調 (Prosody): Azure 韓語暫不提供，請改由你直接聆聽音檔評分並給出 0-100 整數"
        if has_audio
        else "- 韻律語調 (Prosody): 未提供（請勿捏造韻律分數，僅依據流暢度與完整度分析節奏）"
    )

    audio_task_note = (
        """
【韓語韻律語調聽測與評分量表（因已提供真實音檔）】：
請務必直接聆聽隨附的韓語跟讀音檔，依據下列標準為 `prosody_score` 評定 **0 至 100 的整數分數**，並將聽覺觀察寫入 `overall_critique`：
1. 語調高低起伏與句尾抑揚頓挫（40 分）：是否符合韓語陳述句、疑問句或感嘆句的自然語調曲線，避免平直機械朗讀感。
2. 停頓斷句與語流節奏自然度（30 分）：意群切分、換氣時機、長短句快慢節奏是否自然，有無不當卡頓。
3. 情緒語氣張力與口說自信度（30 分）：語氣是否自然有感情、音量穩定且具說服力。
"""
        if has_audio
        else ""
    )

    prosody_field_spec = (
        "- prosody_score (整數 0-100，直接依據音檔與上述韓語韻律量表給分)"
        if has_audio
        else "- prosody_score (null，未提供音檔時勿捏造分數)"
    )

    prompt_instruction = f"""你是一位專業的韓語語音學與影子跟讀（Shadowing）指導教師。
使用者剛完成了韓語影子跟讀錄音，Azure 語音評估模型已完成客觀聲學測量。
請你根據下方 Azure 語音模型測量報告，結合【這段韓文教材的具體上下文語意與韓語語音學規則】，為使用者提供客觀、精確且具體的口語講評與發音矯正指導。

【教材韓語原文】：
{ref_text or '（未提供原文逐字稿）'}

【Azure 語音模型客觀測量報告】：
- 綜合發音評分: {eval_data.get('pronunciation_score')} 分
- 準確度 (Accuracy): {eval_data.get('accuracy_score')} 分
- 流暢度 (Fluency): {eval_data.get('fluency_score')} 分
- 完整度 (Completeness): {eval_data.get('completeness_score')} 分
{prosody_line}

【Azure 模型偵測失分與偏差單字清單】：
{weak_words_text}
{audio_task_note}
【審核與防呆規範】：
1. 請嚴格根據此特定句子的真實韓文詞彙與上述 Azure 測量結果進行分析，切勿憑空捏造原文沒有出現的單字，也不要套用與本句無關的音變規則。
2. 若所有單字皆達 80 分以上（無低分單字），請於 `weakness_diagnosis` 肯定使用者的發音穩定度，並挑出本句中 1 至 2 個進階韓語音變考點（如連音 연음、硬音化 경음화、鼻音化 비음화、激音化 격음화 或助詞 의 弱化）提醒維持細節，切勿硬挑不存在的發音錯誤。
3. 若完整度（Completeness）或流暢度（Fluency）明顯偏低（例如低於 60 分），請明確提醒使用者留意漏讀（Omission）、多讀（Insertion）或語流中斷問題。
4. 標示韓語實際讀音時請一律使用正確純韓文 `[...]`（例如 `[이고슨]`、`[저글]`、`[트키]`、`[대마네]`），**禁止出現中英韓混寫或錯誤拼音**。

【輸出語言與 JSON 欄位規範】：
請務必以合法的 JSON 物件回傳，**所有文字欄位皆須為單一純文字字串，禁止回傳陣列或巢狀物件**（多點請以 `1. ...`、`2. ...` 換行呈現）。除引用韓文單字與音標外，所有分析說明請一律使用**繁體中文**撰寫，並包含下列欄位：
{prosody_field_spec}
- overall_critique (單一字串，結合流暢度、完整度與{'音檔實際聽到的韓語語調高低起伏、斷句節奏與情緒語氣' if has_audio else '語流節奏、停頓斷句'}進行深度分析；若未提供音檔且無韻律分數，切勿捏造韻律分數)
- weakness_diagnosis (單一字串，**請優先歸納出 2 至 3 大類核心音變或發音弱點**（特別留意連音 연음、激音化 격음화、鼻音化 비음화、硬音化 경음화 與屬格助詞 의 弱化），依本句語境具體指出口型、舌位、送氣量與正確純韓文讀音 `[...]`)
- action_plan (單一字串，提供 2 至 3 條具體可執行的口型發音口訣與下一步跟讀練習建議，包含建議播放速度與練習焦點)
"""

    if is_dry_run:
        coaching_dict = {
            "overall_critique": "整體發音清晰度良好，韻律語調達 86 分，流暢度 85 分。語流推進大致平穩，但在長句後半段的呼吸節奏稍顯急促，導致部分詞尾的格式體尊稱音量略有衰減。",
            "weakness_diagnosis": "失分核心集中在「회의에」的「의」音節（48分）。在此處語境中，「의」作為屬格助詞時，母語者口語習慣弱化讀作 [에]，下顎微開即可；若刻意用力擠壓雙母音 [ㅢ]，反而會破壞語流連貫性。另外「참석해」（72分）需注意收音 ㄱ 遇 ㅎ 時的激音化（격음화），應自然連讀為爆破送氣的 [참서캐]。",
            "action_plan": "1. 口型口訣：助詞 의 舌位平放放鬆讀 [에]，雙唇放鬆勿過度滑動。\n2. 激音口訣：참석해 收音 ㄱ 自然過渡至 ㅋ，感受手掌前的微量氣流。\n3. 下一步建議先切換至 0.85x 速度，利用雙軌播放對比連音細節，熟練後再回到原速跟讀。"
        }
        return coaching_dict, estimated_tokens, 350

    gemini_key = (settings.get('gemini_api_key') or '').strip()
    parts = [{"text": prompt_instruction}]
    if has_audio:
        audio_mime, audio_b64 = prepare_gemini_audio_part(audio_path)
        parts.append({"inline_data": {"mime_type": audio_mime, "data": audio_b64}})

    payload = {
        "contents": [{"parts": parts}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
            "maxOutputTokens": 2048,
            "thinkingConfig": {"thinkingLevel": "low"}
        }
    }
    resp_json = call_gemini_generate_content(gemini_key, payload, timeout=90, preferred_model=settings.get('gemini_model', 'gemini-3.8-flash'))
    raw_coaching = extract_gemini_json(resp_json)
    pros_val = None
    if has_audio and raw_coaching.get('prosody_score') is not None:
        try:
            pv = int(round(float(str(raw_coaching.get('prosody_score')).replace('分', '').strip())))
            pros_val = max(0, min(100, pv))
        except Exception:
            pros_val = None
    coaching_dict = {
        "overall_critique": _normalize_feedback_text(raw_coaching.get('overall_critique', '')),
        "weakness_diagnosis": _normalize_feedback_text(raw_coaching.get('weakness_diagnosis', '')),
        "action_plan": _normalize_feedback_text(raw_coaching.get('action_plan', '')),
    }
    if pros_val is not None:
        coaching_dict["prosody_score"] = pros_val
    usage_meta = resp_json.get('usageMetadata', {})
    in_tokens = int(usage_meta.get('promptTokenCount') or estimated_tokens)
    out_tokens = int(usage_meta.get('candidatesTokenCount') or 0) + int(usage_meta.get('thoughtsTokenCount') or 0)
    if out_tokens == 0:
        out_tokens = 350
    return coaching_dict, in_tokens, out_tokens


def generate_shadowing_gemini_coaching(eval_data, ref_text, topic_id, is_dry_run, settings, current_user, cur, db, allow_bundle_overdraft=False, audio_path=None):
    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    if not allow_bundle_overdraft and not is_dry_run and credit_limit >= 0 and rem_credits <= 0:
        return None, f"今日剩餘點數不足（目前剩餘 {rem_credits} 點），已暫停使用，隔日將自動恢復額度。"

    gemini_key = settings.get('gemini_api_key', '').strip()
    if not is_dry_run and not gemini_key:
        err_msg = (
            "目前已關閉 Dry Run 模擬測試模式，但管理員尚未在後台設定大型語言模型 API Key，無法發送詳細分析請求。請至後台「系統總覽與設定」填入 API Key，或先開啟 Dry Run 模式。"
            if current_user.role == 'admin' else
            "系統目前暫時無法提供 AI 詳細分析，請聯繫管理員協助處理。"
        )
        return None, err_msg

    try:
        coaching_dict, in_tokens, out_tokens = _run_shadowing_gemini_coach_core(eval_data, ref_text, settings, is_dry_run=is_dry_run, audio_path=audio_path)
        if not is_dry_run:
            set_api_error_flag('gemini', '')
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        if e.code in (402, 403, 429):
            set_api_error_flag('gemini', f"HTTP {e.code}: {err_body[:160]}")
            db.commit()
        err_msg = f"大型語言模型 API 呼叫失敗 ({e.code})：{err_body[:200] or str(e)}" if current_user.role == 'admin' else "系統目前暫時無法提供 AI 詳細分析，請聯繫管理員協助處理。"
        return None, err_msg
    except Exception as e:
        err_msg = f"大型語言模型詳細分析失敗：{str(e)}" if current_user.role == 'admin' else "系統目前暫時無法提供 AI 詳細分析，請聯繫管理員協助處理。"
        return None, err_msg

    total_tokens = in_tokens + out_tokens
    actual_credits = math.ceil(in_tokens * (settings['gemini_input_rate_per_1k'] / 1000.0) + out_tokens * (settings['gemini_output_rate_per_1k'] / 1000.0))

    if not is_dry_run and actual_credits > 0:
        cur.execute("UPDATE users SET credits_used_today = credits_used_today + ?, tokens_used_today = tokens_used_today + ? WHERE id = ?", (actual_credits, total_tokens, current_user.id))
        deduct_system_balance('gemini', actual_credits)

    action_label = "shadowing_gemini_detailed_coach" + ("_dry_run" if is_dry_run else "")
    coach_credits = 0 if is_dry_run else actual_credits
    cur.execute("""
        INSERT INTO api_usage_logs (user_id, service_name, action_type, cost_units, credits_cost, status, is_dry_run)
        VALUES (?, 'gemini', ?, ?, ?, 'success', ?)
    """, (current_user.id, action_label, total_tokens, coach_credits, is_dry_run))
    db.commit()

    if isinstance(coaching_dict, dict):
        coaching_dict['_credits_cost'] = coach_credits
    return coaching_dict, None

def _build_wav_bytes(pcm_bytes, sample_rate=16000, channels=1, sampwidth=2):
    buf = io.BytesIO()
    with wave.open(buf, 'wb') as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm_bytes)
    return buf.getvalue()

def _find_quietest_split_sec(samples, sample_rate, target_sec, min_sec, max_sec):
    if min_sec >= max_sec:
        return round(min_sec, 3)
    win_samples = max(1, int(0.30 * sample_rate))
    half_win = win_samples // 2
    step_samples = max(1, int(0.05 * sample_rate))
    start_idx = max(half_win, int(min_sec * sample_rate))
    end_idx = min(len(samples) - half_win - 1, int(max_sec * sample_rate))
    if start_idx >= end_idx:
        return round(min(max(target_sec, min_sec), max_sec), 3)

    best_idx = start_idx
    best_cost = float('inf')
    for idx in range(start_idx, end_idx + 1, step_samples):
        seg = samples[idx - half_win : idx + half_win]
        rms = math.sqrt(sum(x * x for x in seg) / len(seg))
        t_sec = idx / float(sample_rate)
        cost = rms + abs(t_sec - target_sec) * 5.0
        if cost < best_cost:
            best_cost = cost
            best_idx = idx
    return round(best_idx / float(sample_rate), 3)

def _split_shadowing_audio_and_text(wav_path, sentences_rows, fallback_ref_text, max_chunk_sec=20.0):
    try:
        with wave.open(wav_path, 'rb') as wf:
            channels = wf.getnchannels()
            sampwidth = wf.getsampwidth()
            sample_rate = wf.getframerate()
            n_frames = wf.getnframes()
            if channels != 1 or sampwidth != 2 or n_frames <= 0 or sample_rate <= 0:
                return None
            total_dur = n_frames / float(sample_rate)
            if total_dur <= 22.0:
                return None
            raw_pcm = wf.readframes(n_frames)
    except Exception:
        return None

    total_samples = len(raw_pcm) // 2
    if total_samples <= 0:
        return None
    samples = struct.unpack('<' + 'h' * total_samples, raw_pcm)

    frame_len = max(1, int(0.10 * sample_rate))
    rms_list = []
    for i in range(0, total_samples, frame_len):
        seg = samples[i : i + frame_len]
        if seg:
            rms_list.append(math.sqrt(sum(x * x for x in seg) / len(seg)))
    if not rms_list:
        return None
    peak_rms = max(rms_list)
    speech_thresh = max(80.0, peak_rms * 0.05)
    active_indices = [i for i, r in enumerate(rms_list) if r >= speech_thresh]
    if not active_indices:
        return None
    first_speech_sec = max(0.0, active_indices[0] * 0.10 - 0.3)
    last_speech_sec = min(total_dur, (active_indices[-1] + 1) * 0.10 + 0.3)
    active_dur = max(1.0, last_speech_sec - first_speech_sec)

    batches = []
    valid_sents = [s for s in (sentences_rows or []) if (s.get('source_text') or '').strip()]
    has_timestamps = len(valid_sents) >= 2 and all(
        s.get('end_time') is not None and s.get('start_time') is not None for s in valid_sents
    ) and float(valid_sents[-1]['end_time']) > float(valid_sents[0]['start_time'])

    if has_timestamps:
        srt_start = float(valid_sents[0]['start_time'])
        srt_end = float(valid_sents[-1]['end_time'])
        srt_span = max(0.5, srt_end - srt_start)

        est_ends = []
        for s in valid_sents:
            ratio = (float(s['end_time']) - srt_start) / srt_span
            est_ends.append(first_speech_sec + ratio * active_dur)

        curr_start_sec = 0.0
        curr_texts = []
        for i, s in enumerate(valid_sents):
            curr_texts.append(s['source_text'].strip())
            est_end_sec = est_ends[i]
            is_last = (i == len(valid_sents) - 1)
            if is_last:
                batches.append((curr_start_sec, total_dur, " ".join(curr_texts)))
                break

            next_est_end = est_ends[i + 1]
            if (next_est_end - curr_start_sec) > max_chunk_sec or (est_end_sec - curr_start_sec) >= (max_chunk_sec - 2.0):
                min_s = curr_start_sec + 3.0
                max_s = min(total_dur - 3.0, curr_start_sec + 24.0, est_end_sec + 4.0)
                min_s = min(min_s, max_s)
                search_min = max(min_s, est_end_sec - 4.0)
                if search_min > max_s:
                    search_min = min_s
                split_sec = _find_quietest_split_sec(samples, sample_rate, est_end_sec, search_min, max_s)
                batches.append((curr_start_sec, split_sec, " ".join(curr_texts)))
                curr_start_sec = split_sec
                curr_texts = []
    else:
        words = (fallback_ref_text or "").split()
        if len(words) < 4:
            return None
        num_chunks = max(2, int(math.ceil(total_dur / 18.0)))
        num_chunks = min(num_chunks, len(words))
        curr_start_sec = 0.0
        for c_idx in range(num_chunks):
            w_start = int(round(c_idx * len(words) / float(num_chunks)))
            w_end = int(round((c_idx + 1) * len(words) / float(num_chunks)))
            chunk_text = " ".join(words[w_start:w_end])
            if c_idx == num_chunks - 1:
                batches.append((curr_start_sec, total_dur, chunk_text))
            else:
                target_sec = first_speech_sec + ((c_idx + 1) / float(num_chunks)) * active_dur
                min_s = curr_start_sec + 3.0
                max_s = min(total_dur - 3.0, curr_start_sec + 24.0, target_sec + 4.0)
                search_min = max(min_s, target_sec - 4.0)
                if search_min > max_s:
                    search_min = min_s
                split_sec = _find_quietest_split_sec(samples, sample_rate, target_sec, search_min, max_s)
                batches.append((curr_start_sec, split_sec, chunk_text))
                curr_start_sec = split_sec

    if len(batches) <= 1:
        return None

    chunks = []
    bytes_per_sec = sample_rate * sampwidth * channels
    for start_sec, end_sec, chunk_text in batches:
        b_start = max(0, int(round(start_sec * sample_rate)) * 2)
        b_end = min(len(raw_pcm), int(round(end_sec * sample_rate)) * 2)
        if b_end - b_start < bytes_per_sec // 2:
            continue
        wav_bytes = _build_wav_bytes(raw_pcm[b_start:b_end], sample_rate, channels, sampwidth)
        chunks.append((start_sec, wav_bytes, chunk_text))

    return chunks if len(chunks) > 1 else None

def _call_azure_single_chunk(ms_region, ms_key, wav_bytes, ref_text):
    ms_assessment_json = {
        "ReferenceText": ref_text or "안녕하십니까? 오늘 회의에 참석해 주신 모든 분들께 감사드립니다.",
        "GradingSystem": "HundredMark",
        "Granularity": "Phoneme",
        "Dimension": "Comprehensive",
        "EnableMiscue": True
    }
    b64_header = base64.b64encode(json.dumps(ms_assessment_json).encode('utf-8')).decode('utf-8')
    ms_url = f"https://{ms_region}.stt.speech.microsoft.com/speech/recognition/conversation/cognitiveservices/v1?language=ko-KR&format=detailed"
    headers = {
        "Accept": "application/json",
        "Content-Type": "audio/wav; codecs=audio/pcm; samplerate=16000",
        "Ocp-Apim-Subscription-Key": ms_key,
        "Pronunciation-Assessment": b64_header
    }
    req = urllib.request.Request(ms_url, data=wav_bytes, headers=headers, method='POST')
    with urllib.request.urlopen(req, timeout=45, context=SSL_CONTEXT) as resp:
        resp_json = json.loads(resp.read().decode('utf-8'))
    return parse_azure_speech_assessment(resp_json)

def _merge_azure_chunk_results(chunk_results):
    merged_words = []
    total_w = 0
    sum_pron = 0.0
    sum_acc = 0.0
    sum_flu = 0.0
    sum_comp = 0.0
    prosody_vals = []

    for start_sec, chunk_text, chunk_eval in chunk_results:
        c_words = chunk_eval.get('words') or []
        if not c_words and (chunk_text or '').strip():
            for tok in chunk_text.split():
                c_words.append({
                    "word": tok,
                    "score": 0,
                    "error_type": "Omission",
                    "offset_sec": 0.0,
                    "duration_sec": 0.0,
                    "syllables": [],
                    "phonemes": []
                })
        for w in c_words:
            w_copy = dict(w)
            if w_copy.get('error_type') != 'Omission' or (w_copy.get('offset_sec') or 0) > 0:
                w_copy['offset_sec'] = round(float(w_copy.get('offset_sec') or 0) + start_sec, 3)
            merged_words.append(w_copy)

        w_weight = max(1, len((chunk_text or '').split()) or len(c_words))
        total_w += w_weight
        sum_pron += float(chunk_eval.get('pronunciation_score') or 0) * w_weight
        sum_acc += float(chunk_eval.get('accuracy_score') or 0) * w_weight
        sum_flu += float(chunk_eval.get('fluency_score') or 0) * w_weight
        sum_comp += float(chunk_eval.get('completeness_score') or 0) * w_weight
        p_val = chunk_eval.get('prosody_score')
        if isinstance(p_val, (int, float)):
            prosody_vals.append((float(p_val), w_weight))

    if total_w <= 0:
        total_w = 1
    if prosody_vals and len(prosody_vals) == len(chunk_results):
        p_total_w = sum(w for _, w in prosody_vals) or 1
        merged_prosody = round(sum(v * w for v, w in prosody_vals) / p_total_w)
    else:
        merged_prosody = '-'

    return {
        "pronunciation_score": round(sum_pron / total_w),
        "accuracy_score": round(sum_acc / total_w),
        "fluency_score": round(sum_flu / total_w),
        "completeness_score": round(sum_comp / total_w),
        "prosody_score": merged_prosody,
        "words": merged_words
    }

def _evaluate_shadowing_adaptive(ms_region, ms_key, wav_path, sentences_rows, fallback_ref_text):
    tmp_16k_wav = None
    eval_wav_path = wav_path
    try:
        need_convert = False
        try:
            with wave.open(wav_path, 'rb') as wf_chk:
                if wf_chk.getnchannels() != 1 or wf_chk.getsampwidth() != 2 or wf_chk.getframerate() != 16000:
                    need_convert = True
        except Exception:
            need_convert = True

        if need_convert:
            fd, tmp_16k_wav = tempfile.mkstemp(suffix='.wav')
            os.close(fd)
            _convert_audio_to_wav_16k(wav_path, tmp_16k_wav)
            eval_wav_path = tmp_16k_wav

        return _evaluate_shadowing_adaptive_16k(ms_region, ms_key, eval_wav_path, sentences_rows, fallback_ref_text)
    finally:
        if tmp_16k_wav and os.path.exists(tmp_16k_wav):
            try:
                os.remove(tmp_16k_wav)
            except Exception:
                pass

def _evaluate_shadowing_adaptive_16k(ms_region, ms_key, wav_path, sentences_rows, fallback_ref_text):
    with wave.open(wav_path, 'rb') as wf:
        channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        sample_rate = wf.getframerate()
        n_frames = wf.getnframes()
        total_dur = n_frames / float(sample_rate) if sample_rate > 0 else 0.0
        raw_pcm = wf.readframes(n_frames)

    if channels != 1 or sampwidth != 2 or total_dur <= 22.0:
        with open(wav_path, 'rb') as af:
            return _call_azure_single_chunk(ms_region, ms_key, af.read(), fallback_ref_text)

    sent_texts = [s['source_text'].strip() for s in (sentences_rows or []) if (s.get('source_text') or '').strip()]
    if len(sent_texts) < 2:
        sent_texts = [fallback_ref_text.strip()] if (fallback_ref_text or '').strip() else []
    sent_word_counts = [len(t.split()) for t in sent_texts]

    cursor_sec = 0.0
    sent_idx = 0
    merged_words = []
    flu_vals, pros_vals = [], []

    while sent_idx < len(sent_texts):
        remaining_text = " ".join(sent_texts[sent_idx:])
        remaining_dur = total_dur - cursor_sec

        if remaining_dur <= 24.0:
            b_start = int(round(cursor_sec * sample_rate)) * 2
            wav_bytes = _build_wav_bytes(raw_pcm[b_start:], sample_rate, channels, sampwidth)
            chunk_eval = _call_azure_single_chunk(ms_region, ms_key, wav_bytes, remaining_text)
            for w in chunk_eval.get('words') or []:
                w_copy = dict(w)
                if w_copy.get('error_type') != 'Omission' or (w_copy.get('offset_sec') or 0) > 0:
                    w_copy['offset_sec'] = round(float(w_copy.get('offset_sec') or 0) + cursor_sec, 3)
                merged_words.append(w_copy)
            flu_vals.append(float(chunk_eval.get('fluency_score') or 0))
            if isinstance(chunk_eval.get('prosody_score'), (int, float)):
                pros_vals.append(float(chunk_eval['prosody_score']))
            break

        end_sec = min(total_dur, cursor_sec + 24.0)
        b_start = int(round(cursor_sec * sample_rate)) * 2
        b_end = int(round(end_sec * sample_rate)) * 2
        wav_bytes = _build_wav_bytes(raw_pcm[b_start:b_end], sample_rate, channels, sampwidth)
        chunk_eval = _call_azure_single_chunk(ms_region, ms_key, wav_bytes, remaining_text)
        c_words = chunk_eval.get('words') or []

        ref_words = [w for w in c_words if w.get('error_type') != 'Insertion']
        best_k = sent_idx
        best_split_local = None
        for k in range(sent_idx, len(sent_texts) - 1):
            span = ref_words[:sum(sent_word_counts[sent_idx : k + 1])]
            spoken = [w for w in span if w.get('error_type') != 'Omission' and (w.get('duration_sec') or 0) > 0]
            if not spoken:
                continue
            last_end = max(float(w.get('offset_sec') or 0) + float(w.get('duration_sec') or 0) for w in spoken)
            if last_end <= 22.0:
                best_k = k
                next_spoken = [w for w in ref_words[len(span):] if w.get('error_type') != 'Omission' and (w.get('offset_sec') or 0) > 0]
                best_split_local = (last_end + float(next_spoken[0]['offset_sec'])) / 2.0 if next_spoken else min(22.0, last_end + 0.12)

        if best_split_local is None:
            best_split_local = 20.0
            keep_limit = sent_word_counts[sent_idx]
        else:
            keep_limit = sum(sent_word_counts[sent_idx : best_k + 1])

        kept_ref = 0
        for w in c_words:
            if w.get('error_type') != 'Insertion':
                if kept_ref >= keep_limit:
                    break
                kept_ref += 1
            w_copy = dict(w)
            if w_copy.get('error_type') != 'Omission' or (w_copy.get('offset_sec') or 0) > 0:
                w_copy['offset_sec'] = round(float(w_copy.get('offset_sec') or 0) + cursor_sec, 3)
            merged_words.append(w_copy)

        flu_vals.append(float(chunk_eval.get('fluency_score') or 0))
        if isinstance(chunk_eval.get('prosody_score'), (int, float)):
            pros_vals.append(float(chunk_eval['prosody_score']))

        cursor_sec += best_split_local
        sent_idx = best_k + 1

    ref_only = [w for w in merged_words if w.get('error_type') != 'Insertion']
    non_omitted = [w for w in ref_only if w.get('error_type') != 'Omission']
    acc = round(sum(float(w.get('score') or 0) for w in ref_only) / max(1, len(ref_only)))
    comp = round(100.0 * len(non_omitted) / max(1, len(ref_only)))
    flu = round(sum(flu_vals) / max(1, len(flu_vals)))
    pros = round(sum(pros_vals) / len(pros_vals)) if len(pros_vals) == len(flu_vals) and pros_vals else '-'
    pron = round(acc * 0.4 + flu * 0.3 + comp * 0.3)

    return {
        "pronunciation_score": pron,
        "accuracy_score": acc,
        "fluency_score": flu,
        "completeness_score": comp,
        "prosody_score": pros,
        "words": merged_words
    }

@app.route('/api/submit_shadowing', methods=['POST'])
@login_required
def submit_shadowing():
    expected_user_id = (request.form.get('expected_user_id') or '').strip()
    if expected_user_id and str(current_user.id) != expected_user_id:
        return jsonify({
            "success": False,
            "account_switched": True,
            "error": f"偵測到瀏覽器目前登入帳號已切換為「{current_user.username}」，為避免資料寫入錯誤帳號已攔截本次送出（原帳號錄音仍保留於本機草稿）。請重新整理頁面確認帳號！"
        }), 409

    rem_credits, used_credits, credit_limit = check_and_refresh_user_quota(current_user.id)
    settings = get_system_settings()
    
    topic_id = request.form.get('topic_id') or request.form.get('group_id')
    segment_id = request.form.get('segment_id')
    if topic_id:
        _vis_cur = get_db().cursor()
        _vis_cur.execute("SELECT visibility FROM shadowing_topics WHERE topic_id = ?", (topic_id,))
        _vis_row = _vis_cur.fetchone()
        if _vis_row and not _is_topic_visible_to_current_user(_vis_row['visibility']):
            return jsonify({"success": False, "error": "您目前的帳號群組無權限提交此題目"}), 403
    analysis_mode = request.form.get('analysis_mode', 'detailed')
    audio_path = request.form.get('audio_path', '')
    audio_file = request.files.get('audio')
    
    audio_size_bytes = 0
    phys_audio_path = ''
    if audio_file:
        timestamp = time.strftime('%Y%m%d_%H%M%S')
        sub_filename = f"shadow_{current_user.id}_{timestamp}_{os.urandom(3).hex()}.wav"
        file_save_path = os.path.join(app.config['SUBMISSION_FOLDER'], sub_filename)
        audio_file.save(file_save_path)
        audio_path = f"/static/uploads/submissions/{sub_filename}"
        phys_audio_path = file_save_path
        audio_size_bytes = os.path.getsize(file_save_path)
    elif audio_path and os.path.exists(os.path.join(app.root_path, audio_path.lstrip('/'))):
        phys_audio_path = os.path.join(app.root_path, audio_path.lstrip('/'))
        audio_size_bytes = os.path.getsize(phys_audio_path)
        
    if audio_size_bytes < 1024:
        return jsonify({"success": False, "error": "跟讀錄音過短或收音無效，已自動攔截"}), 400
        
    duration_sec = int(request.form.get('duration_sec', 0))
    if duration_sec <= 0:
        duration_sec = max(1, int(round(_get_audio_duration_sec(phys_audio_path, audio_size_bytes))))
        
    if duration_sec > settings['ms_max_audio_sec']:
        return jsonify({"success": False, "error": f"跟讀錄音時長 ({duration_sec} 秒) 超過單次上限 ({settings['ms_max_audio_sec']} 秒)"}), 400
        
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    ms_key = settings.get('ms_speech_key', '').strip()
    ms_region = settings.get('ms_speech_region', '').strip() or 'eastasia'
    
    # 核心檢查：若已關閉 Dry Run，但未給 Azure 模型 Key，必須立即回傳錯誤
    if not is_dry_run and not ms_key:
        err_msg = (
            "目前已關閉 Dry Run 模擬測試模式，但管理員尚未在後台設定 Azure 模型金鑰 (Subscription Key)，無法發送真實發音評估請求。請至後台「系統總覽與設定」填入 API Key，或先開啟 Dry Run 模式。"
            if current_user.role == 'admin' else
            "系統目前暫時無法進行語音發音評估，請聯繫管理員協助處理。"
        )
        return jsonify({"success": False, "error": err_msg}), 400
        
    if not is_dry_run and credit_limit >= 0 and rem_credits <= 0:
        return jsonify({"success": False, "error": f"今日剩餘點數不足（目前剩餘 {rem_credits} 點），已暫停使用，隔日將自動恢復額度。"}), 403
        
    db = get_db()
    cur = db.cursor()
    
    sentences_rows = []
    ref_text = ""
    if segment_id:
        cur.execute("SELECT order_index, start_time, end_time, source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY start_time ASC, order_index ASC", (segment_id,))
        sentences_rows = [dict(r) for r in cur.fetchall()]
        ref_text = " ".join([r['source_text'] for r in sentences_rows if r.get('source_text')])
        
    clean_ref = _strip_cjk_annotations_for_korean(ref_text)
    assess_sentences = [
        {**r, 'source_text': _strip_cjk_annotations_for_korean(r.get('source_text') or '')}
        for r in sentences_rows
    ]
    ms_assessment_json = {
        "ReferenceText": clean_ref or "안녕하십니까? 오늘 회의에 참석해 주신 모든 분들께 감사드립니다.",
        "GradingSystem": "HundredMark",
        "Granularity": "Phoneme",
        "Dimension": "Comprehensive",
        "EnableMiscue": True
    }
    b64_header = base64.b64encode(json.dumps(ms_assessment_json).encode('utf-8')).decode('utf-8')
    
    eval_data = None
    
    if is_dry_run:
        print("\n" + "="*80)
        print("[DRY RUN 模擬送出] Azure Speech Pronunciation Assessment 傳出格式預覽：")
        print(f"POST https://{ms_region}.stt.speech.microsoft.com/speech/recognition/conversation/cognitiveservices/v1?language=ko-KR&format=detailed")
        print("Headers:")
        print("  Content-Type: audio/wav; codecs=audio/pcm; samplerate=16000")
        print("  Ocp-Apim-Subscription-Key: <AZURE_SPEECH_SUBSCRIPTION_KEY>")
        print(f"  Pronunciation-Assessment: {b64_header}")
        print(f"Audio Duration: {duration_sec} 秒, Size: {audio_size_bytes} bytes")
        print("="*80 + "\n")
        
        mock_file_path = os.path.join(app.root_path, 'mock_azure_speech_response.json')
        if os.path.exists(mock_file_path):
            with open(mock_file_path, 'r', encoding='utf-8') as mf:
                mock_resp = json.load(mf)
        else:
            mock_resp = {}
        eval_data = parse_azure_speech_assessment(mock_resp)
    else:
        # 真實呼叫 Azure Speech Pronunciation Assessment REST API（動態依 Azure 實際單字時間軸切分，徹底避免句界錯位導致多讀/漏讀）
        try:
            full_audio_path = os.path.join(app.root_path, audio_path.lstrip('/'))
            eval_data = _evaluate_shadowing_adaptive(ms_region, ms_key, full_audio_path, assess_sentences, clean_ref)
            set_api_error_flag('microsoft_speech', '')
        except urllib.error.HTTPError as e:
            err_body = e.read().decode('utf-8', errors='ignore')
            if e.code in (402, 403, 429):
                set_api_error_flag('microsoft_speech', f"HTTP {e.code}: {err_body[:160]}")
                db.commit()
            user_err = f"Azure 模型語音評估 API 呼叫失敗 ({e.code})：{err_body[:200] or str(e)}" if current_user.role == 'admin' else "系統目前暫時無法進行語音發音評估，請聯繫管理員協助處理。"
            return jsonify({"success": False, "error": user_err}), 400
        except Exception as e:
            user_err = f"Azure 模型語音評估連線失敗：{str(e)}" if current_user.role == 'admin' else "系統目前暫時無法進行語音發音評估，請聯繫管理員協助處理。"
            return jsonify({"success": False, "error": user_err}), 400
            
    ms_credits = math.ceil(duration_sec * settings['ms_rate_per_sec'])
    if not is_dry_run and ms_credits > 0:
        cur.execute("UPDATE users SET credits_used_today = credits_used_today + ?, ms_duration_used_today = ms_duration_used_today + ? WHERE id = ?", (ms_credits, duration_sec, current_user.id))
        deduct_system_balance('microsoft_speech', ms_credits)
        
    action_label = "pronunciation_assessment" + ("_dry_run" if is_dry_run else "")
    cur.execute("""
        INSERT INTO api_usage_logs (user_id, service_name, action_type, cost_units, credits_cost, status, is_dry_run)
        VALUES (?, 'microsoft_speech', ?, ?, ?, 'success', ?)
    """, (current_user.id, action_label, duration_sec, 0 if is_dry_run else ms_credits, is_dry_run))
    
    coach_credits = 0
    if analysis_mode == 'detailed':
        coaching_dict, coach_err = generate_shadowing_gemini_coaching(eval_data, ref_text, topic_id, is_dry_run, settings, current_user, cur, db, allow_bundle_overdraft=True, audio_path=phys_audio_path)
        if coach_err:
            return jsonify({"success": False, "error": coach_err}), 400
        if isinstance(coaching_dict, dict):
            coach_credits = int(coaching_dict.pop('_credits_cost', 0) or 0)
            if isinstance(coaching_dict.get('prosody_score'), (int, float)):
                eval_data['prosody_score'] = int(round(coaching_dict['prosody_score']))
        eval_data['gemini_coaching'] = coaching_dict

    sub_credits_cost = (0 if is_dry_run else ms_credits) + coach_credits
    saved_details = {
        "words": eval_data.get('words', []),
        "completeness_score": eval_data.get('completeness_score', '-'),
        "prosody_score": eval_data.get('prosody_score', '-'),
        "gemini_coaching": eval_data.get('gemini_coaching')
    }

    cur.execute("""
        INSERT INTO shadowing_submissions (user_id, group_id, topic_id, segment_id, audio_path, pronunciation_score, accuracy_score, fluency_score, word_details, credits_cost, is_dry_run)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (current_user.id, topic_id, topic_id, segment_id, audio_path, eval_data['pronunciation_score'], eval_data['accuracy_score'], eval_data['fluency_score'], json.dumps(saved_details, ensure_ascii=False), sub_credits_cost, is_dry_run))
    db.commit()
    new_rem, new_used, new_lim = check_and_refresh_user_quota(current_user.id)
    
    return jsonify({
        "success": True,
        "dry_run": bool(is_dry_run),
        "credits_cost": sub_credits_cost,
        "used_credits": new_used,
        "remaining_credits": new_rem,
        "credit_limit": new_lim,
        "data": eval_data
    })

@app.route('/api/shadowing_gemini_coach', methods=['POST'])
@login_required
def shadowing_gemini_coach():
    topic_id = request.form.get('topic_id')
    segment_id = request.form.get('segment_id')
    eval_data_raw = request.form.get('eval_data')
    if not eval_data_raw:
        return jsonify({"success": False, "error": "缺少 Azure 模型語音評估數據"}), 400
    try:
        eval_data = json.loads(eval_data_raw)
    except Exception:
        return jsonify({"success": False, "error": "評估數據格式無效"}), 400

    db = get_db()
    cur = db.cursor()
    settings = get_system_settings()
    is_dry_run = 1 if settings['dry_run_mode'] else 0

    ref_text = ""
    if segment_id:
        cur.execute("SELECT source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY start_time ASC", (segment_id,))
        rows = cur.fetchall()
        ref_text = " ".join([r['source_text'] for r in rows])

    # 先取得最近一筆該題練習紀錄，若有音檔則傳入 Gemini 進行韓語韻律語調評估
    cur.execute("""
        SELECT id, audio_path, word_details, IFNULL(credits_cost, 0) AS credits_cost FROM shadowing_submissions 
        WHERE user_id = ? AND topic_id = ? AND segment_id = ? AND is_deleted = 0
        ORDER BY created_at DESC LIMIT 1
    """, (current_user.id, topic_id, segment_id))
    latest = cur.fetchone()
    latest_audio_phys = None
    if latest and latest['audio_path']:
        cand_phys = os.path.join(app.root_path, str(latest['audio_path']).lstrip('/'))
        if os.path.exists(cand_phys):
            latest_audio_phys = cand_phys

    coaching, err = generate_shadowing_gemini_coaching(eval_data, ref_text, topic_id, is_dry_run, settings, current_user, cur, db, audio_path=latest_audio_phys)
    if err:
        return jsonify({"success": False, "error": err}), 400

    coach_credits = 0
    coach_prosody = None
    if isinstance(coaching, dict):
        coach_credits = int(coaching.pop('_credits_cost', 0) or 0)
        if isinstance(coaching.get('prosody_score'), (int, float)):
            coach_prosody = int(round(coaching['prosody_score']))

    if latest:
        try:
            curr_wd = json.loads(latest['word_details'] or '[]')
            words_list = curr_wd.get('words', []) if isinstance(curr_wd, dict) else curr_wd
            comp_val = curr_wd.get('completeness_score', eval_data.get('completeness_score', '-')) if isinstance(curr_wd, dict) else eval_data.get('completeness_score', '-')
            pros_val = curr_wd.get('prosody_score', eval_data.get('prosody_score', '-')) if isinstance(curr_wd, dict) else eval_data.get('prosody_score', '-')
        except Exception:
            words_list = eval_data.get('words', [])
            comp_val = eval_data.get('completeness_score', '-')
            pros_val = eval_data.get('prosody_score', '-')
        if coach_prosody is not None:
            pros_val = coach_prosody
        new_wd = {
            "words": words_list,
            "completeness_score": comp_val,
            "prosody_score": pros_val,
            "gemini_coaching": coaching
        }
        new_credits_cost = int(latest['credits_cost'] or 0) + coach_credits
        cur.execute("UPDATE shadowing_submissions SET word_details = ?, credits_cost = ? WHERE id = ?", (json.dumps(new_wd, ensure_ascii=False), new_credits_cost, latest['id']))
        db.commit()

    new_rem, new_used, new_lim = check_and_refresh_user_quota(current_user.id)
    return jsonify({
        "success": True,
        "coaching": coaching,
        "credits_cost": coach_credits,
        "used_credits": new_used,
        "remaining_credits": new_rem,
        "credit_limit": new_lim,
        "dry_run": bool(is_dry_run)
    })

@app.route('/admin')
@login_required
@admin_required
def admin_dashboard():
    cleanup_expired_submissions_and_files()
    refresh_all_stale_user_quotas()
    db = get_db()
    cur = db.cursor()
    
    settings = get_system_settings()
    
    cur.execute("SELECT COUNT(*) FROM users")
    total_users = cur.fetchone()[0]
    
    cur.execute("SELECT COUNT(*) FROM interpreting_topics")
    total_interp_topics = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM shadowing_topics")
    total_shadow_topics = cur.fetchone()[0]
    total_topics = total_interp_topics + total_shadow_topics
    
    cur.execute("SELECT SUM(cost_units) FROM api_usage_logs WHERE service_name = 'gemini' AND is_dry_run = 0")
    gemini_sum = cur.fetchone()[0]
    gemini_tokens_used = gemini_sum if gemini_sum else 0
    
    cur.execute("SELECT COUNT(*) FROM api_usage_logs WHERE service_name = 'gemini' AND is_dry_run = 1")
    gemini_dry_runs = cur.fetchone()[0]
    
    cur.execute("SELECT SUM(cost_units) FROM api_usage_logs WHERE service_name = 'microsoft_speech' AND is_dry_run = 0")
    ms_sum = cur.fetchone()[0]
    ms_duration_used = ms_sum if ms_sum else 0
    
    cur.execute("SELECT COUNT(*) FROM api_usage_logs WHERE service_name = 'microsoft_speech' AND is_dry_run = 1")
    ms_dry_runs = cur.fetchone()[0]
    
    cur.execute("SELECT IFNULL(SUM(credits_cost), 0) FROM api_usage_logs WHERE service_name = 'gemini' AND is_dry_run = 0")
    gemini_credits_used = cur.fetchone()[0] or 0

    cur.execute("SELECT IFNULL(SUM(credits_cost), 0) FROM api_usage_logs WHERE service_name = 'microsoft_speech' AND is_dry_run = 0")
    ms_credits_used = cur.fetchone()[0] or 0

    cur.execute("SELECT IFNULL(SUM(credits_cost), 0) FROM api_usage_logs WHERE service_name = 'gemini' AND is_dry_run = 0 AND created_at >= datetime('now', '-7 days')")
    gemini_7d_credits = cur.fetchone()[0] or 0
    gemini_daily_avg_usd = (gemini_7d_credits * 0.00001) / 7.0
    gemini_est_days = round(settings['gemini_balance_usd'] / gemini_daily_avg_usd, 1) if gemini_daily_avg_usd > 0 else None

    cur.execute("SELECT IFNULL(SUM(credits_cost), 0) FROM api_usage_logs WHERE service_name = 'microsoft_speech' AND is_dry_run = 0 AND created_at >= datetime('now', '-7 days')")
    ms_7d_credits = cur.fetchone()[0] or 0
    ms_daily_avg_usd = (ms_7d_credits * 0.00001) / 7.0
    ms_est_days = round(settings['ms_balance_usd'] / ms_daily_avg_usd, 1) if ms_daily_avg_usd > 0 else None

    low_balance_alerts = []
    if settings['gemini_api_error']:
        low_balance_alerts.append(f"大型語言模型 API 回報配額或連線異常：{settings['gemini_api_error']}")
    if settings['gemini_balance_usd'] <= settings['gemini_alert_usd']:
        low_balance_alerts.append(f"大型語言模型預估儲值餘額僅剩 ${settings['gemini_balance_usd']:.2f} 美元（低於警示線 ${settings['gemini_alert_usd']:.2f}），請盡快儲值。")
    if settings['ms_api_error']:
        low_balance_alerts.append(f"Azure 模型 API 回報配額或連線異常：{settings['ms_api_error']}")
    if settings['ms_balance_usd'] <= settings['ms_alert_usd']:
        low_balance_alerts.append(f"Azure 模型預估儲值餘額僅剩 ${settings['ms_balance_usd']:.2f} 美元（低於警示線 ${settings['ms_alert_usd']:.2f}），請盡快儲值。")

    cur.execute("""
        SELECT u.id, u.username, u.role, u.token_limit, u.tokens_used_today, u.ms_duration_limit, u.ms_duration_used_today, u.last_reset_date,
               IFNULL(u.credit_limit, 3000) AS credit_limit,
               IFNULL(u.credits_used_today, 0) AS credits_used_today,
               IFNULL(u.admin_note, '') AS admin_note,
               IFNULL(u.activation_code, '') AS activation_code,
               IFNULL(u.access_group, 'class') AS access_group,
               IFNULL(u.created_at, '') AS created_at,
               IFNULL((SELECT SUM(l.credits_cost) FROM api_usage_logs l WHERE l.user_id = u.id AND l.is_dry_run = 0), 0) AS total_credits_consumed
        FROM users u
        ORDER BY u.id ASC
    """)
    users = cur.fetchall()

    cur.execute("""
        SELECT ac.*,
               (SELECT GROUP_CONCAT(u.username, ', ') FROM users u WHERE u.activation_code = ac.code) AS registered_usernames
        FROM activation_codes ac
        ORDER BY ac.created_at DESC, ac.id DESC
    """)
    activation_codes = cur.fetchall()
    
    cur.execute("""
        SELECT t.*, (SELECT COUNT(*) FROM interpreting_segments s WHERE s.topic_id = t.topic_id) AS segment_count
        FROM interpreting_topics t
        ORDER BY CASE WHEN IFNULL(t.question_no, 0) > 0 THEN 0 ELSE 1 END, t.question_no ASC, t.created_at DESC
    """)
    interp_topics_raw = cur.fetchall()
    interp_topics = []
    for t in interp_topics_raw:
        t_dict = dict(t)
        t_dict['visibility'] = _normalize_visibility(t_dict.get('visibility'))
        cur.execute("""
            SELECT s.*, (SELECT COUNT(*) FROM interpreting_sentences sent WHERE sent.segment_id = s.id) AS sentence_count
            FROM interpreting_segments s
            WHERE s.topic_id = ?
            ORDER BY s.segment_index ASC
        """, (t['topic_id'],))
        t_dict['segments'] = [dict(seg) for seg in cur.fetchall()]
        interp_topics.append(t_dict)
        
    cur.execute("""
        SELECT t.*, (SELECT COUNT(*) FROM shadowing_segments s WHERE s.topic_id = t.topic_id) AS segment_count
        FROM shadowing_topics t
        ORDER BY CASE WHEN t.question_no > 0 THEN 0 ELSE 1 END, t.question_no ASC, t.created_at DESC
    """)
    shadow_topics_raw = cur.fetchall()
    shadow_topics = []
    for t in shadow_topics_raw:
        t_dict = dict(t)
        t_dict['visibility'] = _normalize_visibility(t_dict.get('visibility'))
        cur.execute("""
            SELECT s.*, (SELECT COUNT(*) FROM shadowing_sentences sent WHERE sent.segment_id = s.id) AS sentence_count
            FROM shadowing_segments s
            WHERE s.topic_id = ?
            ORDER BY s.segment_index ASC
        """, (t['topic_id'],))
        t_dict['segments'] = []
        for seg in cur.fetchall():
            seg_d = dict(seg)
            cur.execute("SELECT source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY order_index ASC, start_time ASC", (seg['id'],))
            seg_d['raw_text'] = "\n".join([r['source_text'] for r in cur.fetchall() if r['source_text']])
            t_dict['segments'].append(seg_d)
        shadow_topics.append(t_dict)
        
    logs_unlocked_at = session.get('admin_logs_unlocked_at')
    logs_unlocked = bool(logs_unlocked_at and (time.time() - float(logs_unlocked_at)) < 1800)

    all_submissions = []
    system_event_logs = []
    user_log_profiles = []

    def _fmt_duration(sec_val):
        sec_val = max(0, int(sec_val or 0))
        if sec_val < 60:
            return f"{sec_val} 秒"
        mins, rem_s = divmod(sec_val, 60)
        if mins < 60:
            return f"{mins} 分 {rem_s} 秒"
        hrs, rem_m = divmod(mins, 60)
        return f"{hrs} 時 {rem_m} 分"

    if logs_unlocked:
        cur.execute("""
            SELECT * FROM (
                SELECT s.id, '口譯' AS mode_label, 'interpreting' AS mode, s.user_id, u.username, s.topic_id, s.mode_type, s.audio_path, s.translation_score AS score, IFNULL(s.credits_cost, 0) AS credits_cost, s.is_dry_run, s.is_deleted, s.deleted_by,
                       CASE WHEN s.deleted_at IS NOT NULL AND s.deleted_at != '' THEN datetime(s.deleted_at, 'localtime') ELSE s.deleted_at END AS deleted_at,
                       CASE WHEN s.purge_at IS NOT NULL AND s.purge_at != '' THEN datetime(s.purge_at, 'localtime') ELSE s.purge_at END AS purge_at,
                       datetime(s.created_at, 'localtime') AS created_at,
                       IFNULL(t.title, s.topic_id) AS topic_title,
                       IFNULL(t.direction, 'ko-to-zh') AS direction
                FROM interpreting_submissions s
                JOIN users u ON s.user_id = u.id
                LEFT JOIN interpreting_topics t ON s.topic_id = t.topic_id
                UNION ALL
                SELECT s.id, '跟讀' AS mode_label, 'shadowing' AS mode, s.user_id, u.username, s.topic_id, 'shadowing' AS mode_type, s.audio_path, s.pronunciation_score AS score, IFNULL(s.credits_cost, 0) AS credits_cost, s.is_dry_run, s.is_deleted, s.deleted_by,
                       CASE WHEN s.deleted_at IS NOT NULL AND s.deleted_at != '' THEN datetime(s.deleted_at, 'localtime') ELSE s.deleted_at END AS deleted_at,
                       CASE WHEN s.purge_at IS NOT NULL AND s.purge_at != '' THEN datetime(s.purge_at, 'localtime') ELSE s.purge_at END AS purge_at,
                       datetime(s.created_at, 'localtime') AS created_at,
                       IFNULL(t.title, s.topic_id) AS topic_title,
                       'shadowing' AS direction
                FROM shadowing_submissions s
                JOIN users u ON s.user_id = u.id
                LEFT JOIN shadowing_topics t ON s.topic_id = t.topic_id
            )
            ORDER BY created_at DESC
            LIMIT 300
        """)
        all_submissions = cur.fetchall()

        _close_stale_user_sessions()
        cur.execute("""
            SELECT us.id, us.user_id, u.username, us.login_at, us.last_seen_at, us.logout_at, us.logout_reason, us.ip_address, us.user_agent,
                   CAST((julianday(CASE WHEN us.logout_at IS NOT NULL AND us.logout_at != '' THEN us.logout_at ELSE us.last_seen_at END) - julianday(us.login_at)) * 86400 AS INTEGER) AS duration_sec
            FROM user_sessions us
            JOIN users u ON us.user_id = u.id
            ORDER BY us.login_at DESC, us.id DESC
            LIMIT 500
        """)
        all_sessions = []
        for sr in cur.fetchall():
            sd = dict(sr)
            sd['duration_label'] = _fmt_duration(sd.get('duration_sec'))
            sd['device_label'] = _summarize_user_agent(sd.get('user_agent'))
            all_sessions.append(sd)

        cur.execute("""
            SELECT r.id, r.user_id, u.username, r.total_count, r.interp_count, r.shadow_count,
                   r.sufficiency_label, r.report_json, IFNULL(r.credits_cost, 0) AS credits_cost,
                   r.is_dry_run, IFNULL(r.is_deleted, 0) AS is_deleted, r.deleted_by,
                   CASE WHEN r.deleted_at IS NOT NULL AND r.deleted_at != '' THEN datetime(r.deleted_at, 'localtime') ELSE r.deleted_at END AS deleted_at,
                   CASE WHEN r.purge_at IS NOT NULL AND r.purge_at != '' THEN datetime(r.purge_at, 'localtime') ELSE r.purge_at END AS purge_at,
                   r.created_at
            FROM learning_analysis_reports r
            JOIN users u ON r.user_id = u.id
            ORDER BY r.created_at DESC, r.id DESC
            LIMIT 150
        """)
        all_analyses = []
        for ar in cur.fetchall():
            ad = dict(ar)
            try:
                rep_obj = json.loads(ad.get('report_json') or '{}')
                ad['overall_summary'] = (rep_obj.get('overall_summary') or '')[:140]
            except Exception:
                ad['overall_summary'] = ''
            all_analyses.append(ad)

        # 建立全系統統一時間軸日誌
        for sr in all_sessions:
            reason_txt = (
                '閒置30分鐘自動登出' if sr['logout_reason'] == 'idle_timeout'
                else ('其他裝置登入登出' if sr['logout_reason'] == 'kicked'
                      else ('手動登出' if sr['logout_reason'] == 'manual' else '連線中／未登出'))
            )
            dev_txt = sr.get('device_label') or '-'
            system_event_logs.append({
                'timestamp': sr['login_at'],
                'event_type': 'auth',
                'event_label': '登入／工作階段',
                'username': sr['username'],
                'summary': f"裝置: {dev_txt}・IP: {sr['ip_address'] or '-'}・使用時長 {sr['duration_label']}・狀態：{reason_txt}",
                'credits': 0,
                'is_deleted': False,
                'deleted_note': '',
            })
        for sub in all_submissions:
            del_note = ''
            if sub['is_deleted']:
                del_note = f"前台軟刪除（7日後清除：{sub['purge_at'] or '-'}）" if sub['deleted_by'] == 'user' else f"滿30天到期（7日後清除：{sub['purge_at'] or '-'}）"
            sc_txt = f"{round(float(sub['score']), 1)} 分" if sub['score'] is not None else "- 分"
            dir_txt = ('中翻韓' if (sub['direction'] or '').lower() == 'zh-to-ko' else '韓翻中') if sub['mode'] == 'interpreting' else '跟讀'
            system_event_logs.append({
                'timestamp': sub['created_at'],
                'event_type': 'submission',
                'event_label': f"{sub['mode_label']}（{dir_txt}）",
                'username': sub['username'],
                'summary': f"{sub['topic_title'] or sub['topic_id']}・得分 {sc_txt}",
                'credits': 0 if sub['is_dry_run'] else (sub['credits_cost'] or 0),
                'is_deleted': bool(sub['is_deleted']),
                'deleted_note': del_note,
                'mode': sub['mode'],
                'sub_id': sub['id'],
            })
        for an in all_analyses:
            del_note = ''
            if an['is_deleted']:
                del_note = f"前台軟刪除（7日後清除：{an['purge_at'] or '-'}）" if an['deleted_by'] == 'user' else f"滿30天到期（7日後清除：{an['purge_at'] or '-'}）"
            system_event_logs.append({
                'timestamp': an['created_at'],
                'event_type': 'ai_analysis',
                'event_label': 'AI 學習分析',
                'username': an['username'],
                'summary': f"分析 {an['total_count']} 筆紀錄（口譯 {an['interp_count']}・跟讀 {an['shadow_count']}）：{an['overall_summary']}",
                'credits': 0 if an['is_dry_run'] else (an['credits_cost'] or 0),
                'is_deleted': bool(an['is_deleted']),
                'deleted_note': del_note,
            })
        system_event_logs.sort(key=lambda x: str(x.get('timestamp') or ''), reverse=True)
        system_event_logs = system_event_logs[:200]

        # 建立以使用者為單位的日誌彙整
        sessions_by_uid = {}
        for sr in all_sessions:
            sessions_by_uid.setdefault(sr['user_id'], []).append(sr)
        subs_by_uid = {}
        for sub in all_submissions:
            subs_by_uid.setdefault(sub['user_id'], []).append(dict(sub))
        analyses_by_uid = {}
        for an in all_analyses:
            analyses_by_uid.setdefault(an['user_id'], []).append(an)

        cur.execute("""
            SELECT user_id,
                   COUNT(*) AS cnt,
                   SUM(
                       CASE
                           WHEN CAST((julianday(CASE WHEN logout_at IS NOT NULL AND logout_at != '' THEN logout_at ELSE last_seen_at END) - julianday(login_at)) * 86400 AS INTEGER) > 0
                           THEN CAST((julianday(CASE WHEN logout_at IS NOT NULL AND logout_at != '' THEN logout_at ELSE last_seen_at END) - julianday(login_at)) * 86400 AS INTEGER)
                           ELSE 0
                       END
                   ) AS total_sec
            FROM user_sessions
            GROUP BY user_id
        """)
        session_totals_by_uid = {
            r['user_id']: (int(r['cnt'] or 0), int(r['total_sec'] or 0))
            for r in cur.fetchall()
        }

        for u in users:
            uid = u['id']
            u_sess = sessions_by_uid.get(uid, [])
            u_subs = subs_by_uid.get(uid, [])
            u_anas = analyses_by_uid.get(uid, [])
            sess_cnt, total_sec = session_totals_by_uid.get(uid, (len(u_sess), sum(max(0, int(s.get('duration_sec') or 0)) for s in u_sess)))
            user_log_profiles.append({
                'user_id': uid,
                'username': u['username'],
                'role': u['role'],
                'total_credits': u['total_credits_consumed'] or 0,
                'session_count': sess_cnt,
                'total_usage_label': _fmt_duration(total_sec),
                'last_login_at': u_sess[0]['login_at'] if u_sess else '尚無登入紀錄',
                'submission_count': len(u_subs),
                'soft_deleted_count': sum(1 for x in u_subs if x.get('is_deleted')) + sum(1 for x in u_anas if x.get('is_deleted')),
                'analysis_count': len(u_anas),
                'sessions': u_sess[:20],
                'submissions': u_subs[:30],
                'analyses': u_anas[:20],
            })

    return render_template('admin/dashboard.html',
                           users=users,
                           activation_codes=activation_codes,
                           interp_topics=interp_topics,
                           shadow_topics=shadow_topics,
                           all_submissions=all_submissions,
                           logs_unlocked=logs_unlocked,
                           system_event_logs=system_event_logs,
                           user_log_profiles=user_log_profiles,
                           total_users=total_users,
                           total_topics=total_topics,
                           total_interp_topics=total_interp_topics,
                           total_shadow_topics=total_shadow_topics,
                           gemini_tokens_used=gemini_tokens_used,
                           gemini_credits_used=gemini_credits_used,
                           gemini_est_days=gemini_est_days,
                           gemini_dry_runs=gemini_dry_runs,
                           ms_duration_used=ms_duration_used,
                           ms_credits_used=ms_credits_used,
                           ms_est_days=ms_est_days,
                           ms_dry_runs=ms_dry_runs,
                           low_balance_alerts=low_balance_alerts,
                           settings=settings,
                           korean_female_voices=KOREAN_TTS_FEMALE_VOICES,
                           korean_male_voices=KOREAN_TTS_MALE_VOICES,
                           tts_rate_options=TTS_RATE_OPTIONS,
                           tts_pitch_options=TTS_PITCH_OPTIONS)

_OFFICIAL_BILLING_CACHE = {"ts": 0.0, "data": None}


def _get_gcp_metadata_token():
    req = urllib.request.Request(
        'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token',
        headers={'Metadata-Flavor': 'Google'},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        obj = json.loads(resp.read().decode('utf-8'))
    return obj['access_token']


def _query_gcp_bigquery_gemini_cost(bq_table, project_id=''):
    clean_table = (bq_table or '').strip().strip('`')
    if not re.match(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_]+\.[A-Za-z0-9_]+$', clean_table):
        raise ValueError('BigQuery 帳單表格式應為 project_id.dataset_id.table_name')

    target_project = (project_id or '').strip() or clean_table.split('.', 1)[0]
    token = _get_gcp_metadata_token()

    tw_now = datetime.datetime.utcnow() + datetime.timedelta(hours=8)
    invoice_month = tw_now.strftime('%Y%m')

    sql = f"""
    SELECT
      IFNULL(SUM(cost), 0) AS gross_cost,
      IFNULL(SUM(cost) + SUM(IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) c), 0)), 0) AS net_cost,
      ANY_VALUE(currency) AS currency
    FROM `{clean_table}`
    WHERE invoice.month = @invoice_month
      AND (
        LOWER(service.description) LIKE '%gemini%'
        OR LOWER(service.description) LIKE '%generative language%'
        OR LOWER(service.description) LIKE '%vertex ai%'
      )
    """
    payload = {
        'query': sql,
        'useLegacySql': False,
        'parameterMode': 'NAMED',
        'queryParameters': [
            {
                'name': 'invoice_month',
                'parameterType': {'type': 'STRING'},
                'parameterValue': {'value': invoice_month},
            }
        ],
    }
    try:
        import certifi
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ssl_ctx = ssl.create_default_context()

    url = f'https://bigquery.googleapis.com/bigquery/v2/projects/{urllib.parse.quote(target_project)}/queries'
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode('utf-8'),
        headers={
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json',
        },
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=20, context=ssl_ctx) as resp:
        res_obj = json.loads(resp.read().decode('utf-8'))

    if not res_obj.get('jobComplete', True):
        raise RuntimeError('BigQuery 查詢尚未完成，請稍後再試')

    rows = res_obj.get('rows') or []
    gross_cost = 0.0
    net_cost = 0.0
    currency = 'USD'
    if rows:
        f = rows[0].get('f') or []
        if len(f) >= 1 and f[0].get('v') is not None:
            gross_cost = float(f[0]['v'])
        if len(f) >= 2 and f[1].get('v') is not None:
            net_cost = float(f[1]['v'])
        if len(f) >= 3 and f[2].get('v'):
            currency = str(f[2]['v'])

    return {
        'ok': True,
        'configured': True,
        'month': f'{invoice_month[:4]}-{invoice_month[4:]}',
        'gross_cost': round(gross_cost, 4),
        'net_cost': round(net_cost, 4),
        'currency': currency,
    }


def _query_azure_speech_cost(tenant_id, client_id, client_secret, subscription_id):
    try:
        import certifi
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ssl_ctx = ssl.create_default_context()

    token_url = f'https://login.microsoftonline.com/{urllib.parse.quote(tenant_id)}/oauth2/v2.0/token'
    form_body = urllib.parse.urlencode({
        'grant_type': 'client_credentials',
        'client_id': client_id,
        'client_secret': client_secret,
        'scope': 'https://management.azure.com/.default',
    }).encode('utf-8')
    token_req = urllib.request.Request(
        token_url,
        data=form_body,
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
        method='POST',
    )
    with urllib.request.urlopen(token_req, timeout=15, context=ssl_ctx) as resp:
        token_obj = json.loads(resp.read().decode('utf-8'))
    access_token = token_obj['access_token']

    cost_url = (
        f'https://management.azure.com/subscriptions/{urllib.parse.quote(subscription_id)}'
        '/providers/Microsoft.CostManagement/query?api-version=2023-11-01'
    )
    cost_payload = {
        'type': 'ActualCost',
        'timeframe': 'MonthToDate',
        'dataset': {
            'granularity': 'None',
            'aggregation': {
                'totalCost': {'name': 'Cost', 'function': 'Sum'}
            },
            'grouping': [
                {'type': 'Dimension', 'name': 'ServiceName'}
            ],
        },
    }
    cost_req = urllib.request.Request(
        cost_url,
        data=json.dumps(cost_payload).encode('utf-8'),
        headers={
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json',
        },
        method='POST',
    )
    with urllib.request.urlopen(cost_req, timeout=20, context=ssl_ctx) as resp:
        cost_obj = json.loads(resp.read().decode('utf-8'))

    props = cost_obj.get('properties') or {}
    cols = props.get('columns') or []
    rows = props.get('rows') or []

    cost_idx = None
    svc_idx = None
    cur_idx = None
    for idx, col in enumerate(cols):
        cname = (col.get('name') or '').lower()
        if cname == 'cost' and cost_idx is None:
            cost_idx = idx
        elif cname == 'servicename' and svc_idx is None:
            svc_idx = idx
        elif cname == 'currency' and cur_idx is None:
            cur_idx = idx

    speech_cost = 0.0
    total_cost = 0.0
    currency = 'USD'
    for r in rows:
        val = float(r[cost_idx]) if cost_idx is not None and r[cost_idx] is not None else 0.0
        svc = str(r[svc_idx] or '').lower() if svc_idx is not None else ''
        if cur_idx is not None and r[cur_idx]:
            currency = str(r[cur_idx])
        total_cost += val
        if any(k in svc for k in ('speech', 'cognitive', 'ai services')):
            speech_cost += val

    return {
        'ok': True,
        'configured': True,
        'speech_cost': round(speech_cost, 4),
        'total_cost': round(total_cost, 4),
        'currency': currency,
    }


@app.route('/admin/api/official_billing_summary', methods=['GET'])
@login_required
@admin_required
def admin_official_billing_summary():
    settings = get_system_settings()
    force_refresh = request.args.get('refresh') == '1'

    tw_now = datetime.datetime.utcnow() + datetime.timedelta(hours=8)
    tw_ym = tw_now.strftime('%Y-%m')

    db = get_db()
    cur = db.cursor()
    g_credits = cur.execute(
        "SELECT IFNULL(SUM(credits_cost), 0) FROM api_usage_logs WHERE service_name = 'gemini' AND is_dry_run = 0 AND strftime('%Y-%m', created_at, '+8 hours') = ?",
        (tw_ym,)
    ).fetchone()[0] or 0
    m_credits = cur.execute(
        "SELECT IFNULL(SUM(credits_cost), 0) FROM api_usage_logs WHERE service_name = 'microsoft_speech' AND is_dry_run = 0 AND strftime('%Y-%m', created_at, '+8 hours') = ?",
        (tw_ym,)
    ).fetchone()[0] or 0

    estimated = {
        'gemini_credits': int(g_credits),
        'gemini_usd': round(g_credits * 0.00001, 4),
        'ms_credits': int(m_credits),
        'ms_usd': round(m_credits * 0.00001, 4),
    }

    now_ts = time.time()
    if not force_refresh and _OFFICIAL_BILLING_CACHE['data'] and (now_ts - _OFFICIAL_BILLING_CACHE['ts'] < 600):
        cached = dict(_OFFICIAL_BILLING_CACHE['data'])
        cached['estimated'] = estimated
        cached['from_cache'] = True
        return jsonify(cached)

    bq_table = settings.get('gcp_billing_bq_table', '').strip()
    bq_project = settings.get('gcp_billing_project_id', '').strip()
    if not bq_table:
        gcp_official = {'configured': False, 'ok': False, 'error': '尚未設定 BigQuery 帳單資料表'}
    else:
        try:
            gcp_official = _query_gcp_bigquery_gemini_cost(bq_table, bq_project)
        except urllib.error.HTTPError as he:
            err_body = ''
            try:
                err_body = he.read().decode('utf-8', errors='ignore')[:220]
            except Exception:
                pass
            gcp_official = {'configured': True, 'ok': False, 'error': f'GCP HTTP {he.code}: {err_body or he.reason}'}
        except Exception as ex:
            gcp_official = {'configured': True, 'ok': False, 'error': str(ex)}

    az_tenant = settings.get('azure_billing_tenant_id', '').strip()
    az_client = settings.get('azure_billing_client_id', '').strip()
    az_secret = settings.get('azure_billing_client_secret', '').strip()
    az_sub = settings.get('azure_billing_subscription_id', '').strip()
    if not (az_tenant and az_client and az_secret and az_sub):
        azure_official = {'configured': False, 'ok': False, 'error': '尚未完整設定 Azure Cost Management 憑證'}
    else:
        try:
            azure_official = _query_azure_speech_cost(az_tenant, az_client, az_secret, az_sub)
        except urllib.error.HTTPError as he:
            err_body = ''
            try:
                err_body = he.read().decode('utf-8', errors='ignore')[:220]
            except Exception:
                pass
            azure_official = {'configured': True, 'ok': False, 'error': f'Azure HTTP {he.code}: {err_body or he.reason}'}
        except Exception as ex:
            azure_official = {'configured': True, 'ok': False, 'error': str(ex)}

    result = {
        'success': True,
        'month': tw_ym,
        'synced_at': tw_now.strftime('%Y-%m-%d %H:%M:%S'),
        'from_cache': False,
        'estimated': estimated,
        'gcp_official': gcp_official,
        'azure_official': azure_official,
    }
    _OFFICIAL_BILLING_CACHE['ts'] = now_ts
    _OFFICIAL_BILLING_CACHE['data'] = result
    return jsonify(result)


@app.route('/admin/unlock_logs', methods=['POST'])
@login_required
@admin_required
def admin_unlock_logs():
    rl_key = f"unlock_logs:{_get_client_ip()}"
    if _is_rate_limited(rl_key, max_hits=8, window_sec=300):
        flash('密碼驗證失敗次數過多，請稍候 5 分鐘後再試')
        return redirect(url_for('admin_dashboard') + '#submissions-section')
    password = request.form.get('admin_password', '')
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT password_hash FROM users WHERE id = ?", (current_user.id,))
    u = cur.fetchone()
    if u and check_password_hash(u['password_hash'], password):
        _clear_rate_limit(rl_key)
        session['admin_logs_unlocked_at'] = time.time()
        flash('系統日誌已解鎖')
    else:
        _record_rate_limit_hit(rl_key, window_sec=300)
        flash('管理員密碼驗證失敗，無法進入系統日誌')
    return redirect(url_for('admin_dashboard') + '#submissions-section')

@app.route('/admin/lock_logs', methods=['POST'])
@login_required
@admin_required
def admin_lock_logs():
    session.pop('admin_logs_unlocked_at', None)
    flash('系統日誌已鎖定')
    return redirect(url_for('admin_dashboard') + '#submissions-section')

@app.route('/admin/restore_analysis/<int:report_id>', methods=['POST'])
@login_required
@admin_required
def admin_restore_analysis(report_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("""
        UPDATE learning_analysis_reports
        SET is_deleted = 0, deleted_by = NULL, deleted_at = NULL, purge_at = NULL
        WHERE id = ?
    """, (report_id,))
    db.commit()
    flash('已恢復該筆 AI 學習分析報告')
    return redirect(url_for('admin_dashboard') + '#submissions-section')

@app.route('/admin/delete_analysis_permanently/<int:report_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_analysis_permanently(report_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("DELETE FROM learning_analysis_reports WHERE id = ?", (report_id,))
    db.commit()
    flash('已永久刪除該筆 AI 學習分析報告')
    return redirect(url_for('admin_dashboard') + '#submissions-section')

@app.route('/admin/reset_usage_stats/<string:service_name>', methods=['POST'])
@login_required
@admin_required
def reset_usage_stats(service_name):
    active_tab = request.form.get('active_tab', 'overview')
    stat_type = request.form.get('type', 'all')
    db = get_db()
    cur = db.cursor()
    
    if stat_type == 'dry_run':
        if service_name in ['gemini', 'microsoft_speech']:
            cur.execute("DELETE FROM api_usage_logs WHERE service_name = ? AND is_dry_run = 1", (service_name,))
        elif service_name == 'all':
            cur.execute("DELETE FROM api_usage_logs WHERE is_dry_run = 1")
        flash(f"已歸零 { 'AI 模擬呼叫' if service_name == 'gemini' else ('Azure 模型跟讀模擬呼叫' if service_name == 'microsoft_speech' else '全部模擬') } 計次，開啟 Dry Run 時將重新起算")
    elif stat_type == 'paid':
        if service_name in ['gemini', 'microsoft_speech']:
            cur.execute("DELETE FROM api_usage_logs WHERE service_name = ? AND is_dry_run = 0", (service_name,))
        elif service_name == 'all':
            cur.execute("DELETE FROM api_usage_logs WHERE is_dry_run = 0")
        flash(f"已重設 { 'AI Token 消耗' if service_name == 'gemini' else ('Azure 模型跟讀時長' if service_name == 'microsoft_speech' else '全體') } 之正式計數統計")
    else:
        if service_name in ['gemini', 'microsoft_speech']:
            cur.execute("DELETE FROM api_usage_logs WHERE service_name = ?", (service_name,))
        elif service_name == 'all':
            cur.execute("DELETE FROM api_usage_logs")
        flash(f"已重設歸零 { 'AI 評分消耗' if service_name == 'gemini' else ('Azure 模型評估時長' if service_name == 'microsoft_speech' else '全體') } 之統計數據")
        
    db.commit()
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/edit_topic/<string:mode>/<path:topic_id>', methods=['POST'])
@login_required
@admin_required
def admin_edit_topic(mode, topic_id):
    active_tab = request.form.get('active_tab', 'material-section')
    title = request.form.get('title', '').strip()
    category = request.form.get('category', '').strip()
    direction = request.form.get('direction', 'ko-to-zh')
    author_name = request.form.get('author_name', '').strip()
    visibility = _normalize_visibility(request.form.get('visibility', 'class'))
    try:
        question_no = max(0, int(request.form.get('question_no', '0') or '0'))
    except ValueError:
        question_no = 0
    
    db = get_db()
    cur = db.cursor()
    if mode == 'interpreting':
        cur.execute(
            "UPDATE interpreting_topics SET title = ?, category = ?, direction = ?, question_no = ?, author_name = ?, visibility = ? WHERE topic_id = ?",
            (title, category, direction, question_no, author_name, visibility, topic_id),
        )
    else:
        cur.execute(
            "UPDATE shadowing_topics SET title = ?, category = ?, question_no = ?, author_name = ?, visibility = ? WHERE topic_id = ?",
            (title, category, question_no, author_name, visibility, topic_id),
        )
    db.commit()
    flash(f'題組「{topic_id}」資訊已修改')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/edit_segment/<string:mode>/<int:segment_id>', methods=['POST'])
@login_required
@admin_required
def admin_edit_segment(mode, segment_id):
    active_tab = request.form.get('active_tab', 'material-section')
    segment_title = request.form.get('segment_title', '').strip()
    full_target_text = request.form.get('full_target_text', '')
    action_type = request.form.get('action_type', 'save_meta')
    
    db = get_db()
    cur = db.cursor()
    if mode == 'interpreting':
        cur.execute("UPDATE interpreting_segments SET segment_title = ?, full_target_text = ? WHERE id = ?", (segment_title, full_target_text, segment_id))
        db.commit()
        flash('段落標題與內容已更新')
    else:
        if action_type == 'regenerate':
            raw_text = (request.form.get('shadowing_raw_text') or '').strip()
            if not raw_text:
                flash('請輸入要重新生成的韓文原文')
                return redirect(url_for('admin_dashboard') + f"#{active_tab}")
            single_para_text = re.sub(r'\n\s*\n+', '\n', raw_text).strip()
            settings = get_system_settings()
            tts_opts = _extract_shadowing_tts_options(request, settings)
            try:
                gen = generate_shadowing_voices(single_para_text, topic_prefix=f"seg{segment_id}", tts_options=tts_opts, settings=settings)[0]
            except Exception as e:
                flash(f'一鍵重新生成失敗：{e}')
                return redirect(url_for('admin_dashboard') + f"#{active_tab}")

            cur.execute("SELECT audio_path, male_audio_path FROM shadowing_segments WHERE id = ?", (segment_id,))
            old_row = cur.fetchone()
            old_paths = []
            if old_row:
                if old_row['audio_path']: old_paths.append(old_row['audio_path'])
                if old_row['male_audio_path']: old_paths.append(old_row['male_audio_path'])

            cur.execute("""
                UPDATE shadowing_segments
                SET segment_title = ?, audio_path = ?, male_audio_path = ?, word_timings = ?, male_word_timings = ?, male_sentence_timings = ?
                WHERE id = ?
            """, (
                segment_title,
                gen["female_audio_path"],
                gen["male_audio_path"],
                json.dumps(gen["female_word_timings"], ensure_ascii=False),
                json.dumps(gen["male_word_timings"], ensure_ascii=False),
                json.dumps(gen["male_timeline"], ensure_ascii=False),
                segment_id,
            ))
            cur.execute("DELETE FROM shadowing_sentences WHERE segment_id = ?", (segment_id,))
            for item in gen["female_timeline"]:
                cur.execute("""
                    INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                    VALUES (?, ?, ?, ?, ?)
                """, (segment_id, item["order_index"], item["start_time"], item["end_time"], item["text"]))
            db.commit()
            for ap in old_paths:
                delete_physical_audio_if_unreferenced(ap)
            eng_label = 'Azure Speech API' if gen.get('engine') == 'azure_tts' else 'Edge TTS'
            vm_map = {'dual': '男女雙聲', 'female_only': '僅女聲', 'male_only': '僅男聲'}
            vm_label = vm_map.get(gen.get('voice_mode'), '男女雙聲')
            extra_cost = f"，計費 {gen.get('billed_chars', 0)} 字元" if gen.get('engine') == 'azure_tts' else ''
            flash(f"已依據最新原文重新生成（{eng_label} · {vm_label} · {gen.get('rate', '-25%')}{extra_cost}）、SRT 字幕與單字時間軸")
        else:
            cur.execute("UPDATE shadowing_segments SET segment_title = ? WHERE id = ?", (segment_title, segment_id))
            db.commit()
            flash('段落標題與內容已更新')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

def _split_korean_sentences(text):
    if not text:
        return []
    normalized = re.sub(r"\s*\n+\s*", " ", text.replace("\r\n", "\n").replace("\r", "\n")).strip()
    raw_parts = re.split(r"(?<=[。！？!?])\s*|(?<=(?<!\d)\.)\s*|(?<=\d\.)(?!\d)\s*", normalized)
    sentences = []
    for part in raw_parts:
        s = part.strip()
        if not s:
            continue
        if sentences and len(s) <= 2 and re.match(r"^[。！？.!?\"'」』)]+$", s):
            sentences[-1] += s
        else:
            sentences.append(s)
    return sentences

def _format_srt_time(seconds):
    seconds = max(0.0, float(seconds))
    hrs = int(seconds // 3600)
    mins = int((seconds % 3600) // 60)
    secs = int(seconds % 60)
    ms = int(round((seconds - int(seconds)) * 1000))
    if ms >= 1000:
        secs += 1
        ms -= 1000
    return f"{hrs:02d}:{mins:02d}:{secs:02d},{ms:03d}"

def _convert_audio_to_wav_16k(src_path, dst_wav_path):
    if os.path.exists("/usr/bin/afconvert"):
        res = subprocess.run(
            ["/usr/bin/afconvert", "-f", "WAVE", "-d", "LEI16@16000", "-c", "1", src_path, dst_wav_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
        )
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="ignore")
            raise RuntimeError(f"afconvert 轉檔失敗：{err}")
        return

    ffmpeg_bin = _get_ffmpeg_bin()
    if ffmpeg_bin:
        res = subprocess.run(
            [ffmpeg_bin, "-y", "-i", src_path, "-ar", "16000", "-ac", "1", "-f", "wav", dst_wav_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
        )
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="ignore")
            raise RuntimeError(f"ffmpeg 轉檔失敗：{err[:300]}")
        return

    raise RuntimeError("找不到音檔轉檔工具（afconvert 或 ffmpeg），請安裝 imageio-ffmpeg 或 ffmpeg。")

def _clean_external_python_env():
    return {
        k: v for k, v in os.environ.items()
        if k not in ("__PYVENV_LAUNCHER__", "VIRTUAL_ENV", "PYTHONHOME")
    }

def _resolve_edge_tts_python():
    candidates = [
        sys.executable,
        os.path.join(app.root_path, "venv", "bin", "python"),
        "/usr/bin/python3",
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        shutil.which("python3"),
    ]
    clean_env = _clean_external_python_env()
    seen = set()
    for py_bin in candidates:
        if not py_bin or py_bin in seen or not os.path.exists(py_bin):
            continue
        seen.add(py_bin)
        try:
            sub_env = None if py_bin == sys.executable else clean_env
            chk = subprocess.run([py_bin, "-c", "import edge_tts"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8, env=sub_env)
            if chk.returncode == 0:
                return py_bin
        except Exception:
            continue
    raise RuntimeError("尚未安裝 edge-tts，請先於終端機執行：/usr/bin/python3 -m pip install --user edge-tts")

_CJK_BRACKET_RE = re.compile(
    r"[\(\（\[【][^()\（\）\[\]【】]*[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff][^()\（\）\[\]【】]*[\)\）\]】]"
)
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]+")

def _strip_cjk_annotations_for_korean(text):
    """移除括號內中文/漢字註解（如 (珍珠奶茶)）與孤立漢字，供韓文 TTS 與發音評測使用。"""
    if not text:
        return ""
    cleaned = unicodedata.normalize("NFC", text)
    cleaned = _CJK_BRACKET_RE.sub("", cleaned)
    cleaned = _CJK_CHAR_RE.sub("", cleaned)
    cleaned = re.sub(r"[ \t]+([,.!?。！？])", r"\1", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    return cleaned.strip()

def _optimize_text_for_tts(text):
    if not text:
        return ""
    text = _strip_cjk_annotations_for_korean(text)
    for p in ["，", ",", "、"]:
        text = text.replace(p, p + " ")
    for p in ["。", "！", "？", ".", "!", "?"]:
        text = text.replace(p, p + "  ")
    return text

def _split_shadowing_paragraphs(raw_text):
    if not raw_text:
        return []
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n").strip()
    return [p.strip() for p in re.split(r"\n\s*\n+", normalized) if p.strip()]

def _get_mp3_duration_fallback(mp3_path):
    ffmpeg_bin = _get_ffmpeg_bin()
    if ffmpeg_bin and os.path.exists(mp3_path):
        try:
            res = subprocess.run([ffmpeg_bin, "-i", mp3_path, "-f", "null", "-"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
            m = re.search(r'Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)', res.stderr)
            if m:
                h, m_val, s = m.groups()
                return int(h) * 3600 + int(m_val) * 60 + float(s)
        except Exception:
            pass
    if os.path.exists(mp3_path):
        return max(1.5, os.path.getsize(mp3_path) / 6000.0)
    return 0.0

class AzureTTSFatalError(RuntimeError):
    """Azure Speech API 明確錯誤（金鑰無效、區域不支援聲線、額度不足等），不可降級。"""
    pass

def _extract_shadowing_tts_options(req, settings=None):
    settings = settings or get_system_settings()
    engine = (req.form.get('tts_engine') or settings.get('tts_default_engine') or 'edge_tts').strip()
    if engine not in ('edge_tts', 'azure_tts'):
        engine = 'edge_tts'

    voice_mode = (req.form.get('tts_voice_mode') or settings.get('tts_default_voice_mode') or 'dual').strip()
    if voice_mode not in ('dual', 'female_only', 'male_only'):
        voice_mode = 'dual'

    female_voice = (req.form.get('tts_female_voice') or settings.get('tts_default_female_voice') or 'ko-KR-SunHiNeural').strip()
    if female_voice not in _ALL_KOREAN_FEMALE_VOICE_IDS:
        female_voice = 'ko-KR-SunHiNeural'

    male_voice = (req.form.get('tts_male_voice') or settings.get('tts_default_male_voice') or 'ko-KR-InJoonNeural').strip()
    if male_voice not in _ALL_KOREAN_MALE_VOICE_IDS:
        male_voice = 'ko-KR-InJoonNeural'

    rate = (req.form.get('tts_rate') or settings.get('tts_default_rate') or '-25%').strip()
    if rate not in _VALID_TTS_RATES:
        rate = '-25%'

    pitch = (req.form.get('tts_pitch') or settings.get('tts_default_pitch') or '+0Hz').strip()
    if pitch not in _VALID_TTS_PITCHES:
        pitch = '+0Hz'

    pause_raw = req.form.get('tts_pause_ms')
    if pause_raw is None or str(pause_raw).strip() == '':
        pause_ms = _clamp_tts_pause_ms(settings.get('tts_default_pause_ms', 350), default=350)
    else:
        pause_ms = _clamp_tts_pause_ms(pause_raw, default=350)

    return {
        "engine": engine,
        "voice_mode": voice_mode,
        "female_voice": female_voice,
        "male_voice": male_voice,
        "rate": rate,
        "pitch": pitch,
        "pause_ms": pause_ms,
    }

def _build_azure_ssml(sentences, voice_name, rate="-25%", pitch="+0Hz", pause_ms=350):
    clean_sentences = [
        _strip_cjk_annotations_for_korean(s)
        for s in (sentences or [])
        if _strip_cjk_annotations_for_korean(s)
    ]
    if not clean_sentences:
        raise ValueError("缺少可合成的韓文句子內容")
    pause_ms = _clamp_tts_pause_ms(pause_ms, default=350)
    joiner = f"<break time=\"{pause_ms}ms\"/>" if pause_ms > 0 else " "
    body_xml = joiner.join(xml_escape(s) for s in clean_sentences)
    return (
        "<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='ko-KR'>"
        f"<voice name='{xml_escape(voice_name)}'>"
        f"<prosody rate='{xml_escape(rate)}' pitch='{xml_escape(pitch)}'>"
        f"{body_xml}"
        "</prosody>"
        "</voice>"
        "</speak>"
    )

def _align_word_boundaries_to_sentences(orig_sentences, wb_list, out_mp3_path):
    wb_list = [w for w in (wb_list or []) if (w.get("word") or "").strip()]
    sentence_timeline = []
    word_timeline = []

    def _norm_chars(s):
        return re.sub(r"[^0-9A-Za-z\uac00-\ud7af\u3040-\u30ff]", "", s or "")

    if wb_list:
        wb_idx = 0
        n_wb = len(wb_list)
        prev_end = 0.0
        for sent_idx, sent in enumerate(orig_sentences):
            clean_sent = _strip_cjk_annotations_for_korean(sent)
            target_len = len(_norm_chars(clean_sent))
            matched_wbs = []
            if sent_idx == len(orig_sentences) - 1:
                matched_wbs = wb_list[wb_idx:]
                wb_idx = n_wb
            else:
                acc_len = 0
                while wb_idx < n_wb and acc_len < target_len:
                    cand_wb = wb_list[wb_idx]
                    cand_len = max(1, len(_norm_chars(cand_wb["word"])))
                    if acc_len > 0 and (acc_len + cand_len - target_len) > (target_len - acc_len):
                        break
                    matched_wbs.append(cand_wb)
                    acc_len += cand_len
                    wb_idx += 1

            if matched_wbs:
                st = round(matched_wbs[0]["offset"], 3)
                et_raw = matched_wbs[-1]["offset"] + matched_wbs[-1]["duration"]
                if wb_idx < n_wb:
                    next_st = wb_list[wb_idx]["offset"]
                    if next_st > et_raw:
                        # 收回至兩句之間的靜音中點，避免單句播放尾端吃到下一句開頭
                        et = min((et_raw + next_st) / 2.0, et_raw + 0.25)
                    else:
                        et = et_raw
                else:
                    et = et_raw + 0.15
                et = round(max(et, st + 0.1), 3)
            else:
                st = round(prev_end, 3)
                et = round(st + 1.0, 3)
            prev_end = et

            sentence_timeline.append({
                "order_index": sent_idx + 1,
                "start_time": st,
                "end_time": et,
                "text": sent,
            })
            for cw in matched_wbs:
                w_s = round(cw["offset"], 3)
                w_e = round(w_s + max(0.05, cw["duration"]), 3)
                word_timeline.append({
                    "word": cw["word"].strip(),
                    "start_sec": w_s,
                    "end_sec": w_e,
                    "sentence_idx": sent_idx,
                })
    else:
        total_dur = _get_mp3_duration_fallback(out_mp3_path)
        clean_lens = [max(1, len(_strip_cjk_annotations_for_korean(c))) for c in orig_sentences]
        total_chars = max(1, sum(clean_lens))
        cur_t = 0.0
        for idx, (c, clen) in enumerate(zip(orig_sentences, clean_lens), start=1):
            c_dur = total_dur * (clen / total_chars)
            sentence_timeline.append({
                "order_index": idx,
                "start_time": round(cur_t, 3),
                "end_time": round(cur_t + c_dur, 3),
                "text": c,
            })
            cur_t += c_dur

    total_duration = sentence_timeline[-1]["end_time"] if sentence_timeline else _get_mp3_duration_fallback(out_mp3_path)
    return sentence_timeline, word_timeline, round(total_duration, 3)

def synthesize_korean_edge_tts_with_words(paragraph_text, out_mp3_path, voice_name="ko-KR-SunHiNeural", rate="-25%", pitch="+0Hz"):
    if voice_name not in _EDGE_SUPPORTED_VOICE_IDS:
        raise RuntimeError(f"聲線「{voice_name}」僅支援 Azure Speech API，無法使用免費 Edge TTS，請切換引擎為 Azure Speech API 或改選支援 Edge 的聲線。")
    py_bin = _resolve_edge_tts_python()
    sub_env = None if py_bin == sys.executable else _clean_external_python_env()
    opt_text = _optimize_text_for_tts(paragraph_text)
    helper_code = (
        "import asyncio, inspect, json, sys, edge_tts\n"
        "async def run():\n"
        "    text = sys.argv[1]\n"
        "    voice = sys.argv[2]\n"
        "    rate = sys.argv[3]\n"
        "    pitch = sys.argv[4]\n"
        "    mp3_path = sys.argv[5]\n"
        "    meta_path = sys.argv[6]\n"
        "    kwargs = {'rate': rate, 'pitch': pitch}\n"
        "    if 'boundary' in inspect.signature(edge_tts.Communicate.__init__).parameters:\n"
        "        kwargs['boundary'] = 'WordBoundary'\n"
        "    comm = edge_tts.Communicate(text, voice, **kwargs)\n"
        "    words = []\n"
        "    with open(mp3_path, 'wb') as f:\n"
        "        async for chunk in comm.stream():\n"
        "            ctype = chunk.get('type')\n"
        "            if ctype == 'audio':\n"
        "                f.write(chunk['data'])\n"
        "            elif ctype == 'WordBoundary':\n"
        "                off = float(chunk.get('offset', 0) or 0) / 10000000.0\n"
        "                dur = float(chunk.get('duration', 0) or 0) / 10000000.0\n"
        "                words.append({'word': (chunk.get('text') or '').strip(), 'offset': off, 'duration': dur})\n"
        "    with open(meta_path, 'w', encoding='utf-8') as mf:\n"
        "        json.dump(words, mf, ensure_ascii=False)\n"
        "asyncio.run(run())\n"
    )

    tmp_dir = tempfile.mkdtemp(prefix="edge_tts_")
    wb_list = []
    try:
        tmp_meta = os.path.join(tmp_dir, "meta.json")
        res = subprocess.run(
            [py_bin, "-c", helper_code, opt_text, voice_name, rate, pitch, out_mp3_path, tmp_meta],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, env=sub_env
        )
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="ignore")
            raise RuntimeError(f"Edge TTS 合成失敗 ({voice_name})：{err[:300]}")
        if os.path.exists(tmp_meta):
            with open(tmp_meta, "r", encoding="utf-8") as mf:
                wb_list = json.load(mf)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    orig_sentences = _split_korean_sentences(paragraph_text) or [paragraph_text.strip()]
    return _align_word_boundaries_to_sentences(orig_sentences, wb_list, out_mp3_path)

def _synthesize_azure_tts_websocket(ssml_text, out_mp3_path, ms_key, ms_region):
    """透過 Azure 官方 Speech WebSocket 合成 MP3 並同步取得精準 WordBoundary。"""
    py_bin = _resolve_edge_tts_python()
    sub_env = None if py_bin == sys.executable else _clean_external_python_env()
    helper_code = (
        "import asyncio, json, ssl, sys, uuid, aiohttp\n"
        "async def run():\n"
        "    ssml = sys.argv[1]\n"
        "    region = sys.argv[2]\n"
        "    key = sys.argv[3]\n"
        "    mp3_path = sys.argv[4]\n"
        "    meta_path = sys.argv[5]\n"
        "    try:\n"
        "        import certifi\n"
        "        ssl_ctx = ssl.create_default_context(cafile=certifi.where())\n"
        "    except Exception:\n"
        "        ssl_ctx = ssl.create_default_context()\n"
        "    url = f'wss://{region}.tts.speech.microsoft.com/cognitiveservices/websocket/v1'\n"
        "    req_id = uuid.uuid4().hex\n"
        "    headers = {'Ocp-Apim-Subscription-Key': key, 'User-Agent': 'AIInterpreterShadowing/1.0'}\n"
        "    timeout = aiohttp.ClientTimeout(total=60)\n"
        "    words = []\n"
        "    async with aiohttp.ClientSession(timeout=timeout) as session:\n"
        "        async with session.ws_connect(url, headers=headers, ssl=ssl_ctx) as ws:\n"
        "            cfg = {\n"
        "                'context': {\n"
        "                    'synthesis': {\n"
        "                        'audio': {\n"
        "                            'metadataoptions': {\n"
        "                                'sentenceBoundaryEnabled': 'false',\n"
        "                                'wordBoundaryEnabled': 'true'\n"
        "                            },\n"
        "                            'outputFormat': 'audio-48khz-192kbitrate-mono-mp3'\n"
        "                        }\n"
        "                    }\n"
        "                }\n"
        "            }\n"
        "            cfg_msg = f'X-Timestamp:2026-01-01T00:00:00.000Z\\r\\nContent-Type:application/json; charset=utf-8\\r\\nPath:speech.config\\r\\n\\r\\n{json.dumps(cfg)}'\n"
        "            await ws.send_str(cfg_msg)\n"
        "            ssml_msg = f'X-RequestId:{req_id}\\r\\nContent-Type:application/ssml+xml\\r\\nPath:ssml\\r\\n\\r\\n{ssml}'\n"
        "            await ws.send_str(ssml_msg)\n"
        "            with open(mp3_path, 'wb') as f:\n"
        "                async for msg in ws:\n"
        "                    if msg.type == aiohttp.WSMsgType.BINARY:\n"
        "                        data = msg.data\n"
        "                        if len(data) < 2:\n"
        "                            continue\n"
        "                        hdr_len = int.from_bytes(data[:2], 'big')\n"
        "                        hdr = data[2:2+hdr_len].decode('utf-8', errors='ignore')\n"
        "                        if 'Path:audio' in hdr:\n"
        "                            f.write(data[2+hdr_len:])\n"
        "                    elif msg.type == aiohttp.WSMsgType.TEXT:\n"
        "                        txt = msg.data\n"
        "                        if 'Path:turn.end' in txt:\n"
        "                            break\n"
        "                        if 'Path:audio.metadata' in txt:\n"
        "                            parts = txt.split('\\r\\n\\r\\n', 1)\n"
        "                            if len(parts) == 2:\n"
        "                                meta = json.loads(parts[1])\n"
        "                                for item in meta.get('Metadata', []):\n"
        "                                    if item.get('Type') == 'WordBoundary':\n"
        "                                        d = item.get('Data', {})\n"
        "                                        t = (d.get('text', {}) or {}).get('Text', '').strip()\n"
        "                                        off = float(d.get('Offset', 0) or 0) / 10000000.0\n"
        "                                        dur = float(d.get('Duration', 0) or 0) / 10000000.0\n"
        "                                        if t:\n"
        "                                            words.append({'word': t, 'offset': off, 'duration': dur})\n"
        "                    elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):\n"
        "                        break\n"
        "    with open(meta_path, 'w', encoding='utf-8') as mf:\n"
        "        json.dump(words, mf, ensure_ascii=False)\n"
        "asyncio.run(run())\n"
    )

    tmp_dir = tempfile.mkdtemp(prefix="azure_ws_tts_")
    try:
        tmp_meta = os.path.join(tmp_dir, "meta.json")
        res = subprocess.run(
            [py_bin, "-c", helper_code, ssml_text, ms_region, ms_key, out_mp3_path, tmp_meta],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=75, env=sub_env
        )
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="ignore")
            if any(code in err for code in ("status=401", "status=403", "401,", "403,")):
                raise AzureTTSFatalError(f"Azure Speech API 驗證失敗（401/403），請檢查系統設定的微軟語音金鑰與區域（{ms_region}）。")
            if any(code in err for code in ("status=429", "429,")):
                raise AzureTTSFatalError("Azure Speech API 呼叫頻率或免費額度已達上限（HTTP 429），請稍後再試或檢查 Azure 帳單。")
            raise RuntimeError(f"Azure WebSocket TTS 失敗：{err[:300]}")
        if not os.path.exists(out_mp3_path) or os.path.getsize(out_mp3_path) < 256:
            raise RuntimeError("Azure WebSocket 未回傳有效音檔")
        wb_list = []
        if os.path.exists(tmp_meta):
            with open(tmp_meta, "r", encoding="utf-8") as mf:
                wb_list = json.load(mf)
        return wb_list
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

def _azure_tts_rest_request(ssml_text, ms_key, ms_region):
    url = f"https://{ms_region}.tts.speech.microsoft.com/cognitiveservices/v1"
    headers = {
        "Ocp-Apim-Subscription-Key": ms_key,
        "Content-Type": "application/ssml+xml",
        "X-Microsoft-OutputFormat": "audio-48khz-192kbitrate-mono-mp3",
        "User-Agent": "AIInterpreterShadowing/1.0",
    }
    req = urllib.request.Request(url, data=ssml_text.encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=45, context=SSL_CONTEXT) as resp:
            audio_bytes = resp.read()
        if not audio_bytes or len(audio_bytes) < 128:
            raise AzureTTSFatalError("Azure Speech REST API 回傳空白音檔，請確認所選聲線在目前區域是否可用。")
        return audio_bytes
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="ignore")[:240]
        except Exception:
            pass
        if e.code in (401, 403):
            raise AzureTTSFatalError(f"Azure Speech API 驗證失敗（HTTP {e.code}），請檢查微軟語音金鑰與區域（{ms_region}）。")
        if e.code == 429:
            raise AzureTTSFatalError("Azure Speech API 額度不足或請求過快（HTTP 429），請稍後再試。")
        if e.code == 400:
            raise AzureTTSFatalError(f"Azure Speech API 拒絕請求（HTTP 400），該區域（{ms_region}）可能尚未支援所選聲線（如 HD 語音）或 SSML 參數：{err_body}")
        raise AzureTTSFatalError(f"Azure Speech API 錯誤（HTTP {e.code}）：{err_body}")
    except AzureTTSFatalError:
        raise
    except Exception as e:
        raise AzureTTSFatalError(f"無法連線至 Azure Speech API（{ms_region}）：{e}")

def _synthesize_azure_tts_rest_sentences(orig_sentences, out_mp3_path, voice_name, rate, pitch, pause_ms, ms_key, ms_region):
    """Azure 內部備援：透過官方 REST API 逐句合成 MP3，並以 ffmpeg 插入精準停頓拼接。"""
    tmp_dir = tempfile.mkdtemp(prefix="azure_rest_tts_")
    ffmpeg_bin = _get_ffmpeg_bin()
    pause_sec = _clamp_tts_pause_ms(pause_ms, default=350) / 1000.0
    sentence_timeline = []
    word_timeline = []
    part_paths = []
    cur_t = 0.0

    try:
        silence_mp3 = None
        if pause_sec > 0 and ffmpeg_bin:
            silence_mp3 = os.path.join(tmp_dir, "silence.mp3")
            res_sil = subprocess.run(
                [
                    ffmpeg_bin, "-y", "-f", "lavfi", "-i", "anullsrc=r=48000:cl=mono",
                    "-t", f"{pause_sec:.3f}", "-c:a", "libmp3lame", "-b:a", "192k", silence_mp3
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15
            )
            if res_sil.returncode != 0 or not os.path.exists(silence_mp3):
                silence_mp3 = None

        for idx, sent in enumerate(orig_sentences):
            clean_sent = _strip_cjk_annotations_for_korean(sent)
            if not clean_sent:
                continue
            ssml = _build_azure_ssml([clean_sent], voice_name, rate=rate, pitch=pitch, pause_ms=0)
            audio_bytes = _azure_tts_rest_request(ssml, ms_key, ms_region)
            part_mp3 = os.path.join(tmp_dir, f"sent_{idx:03d}.mp3")
            with open(part_mp3, "wb") as pf:
                pf.write(audio_bytes)
            dur = max(0.25, _get_mp3_duration_fallback(part_mp3))
            st = round(cur_t, 3)
            et = round(cur_t + dur, 3)
            sentence_timeline.append({
                "order_index": idx + 1,
                "start_time": st,
                "end_time": et,
                "text": sent,
            })
            # 依句子字數比例估算單字時間軸，讓前端單字診斷仍可精準定位
            tokens = [t.strip() for t in clean_sent.split() if t.strip()]
            if tokens:
                total_len = max(1, sum(len(t) for t in tokens))
                w_cur = st
                for tk in tokens:
                    w_dur = max(0.05, dur * (len(tk) / total_len))
                    word_timeline.append({
                        "word": tk,
                        "start_sec": round(w_cur, 3),
                        "end_sec": round(min(et, w_cur + w_dur), 3),
                        "sentence_idx": idx,
                    })
                    w_cur += w_dur

            part_paths.append(part_mp3)
            cur_t += dur
            if idx < len(orig_sentences) - 1 and silence_mp3:
                part_paths.append(silence_mp3)
                cur_t += pause_sec

        if len(part_paths) == 1:
            shutil.copy2(part_paths[0], out_mp3_path)
        elif ffmpeg_bin:
            concat_txt = os.path.join(tmp_dir, "concat.txt")
            with open(concat_txt, "w", encoding="utf-8") as cf:
                for p in part_paths:
                    safe_p = p.replace("'", "'\\''")
                    cf.write(f"file '{safe_p}'\n")
            res_cat = subprocess.run(
                [ffmpeg_bin, "-y", "-f", "concat", "-safe", "0", "-i", concat_txt, "-c:a", "libmp3lame", "-b:a", "192k", out_mp3_path],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60
            )
            if res_cat.returncode != 0 or not os.path.exists(out_mp3_path):
                with open(out_mp3_path, "wb") as out_f:
                    for p in part_paths:
                        with open(p, "rb") as pf:
                            out_f.write(pf.read())
        else:
            with open(out_mp3_path, "wb") as out_f:
                for p in part_paths:
                    with open(p, "rb") as pf:
                        out_f.write(pf.read())

        return sentence_timeline, word_timeline, round(cur_t, 3)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

def synthesize_korean_azure_tts_with_words(paragraph_text, out_mp3_path, voice_name="ko-KR-SunHiNeural", rate="-25%", pitch="+0Hz", pause_ms=350, ms_key="", ms_region="eastasia"):
    orig_sentences = _split_korean_sentences(paragraph_text) or [paragraph_text.strip()]
    billed_chars = sum(len(_strip_cjk_annotations_for_korean(s)) for s in orig_sentences)
    ssml_text = _build_azure_ssml(orig_sentences, voice_name, rate=rate, pitch=pitch, pause_ms=pause_ms)

    try:
        wb_list = _synthesize_azure_tts_websocket(ssml_text, out_mp3_path, ms_key, ms_region)
        sent_tl, word_tl, total_dur = _align_word_boundaries_to_sentences(orig_sentences, wb_list, out_mp3_path)
        return sent_tl, word_tl, total_dur, billed_chars, "azure_ws"
    except AzureTTSFatalError:
        raise
    except Exception:
        # WebSocket 傳輸失敗時自動改走 Azure 官方 REST API 逐句合成（不降級至 Edge TTS）
        sent_tl, word_tl, total_dur = _synthesize_azure_tts_rest_sentences(
            orig_sentences, out_mp3_path, voice_name, rate, pitch, pause_ms, ms_key, ms_region
        )
        return sent_tl, word_tl, total_dur, billed_chars, "azure_rest"

def _calc_azure_tts_credits(voice_name, char_count):
    """計算 Azure TTS 系統餘額扣減點數（1 credit = $0.00001）：標準 Neural $16/1M、HD DragonHD $30/1M。"""
    if char_count <= 0:
        return 0.0
    rate_per_char_credits = 3.0 if "DragonHD" in (voice_name or "") else 1.6
    return round(char_count * rate_per_char_credits, 4)

def generate_shadowing_voices(raw_text, topic_prefix="shadow", tts_options=None, settings=None):
    paragraphs = _split_shadowing_paragraphs(raw_text)
    if not paragraphs:
        raise ValueError("請輸入或上傳有效的韓文原文內容")

    settings = settings or get_system_settings()
    opts = tts_options or {
        "engine": settings.get("tts_default_engine", "edge_tts"),
        "voice_mode": settings.get("tts_default_voice_mode", "dual"),
        "female_voice": settings.get("tts_default_female_voice", "ko-KR-SunHiNeural"),
        "male_voice": settings.get("tts_default_male_voice", "ko-KR-InJoonNeural"),
        "rate": settings.get("tts_default_rate", "-25%"),
        "pitch": settings.get("tts_default_pitch", "+0Hz"),
        "pause_ms": settings.get("tts_default_pause_ms", 350),
    }

    engine = opts.get("engine", "edge_tts")
    voice_mode = opts.get("voice_mode", "dual")
    female_voice = opts.get("female_voice", "ko-KR-SunHiNeural")
    male_voice = opts.get("male_voice", "ko-KR-InJoonNeural")
    rate = opts.get("rate", "-25%")
    pitch = opts.get("pitch", "+0Hz")
    pause_ms = _clamp_tts_pause_ms(opts.get("pause_ms", 350), default=350)

    ms_key = (settings.get("ms_speech_key") or "").strip()
    ms_region = (settings.get("ms_speech_region") or "").strip()

    if engine == "azure_tts":
        if settings.get("dry_run_mode", False):
            raise RuntimeError("目前系統已開啟乾跑模式（Dry Run），禁止呼叫付費 Azure Speech API。請先關閉乾跑模式，或於高級選項改用免費 Edge TTS。")
        if not ms_key or not ms_region:
            raise RuntimeError("尚未設定 Azure 語音金鑰（ms_speech_key）或服務區域，請先至「系統設定」完成填寫。")

    ts = time.strftime('%Y%m%d_%H%M%S')
    safe_prefix = re.sub(r'[^A-Za-z0-9_\-]', '_', topic_prefix or 'shadow')[:24]
    eng_tag = "az" if engine == "azure_tts" else "tts"
    rate_tag = re.sub(r'[^0-9A-Za-z]', '', rate) or "0"
    results = []
    total_billed_chars = 0
    total_credits_cost = 0.0

    def _run_synth(para_text, out_phys, v_name):
        if engine == "azure_tts":
            return synthesize_korean_azure_tts_with_words(
                para_text, out_phys, voice_name=v_name, rate=rate, pitch=pitch,
                pause_ms=pause_ms, ms_key=ms_key, ms_region=ms_region
            )
        tl, wt, dur = synthesize_korean_edge_tts_with_words(
            para_text, out_phys, voice_name=v_name, rate=rate, pitch=pitch
        )
        return tl, wt, dur, 0, "edge_tts"

    for p_idx, para_text in enumerate(paragraphs, start=1):
        rand_hex = os.urandom(3).hex()
        srt_fname = f"{safe_prefix}_p{p_idx}_{eng_tag}{rate_tag}_{ts}_{rand_hex}.srt"
        srt_phys = os.path.join(app.config['UPLOAD_FOLDER'], srt_fname)

        primary_audio_path = ""
        male_audio_path = ""
        primary_timeline = []
        male_timeline = []
        primary_words = []
        male_words = []
        transports = set()

        if voice_mode == "dual":
            female_fname = f"{safe_prefix}_p{p_idx}_{eng_tag}{rate_tag}_f_{ts}_{rand_hex}.mp3"
            male_fname = f"{safe_prefix}_p{p_idx}_{eng_tag}{rate_tag}_m_{ts}_{rand_hex}.mp3"
            female_phys = os.path.join(app.config['UPLOAD_FOLDER'], female_fname)
            male_phys = os.path.join(app.config['UPLOAD_FOLDER'], male_fname)

            f_tl, f_words, _, f_chars, f_tr = _run_synth(para_text, female_phys, female_voice)
            m_tl, m_words, _, m_chars, m_tr = _run_synth(para_text, male_phys, male_voice)
            primary_audio_path = f"/static/uploads/{female_fname}"
            male_audio_path = f"/static/uploads/{male_fname}"
            primary_timeline = f_tl
            male_timeline = m_tl
            primary_words = f_words
            male_words = m_words
            transports.update([f_tr, m_tr])
            total_billed_chars += (f_chars + m_chars)
            total_credits_cost += _calc_azure_tts_credits(female_voice, f_chars) + _calc_azure_tts_credits(male_voice, m_chars)
        elif voice_mode == "female_only":
            female_fname = f"{safe_prefix}_p{p_idx}_{eng_tag}{rate_tag}_f_{ts}_{rand_hex}.mp3"
            female_phys = os.path.join(app.config['UPLOAD_FOLDER'], female_fname)
            f_tl, f_words, _, f_chars, f_tr = _run_synth(para_text, female_phys, female_voice)
            primary_audio_path = f"/static/uploads/{female_fname}"
            primary_timeline = f_tl
            primary_words = f_words
            transports.add(f_tr)
            total_billed_chars += f_chars
            total_credits_cost += _calc_azure_tts_credits(female_voice, f_chars)
        else:
            # male_only：將男聲存為主音軌 audio_path，前端自動隱藏切換鈕並正常播放
            male_fname = f"{safe_prefix}_p{p_idx}_{eng_tag}{rate_tag}_m_{ts}_{rand_hex}.mp3"
            male_phys = os.path.join(app.config['UPLOAD_FOLDER'], male_fname)
            m_tl, m_words, _, m_chars, m_tr = _run_synth(para_text, male_phys, male_voice)
            primary_audio_path = f"/static/uploads/{male_fname}"
            primary_timeline = m_tl
            primary_words = m_words
            transports.add(m_tr)
            total_billed_chars += m_chars
            total_credits_cost += _calc_azure_tts_credits(male_voice, m_chars)

        srt_lines = []
        for item in primary_timeline:
            srt_lines.append(str(item["order_index"]))
            srt_lines.append(f"{_format_srt_time(item['start_time'])} --> {_format_srt_time(item['end_time'])}")
            srt_lines.append(item["text"])
            srt_lines.append("")
        with open(srt_phys, "w", encoding="utf-8") as sf:
            sf.write("\n".join(srt_lines))

        results.append({
            "female_audio_path": primary_audio_path,
            "male_audio_path": male_audio_path,
            "srt_path": f"/static/uploads/{srt_fname}",
            "female_timeline": primary_timeline,
            "male_timeline": male_timeline,
            "female_word_timings": primary_words,
            "male_word_timings": male_words,
            "engine": engine,
            "voice_mode": voice_mode,
            "rate": rate,
            "billed_chars": total_billed_chars,
            "credits_cost": total_credits_cost,
            "transports": sorted(transports),
        })

    if engine == "azure_tts" and total_credits_cost > 0:
        deduct_system_balance("ms", total_credits_cost)

    return results

def generate_shadowing_dual_voices(raw_text, topic_prefix="shadow"):
    return generate_shadowing_voices(raw_text, topic_prefix=topic_prefix)


def _split_source_script_sentences(raw_text, language="ko-KR"):
    """將管理員貼上的原文稿（韓文或中文）依段落與句末標點細分為自然單句清單。"""
    text = (raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return []
    is_zh = str(language or "").lower().startswith("zh")
    paragraphs = [ln.strip() for ln in text.split("\n") if ln.strip()]
    out = []
    for para in paragraphs:
        if is_zh:
            # 依中文句末標點（。！？）細分，保留後接引號（」』”）
            parts = re.findall(r'[^。！？!?]+[。！？!?]*[」』”"）)]*', para)
        else:
            # 韓文／英文依句末標點後接空白或結尾細分
            parts = re.split(r'(?<=[.!?。！？])\s+', para)
        for p in parts:
            p = p.strip()
            if p:
                out.append(p)
    return out if out else [text]


def _norm_align_chars(text):
    """正規化比對字元（保留韓文音節、中文字與英數字，去除標點與空白）。"""
    return re.sub(r'[^0-9A-Za-z\uAC00-\uD7A3\u4E00-\u9FFF]+', '', (text or '').lower())


def _align_sentences_to_word_timestamps(sentences, words, total_duration=0.0):
    """
    將原稿句子清單與 STT 逐字時間戳對齊，並將每句 end_time 收回至句間靜音中點。
    回傳 list[(order_index, start_sec, end_sec, sentence_text)]。
    """
    import difflib
    clean_sents = [s.strip() for s in (sentences or []) if s and s.strip()]
    if not clean_sents:
        return []

    valid_words = []
    for w in (words or []):
        wtxt = str(w.get("word") or "").strip()
        ws = float(w.get("start") or 0.0)
        we = float(w.get("end") or ws)
        if we < ws:
            we = ws
        norm_w = _norm_align_chars(wtxt)
        if norm_w:
            valid_words.append({"word": wtxt, "norm": norm_w, "start": ws, "end": we})

    inferred_dur = max(
        float(total_duration or 0.0),
        (valid_words[-1]["end"] + 0.2) if valid_words else 0.0,
        float(len(clean_sents)) * 1.5,
    )

    if not valid_words:
        # 無 STT 詞彙時退回字數比例切分
        lens = [max(1, len(_norm_align_chars(s))) for s in clean_sents]
        total_len = max(1, sum(lens))
        cur_t = 0.0
        out = []
        for idx, (s, clen) in enumerate(zip(clean_sents, lens), start=1):
            dur = inferred_dur * (clen / total_len)
            out.append((idx, round(cur_t, 3), round(cur_t + dur, 3), s))
            cur_t += dur
        return out

    # 建立字元層級索引映射：word_chars -> 對應哪一個 valid_words 索引
    stt_chars = []
    stt_char_word_idx = []
    for wi, w in enumerate(valid_words):
        for ch in w["norm"]:
            stt_chars.append(ch)
            stt_char_word_idx.append(wi)
    stt_str = "".join(stt_chars)

    sent_char_ranges = []
    script_chars = []
    for s in clean_sents:
        norm_s = _norm_align_chars(s)
        c_start = len(script_chars)
        script_chars.extend(list(norm_s))
        c_end = len(script_chars)
        sent_char_ranges.append((c_start, c_end))
    script_str = "".join(script_chars)

    matcher = difflib.SequenceMatcher(None, script_str, stt_str, autojunk=False)
    script_to_word = [None] * len(script_str)
    for block in matcher.get_matching_blocks():
        for k in range(block.size):
            script_to_word[block.a + k] = stt_char_word_idx[block.b + k]

    # 為每句找出首尾對應的 word index
    sent_bounds = []
    for (c_start, c_end) in sent_char_ranges:
        matched_wis = [script_to_word[i] for i in range(c_start, c_end) if script_to_word[i] is not None]
        if matched_wis:
            w_first = min(matched_wis)
            w_last = max(matched_wis)
            sent_bounds.append([valid_words[w_first]["start"], valid_words[w_last]["end"]])
        else:
            sent_bounds.append([None, None])

    # 確保單調不反轉並補齊未命中句子
    n = len(sent_bounds)
    for i in range(n):
        if sent_bounds[i][0] is None:
            prev_e = 0.0
            for j in range(i - 1, -1, -1):
                if sent_bounds[j][1] is not None:
                    prev_e = sent_bounds[j][1]
                    break
            next_s = inferred_dur
            gap_count = 1
            for j in range(i + 1, n):
                if sent_bounds[j][0] is not None:
                    next_s = sent_bounds[j][0]
                    break
                gap_count += 1
            span = max(0.3, next_s - prev_e)
            step = span / float(gap_count)
            sent_bounds[i] = [prev_e, prev_e + step]

    # 套用句間靜音中點計算最終 start_time / end_time
    out = []
    prev_end = 0.0
    for i, s in enumerate(clean_sents):
        st = max(prev_end, float(sent_bounds[i][0]))
        et_raw = max(st + 0.1, float(sent_bounds[i][1]))
        if i + 1 < n:
            next_st = float(sent_bounds[i + 1][0])
            if next_st > et_raw:
                et = min((et_raw + next_st) / 2.0, et_raw + 0.3)
            elif next_st > st + 0.15:
                et = next_st - 0.02
            else:
                et = et_raw
        else:
            et = min(inferred_dur, et_raw + 0.2)
        st_r = round(st, 3)
        et_r = round(max(et, st_r + 0.15), 3)
        prev_end = et_r
        out.append((i + 1, st_r, et_r, s))
    return out


def _azure_stt_fast_transcribe_words(audio_phys_path, language, ms_key, ms_region):
    """呼叫 Azure Speech Fast Transcription REST API 取得逐字時間戳。"""
    import uuid
    boundary = f"----AntigravityBoundary{uuid.uuid4().hex}"
    url = f"https://{ms_region}.api.cognitive.microsoft.com/speechtotext/transcriptions:transcribe?api-version=2024-11-15"
    with open(audio_phys_path, "rb") as af:
        audio_bytes = af.read()
    fname = os.path.basename(audio_phys_path)
    definition_json = json.dumps({
        "locales": [language],
        "profanityFilterMode": "None",
    }, ensure_ascii=False).encode("utf-8")

    body_parts = [
        f"--{boundary}\r\n".encode("utf-8"),
        f'Content-Disposition: form-data; name="audio"; filename="{fname}"\r\n'.encode("utf-8"),
        b"Content-Type: application/octet-stream\r\n\r\n",
        audio_bytes,
        b"\r\n",
        f"--{boundary}\r\n".encode("utf-8"),
        b'Content-Disposition: form-data; name="definition"\r\n',
        b"Content-Type: application/json; charset=utf-8\r\n\r\n",
        definition_json,
        f"\r\n--{boundary}--\r\n".encode("utf-8"),
    ]
    req = urllib.request.Request(
        url,
        data=b"".join(body_parts),
        headers={
            "Ocp-Apim-Subscription-Key": ms_key,
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Accept": "application/json",
        },
        method="POST",
    )
    ssl_ctx = SSL_CONTEXT
    with urllib.request.urlopen(req, timeout=120, context=ssl_ctx) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    words = []
    for phrase in (data.get("phrases") or []):
        for w in (phrase.get("words") or []):
            ws = float(w.get("offsetMilliseconds") or 0) / 1000.0
            wd = float(w.get("durationMilliseconds") or 0) / 1000.0
            words.append({"word": w.get("text") or "", "start": ws, "end": ws + wd})
    dur_ms = float(data.get("durationMilliseconds") or 0)
    return words, (dur_ms / 1000.0 if dur_ms > 0 else 0.0)


def _azure_stt_short_audio_words(audio_phys_path, language, ms_key, ms_region):
    """備援：以 ffmpeg 轉成 16kHz 單聲道 WAV 分段呼叫 Azure STT Detailed REST API 取得詞彙時間戳。"""
    ffmpeg_bin = _get_ffmpeg_bin()
    if not ffmpeg_bin:
        raise RuntimeError("系統缺少 ffmpeg，無法轉檔呼叫 Azure STT 備援端點")

    tmp_dir = tempfile.mkdtemp(prefix="az_stt_")
    try:
        full_wav = os.path.join(tmp_dir, "full_16k.wav")
        conv = subprocess.run(
            [ffmpeg_bin, "-y", "-i", audio_phys_path, "-ac", "1", "-ar", "16000", "-f", "wav", full_wav],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60
        )
        if conv.returncode != 0 or not os.path.exists(full_wav):
            raise RuntimeError("音檔轉 WAV 失敗，無法進行 Azure STT 對齊")

        # 取得總長度並以 45 秒切塊避免短音檔 API 60 秒上限
        with wave.open(full_wav, "rb") as wf:
            fr = wf.getframerate()
            nframes = wf.getnframes()
            total_dur = nframes / float(fr) if fr > 0 else 0.0

        chunk_sec = 45.0
        words = []
        offset = 0.0
        idx = 0
        ssl_ctx = SSL_CONTEXT
        url = (
            f"https://{ms_region}.stt.speech.microsoft.com/"
            f"speech/recognition/conversation/cognitiveservices/v1"
            f"?language={urllib.parse.quote(language)}&format=detailed"
        )
        while offset < total_dur:
            chunk_wav = os.path.join(tmp_dir, f"chunk_{idx:03d}.wav")
            subprocess.run(
                [ffmpeg_bin, "-y", "-ss", f"{offset:.3f}", "-t", f"{chunk_sec:.3f}", "-i", full_wav, "-c", "copy", chunk_wav],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
            )
            if os.path.exists(chunk_wav) and os.path.getsize(chunk_wav) > 100:
                with open(chunk_wav, "rb") as cf:
                    wav_bytes = cf.read()
                req = urllib.request.Request(
                    url,
                    data=wav_bytes,
                    headers={
                        "Ocp-Apim-Subscription-Key": ms_key,
                        "Content-Type": "audio/wav; codecs=audio/pcm; samplerate=16000",
                        "Accept": "application/json",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=60, context=ssl_ctx) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                nbest = res.get("NBest") or []
                if nbest:
                    for w in (nbest[0].get("Words") or []):
                        ws = offset + float(w.get("Offset") or 0) / 1e7
                        wd = float(w.get("Duration") or 0) / 1e7
                        words.append({"word": w.get("Word") or "", "start": ws, "end": ws + wd})
            offset += chunk_sec
            idx += 1
        return words, total_dur
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def align_audio_with_azure_stt(audio_phys_path, raw_source_text, language="ko-KR", settings=None):
    """
    方案 B：使用 Azure Speech STT 取得 word-level timestamps，再對齊原文稿句子。
    回傳 (parsed_sentences, duration_sec, stt_engine_used)。
    """
    if settings is None:
        settings = get_system_settings()
    if settings.get("dry_run_mode"):
        raise RuntimeError("目前系統處於「乾跑模式」，已阻擋 Azure STT 付費對齊呼叫。請先關閉乾跑模式。")
    ms_key = (settings.get("ms_speech_key") or "").strip()
    ms_region = (settings.get("ms_speech_region") or "eastasia").strip()
    if not ms_key:
        raise RuntimeError("尚未設定 Azure Speech API 金鑰（ms_speech_key），請先至「系統總覽與設定」填寫。")

    sentences = _split_source_script_sentences(raw_source_text, language=language)
    if not sentences:
        raise RuntimeError("請貼上原文稿（每句一行或含句末標點）才能使用 Azure STT 自動對齊。")

    engine_used = "azure_fast_stt"
    try:
        words, dur_sec = _azure_stt_fast_transcribe_words(audio_phys_path, language, ms_key, ms_region)
    except Exception as fast_err:
        engine_used = "azure_short_stt_fallback"
        try:
            words, dur_sec = _azure_stt_short_audio_words(audio_phys_path, language, ms_key, ms_region)
        except Exception as short_err:
            raise RuntimeError(f"Azure STT 對齊失敗（Fast: {fast_err}；Fallback: {short_err}）")

    if dur_sec <= 0:
        dur_sec = _get_mp3_duration_fallback(audio_phys_path)
    aligned = _align_sentences_to_word_timestamps(sentences, words, total_duration=dur_sec)

    # 依 Azure Speech-to-Text 標準費率（約 US$1 / 小時）扣減系統餘額
    if dur_sec > 0:
        stt_usd = (dur_sec / 3600.0) * 1.0
        deduct_system_balance("ms", stt_usd)
    return aligned, round(dur_sec, 3), engine_used

def _extract_uploaded_shadowing_text(req):
    raw_text = (req.form.get('shadowing_raw_text') or '').strip()
    txt_file = req.files.get('shadowing_text_file')
    if txt_file and txt_file.filename:
        file_text = txt_file.read().decode('utf-8', errors='ignore').lstrip('\ufeff').strip()
        if file_text:
            raw_text = file_text if not raw_text else (raw_text + "\n\n" + file_text)
    return raw_text

@app.route('/admin/add_segment/<string:mode>/<path:topic_id>', methods=['POST'])
@login_required
@admin_required
def admin_add_segment(mode, topic_id):
    active_tab = request.form.get('active_tab', 'material-section')
    segment_title = request.form.get('segment_title', '').strip()
    full_target_text = request.form.get('full_target_text', '')
    shadow_gen_mode = request.form.get('shadow_gen_mode', 'manual')

    db = get_db()
    cur = db.cursor()

    if mode == 'shadowing' and shadow_gen_mode == 'edge_tts':
        raw_text = _extract_uploaded_shadowing_text(request)
        settings = get_system_settings()
        tts_opts = _extract_shadowing_tts_options(request, settings)
        try:
            gen_segments = generate_shadowing_voices(raw_text, topic_prefix=f"seg_{topic_id}", tts_options=tts_opts, settings=settings)
        except Exception as e:
            flash(f'自動生成影子跟讀音檔失敗：{e}')
            return redirect(url_for('admin_dashboard') + f"#{active_tab}")

        cur.execute("SELECT IFNULL(MAX(segment_index), 0) + 1 FROM shadowing_segments WHERE topic_id = ?", (topic_id,))
        base_idx = cur.fetchone()[0]
        for offset, gen in enumerate(gen_segments):
            seg_idx = base_idx + offset
            if segment_title:
                seg_name = segment_title if len(gen_segments) == 1 else f"{segment_title} ({offset + 1})"
            else:
                seg_name = f"段落 {seg_idx}"
            cur.execute("""
                INSERT INTO shadowing_segments (topic_id, segment_index, segment_title, audio_path, male_audio_path, word_timings, male_word_timings, male_sentence_timings)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                topic_id,
                seg_idx,
                seg_name,
                gen["female_audio_path"],
                gen["male_audio_path"],
                json.dumps(gen["female_word_timings"], ensure_ascii=False),
                json.dumps(gen["male_word_timings"], ensure_ascii=False),
                json.dumps(gen["male_timeline"], ensure_ascii=False),
            ))
            new_seg_id = cur.lastrowid
            for item in gen["female_timeline"]:
                cur.execute("""
                    INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                    VALUES (?, ?, ?, ?, ?)
                """, (new_seg_id, item["order_index"], item["start_time"], item["end_time"], item["text"]))
        db.commit()
        last_gen = gen_segments[-1]
        eng_label = 'Azure Speech API' if last_gen.get('engine') == 'azure_tts' else 'Edge TTS'
        vm_map = {'dual': '男女雙聲', 'female_only': '僅女聲', 'male_only': '僅男聲'}
        vm_label = vm_map.get(last_gen.get('voice_mode'), '男女雙聲')
        extra_cost = f"，計費 {last_gen.get('billed_chars', 0)} 字元" if last_gen.get('engine') == 'azure_tts' else ''
        flash(f"已從原文自動生成 {len(gen_segments)} 個段落（{eng_label} · {vm_label} · {last_gen.get('rate', '-25%')}{extra_cost}）、SRT 字幕與單字時間軸")
        return redirect(url_for('admin_dashboard') + f"#{active_tab}")
    
    audio_path = ''
    if 'audio' in request.files:
        file = request.files['audio']
        if file.filename != '':
            timestamp = time.strftime('%Y%m%d_%H%M%S')
            safe_ext = os.path.splitext(file.filename)[1] or '.mp3'
            filename = f"audio_{timestamp}_{os.urandom(3).hex()}{safe_ext}"
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            audio_path = f'/static/uploads/{filename}'
            
    parsed_sentences = []
    align_mode = (request.form.get('interp_align_mode') or 'srt').strip()
    if 'srt_file' in request.files:
        srt_file = request.files['srt_file']
        if srt_file.filename != '':
            srt_content = srt_file.read().decode('utf-8', errors='ignore')
            pattern = re.compile(r'(\d+)\n(\d{2}:\d{2}:\d{2},\d{3}) --> (\d{2}:\d{2}:\d{2},\d{3})\n([\s\S]*?)(?=\n\n|\Z)')
            matches = pattern.findall(srt_content)
            for index, start_str, end_str, text in matches:
                start_sec = time_to_seconds(start_str)
                end_sec = time_to_seconds(end_str)
                cleaned_text = text.replace('\n', ' ').strip()
                parsed_sentences.append((int(index), start_sec, end_sec, cleaned_text))

    if mode == 'interpreting' and not parsed_sentences and align_mode == 'azure_stt' and audio_path:
        raw_src = (request.form.get('interp_source_text') or '').strip()
        cur.execute("SELECT direction FROM interpreting_topics WHERE topic_id = ?", (topic_id,))
        t_row = cur.fetchone()
        t_dir = (t_row['direction'] if t_row and t_row['direction'] else 'ko-to-zh').lower()
        stt_lang = 'zh-TW' if t_dir == 'zh-to-ko' else 'ko-KR'
        phys_audio = os.path.join(app.config['UPLOAD_FOLDER'], os.path.basename(audio_path))
        try:
            parsed_sentences, _, stt_eng = align_audio_with_azure_stt(phys_audio, raw_src, language=stt_lang)
            flash(f'已透過 Azure STT（{stt_eng}）自動完成 {len(parsed_sentences)} 句時間軸對齊')
        except Exception as e:
            flash(f'Azure STT 自動對齊失敗：{e}')
            return redirect(url_for('admin_dashboard') + f"#{active_tab}")
    
    if mode == 'interpreting':
        cur.execute("SELECT IFNULL(MAX(segment_index), 0) + 1 FROM interpreting_segments WHERE topic_id = ?", (topic_id,))
        next_idx = cur.fetchone()[0]
        cur.execute("""
            INSERT INTO interpreting_segments (topic_id, segment_index, segment_title, audio_path, full_target_text)
            VALUES (?, ?, ?, ?, ?)
        """, (topic_id, next_idx, segment_title or f"段落 {next_idx}", audio_path, full_target_text))
        new_seg_id = cur.lastrowid
        
        for idx, start_sec, end_sec, text in parsed_sentences:
            cur.execute("""
                INSERT INTO interpreting_sentences (segment_id, order_index, start_time, end_time, source_text)
                VALUES (?, ?, ?, ?, ?)
            """, (new_seg_id, idx, start_sec, end_sec, text))
    else:
        cur.execute("SELECT IFNULL(MAX(segment_index), 0) + 1 FROM shadowing_segments WHERE topic_id = ?", (topic_id,))
        next_idx = cur.fetchone()[0]
        cur.execute("""
            INSERT INTO shadowing_segments (topic_id, segment_index, segment_title, audio_path)
            VALUES (?, ?, ?, ?)
        """, (topic_id, next_idx, segment_title or f"段落 {next_idx}", audio_path))
        new_seg_id = cur.lastrowid
        
        for idx, start_sec, end_sec, text in parsed_sentences:
            cur.execute("""
                INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                VALUES (?, ?, ?, ?, ?)
            """, (new_seg_id, idx, start_sec, end_sec, text))
            
    db.commit()
    flash('已為題組成功新增段落')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

def _norm_ws_text(s):
    return re.sub(r'\s+', '', s or '')


def _split_target_clauses_with_spans(full_text):
    """將完整參考譯文依自然標點切分為細粒度子句，回傳 [(start_char, end_char, clause_text), ...]，保證 100% 原字無損。"""
    full_text = full_text or ''
    n = len(full_text)
    if not full_text.strip():
        return []

    split_ends = []
    i = 0
    while i < n:
        ch = full_text[i]
        is_punct = ch in '。！？!?，,、；;：\n'
        if ch == '.':
            prev_d = (i > 0 and full_text[i - 1].isdigit())
            next_d = (i + 1 < n and full_text[i + 1].isdigit())
            if not (prev_d and next_d):
                is_punct = True
        if is_punct:
            j = i + 1
            while j < n and full_text[j] in '。！？!?.,，、；;：」』"\'）)’”':
                j += 1
            split_ends.append(j)
            i = j
        else:
            i += 1

    clauses = []
    cur = 0
    for end in split_ends:
        raw = full_text[cur:end]
        if raw.strip():
            lead = len(raw) - len(raw.lstrip())
            s_idx = cur + lead
            clauses.append((s_idx, end, full_text[s_idx:end].strip()))
        cur = end

    if cur < n and full_text[cur:].strip():
        raw = full_text[cur:]
        lead = len(raw) - len(raw.lstrip())
        s_idx = cur + lead
        clauses.append((s_idx, n, full_text[s_idx:n].strip()))

    if _norm_ws_text(''.join(c[2] for c in clauses)) != _norm_ws_text(full_text):
        raise ValueError('參考譯文子句切分字元比對異常')
    return clauses


def _align_target_clauses_with_gemini(sources, full_target_text, direction, api_key, primary_model='gemini-3.8-flash'):
    """使用 Gemini 針對原文句子與參考譯文子句做語意索引配對（零字元更動、零 Fallback）。"""
    n_src = len(sources)
    if n_src == 0:
        return [], 'none'
    clauses = _split_target_clauses_with_spans(full_target_text)
    m_cls = len(clauses)
    if m_cls == 0:
        return [''] * n_src, 'empty'

    src_block = '\n'.join(f'{i}: {s}' for i, s in enumerate(sources))
    cls_block = '\n'.join(f'{j}: {c[2]}' for j, c in enumerate(clauses))
    prompt = (
        f'你是專業的中韓雙語口譯對齊助手。請將「原文句子（0 到 {n_src - 1}）」與「參考譯文子句（0 到 {m_cls - 1}）」做語意精準配對。\n'
        f'翻譯方向：{direction}\n\n'
        f'嚴格規則：\n'
        f'1. 回傳一個長度剛好為 {n_src} 的 JSON 陣列，第 i 個元素代表原文第 i 句對應的連續譯文子句區間 {{"start": s, "end": e}}（包含 s 與 e）。\n'
        f'2. 所有區間必須嚴格依序遞增、不可重疊、不可跳過任何子句，且必須完整覆蓋 0 到 {m_cls - 1} 的每一個子句。\n'
        f'3. 僅當某句原文在譯文中完全被合併或省略時，該句才可填 {{"start": -1, "end": -1}}，否則應盡量讓每句原文都有語意對應的譯文子句。\n'
        f'4. 請仔細核對語意（例如問候語對問候語、主題介紹對主題介紹），切勿只看句數或順序錯位。\n\n'
        f'【原文句子（共 {n_src} 句）】\n{src_block}\n\n'
        f'【參考譯文子句（共 {m_cls} 個子句）】\n{cls_block}\n'
    )
    payload = {
        'contents': [{'role': 'user', 'parts': [{'text': prompt}]}],
        'generationConfig': {
            'responseMimeType': 'application/json',
            'temperature': 0.0,
        },
    }
    data = json.dumps(payload).encode('utf-8')
    try:
        import certifi
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ssl_ctx = ssl.create_default_context()

    models = []
    for m in (primary_model, 'gemini-3.6-flash', 'gemini-2.5-flash'):
        m_clean = (m or '').strip()
        if m_clean and m_clean not in models:
            models.append(m_clean)

    last_err = None
    for model in models:
        url = f'https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}'
        for attempt in range(1, 4):
            req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'}, method='POST')
            try:
                with urllib.request.urlopen(req, timeout=60, context=ssl_ctx) as resp:
                    obj = json.loads(resp.read().decode('utf-8'))
                txt = obj['candidates'][0]['content']['parts'][0]['text']
                arr = json.loads(txt)
                if not isinstance(arr, list) or len(arr) != n_src:
                    raise ValueError(f'Length mismatch: expected {n_src}, got {len(arr) if isinstance(arr, list) else type(arr)}')

                expected = 0
                ranges = []
                for item in arr:
                    if not isinstance(item, dict) or 'start' not in item or 'end' not in item:
                        raise ValueError(f'Invalid item format: {item}')
                    s = int(item['start'])
                    e = int(item['end'])
                    if s == -1 and e == -1:
                        ranges.append((-1, -1))
                        continue
                    if s != expected or e < s or e >= m_cls:
                        raise ValueError(f'Coverage gap/overlap at expected={expected}, got ({s}, {e}), total={m_cls}')
                    ranges.append((s, e))
                    expected = e + 1

                if expected != m_cls:
                    raise ValueError(f'Incomplete coverage: ended at {expected}, expected {m_cls}')

                results = []
                for s, e in ranges:
                    if s == -1:
                        results.append('')
                    else:
                        results.append(full_target_text[clauses[s][0]:clauses[e][1]].strip())

                if _norm_ws_text(''.join(results)) != _norm_ws_text(full_target_text):
                    raise ValueError('Span reconstruction mismatch')
                return results, model
            except urllib.error.HTTPError as he:
                last_err = f'{model} attempt {attempt} HTTP {he.code}'
                if he.code in (429, 500, 502, 503, 504):
                    time.sleep(1.5 * attempt)
                    continue
                break
            except Exception as ex:
                last_err = f'{model} attempt {attempt}: {ex}'
                time.sleep(1.0 * attempt)
                continue

    raise RuntimeError(f'Gemini 語意對齊失敗：{last_err}')


@app.route('/admin/segment_sentences/<string:mode>/<int:segment_id>', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_segment_sentences(mode, segment_id):
    if mode not in ('interpreting', 'shadowing'):
        return jsonify({"success": False, "error": "不支援的教材類型"}), 400
    db = get_db()
    cur = db.cursor()

    if request.method == 'GET':
        if mode == 'interpreting':
            cur.execute("SELECT id, topic_id, segment_index, segment_title, audio_path FROM interpreting_segments WHERE id = ?", (segment_id,))
            seg = cur.fetchone()
            if not seg:
                return jsonify({"success": False, "error": "找不到該段落"}), 404
            cur.execute("SELECT direction FROM interpreting_topics WHERE topic_id = ?", (seg['topic_id'],))
            t_row = cur.fetchone()
            cur.execute("""
                SELECT id, order_index, start_time, end_time, source_text, COALESCE(target_text, '') AS target_text
                FROM interpreting_sentences
                WHERE segment_id = ?
                ORDER BY order_index ASC, start_time ASC
            """, (segment_id,))
            sents = [dict(r) for r in cur.fetchall()]
            return jsonify({
                "success": True,
                "mode": mode,
                "segment_id": segment_id,
                "segment_title": seg['segment_title'] or f"段落 {seg['segment_index']}",
                "direction": (t_row['direction'] if t_row else 'ko-to-zh') or 'ko-to-zh',
                "audio_path": seg['audio_path'] or '',
                "male_audio_path": '',
                "sentences": sents,
                "male_sentence_timings": [],
            })
        else:
            cur.execute("SELECT id, topic_id, segment_index, segment_title, audio_path, male_audio_path, male_sentence_timings FROM shadowing_segments WHERE id = ?", (segment_id,))
            seg = cur.fetchone()
            if not seg:
                return jsonify({"success": False, "error": "找不到該段落"}), 404
            cur.execute("""
                SELECT id, order_index, start_time, end_time, source_text
                FROM shadowing_sentences
                WHERE segment_id = ?
                ORDER BY order_index ASC, start_time ASC
            """, (segment_id,))
            sents = [dict(r) for r in cur.fetchall()]
            male_timings = []
            raw_mt = seg['male_sentence_timings'] or ''
            if raw_mt:
                try:
                    male_timings = json.loads(raw_mt)
                except Exception:
                    male_timings = []
            return jsonify({
                "success": True,
                "mode": mode,
                "segment_id": segment_id,
                "segment_title": seg['segment_title'] or f"段落 {seg['segment_index']}",
                "audio_path": seg['audio_path'] or '',
                "male_audio_path": seg['male_audio_path'] or '',
                "sentences": sents,
                "male_sentence_timings": male_timings,
            })

    # POST：儲存微調後的單句時間軸
    payload = request.get_json(silent=True) or {}
    voice_track = (payload.get('voice_track') or 'female').strip()
    items = payload.get('sentences')
    if not isinstance(items, list):
        return jsonify({"success": False, "error": "缺少有效的 sentences 清單"}), 400

    cleaned = []
    for idx, it in enumerate(items, start=1):
        try:
            st = max(0.0, round(float(it.get('start_time', 0.0)), 3))
            et = round(float(it.get('end_time', st + 0.5)), 3)
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": f"第 {idx} 句的時間格式不正確"}), 400
        if et <= st:
            et = round(st + 0.1, 3)
        txt = str(it.get('source_text') if it.get('source_text') is not None else (it.get('text') or '')).strip()
        tgt = str(it.get('target_text') or '').strip()
        cleaned.append((idx, st, et, txt, tgt))

    try:
        if mode == 'interpreting':
            cur.execute("DELETE FROM interpreting_sentences WHERE segment_id = ?", (segment_id,))
            for idx, st, et, txt, tgt in cleaned:
                cur.execute("""
                    INSERT INTO interpreting_sentences (segment_id, order_index, start_time, end_time, source_text, target_text)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (segment_id, idx, st, et, txt, tgt))
        elif voice_track == 'male':
            male_json = json.dumps([
                {"order_index": idx, "start_time": st, "end_time": et, "text": txt}
                for idx, st, et, txt, _tgt in cleaned
            ], ensure_ascii=False)
            cur.execute("UPDATE shadowing_segments SET male_sentence_timings = ? WHERE id = ?", (male_json, segment_id))
        else:
            cur.execute("DELETE FROM shadowing_sentences WHERE segment_id = ?", (segment_id,))
            for idx, st, et, txt, _tgt in cleaned:
                cur.execute("""
                    INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                    VALUES (?, ?, ?, ?, ?)
                """, (segment_id, idx, st, et, txt))
        db.commit()
        return jsonify({"success": True, "count": len(cleaned), "voice_track": voice_track})
    except Exception as e:
        db.rollback()
        return jsonify({"success": False, "error": f"儲存失敗：{e}"}), 500


@app.route('/admin/realign_segment_target_text/<int:segment_id>', methods=['POST'])
@login_required
@admin_required
def admin_realign_segment_target_text(segment_id):
    settings = get_system_settings()
    api_key = (settings.get('gemini_api_key') or '').strip()
    primary_model = (settings.get('gemini_model') or 'gemini-3.8-flash').strip()
    if not api_key:
        return jsonify({"success": False, "error": "尚未設定 Gemini API Key，請先至系統設定填入金鑰"}), 400

    db = get_db()
    cur = db.cursor()
    seg = cur.execute("""
        SELECT s.id, s.full_target_text, t.direction
        FROM interpreting_segments s
        JOIN interpreting_topics t ON t.topic_id = s.topic_id
        WHERE s.id = ?
    """, (segment_id,)).fetchone()
    if not seg:
        return jsonify({"success": False, "error": "找不到該口譯段落"}), 404

    payload = request.get_json(silent=True) or {}
    req_sents = payload.get('sentences')
    db_sents = cur.execute(
        "SELECT id, order_index, source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC, start_time ASC",
        (segment_id,)
    ).fetchall()
    if isinstance(req_sents, list) and req_sents:
        sources = [str(it.get('source_text') if it.get('source_text') is not None else (it.get('text') or '')).strip() for it in req_sents]
    else:
        sources = [(r['source_text'] or '').strip() for r in db_sents]

    if not sources:
        return jsonify({"success": False, "error": "此段落尚無句子可供對齊"}), 400

    try:
        targets, used_model = _align_target_clauses_with_gemini(
            sources,
            (seg['full_target_text'] or '').strip(),
            seg['direction'] or 'ko-to-zh',
            api_key,
            primary_model=primary_model,
        )
        if payload.get('save') and len(db_sents) == len(targets):
            for row, tgt in zip(db_sents, targets):
                cur.execute("UPDATE interpreting_sentences SET target_text = ? WHERE id = ?", (tgt, row['id']))
            db.commit()
        return jsonify({"success": True, "targets": targets, "model": used_model})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/admin/realign_all_target_texts', methods=['POST'])
@login_required
@admin_required
def admin_realign_all_target_texts():
    from concurrent.futures import ThreadPoolExecutor, as_completed

    settings = get_system_settings()
    api_key = (settings.get('gemini_api_key') or '').strip()
    primary_model = (settings.get('gemini_model') or 'gemini-3.8-flash').strip()
    if not api_key:
        return jsonify({"success": False, "error": "尚未設定 Gemini API Key，請先至系統設定填入金鑰"}), 400

    db = get_db()
    cur = db.cursor()
    segs = cur.execute("""
        SELECT s.id, s.topic_id, s.segment_index, s.full_target_text, t.direction
        FROM interpreting_segments s
        JOIN interpreting_topics t ON t.topic_id = s.topic_id
        ORDER BY t.topic_id ASC, s.segment_index ASC
    """).fetchall()

    tasks = []
    for seg in segs:
        sents = cur.execute(
            "SELECT id, source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC, start_time ASC",
            (seg['id'],)
        ).fetchall()
        if not sents:
            continue
        tasks.append({
            'segment_id': seg['id'],
            'topic_id': seg['topic_id'],
            'segment_index': seg['segment_index'],
            'direction': seg['direction'] or 'ko-to-zh',
            'full_target_text': (seg['full_target_text'] or '').strip(),
            'sent_ids': [r['id'] for r in sents],
            'sources': [(r['source_text'] or '').strip() for r in sents],
        })

    def _run_seg(task):
        targets, used_model = _align_target_clauses_with_gemini(
            task['sources'],
            task['full_target_text'],
            task['direction'],
            api_key,
            primary_model=primary_model,
        )
        return task, targets, used_model

    succeeded = 0
    updated_sentences = 0
    failed = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        fut_map = {pool.submit(_run_seg, t): t for t in tasks}
        for fut in as_completed(fut_map):
            t = fut_map[fut]
            try:
                task, targets, _used_model = fut.result()
                for sid, tgt in zip(task['sent_ids'], targets):
                    cur.execute("UPDATE interpreting_sentences SET target_text = ? WHERE id = ?", (tgt, sid))
                    updated_sentences += 1
                succeeded += 1
            except Exception as ex:
                failed.append(f"{t['topic_id']} seg {t['segment_index']}: {ex}")

    db.commit()
    return jsonify({
        "success": len(failed) == 0,
        "total_segments": len(tasks),
        "succeeded": succeeded,
        "updated_sentences": updated_sentences,
        "failed": failed,
    })


@app.route('/admin/realign_segment_azure_stt/<int:segment_id>', methods=['POST'])
@login_required
@admin_required
def admin_realign_segment_azure_stt(segment_id):
    """對既有逐步口譯段落執行方案 B（Azure STT 逐字時間戳）重新對齊並直接回傳結果。"""
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT id, topic_id, audio_path FROM interpreting_segments WHERE id = ?", (segment_id,))
    seg = cur.fetchone()
    if not seg or not seg['audio_path']:
        return jsonify({"success": False, "error": "找不到該段落或其音檔"}), 404
    cur.execute("SELECT direction FROM interpreting_topics WHERE topic_id = ?", (seg['topic_id'],))
    t_row = cur.fetchone()
    t_dir = (t_row['direction'] if t_row and t_row['direction'] else 'ko-to-zh').lower()
    stt_lang = 'zh-TW' if t_dir == 'zh-to-ko' else 'ko-KR'

    payload = request.get_json(silent=True) or {}
    raw_src = (payload.get('source_text') or '').strip()
    if not raw_src:
        cur.execute("SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (segment_id,))
        raw_src = "\n".join([r['source_text'] for r in cur.fetchall() if r['source_text']])
    if not raw_src:
        return jsonify({"success": False, "error": "該段落尚無任何句子文字可供對齊"}), 400

    rel = seg['audio_path'][len('/static/uploads/'):] if seg['audio_path'].startswith('/static/uploads/') else os.path.basename(seg['audio_path'])
    phys_audio = os.path.abspath(os.path.join(app.config['UPLOAD_FOLDER'], rel))
    if not os.path.exists(phys_audio):
        return jsonify({"success": False, "error": "伺服器找不到對應音檔"}), 404

    try:
        aligned, dur_sec, stt_eng = align_audio_with_azure_stt(phys_audio, raw_src, language=stt_lang)
        return jsonify({
            "success": True,
            "engine": stt_eng,
            "duration_sec": dur_sec,
            "sentences": [
                {"order_index": idx, "start_time": st, "end_time": et, "source_text": txt}
                for idx, st, et, txt in aligned
            ],
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route('/admin/delete_segment/<string:mode>/<int:segment_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_segment(mode, segment_id):
    active_tab = request.form.get('active_tab', 'material-section')
    db = get_db()
    cur = db.cursor()
    
    audio_paths = []
    if mode == 'interpreting':
        cur.execute("SELECT audio_path FROM interpreting_segments WHERE id = ?", (segment_id,))
        row = cur.fetchone()
        if row and row['audio_path']: audio_paths.append(row['audio_path'])
        cur.execute("DELETE FROM interpreting_sentences WHERE segment_id = ?", (segment_id,))
        cur.execute("DELETE FROM interpreting_segments WHERE id = ?", (segment_id,))
    else:
        cur.execute("SELECT audio_path, male_audio_path FROM shadowing_segments WHERE id = ?", (segment_id,))
        row = cur.fetchone()
        if row:
            if row['audio_path']: audio_paths.append(row['audio_path'])
            if row['male_audio_path']: audio_paths.append(row['male_audio_path'])
        cur.execute("DELETE FROM shadowing_sentences WHERE segment_id = ?", (segment_id,))
        cur.execute("DELETE FROM shadowing_segments WHERE id = ?", (segment_id,))
        
    db.commit()
    for ap in audio_paths:
        delete_physical_audio_if_unreferenced(ap)
    flash('該段落及其音檔已成功刪除')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/delete_topic/<string:mode>/<path:topic_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_topic(mode, topic_id):
    active_tab = request.form.get('active_tab', 'material-section')
    db = get_db()
    cur = db.cursor()
    
    audio_paths = []
    if mode == 'interpreting':
        cur.execute("SELECT audio_path FROM interpreting_segments WHERE topic_id = ?", (topic_id,))
        audio_paths = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
        
        cur.execute("DELETE FROM interpreting_sentences WHERE segment_id IN (SELECT id FROM interpreting_segments WHERE topic_id = ?)", (topic_id,))
        cur.execute("DELETE FROM interpreting_segments WHERE topic_id = ?", (topic_id,))
        cur.execute("DELETE FROM interpreting_topics WHERE topic_id = ?", (topic_id,))
    else:
        cur.execute("SELECT audio_path, male_audio_path FROM shadowing_segments WHERE topic_id = ?", (topic_id,))
        for r in cur.fetchall():
            if r['audio_path']: audio_paths.append(r['audio_path'])
            if r['male_audio_path']: audio_paths.append(r['male_audio_path'])
        
        cur.execute("DELETE FROM shadowing_sentences WHERE segment_id IN (SELECT id FROM shadowing_segments WHERE topic_id = ?)", (topic_id,))
        cur.execute("DELETE FROM shadowing_segments WHERE topic_id = ?", (topic_id,))
        cur.execute("DELETE FROM shadowing_topics WHERE topic_id = ?", (topic_id,))
        
    db.commit()
    for ap in audio_paths:
        delete_physical_audio_if_unreferenced(ap)
        
    flash(f'已徹底刪除題組「{topic_id}」及其所有段落')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/add_material', methods=['POST'])
@login_required
@admin_required
def add_material():
    active_tab = request.form.get('active_tab', 'material-section')
    topic_id = request.form.get('group_id', '').strip()
    title = request.form.get('title', '').strip()
    category = request.form.get('category', '').strip() or '一般教材'
    
    # 題組代號由系統自動生成，對所有使用者隱藏底層代號
    if not topic_id:
        timestamp_str = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        topic_id = f"topic_{timestamp_str}_{os.urandom(2).hex()}"
    if not title:
        title = topic_id
    direction = request.form.get('direction', 'ko-to-zh')
    author_name = request.form.get('author_name', '').strip()
    try:
        question_no = max(0, int(request.form.get('question_no', '0') or '0'))
    except ValueError:
        question_no = 0
    full_target_text = request.form.get('full_target_text', '')
    
    use_interpreting = request.form.get('use_interpreting') == 'on'
    use_shadowing = request.form.get('use_shadowing') == 'on'
    shadow_gen_mode = request.form.get('shadow_gen_mode', 'manual')
    
    if not use_interpreting and not use_shadowing:
        flash('請至少勾選一項教材適用類型')
        return redirect(url_for('admin_dashboard') + f"#{active_tab}")
        
    audio_path = ''
    if 'audio' in request.files:
        file = request.files['audio']
        if file.filename != '':
            timestamp = time.strftime('%Y%m%d_%H%M%S')
            safe_ext = os.path.splitext(file.filename)[1] or '.mp3'
            filename = f"audio_{timestamp}_{os.urandom(3).hex()}{safe_ext}"
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            audio_path = f'/static/uploads/{filename}'
            
    parsed_sentences = []
    align_mode = (request.form.get('interp_align_mode') or 'srt').strip()
    if 'srt_file' in request.files:
        srt_file = request.files['srt_file']
        if srt_file.filename != '':
            srt_content = srt_file.read().decode('utf-8', errors='ignore')
            pattern = re.compile(r'(\d+)\n(\d{2}:\d{2}:\d{2},\d{3}) --> (\d{2}:\d{2}:\d{2},\d{3})\n([\s\S]*?)(?=\n\n|\Z)')
            matches = pattern.findall(srt_content)
            for index, start_str, end_str, text in matches:
                start_sec = time_to_seconds(start_str)
                end_sec = time_to_seconds(end_str)
                cleaned_text = text.replace('\n', ' ').strip()
                parsed_sentences.append((int(index), start_sec, end_sec, cleaned_text))

    if use_interpreting and not parsed_sentences and align_mode == 'azure_stt' and audio_path:
        raw_src = (request.form.get('interp_source_text') or '').strip()
        stt_lang = 'zh-TW' if (direction or '').lower() == 'zh-to-ko' else 'ko-KR'
        phys_audio = os.path.join(app.config['UPLOAD_FOLDER'], os.path.basename(audio_path))
        try:
            parsed_sentences, _, stt_eng = align_audio_with_azure_stt(phys_audio, raw_src, language=stt_lang)
            flash(f'已透過 Azure STT（{stt_eng}）自動完成 {len(parsed_sentences)} 句時間軸對齊')
        except Exception as e:
            flash(f'Azure STT 自動對齊失敗：{e}')
            return redirect(url_for('admin_dashboard') + f"#{active_tab}")

    shadow_gen_data = None
    if use_shadowing and shadow_gen_mode == 'edge_tts':
        raw_shadow_text = _extract_uploaded_shadowing_text(request)
        settings = get_system_settings()
        tts_opts = _extract_shadowing_tts_options(request, settings)
        try:
            shadow_gen_data = generate_shadowing_voices(raw_shadow_text, topic_prefix=topic_id, tts_options=tts_opts, settings=settings)
        except Exception as e:
            flash(f'自動生成影子跟讀音檔失敗：{e}')
            return redirect(url_for('admin_dashboard') + f"#{active_tab}")
                
    db = get_db()
    cur = db.cursor()
    
    try:
        if use_interpreting:
            cur.execute("INSERT OR REPLACE INTO interpreting_topics (topic_id, title, category, direction, question_no, author_name) VALUES (?, ?, ?, ?, ?, ?)",
                        (topic_id, title, category, direction, question_no, author_name))
            
            cur.execute("""
                INSERT INTO interpreting_segments (topic_id, segment_index, segment_title, audio_path, full_target_text)
                VALUES (?, 1, '段落 1', ?, ?)
            """, (topic_id, audio_path, full_target_text))
            new_seg_id = cur.lastrowid
            
            for idx, start_sec, end_sec, text in parsed_sentences:
                cur.execute("""
                    INSERT INTO interpreting_sentences (segment_id, order_index, start_time, end_time, source_text)
                    VALUES (?, ?, ?, ?, ?)
                """, (new_seg_id, idx, start_sec, end_sec, text))
                
        if use_shadowing:
            cur.execute("INSERT OR REPLACE INTO shadowing_topics (topic_id, title, category, question_no, author_name) VALUES (?, ?, ?, ?, ?)",
                        (topic_id, title, category, question_no, author_name))
            
            if shadow_gen_data:
                for seg_idx, gen in enumerate(shadow_gen_data, start=1):
                    cur.execute("""
                        INSERT INTO shadowing_segments (topic_id, segment_index, segment_title, audio_path, male_audio_path, word_timings, male_word_timings, male_sentence_timings)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        topic_id,
                        seg_idx,
                        f'段落 {seg_idx}',
                        gen["female_audio_path"],
                        gen["male_audio_path"],
                        json.dumps(gen["female_word_timings"], ensure_ascii=False),
                        json.dumps(gen["male_word_timings"], ensure_ascii=False),
                        json.dumps(gen["male_timeline"], ensure_ascii=False),
                    ))
                    new_seg_id = cur.lastrowid
                    for item in gen["female_timeline"]:
                        cur.execute("""
                            INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                            VALUES (?, ?, ?, ?, ?)
                        """, (new_seg_id, item["order_index"], item["start_time"], item["end_time"], item["text"]))
            else:
                cur.execute("""
                    INSERT INTO shadowing_segments (topic_id, segment_index, segment_title, audio_path)
                    VALUES (?, 1, '段落 1', ?)
                """, (topic_id, audio_path))
                new_seg_id = cur.lastrowid
                
                for idx, start_sec, end_sec, text in parsed_sentences:
                    cur.execute("""
                        INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                        VALUES (?, ?, ?, ?, ?)
                    """, (new_seg_id, idx, start_sec, end_sec, text))
                
        db.commit()
        assigned = []
        if use_interpreting: assigned.append('逐步口譯')
        if use_shadowing:
            if shadow_gen_data:
                last_gen = shadow_gen_data[-1]
                eng_label = 'Azure Speech API' if last_gen.get('engine') == 'azure_tts' else 'Edge TTS'
                vm_map = {'dual': '男女雙聲', 'female_only': '僅女聲', 'male_only': '僅男聲'}
                vm_label = vm_map.get(last_gen.get('voice_mode'), '男女雙聲')
                extra_cost = f"，計費 {last_gen.get('billed_chars', 0)} 字元" if last_gen.get('engine') == 'azure_tts' else ''
                assigned.append(f"影子跟讀（{eng_label} · {vm_label} · {last_gen.get('rate', '-25%')}，共 {len(shadow_gen_data)} 段{extra_cost}）")
            else:
                assigned.append('影子跟讀')
        flash(f"題組「{title}」建立成功，已指派至：{ ' 與 '.join(assigned) }")
    except Exception as e:
        flash(f'建立教材時發生錯誤：{e}')
        
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/update_settings', methods=['POST'])
@login_required
@admin_required
def update_settings():
    active_tab = request.form.get('active_tab', 'overview')
    dry_run = '1' if request.form.get('dry_run_mode') == 'on' else '0'
    max_tokens = request.form.get('max_interpreting_tokens', '5000')
    max_duration = request.form.get('audio_max_duration_sec', '180')
    ms_max_audio_sec = request.form.get('ms_max_audio_sec', '60')
    
    gemini_api_key = request.form.get('gemini_api_key', '').strip()
    gemini_model = request.form.get('gemini_model', 'gemini-3.8-flash').strip() or 'gemini-3.8-flash'
    ms_speech_key = request.form.get('ms_speech_key', '').strip()
    ms_speech_region = request.form.get('ms_speech_region', '').strip() or 'eastasia'
    gemini_input_rate_per_1k = request.form.get('gemini_input_rate_per_1k', '75').strip()
    gemini_output_rate_per_1k = request.form.get('gemini_output_rate_per_1k', '375').strip()
    ms_rate_per_sec = request.form.get('ms_rate_per_sec', '36.11').strip()
    gemini_alert_usd = request.form.get('gemini_alert_usd', '2.00').strip()
    ms_alert_usd = request.form.get('ms_alert_usd', '2.00').strip()

    tts_default_engine = request.form.get('tts_default_engine', 'edge_tts').strip()
    if tts_default_engine not in ('edge_tts', 'azure_tts'):
        tts_default_engine = 'edge_tts'
    tts_default_voice_mode = request.form.get('tts_default_voice_mode', 'dual').strip()
    if tts_default_voice_mode not in ('dual', 'female_only', 'male_only'):
        tts_default_voice_mode = 'dual'
    tts_default_female_voice = request.form.get('tts_default_female_voice', 'ko-KR-SunHiNeural').strip()
    if tts_default_female_voice not in _ALL_KOREAN_FEMALE_VOICE_IDS:
        tts_default_female_voice = 'ko-KR-SunHiNeural'
    tts_default_male_voice = request.form.get('tts_default_male_voice', 'ko-KR-InJoonNeural').strip()
    if tts_default_male_voice not in _ALL_KOREAN_MALE_VOICE_IDS:
        tts_default_male_voice = 'ko-KR-InJoonNeural'
    tts_default_rate = request.form.get('tts_default_rate', '-25%').strip()
    if tts_default_rate not in _VALID_TTS_RATES:
        tts_default_rate = '-25%'
    tts_default_pitch = request.form.get('tts_default_pitch', '+0Hz').strip()
    if tts_default_pitch not in _VALID_TTS_PITCHES:
        tts_default_pitch = '+0Hz'
    tts_default_pause_ms = str(_clamp_tts_pause_ms(request.form.get('tts_default_pause_ms', '350'), default=350))

    gcp_billing_bq_table = request.form.get('gcp_billing_bq_table', '').strip().strip('`')
    gcp_billing_project_id = request.form.get('gcp_billing_project_id', '').strip()
    azure_billing_tenant_id = request.form.get('azure_billing_tenant_id', '').strip()
    azure_billing_client_id = request.form.get('azure_billing_client_id', '').strip()
    azure_billing_client_secret = request.form.get('azure_billing_client_secret', '').strip()
    azure_billing_subscription_id = request.form.get('azure_billing_subscription_id', '').strip()

    desktop_min_version = request.form.get('desktop_min_version', '').strip()
    desktop_recommended_version = request.form.get('desktop_recommended_version', '').strip()
    desktop_release_repo = request.form.get('desktop_release_repo', '').strip()
    has_desktop_notice = 'desktop_notice' in request.form
    desktop_notice = request.form.get('desktop_notice', '').strip()
    
    db = get_db()
    cur = db.cursor()
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('dry_run_mode', ?)", (dry_run,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('max_interpreting_tokens', ?)", (max_tokens,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('audio_max_duration_sec', ?)", (max_duration,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('ms_max_audio_sec', ?)", (ms_max_audio_sec,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gemini_api_key', ?)", (_encrypt_setting_value(gemini_api_key),))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gemini_model', ?)", (gemini_model,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('ms_speech_key', ?)", (_encrypt_setting_value(ms_speech_key),))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('ms_speech_region', ?)", (ms_speech_region,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gemini_input_rate_per_1k', ?)", (gemini_input_rate_per_1k,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gemini_output_rate_per_1k', ?)", (gemini_output_rate_per_1k,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('ms_rate_per_sec', ?)", (ms_rate_per_sec,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gemini_alert_usd', ?)", (gemini_alert_usd,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('ms_alert_usd', ?)", (ms_alert_usd,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_engine', ?)", (tts_default_engine,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_voice_mode', ?)", (tts_default_voice_mode,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_female_voice', ?)", (tts_default_female_voice,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_male_voice', ?)", (tts_default_male_voice,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_rate', ?)", (tts_default_rate,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_pitch', ?)", (tts_default_pitch,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('tts_default_pause_ms', ?)", (tts_default_pause_ms,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gcp_billing_bq_table', ?)", (gcp_billing_bq_table,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('gcp_billing_project_id', ?)", (gcp_billing_project_id,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('azure_billing_tenant_id', ?)", (azure_billing_tenant_id,))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('azure_billing_client_id', ?)", (azure_billing_client_id,))
    if azure_billing_client_secret:
        cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('azure_billing_client_secret', ?)", (_encrypt_setting_value(azure_billing_client_secret),))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('azure_billing_subscription_id', ?)", (azure_billing_subscription_id,))
    if desktop_min_version:
        cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('desktop_min_version', ?)", (desktop_min_version,))
    if desktop_recommended_version:
        cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('desktop_recommended_version', ?)", (desktop_recommended_version,))
    if desktop_release_repo:
        cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('desktop_release_repo', ?)", (desktop_release_repo,))
    if has_desktop_notice:
        cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES ('desktop_notice', ?)", (desktop_notice,))
    _OFFICIAL_BILLING_CACHE['ts'] = 0.0
    _OFFICIAL_BILLING_CACHE['data'] = None
    db.commit()
    flash('系統防浪費控制項、點數費率與 AI 模型 API 設定已成功儲存')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/list_azure_tts_voices', methods=['POST'])
@login_required
@admin_required
def admin_list_azure_tts_voices():
    data = request.get_json(silent=True) or {}
    settings = get_system_settings()
    ms_key = (data.get('ms_speech_key') or settings.get('ms_speech_key') or '').strip()
    ms_region = (data.get('ms_speech_region') or settings.get('ms_speech_region') or '').strip()
    if not ms_key or not ms_region:
        return jsonify({"success": False, "error": "請先填入或儲存微軟語音金鑰（ms_speech_key）與服務區域"}), 400

    url = f"https://{urllib.parse.quote(ms_region)}.tts.speech.microsoft.com/cognitiveservices/voices/list"
    req = urllib.request.Request(
        url,
        headers={
            "Ocp-Apim-Subscription-Key": ms_key,
            "User-Agent": "AIInterpreterShadowing/1.0",
        },
        method='GET'
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=SSL_CONTEXT) as resp:
            raw_voices = json.loads(resp.read().decode('utf-8'))
        ko_voices = []
        hd_voices = []
        for v in raw_voices:
            locale = (v.get('Locale') or '').strip()
            short_name = (v.get('ShortName') or '').strip()
            if locale != 'ko-KR' and not short_name.startswith('ko-KR-'):
                continue
            is_hd = 'DragonHD' in short_name
            item = {
                'short_name': short_name,
                'local_name': v.get('LocalName') or v.get('DisplayName') or short_name,
                'gender': v.get('Gender') or '',
                'is_hd': is_hd,
            }
            ko_voices.append(item)
            if is_hd:
                hd_voices.append(item)
        ko_voices.sort(key=lambda x: (not x['is_hd'], x['gender'], x['short_name']))
        return jsonify({
            "success": True,
            "region": ms_region,
            "total_ko": len(ko_voices),
            "hd_count": len(hd_voices),
            "voices": ko_voices,
        })
    except urllib.error.HTTPError as e:
        err_body = ''
        try:
            err_body = e.read().decode('utf-8', errors='ignore')[:200]
        except Exception:
            pass
        return jsonify({"success": False, "error": f"Azure 回傳 HTTP {e.code}：{err_body or '請確認金鑰與區域代碼是否正確'}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"查詢 Azure 語音清單失敗：{e}"}), 500

def _extract_zip_topic_bundle(raw_bytes, upload_base, submission_base):
    """安全解析桌面版 .zip 教材分享包（防 ZipSlip、防炸彈、不寫入 submissions/）。"""
    max_files = 500
    max_single_bytes = 50 * 1024 * 1024
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), 'r')
    except zipfile.BadZipFile:
        raise ValueError("無效的 .zip 教材包檔案")

    with zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ValueError(f"教材包內檔案數量超過上限（最多 {max_files} 個）")

        archive_map = {}
        for info in infos:
            fname = info.filename or ''
            if '\x00' in fname or '\\' in fname or fname.startswith('/') or os.path.isabs(fname):
                raise ValueError(f"拒絕不安全的壓縮檔路徑：{fname}")
            parts = [p for p in fname.split('/') if p != '']
            if any(p in ('..', '.') for p in parts):
                raise ValueError(f"拒絕含路徑穿越的壓縮檔項目：{fname}")
            if parts and parts[0].lower() == 'submissions':
                raise ValueError(f"禁止寫入 submissions 目錄：{fname}")
            if any(p.lower() == 'submissions' for p in parts):
                raise ValueError(f"禁止寫入 submissions 子目錄：{fname}")
            if info.file_size > max_single_bytes:
                raise ValueError(f"壓縮檔單一檔案超過 50 MB 上限：{fname}")
            if not info.is_dir():
                archive_map[fname] = info

        if 'bundle_manifest.json' not in archive_map:
            raise ValueError("無效的 .zip 教材包：缺少 bundle_manifest.json")

        manifest_info = archive_map['bundle_manifest.json']
        with zf.open(manifest_info, 'r') as mf:
            manifest_raw = mf.read(max_single_bytes + 1)
        if len(manifest_raw) > max_single_bytes:
            raise ValueError("bundle_manifest.json 超過大小上限")
        try:
            manifest = json.loads(manifest_raw.decode('utf-8'))
        except Exception as e:
            raise ValueError(f"bundle_manifest.json 解析失敗：{e}")
        if not isinstance(manifest, dict):
            raise ValueError("bundle_manifest.json 格式錯誤，需為 JSON 物件")

        interp_raw = manifest.get('interpreting_topics')
        shadow_raw = manifest.get('shadowing_topics')
        if interp_raw is None:
            interp_raw = []
        if shadow_raw is None:
            shadow_raw = []
        if not isinstance(interp_raw, list) or not isinstance(shadow_raw, list):
            raise ValueError("bundle_manifest.json 缺少有效的 interpreting_topics 或 shadowing_topics 陣列")

        os.makedirs(upload_base, exist_ok=True)
        upload_base_abs = os.path.abspath(upload_base)
        sub_base_abs = os.path.abspath(submission_base)
        extracted_cache = {}
        extracted_phys_paths = []

        def _safe_extract_audio(audio_file_ref):
            ref = (audio_file_ref or '').strip()
            if not ref:
                return ''
            if '/' in ref or '\\' in ref or '..' in ref or '\x00' in ref:
                raise ValueError(f"非法的音檔檔名：{ref}")
            arc_key = f"audio/{ref}"
            if arc_key not in archive_map:
                return ''
            if ref in extracted_cache:
                return extracted_cache[ref]

            base, ext = os.path.splitext(ref)
            ext_low = ext.lower()
            if ext_low not in _ALLOWED_BUNDLE_AUDIO_EXTS:
                raise ValueError(f"不支援的音檔副檔名：{ref}")
            safe_base = "".join(ch if (ch.isalnum() or ch in ('_', '-')) else '_' for ch in base).strip('_')
            if not safe_base or safe_base.lower() == 'submissions':
                safe_base = f"bundle_{hashlib.sha256(ref.encode('utf-8')).hexdigest()[:8]}"
            dest_name = f"{safe_base}{ext_low}"
            dest_path = os.path.abspath(os.path.join(upload_base_abs, dest_name))
            if not dest_path.startswith(upload_base_abs + os.sep) or dest_path.startswith(sub_base_abs + os.sep) or dest_path == sub_base_abs:
                raise ValueError(f"音檔目標路徑不安全：{ref}")

            info = archive_map[arc_key]
            written = 0
            tmp_dest = dest_path + f".tmp_{os.urandom(4).hex()}"
            try:
                with zf.open(info, 'r') as src, open(tmp_dest, 'wb') as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_single_bytes:
                            raise ValueError(f"解壓後音檔超過 50 MB 上限：{ref}")
                        dst.write(chunk)
                os.replace(tmp_dest, dest_path)
            except Exception:
                if os.path.exists(tmp_dest):
                    try:
                        os.remove(tmp_dest)
                    except Exception:
                        pass
                raise

            web_path = f"/static/uploads/{dest_name}"
            extracted_cache[ref] = web_path
            extracted_phys_paths.append(dest_path)
            return web_path

        try:
            normalized_interp = []
            for t in interp_raw:
                t_copy = dict(t)
                new_segs = []
                for seg in (t.get('segments') or []):
                    s_copy = dict(seg)
                    af = (s_copy.get('audio_file') or '').strip()
                    if not af:
                        ap_raw = (s_copy.get('audio_path') or '').strip()
                        if ap_raw:
                            cand = os.path.basename(ap_raw.split('?', 1)[0])
                            if f"audio/{cand}" in archive_map:
                                af = cand
                    if af:
                        s_copy['audio_path'] = _safe_extract_audio(af)
                    elif (s_copy.get('audio_path') or '').startswith('/uploads/'):
                        s_copy['audio_path'] = ''
                    new_segs.append(s_copy)
                t_copy['segments'] = new_segs
                normalized_interp.append(t_copy)

            normalized_shadow = []
            for t in shadow_raw:
                t_copy = dict(t)
                new_segs = []
                for seg in (t.get('segments') or []):
                    s_copy = dict(seg)
                    ff = (s_copy.get('audio_file') or '').strip()
                    if not ff:
                        ap_raw = (s_copy.get('audio_path') or '').strip()
                        if ap_raw:
                            cand = os.path.basename(ap_raw.split('?', 1)[0])
                            if f"audio/{cand}" in archive_map:
                                ff = cand
                    if ff:
                        s_copy['audio_path'] = _safe_extract_audio(ff)
                    elif (s_copy.get('audio_path') or '').startswith('/uploads/'):
                        s_copy['audio_path'] = ''

                    mf_name = (s_copy.get('male_audio_file') or '').strip()
                    if not mf_name:
                        mp_raw = (s_copy.get('male_audio_path') or '').strip()
                        if mp_raw:
                            cand = os.path.basename(mp_raw.split('?', 1)[0])
                            if f"audio/{cand}" in archive_map:
                                mf_name = cand
                    if mf_name:
                        s_copy['male_audio_path'] = _safe_extract_audio(mf_name)
                    elif (s_copy.get('male_audio_path') or '').startswith('/uploads/'):
                        s_copy['male_audio_path'] = ''

                    new_segs.append(s_copy)
                t_copy['segments'] = new_segs
                normalized_shadow.append(t_copy)
        except Exception:
            for p in extracted_phys_paths:
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except Exception:
                        pass
            raise

        return {
            'interpreting_topics': normalized_interp,
            'shadowing_topics': normalized_shadow,
            'replace_topics': bool(manifest.get('replace_topics', False)),
            'cleanup_orphaned_audio': bool(manifest.get('cleanup_orphaned_audio', False)),
            'verify_files': True,
        }


@app.route('/admin/import_topic_bundle', methods=['POST'])
@login_required
@admin_required
def admin_import_topic_bundle():
    """管理員安全題庫同步端點：支援 sync_bundle.json 與桌面版 .zip 教材分享包，僅更新 6 張題庫表，絕對保留使用者帳號、設定與作答紀錄。"""
    is_form_upload = 'bundle_file' in request.files
    wants_json = (
        (not is_form_upload)
        or (request.headers.get('X-Requested-With') == 'XMLHttpRequest')
        or ('application/json' in (request.headers.get('Accept') or '').lower())
    )
    upload_base = os.path.abspath(app.config['UPLOAD_FOLDER'])
    submission_base = os.path.abspath(app.config['SUBMISSION_FOLDER'])
    is_zip_bundle = False

    if is_form_upload:
        bf = request.files.get('bundle_file')
        if not bf or not bf.filename:
            if wants_json:
                return jsonify({"success": False, "error": "請選擇 .json 或 .zip 教材包檔案"}), 400
            flash('請選擇 sync_bundle.json 或桌面版 .zip 教材包檔案')
            return redirect(url_for('admin_dashboard') + '#material-section')
        raw_bytes = bf.read()
        fname_low = (bf.filename or '').lower()
        is_zip_bundle = fname_low.endswith('.zip') or raw_bytes[:4] == b'PK\x03\x04'
        if is_zip_bundle:
            try:
                data = _extract_zip_topic_bundle(raw_bytes, upload_base, submission_base)
            except ValueError as e:
                return jsonify({"success": False, "error": str(e)}), 400
            except Exception as e:
                return jsonify({"success": False, "error": f"解析 .zip 教材包失敗：{e}"}), 400
        else:
            try:
                data = json.loads(raw_bytes.decode('utf-8'))
            except Exception as e:
                if wants_json:
                    return jsonify({"success": False, "error": f"JSON 解析失敗：{e}"}), 400
                flash(f'JSON 解析失敗：{e}')
                return redirect(url_for('admin_dashboard') + '#material-section')
    else:
        data = request.get_json(silent=True)

    def _err_resp(msg, code=400, extra=None):
        if is_form_upload and not wants_json and not is_zip_bundle:
            flash(msg)
            return redirect(url_for('admin_dashboard') + '#material-section')
        body = {"success": False, "error": msg}
        if extra:
            body.update(extra)
        return jsonify(body), code

    if not isinstance(data, dict):
        return _err_resp("請求格式錯誤，需為 JSON 物件")

    interp_topics = data.get('interpreting_topics')
    shadow_topics = data.get('shadowing_topics')
    if not isinstance(interp_topics, list) or not isinstance(shadow_topics, list):
        return _err_resp("缺少有效的 interpreting_topics 或 shadowing_topics 陣列")

    replace_topics = bool(data.get('replace_topics', False))
    cleanup_orphaned_audio = bool(data.get('cleanup_orphaned_audio', not is_zip_bundle))
    verify_files = bool(data.get('verify_files', True))
    try:
        credits_deducted_ms = max(0.0, float(data.get('credits_deducted_ms', 0) or 0))
    except (TypeError, ValueError):
        credits_deducted_ms = 0.0

    # 預先檢查所有音檔路徑安全性與存在性
    referenced_paths = []
    for t in interp_topics:
        for seg in (t.get('segments') or []):
            ap = (seg.get('audio_path') or '').strip()
            if ap:
                referenced_paths.append(ap)
    for t in shadow_topics:
        for seg in (t.get('segments') or []):
            for k in ('audio_path', 'male_audio_path'):
                ap = (seg.get(k) or '').strip()
                if ap:
                    referenced_paths.append(ap)

    missing_files = []
    for ap in referenced_paths:
        if not ap.startswith('/static/uploads/') or ap.startswith('/static/uploads/submissions/') or '..' in ap or '\\' in ap:
            return _err_resp(f"非法的音檔路徑：{ap}")
        if verify_files:
            rel = ap[len('/static/uploads/'):]
            phys = os.path.abspath(os.path.join(upload_base, rel))
            if not phys.startswith(upload_base) or phys.startswith(submission_base) or not os.path.exists(phys):
                missing_files.append(ap)

    if missing_files:
        return _err_resp(
            f"有 {len(missing_files)} 個音檔尚未上傳至伺服器，已中止匯入以避免斷鏈",
            400,
            {"missing_files": missing_files[:20]}
        )

    # 先將目前線上 SQLite 備份至 /tmp（不污染 /data 與 Litestream 監控目錄）
    try:
        if os.path.exists(DATABASE):
            shutil.copy2(DATABASE, os.path.join(tempfile.gettempdir(), "database_pre_topic_sync.db"))
    except Exception:
        pass

    db = get_db()
    cur = db.cursor()
    # 確保舊版資料庫也具備 question_no、author_name 與 visibility 欄位
    interp_cols_chk = {r[1] for r in cur.execute("PRAGMA table_info(interpreting_topics)").fetchall()}
    if 'visibility' not in interp_cols_chk:
        cur.execute("ALTER TABLE interpreting_topics ADD COLUMN visibility TEXT DEFAULT 'class'")
    shadow_cols = {r[1] for r in cur.execute("PRAGMA table_info(shadowing_topics)").fetchall()}
    if 'question_no' not in shadow_cols:
        cur.execute("ALTER TABLE shadowing_topics ADD COLUMN question_no INTEGER DEFAULT 0")
    if 'author_name' not in shadow_cols:
        cur.execute("ALTER TABLE shadowing_topics ADD COLUMN author_name TEXT DEFAULT ''")
    if 'visibility' not in shadow_cols:
        cur.execute("ALTER TABLE shadowing_topics ADD COLUMN visibility TEXT DEFAULT 'class'")

    existing_interp_vis = {
        r[0]: _normalize_visibility(r[1])
        for r in cur.execute("SELECT topic_id, visibility FROM interpreting_topics").fetchall()
    }
    existing_shadow_vis = {
        r[0]: _normalize_visibility(r[1])
        for r in cur.execute("SELECT topic_id, visibility FROM shadowing_topics").fetchall()
    }

    protected_tables = [
        'users', 'activation_codes', 'system_settings',
        'interpreting_submissions', 'shadowing_submissions',
        'api_usage_logs', 'user_sessions', 'learning_analysis_reports'
    ]
    pre_counts = {}
    for tbl in protected_tables:
        pre_counts[tbl] = cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]

    # 收集寫入前既有教材音檔，以便安全清理孤立舊檔
    old_audio_paths = set()
    if cleanup_orphaned_audio:
        for r in cur.execute("SELECT audio_path FROM interpreting_segments WHERE audio_path != ''"):
            old_audio_paths.add(r[0])
        for r in cur.execute("SELECT audio_path, male_audio_path FROM shadowing_segments"):
            if r[0]: old_audio_paths.add(r[0])
            if r[1]: old_audio_paths.add(r[1])

    counts = {
        "interpreting_topics": 0, "interpreting_segments": 0, "interpreting_sentences": 0,
        "shadowing_topics": 0, "shadowing_segments": 0, "shadowing_sentences": 0,
    }

    try:
        if replace_topics:
            cur.execute("DELETE FROM interpreting_sentences")
            cur.execute("DELETE FROM interpreting_segments")
            cur.execute("DELETE FROM interpreting_topics")
            cur.execute("DELETE FROM shadowing_sentences")
            cur.execute("DELETE FROM shadowing_segments")
            cur.execute("DELETE FROM shadowing_topics")

        for t in interp_topics:
            tid = (t.get('topic_id') or '').strip()
            if not tid:
                raise ValueError("interpreting_topics 項目缺少 topic_id")
            if not replace_topics:
                cur.execute("DELETE FROM interpreting_sentences WHERE segment_id IN (SELECT id FROM interpreting_segments WHERE topic_id = ?)", (tid,))
                cur.execute("DELETE FROM interpreting_segments WHERE topic_id = ?", (tid,))
            raw_vis = (t.get('visibility') or '').strip().lower()
            vis = raw_vis if raw_vis in _VALID_TOPIC_VISIBILITIES else existing_interp_vis.get(tid, 'class')
            cur.execute("""
                INSERT OR REPLACE INTO interpreting_topics (topic_id, title, category, direction, question_no, author_name, visibility)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                tid,
                (t.get('title') or tid).strip(),
                (t.get('category') or '一般教材').strip(),
                (t.get('direction') or 'ko-to-zh').strip(),
                int(t.get('question_no') or 0),
                (t.get('author_name') or '').strip(),
                vis,
            ))
            counts["interpreting_topics"] += 1
            for idx, seg in enumerate(t.get('segments') or [], start=1):
                cur.execute("""
                    INSERT INTO interpreting_segments (topic_id, segment_index, segment_title, audio_path, full_target_text)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    tid,
                    int(seg.get('segment_index') or idx),
                    (seg.get('segment_title') or f'段落 {idx}').strip(),
                    (seg.get('audio_path') or '').strip(),
                    seg.get('full_target_text') or '',
                ))
                seg_id = cur.lastrowid
                counts["interpreting_segments"] += 1
                for s_idx, sent in enumerate(seg.get('sentences') or [], start=1):
                    cur.execute("""
                        INSERT INTO interpreting_sentences (segment_id, order_index, start_time, end_time, source_text, target_text)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        seg_id,
                        int(sent.get('order_index') or s_idx),
                        float(sent.get('start_time') or 0.0),
                        float(sent.get('end_time') or 0.0),
                        sent.get('source_text') or sent.get('text') or '',
                        sent.get('target_text') or '',
                    ))
                    counts["interpreting_sentences"] += 1

        for t in shadow_topics:
            tid = (t.get('topic_id') or '').strip()
            if not tid:
                raise ValueError("shadowing_topics 項目缺少 topic_id")
            if not replace_topics:
                cur.execute("DELETE FROM shadowing_sentences WHERE segment_id IN (SELECT id FROM shadowing_segments WHERE topic_id = ?)", (tid,))
                cur.execute("DELETE FROM shadowing_segments WHERE topic_id = ?", (tid,))
            raw_vis = (t.get('visibility') or '').strip().lower()
            vis = raw_vis if raw_vis in _VALID_TOPIC_VISIBILITIES else existing_shadow_vis.get(tid, 'class')
            cur.execute("""
                INSERT OR REPLACE INTO shadowing_topics (topic_id, title, category, question_no, author_name, visibility)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                tid,
                (t.get('title') or tid).strip(),
                (t.get('category') or '一般教材').strip(),
                int(t.get('question_no') or 0),
                (t.get('author_name') or '').strip(),
                vis,
            ))
            counts["shadowing_topics"] += 1
            for idx, seg in enumerate(t.get('segments') or [], start=1):
                wt = seg.get('word_timings') or []
                mwt = seg.get('male_word_timings') or []
                mst = seg.get('male_sentence_timings') or []
                cur.execute("""
                    INSERT INTO shadowing_segments (
                        topic_id, segment_index, segment_title, audio_path,
                        male_audio_path, word_timings, male_word_timings, male_sentence_timings
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    tid,
                    int(seg.get('segment_index') or idx),
                    (seg.get('segment_title') or f'段落 {idx}').strip(),
                    (seg.get('audio_path') or '').strip(),
                    (seg.get('male_audio_path') or '').strip(),
                    wt if isinstance(wt, str) else json.dumps(wt, ensure_ascii=False),
                    mwt if isinstance(mwt, str) else json.dumps(mwt, ensure_ascii=False),
                    mst if isinstance(mst, str) else json.dumps(mst, ensure_ascii=False),
                ))
                seg_id = cur.lastrowid
                counts["shadowing_segments"] += 1
                for s_idx, sent in enumerate(seg.get('sentences') or [], start=1):
                    cur.execute("""
                        INSERT INTO shadowing_sentences (segment_id, order_index, start_time, end_time, source_text)
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        seg_id,
                        int(sent.get('order_index') or s_idx),
                        float(sent.get('start_time') or 0.0),
                        float(sent.get('end_time') or 0.0),
                        sent.get('source_text') or sent.get('text') or '',
                    ))
                    counts["shadowing_sentences"] += 1

        # 驗證保護表筆數完全一致
        for tbl in protected_tables:
            post_cnt = cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            if post_cnt != pre_counts[tbl]:
                raise RuntimeError(f"保護資料表 {tbl} 筆數異常變動 ({pre_counts[tbl]} -> {post_cnt})，已強制回滾")

        if credits_deducted_ms > 0:
            deduct_system_balance('ms', credits_deducted_ms)

        db.commit()
    except Exception as e:
        db.rollback()
        return _err_resp(f"匯入題庫失敗並已完整回滾：{e}", 500)

    cleaned_count = 0
    if cleanup_orphaned_audio and old_audio_paths:
        protected_sub_paths = set()
        for r in cur.execute("SELECT audio_path FROM interpreting_submissions WHERE audio_path IS NOT NULL"):
            if r[0]: protected_sub_paths.add(r[0])
        for r in cur.execute("SELECT audio_path FROM shadowing_submissions WHERE audio_path IS NOT NULL"):
            if r[0]: protected_sub_paths.add(r[0])
        for ap in old_audio_paths:
            if ap.startswith('/static/uploads/submissions/') or ap in protected_sub_paths:
                continue
            c1 = cur.execute("SELECT COUNT(*) FROM interpreting_segments WHERE audio_path = ?", (ap,)).fetchone()[0]
            c2 = cur.execute("SELECT COUNT(*) FROM shadowing_segments WHERE audio_path = ? OR male_audio_path = ?", (ap, ap)).fetchone()[0]
            if c1 == 0 and c2 == 0 and ap.startswith('/static/uploads/') and '..' not in ap and '\\' not in ap:
                rel = ap[len('/static/uploads/'):]
                phys = os.path.abspath(os.path.join(upload_base, rel))
                if phys.startswith(upload_base) and os.path.exists(phys):
                    try:
                        os.remove(phys)
                        cleaned_count += 1
                    except Exception:
                        pass

    if is_form_upload and not wants_json:
        flash(
            f"安全題庫匯入完成！逐步口譯 {counts['interpreting_topics']} 題（{counts['interpreting_segments']} 段）、"
            f"影子跟讀 {counts['shadowing_topics']} 題（{counts['shadowing_segments']} 段）；"
            f"已清理孤立舊音檔 {cleaned_count} 個，所有學生帳號與作答紀錄均完整保留。"
        )
        return redirect(url_for('admin_dashboard') + '#material-section')

    return jsonify({
        "success": True,
        "imported": counts,
        "protected_counts": pre_counts,
        "cleaned_orphaned_audio": cleaned_count,
    })

@app.route('/admin/list_gemini_models', methods=['POST'])
@login_required
@admin_required
def admin_list_gemini_models():
    data = request.get_json(silent=True) or {}
    settings = get_system_settings()
    gemini_key = (data.get('api_key') or settings.get('gemini_api_key') or '').strip()
    if not gemini_key:
        return jsonify({"success": False, "error": "請先填入或儲存大型語言模型 API 金鑰"}), 400

    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={urllib.parse.quote(gemini_key)}&pageSize=100"
    req = urllib.request.Request(url, method='GET')
    try:
        with urllib.request.urlopen(req, timeout=20, context=SSL_CONTEXT) as resp:
            resp_json = json.loads(resp.read().decode('utf-8'))
        raw_models = resp_json.get('models', [])
        models = []
        for m in raw_models:
            methods = m.get('supportedGenerationMethods') or []
            if 'generateContent' not in methods:
                continue
            name = (m.get('name') or '').replace('models/', '')
            if not name.startswith('gemini'):
                continue
            models.append({
                'id': name,
                'display_name': m.get('displayName') or name,
                'description': (m.get('description') or '')[:80]
            })
        models.sort(key=lambda x: ('flash' not in x['id'], x['id']))
        return jsonify({"success": True, "models": models})
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        try:
            err_msg = json.loads(err_body).get('error', {}).get('message', str(e))
        except Exception:
            err_msg = err_body[:200] or str(e)
        return jsonify({"success": False, "error": f"查詢失敗 ({e.code})：{err_msg}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"查詢失敗：{str(e)}"}), 400

@app.route('/admin/topup_balance', methods=['POST'])
@login_required
@admin_required
def admin_topup_balance():
    active_tab = request.form.get('active_tab', 'overview')
    service = request.form.get('service', 'gemini')
    mode = request.form.get('mode', 'add')
    try:
        amount = float(request.form.get('amount_usd', '0') or '0')
    except ValueError:
        flash('儲值金額格式不正確')
        return redirect(url_for('admin_dashboard') + f"#{active_tab}")

    key = 'gemini_balance_usd' if service == 'gemini' else 'ms_balance_usd'
    err_key = 'gemini_api_error' if service == 'gemini' else 'ms_api_error'
    label = '大型語言模型' if service == 'gemini' else 'Azure 模型'

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT value FROM system_settings WHERE key = ?", (key,))
    row = cur.fetchone()
    curr_bal = float(row['value']) if row and row['value'] else 0.0
    new_bal = round(amount, 4) if mode == 'set' else round(curr_bal + amount, 4)
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (key, str(new_bal)))
    cur.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, '')", (err_key,))
    db.commit()
    flash(f"{label}預估儲值餘額已更新為 ${new_bal:.2f} 美元")
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/update_user_quota/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def update_user_quota(user_id):
    active_tab = request.form.get('active_tab', 'user-list-section')
    action = request.form.get('action')
    db = get_db()
    cur = db.cursor()
    
    if action == 'set_limits':
        is_unlimited = request.form.get('is_unlimited') == 'on'
        new_credit_limit = -1 if is_unlimited else int(request.form.get('credit_limit', 3000) or 3000)
        admin_note = request.form.get('admin_note', '').strip()
        if 'access_group' in request.form:
            access_group = _normalize_access_group(request.form.get('access_group', 'class'))
            cur.execute(
                "UPDATE users SET credit_limit = ?, admin_note = ?, access_group = ? WHERE id = ?",
                (new_credit_limit, admin_note, access_group, user_id),
            )
        else:
            cur.execute("UPDATE users SET credit_limit = ?, admin_note = ? WHERE id = ?", (new_credit_limit, admin_note, user_id))
        flash('已更新該使用者每日點數上限、權限群組與管理員備註')
    elif action == 'reset_today':
        today_str = datetime.date.today().isoformat()
        cur.execute("UPDATE users SET credits_used_today = 0, tokens_used_today = 0, ms_duration_used_today = 0, last_reset_date = ? WHERE id = ?", (today_str, user_id))
        flash('已將今日已用點數與透支歸零')
        
    db.commit()
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/export_student_bundle/<int:user_id>')
@login_required
@admin_required
def admin_export_student_bundle(user_id):
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    target_user = cur.fetchone()
    if not target_user: return "找不到該使用者", 404
    username = target_user['username']
    
    cur.execute("""
        SELECT '口譯' AS mode_title, 'interpreting' AS mode, id, topic_id, segment_id, audio_path, translation_score AS score, ai_feedback, created_at
        FROM interpreting_submissions WHERE user_id = ?
        UNION ALL
        SELECT '跟讀' AS mode_title, 'shadowing' AS mode, id, topic_id, segment_id, audio_path, pronunciation_score AS score, word_details AS ai_feedback, created_at
        FROM shadowing_submissions WHERE user_id = ?
        ORDER BY created_at DESC
    """, (user_id, user_id))
    records = cur.fetchall()
    
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        index_lines = [f"# 使用者 {username} 的完整練習存檔包\n匯出時間: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"]
        for idx, r in enumerate(records):
            folder_name = f"record_{idx+1}_{r['topic_id']}"
            index_lines.append(f"{idx+1}. [{r['mode_title']}] 題組: {r['topic_id']} | 分數: {r['score']} | 提交時間: {r['created_at']}")
            
            if r['audio_path']:
                phys_path = os.path.join(app.root_path, r['audio_path'].lstrip('/'))
                if os.path.exists(phys_path):
                    ext = os.path.splitext(phys_path)[1] or '.wav'
                    zf.write(phys_path, arcname=f"{folder_name}/student_recording{ext}")
                    
            source_text = ""
            target_text = ""
            if r['mode'] == 'interpreting':
                cur.execute("SELECT full_target_text FROM interpreting_segments WHERE id = ?", (r['segment_id'],))
                srow = cur.fetchone()
                if srow: target_text = srow['full_target_text'] or ""
                cur.execute("SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC", (r['segment_id'],))
                source_text = " ".join([row['source_text'] for row in cur.fetchall()])
            else:
                cur.execute("SELECT source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY start_time ASC", (r['segment_id'],))
                source_text = " ".join([row['source_text'] for row in cur.fetchall()])
                
            info_txt = f"""題組代號: {r['topic_id']}
練習模式: {r['mode_title']}
提交時間: {r['created_at']}
得分: {r['score']} 分

[段落原文文檔]
{source_text}

[標準參考譯文]
{target_text}

[AI 講評詳細]
{r['ai_feedback']}
"""
            zf.writestr(f"{folder_name}/details.txt", info_txt)
            
        zf.writestr("summary.txt", "\n".join(index_lines))
        
    zip_buffer.seek(0)
    zip_filename = f"bundle_{username}_{datetime.date.today().strftime('%Y%m%d')}.zip"
    return send_file(zip_buffer, mimetype="application/zip", as_attachment=True, download_name=zip_filename)

@app.route('/admin/add_user', methods=['POST'])
@login_required
@admin_required
def add_user():
    active_tab = request.form.get('active_tab', 'user-section')
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip() or '1234'
    role = request.form.get('role', 'student')
    is_unlimited = request.form.get('is_unlimited') == 'on'
    credit_limit = -1 if is_unlimited else int(request.form.get('credit_limit', 3000) or 3000)
    admin_note = request.form.get('admin_note', '').strip()
    access_group = _normalize_access_group(request.form.get('access_group', 'class'))
    
    db = get_db()
    cur = db.cursor()
    
    # 帳號預設為 user
    if not username:
        cur.execute("SELECT COUNT(*) FROM users WHERE username = 'user'")
        if cur.fetchone()[0] == 0:
            username = 'user'
        else:
            suffix = datetime.datetime.now().strftime('%m%d_%H%M')
            username = f"user_{suffix}"
            
    hashed_pw = generate_password_hash(password)
    try:
        cur.execute("""
            INSERT INTO users (username, password_hash, role, token_limit, tokens_used_today, ms_duration_limit, ms_duration_used_today, credit_limit, credits_used_today, last_reset_date, admin_note, access_group)
            VALUES (?, ?, ?, 50000, 0, 600, 0, ?, 0, ?, ?, ?)
        """, (username, hashed_pw, role, credit_limit, datetime.date.today().isoformat(), admin_note, access_group))
        db.commit()
        flash(f'使用者「{username}」建立成功，預設密碼為：{password}')
    except sqlite3.IntegrityError:
        flash('帳號名稱已存在，請使用其他名稱')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/reset_user_password/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def reset_user_password(user_id):
    active_tab = request.form.get('active_tab', 'user-list-section')
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    target_user = cur.fetchone()
    if not target_user:
        flash('找不到該使用者')
        return redirect(url_for('admin_dashboard') + f"#{active_tab}")
        
    default_pw = '1234'
    default_hash = generate_password_hash(default_pw)
    cur.execute("UPDATE users SET password_hash = ? WHERE id = ?", (default_hash, user_id))
    db.commit()
    flash(f"已將使用者「{target_user['username']}」之密碼恢復為預設密碼：{default_pw}")
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/delete_user/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def delete_user(user_id):
    active_tab = request.form.get('active_tab', 'user-list-section')
    db = get_db()
    cur = db.cursor()
    if user_id == current_user.id:
        flash('無法刪除當前登入的最高管理員帳號')
        return redirect(url_for('admin_dashboard') + f"#{active_tab}")
    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    flash('使用者已刪除')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/add_activation_code', methods=['POST'])
@login_required
@admin_required
def admin_add_activation_code():
    active_tab = request.form.get('active_tab', 'activation-code-section')
    code = request.form.get('code', '').strip().upper()
    label = request.form.get('label', '').strip()
    max_uses_raw = request.form.get('max_uses', '1').strip()
    is_unlimited = request.form.get('is_unlimited') == 'on'
    credit_limit_raw = request.form.get('credit_limit', '3000').strip()
    access_group = _normalize_access_group(request.form.get('access_group', 'class'))

    try:
        max_uses = max(0, int(max_uses_raw))
        credit_limit = -1 if is_unlimited else max(1, int(credit_limit_raw))
    except ValueError:
        flash('次數或點數上限欄位格式不正確')
        return redirect(url_for('admin_dashboard') + f"#{active_tab}")

    db = get_db()
    cur = db.cursor()

    if not code:
        alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
        for _ in range(10):
            candidate = ''.join(secrets.choice(alphabet) for _ in range(8))
            cur.execute("SELECT id FROM activation_codes WHERE code = ?", (candidate,))
            if not cur.fetchone():
                code = candidate
                break

    try:
        cur.execute("""
            INSERT INTO activation_codes (code, label, max_uses, used_count, token_limit, ms_duration_limit, credit_limit, access_group, is_active)
            VALUES (?, ?, ?, 0, 50000, 600, ?, ?, 1)
        """, (code, label, max_uses, credit_limit, access_group))
        db.commit()
        flash(f'已建立開通碼「{code}」')
    except sqlite3.IntegrityError:
        flash(f'開通碼「{code}」已存在，請使用其他代碼')

    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/toggle_activation_code/<int:code_id>', methods=['POST'])
@login_required
@admin_required
def admin_toggle_activation_code(code_id):
    active_tab = request.form.get('active_tab', 'activation-code-section')
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT code, is_active FROM activation_codes WHERE id = ?", (code_id,))
    row = cur.fetchone()
    if row:
        new_status = 0 if row['is_active'] else 1
        cur.execute("UPDATE activation_codes SET is_active = ? WHERE id = ?", (new_status, code_id))
        db.commit()
        flash(f"開通碼「{row['code']}」已{'啟用' if new_status else '停用'}")
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/delete_activation_code/<int:code_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_activation_code(code_id):
    active_tab = request.form.get('active_tab', 'activation-code-section')
    db = get_db()
    cur = db.cursor()
    cur.execute("DELETE FROM activation_codes WHERE id = ?", (code_id,))
    db.commit()
    flash('開通碼已刪除')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")


@app.route('/admin/restore_submission/<string:mode>/<int:sub_id>', methods=['POST'])
@login_required
@admin_required
def admin_restore_submission(mode, sub_id):
    active_tab = request.form.get('active_tab', 'submissions-section')
    db = get_db()
    cur = db.cursor()
    table = 'interpreting_submissions' if mode == 'interpreting' else 'shadowing_submissions'
    
    # 恢復檔案且時間從新起算 (created_at 設為現在時間，7 天保存期重置)
    cur.execute(f"""
        UPDATE {table}
        SET is_deleted = 0, deleted_by = NULL, deleted_at = NULL, purge_at = NULL, created_at = datetime('now')
        WHERE id = ?
    """, (sub_id,))
    db.commit()
    flash('該筆練習紀錄已成功恢復，保存期限已自現在起重新起算！')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/delete_submission_permanently/<string:mode>/<int:sub_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_submission_permanently(mode, sub_id):
    active_tab = request.form.get('active_tab', 'submissions-section')
    db = get_db()
    cur = db.cursor()
    table = 'interpreting_submissions' if mode == 'interpreting' else 'shadowing_submissions'
    
    cur.execute(f"SELECT audio_path FROM {table} WHERE id = ?", (sub_id,))
    row = cur.fetchone()
    audio_path = row['audio_path'] if row else None
    
    cur.execute(f"DELETE FROM {table} WHERE id = ?", (sub_id,))
    db.commit()
    
    if audio_path:
        delete_physical_audio_if_unreferenced(audio_path)
        
    flash('該筆紀錄與實體錄音檔案已徹底永久刪除！')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/purge_all_deleted_submissions', methods=['POST'])
@login_required
@admin_required
def admin_purge_all_deleted_submissions():
    active_tab = request.form.get('active_tab', 'submissions-section')
    db = get_db()
    cur = db.cursor()
    
    # 清理口譯中標記刪除的紀錄
    cur.execute("SELECT audio_path FROM interpreting_submissions WHERE is_deleted = 1")
    p1 = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
    cur.execute("DELETE FROM interpreting_submissions WHERE is_deleted = 1")
    c1 = cur.rowcount
    
    # 清理跟讀中標記刪除的紀錄
    cur.execute("SELECT audio_path FROM shadowing_submissions WHERE is_deleted = 1")
    p2 = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
    cur.execute("DELETE FROM shadowing_submissions WHERE is_deleted = 1")
    c2 = cur.rowcount
    
    db.commit()
    for p in p1 + p2:
        delete_physical_audio_if_unreferenced(p)
        
    flash(f'已直接全部清除所有待清理/已刪除紀錄 (共 {c1 + c2} 筆) 及其實體音檔！')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

@app.route('/admin/purge_all_submissions_completely', methods=['POST'])
@login_required
@admin_required
def admin_purge_all_submissions_completely():
    active_tab = request.form.get('active_tab', 'submissions-section')
    db = get_db()
    cur = db.cursor()
    
    cur.execute("SELECT audio_path FROM interpreting_submissions")
    p1 = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
    cur.execute("DELETE FROM interpreting_submissions")
    c1 = cur.rowcount
    
    cur.execute("SELECT audio_path FROM shadowing_submissions")
    p2 = [r['audio_path'] for r in cur.fetchall() if r['audio_path']]
    cur.execute("DELETE FROM shadowing_submissions")
    c2 = cur.rowcount
    
    db.commit()
    for p in p1 + p2:
        delete_physical_audio_if_unreferenced(p)
        
    flash(f'已一鍵清空全體使用者練習紀錄 (共 {c1 + c2} 筆) 及所有實體音檔！')
    return redirect(url_for('admin_dashboard') + f"#{active_tab}")

def init_db():
    with app.app_context():
        db = get_db()
        with open(os.path.join(APP_DIR, 'schema.sql'), mode='r', encoding='utf-8') as f:
            db.cursor().executescript(f.read())
        
        cur = db.cursor()
        cur.execute("PRAGMA table_info(users)")
        user_cols = {row['name'] for row in cur.fetchall()}
        if 'admin_note' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN admin_note TEXT DEFAULT ''")
        if 'activation_code' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN activation_code TEXT DEFAULT ''")
        if 'active_session_token' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN active_session_token TEXT DEFAULT ''")
        if 'created_at' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN created_at TEXT DEFAULT ''")
        if 'credit_limit' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN credit_limit INTEGER DEFAULT 3000")
        if 'credits_used_today' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN credits_used_today INTEGER DEFAULT 0")
        if 'access_group' not in user_cols:
            cur.execute("ALTER TABLE users ADD COLUMN access_group TEXT DEFAULT 'class'")
        cur.execute("UPDATE users SET access_group = 'class' WHERE access_group IS NULL OR TRIM(access_group) = ''")
        cur.execute("PRAGMA table_info(activation_codes)")
        ac_cols = {row['name'] for row in cur.fetchall()}
        if 'credit_limit' not in ac_cols:
            cur.execute("ALTER TABLE activation_codes ADD COLUMN credit_limit INTEGER DEFAULT 3000")
        if 'access_group' not in ac_cols:
            cur.execute("ALTER TABLE activation_codes ADD COLUMN access_group TEXT DEFAULT 'class'")
        cur.execute("UPDATE activation_codes SET access_group = 'class' WHERE access_group IS NULL OR TRIM(access_group) = ''")
        cur.execute("PRAGMA table_info(api_usage_logs)")
        log_cols = {row['name'] for row in cur.fetchall()}
        if 'credits_cost' not in log_cols:
            cur.execute("ALTER TABLE api_usage_logs ADD COLUMN credits_cost INTEGER DEFAULT 0")
        cur.execute("PRAGMA table_info(interpreting_topics)")
        interp_cols = {row['name'] for row in cur.fetchall()}
        if 'question_no' not in interp_cols:
            cur.execute("ALTER TABLE interpreting_topics ADD COLUMN question_no INTEGER DEFAULT 0")
        if 'author_name' not in interp_cols:
            cur.execute("ALTER TABLE interpreting_topics ADD COLUMN author_name TEXT DEFAULT ''")
        if 'visibility' not in interp_cols:
            cur.execute("ALTER TABLE interpreting_topics ADD COLUMN visibility TEXT DEFAULT 'class'")
        cur.execute("UPDATE interpreting_topics SET visibility = 'class' WHERE visibility IS NULL OR TRIM(visibility) = ''")
        cur.execute("PRAGMA table_info(shadowing_topics)")
        shadow_topic_cols = {row['name'] for row in cur.fetchall()}
        if 'question_no' not in shadow_topic_cols:
            cur.execute("ALTER TABLE shadowing_topics ADD COLUMN question_no INTEGER DEFAULT 0")
        if 'author_name' not in shadow_topic_cols:
            cur.execute("ALTER TABLE shadowing_topics ADD COLUMN author_name TEXT DEFAULT ''")
        if 'visibility' not in shadow_topic_cols:
            cur.execute("ALTER TABLE shadowing_topics ADD COLUMN visibility TEXT DEFAULT 'class'")
        cur.execute("UPDATE shadowing_topics SET visibility = 'class' WHERE visibility IS NULL OR TRIM(visibility) = ''")
        # 自動清理舊版已匯入之影子跟讀考題標題（將開頭 #NN 與結尾（姓名）拆回獨立欄位）
        cur.execute("SELECT topic_id, title, question_no, author_name FROM shadowing_topics WHERE topic_id LIKE 'shadow_exam_%'")
        for st in cur.fetchall():
            st_title = (st['title'] or '').strip()
            st_qno = int(st['question_no'] or 0)
            st_author = (st['author_name'] or '').strip()
            new_title = st_title
            new_qno = st_qno
            new_author = st_author
            m_no = re.match(r'^#(\d+)\s+(.+)$', new_title)
            if m_no:
                if new_qno == 0:
                    new_qno = int(m_no.group(1))
                new_title = m_no.group(2).strip()
            m_au = re.match(r'^(.+?)（([^（）]{2,8})）$', new_title)
            if m_au:
                if not new_author:
                    new_author = m_au.group(2).strip()
                new_title = m_au.group(1).strip()
            if new_title != st_title or new_qno != st_qno or new_author != st_author:
                cur.execute(
                    "UPDATE shadowing_topics SET title = ?, question_no = ?, author_name = ? WHERE topic_id = ?",
                    (new_title, new_qno, new_author, st['topic_id'])
                )
        cur.execute("PRAGMA table_info(interpreting_submissions)")
        interp_sub_cols = {row['name'] for row in cur.fetchall()}
        if 'credits_cost' not in interp_sub_cols:
            cur.execute("ALTER TABLE interpreting_submissions ADD COLUMN credits_cost INTEGER DEFAULT 0")
        if 'is_deleted' not in interp_sub_cols:
            cur.execute("ALTER TABLE interpreting_submissions ADD COLUMN is_deleted INTEGER DEFAULT 0")
        if 'deleted_by' not in interp_sub_cols:
            cur.execute("ALTER TABLE interpreting_submissions ADD COLUMN deleted_by TEXT DEFAULT NULL")
        if 'deleted_at' not in interp_sub_cols:
            cur.execute("ALTER TABLE interpreting_submissions ADD COLUMN deleted_at TIMESTAMP DEFAULT NULL")
        if 'purge_at' not in interp_sub_cols:
            cur.execute("ALTER TABLE interpreting_submissions ADD COLUMN purge_at TIMESTAMP DEFAULT NULL")
        cur.execute("PRAGMA table_info(shadowing_submissions)")
        shadow_sub_cols = {row['name'] for row in cur.fetchall()}
        if 'credits_cost' not in shadow_sub_cols:
            cur.execute("ALTER TABLE shadowing_submissions ADD COLUMN credits_cost INTEGER DEFAULT 0")
        if 'is_deleted' not in shadow_sub_cols:
            cur.execute("ALTER TABLE shadowing_submissions ADD COLUMN is_deleted INTEGER DEFAULT 0")
        if 'deleted_by' not in shadow_sub_cols:
            cur.execute("ALTER TABLE shadowing_submissions ADD COLUMN deleted_by TEXT DEFAULT NULL")
        if 'deleted_at' not in shadow_sub_cols:
            cur.execute("ALTER TABLE shadowing_submissions ADD COLUMN deleted_at TIMESTAMP DEFAULT NULL")
        if 'purge_at' not in shadow_sub_cols:
            cur.execute("ALTER TABLE shadowing_submissions ADD COLUMN purge_at TIMESTAMP DEFAULT NULL")
        cur.execute("PRAGMA table_info(shadowing_segments)")
        shadow_seg_cols = {row['name'] for row in cur.fetchall()}
        if 'male_audio_path' not in shadow_seg_cols:
            cur.execute("ALTER TABLE shadowing_segments ADD COLUMN male_audio_path TEXT DEFAULT ''")
        if 'word_timings' not in shadow_seg_cols:
            cur.execute("ALTER TABLE shadowing_segments ADD COLUMN word_timings TEXT DEFAULT ''")
        if 'male_word_timings' not in shadow_seg_cols:
            cur.execute("ALTER TABLE shadowing_segments ADD COLUMN male_word_timings TEXT DEFAULT ''")
        if 'male_sentence_timings' not in shadow_seg_cols:
            cur.execute("ALTER TABLE shadowing_segments ADD COLUMN male_sentence_timings TEXT DEFAULT ''")
        cur.execute("PRAGMA table_info(learning_analysis_reports)")
        rep_cols = {row['name'] for row in cur.fetchall()}
        if rep_cols:
            if 'is_deleted' not in rep_cols:
                cur.execute("ALTER TABLE learning_analysis_reports ADD COLUMN is_deleted INTEGER DEFAULT 0")
            if 'deleted_by' not in rep_cols:
                cur.execute("ALTER TABLE learning_analysis_reports ADD COLUMN deleted_by TEXT DEFAULT NULL")
            if 'deleted_at' not in rep_cols:
                cur.execute("ALTER TABLE learning_analysis_reports ADD COLUMN deleted_at TEXT DEFAULT NULL")
            if 'purge_at' not in rep_cols:
                cur.execute("ALTER TABLE learning_analysis_reports ADD COLUMN purge_at TEXT DEFAULT NULL")
        cur.execute("PRAGMA table_info(interpreting_sentences)")
        interp_sent_cols = {row['name'] for row in cur.fetchall()}
        if 'target_text' not in interp_sent_cols:
            cur.execute("ALTER TABLE interpreting_sentences ADD COLUMN target_text TEXT DEFAULT ''")

        # 建立常用查詢索引以加速首頁與後台日誌載入
        cur.execute("CREATE INDEX IF NOT EXISTS idx_interp_sub_user_topic ON interpreting_submissions (user_id, topic_id, is_deleted)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_shadow_sub_user ON shadowing_submissions (user_id, is_deleted)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_user_sessions_open ON user_sessions (user_id, logout_at, last_seen_at)")
        db.commit()

        cur.execute("SELECT * FROM users WHERE username = 'admin'")
        if not cur.fetchone():
            init_pw = os.environ.get('INITIAL_ADMIN_PASSWORD') or os.urandom(12).hex()
            hashed_pw = generate_password_hash(init_pw)
            cur.execute("""
                INSERT INTO users (username, password_hash, role, token_limit, tokens_used_today, ms_duration_limit, ms_duration_used_today, credit_limit, credits_used_today, last_reset_date)
                VALUES (?, ?, ?, ?, 0, 600, 0, 100000, 0, ?)
            """, ('admin', hashed_pw, 'admin', 100000, datetime.date.today().isoformat()))
            db.commit()
            if not os.environ.get('INITIAL_ADMIN_PASSWORD'):
                print(f"[INIT] 已建立初始管理員帳號 admin，一次性隨機密碼：{init_pw}")
            
        default_settings = {
            'dry_run_mode': '1',
            'max_interpreting_tokens': '5000',
            'audio_max_duration_sec': '180',
            'ms_max_audio_sec': '60',
            'gemini_model': 'gemini-3.8-flash',
            'gemini_input_rate_per_1k': '75',
            'gemini_output_rate_per_1k': '375',
            'ms_rate_per_sec': '36.11',
            'gemini_balance_usd': '10.00',
            'gemini_alert_usd': '2.00',
            'ms_balance_usd': '10.00',
            'ms_alert_usd': '2.00',
            'desktop_min_version': '1.0.0',
            'desktop_recommended_version': '1.1.0',
            'desktop_release_repo': 'raystseng/hanyeok-studio-releases',
            'desktop_notice': '',
        }
        for k, v in default_settings.items():
            cur.execute('INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)', (k, v))
        db.commit()


# ==================== 桌面版（韓譯札記）帳密登入、共用額度代理、題庫訂閱與紀錄封存 API ====================

def _desktop_token_serializer():
    from itsdangerous import URLSafeTimedSerializer
    return URLSafeTimedSerializer(app.secret_key, salt="hanyeok-desktop-v1")


def _issue_desktop_token(user_row):
    pwd_hash = (user_row['password_hash'] or '') if 'password_hash' in user_row.keys() else ''
    pwd_sig = hashlib.sha256(pwd_hash.encode('utf-8')).hexdigest()[:16]
    return _desktop_token_serializer().dumps({'uid': int(user_row['id']), 'ps': pwd_sig})


def _format_desktop_user(user_row):
    keys = user_row.keys()
    credit_limit = int(user_row['credit_limit']) if 'credit_limit' in keys and user_row['credit_limit'] is not None else 3000
    credits_used = int(user_row['credits_used_today']) if 'credits_used_today' in keys and user_row['credits_used_today'] is not None else 0
    remaining = -1 if credit_limit < 0 else (credit_limit - credits_used)
    access_group = _normalize_access_group(user_row['access_group'] if 'access_group' in keys else 'class')
    return {
        'id': int(user_row['id']),
        'username': user_row['username'],
        'role': user_row['role'],
        'access_group': access_group,
        'credit_limit': credit_limit,
        'credits_used_today': credits_used,
        'remaining_credits': remaining,
    }


def _authenticate_desktop_token():
    from itsdangerous import BadSignature, SignatureExpired
    token = (request.headers.get('X-Desktop-Token') or '').strip()
    if not token:
        return None, (jsonify({'status': 'error', 'success': False, 'error': '缺少登入憑證（X-Desktop-Token）'}), 401)
    try:
        payload = _desktop_token_serializer().loads(token, max_age=30 * 86400)
    except SignatureExpired:
        return None, (jsonify({'status': 'error', 'success': False, 'error': '登入憑證已過期，請重新登入'}), 401)
    except BadSignature:
        return None, (jsonify({'status': 'error', 'success': False, 'error': '無效的登入憑證'}), 401)
    uid = payload.get('uid')
    ps = payload.get('ps')
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not u:
        return None, (jsonify({'status': 'error', 'success': False, 'error': '找不到對應帳號'}), 401)
    pwd_hash = (u['password_hash'] or '')
    expected_ps = hashlib.sha256(pwd_hash.encode('utf-8')).hexdigest()[:16]
    if ps != expected_ps:
        return None, (jsonify({'status': 'error', 'success': False, 'error': '密碼已變更，請重新登入'}), 401)
    check_and_refresh_user_quota(uid)
    u = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return _format_desktop_user(u), None


def _authenticate_desktop_token_optional():
    """可選驗證桌面 Token：未帶標頭回傳 (None, None)；有帶但無效／過期回傳 401，絕不靜默降級。"""
    token = (request.headers.get('X-Desktop-Token') or '').strip()
    if not token:
        return None, None
    return _authenticate_desktop_token()


def _allowed_visibilities_for_user(user_info):
    if not user_info:
        return {'public'}
    if (user_info.get('role') or '').lower() == 'admin':
        return {'public', 'class', 'admin'}
    if _normalize_access_group(user_info.get('access_group')) == 'class':
        return {'public', 'class'}
    return {'public'}


def _check_desktop_proxy_guard(user_info, action_key):
    """桌面版 AI 代理端點統一防護：單帳號每分鐘頻率限制（429）與今日共用額度檢查（402）。"""
    rl_key = f"desktop_proxy:{action_key}:{user_info['id']}"
    if _is_rate_limited(rl_key, max_hits=DESKTOP_PROXY_RATE_MAX_HITS, window_sec=DESKTOP_PROXY_RATE_WINDOW_SEC):
        return jsonify({'status': 'error', 'success': False, 'error': '短時間內呼叫次數過多，請稍候 1 分鐘後再試'}), 429
    if user_info['credit_limit'] >= 0 and user_info['remaining_credits'] <= 0:
        return jsonify({'status': 'error', 'success': False, 'error': '今日共用額度已用完，請明日再試或改用自備 API 金鑰'}), 402
    _record_rate_limit_hit(rl_key, window_sec=DESKTOP_PROXY_RATE_WINDOW_SEC)
    return None


def _save_uploaded_audio_limited(file_storage, dst_path, max_bytes=DESKTOP_MAX_AUDIO_BYTES):
    total = 0
    with open(dst_path, 'wb') as out:
        while True:
            chunk = file_storage.stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return total, True
            out.write(chunk)
    return total, False


def _validate_desktop_audio_file(tmp_path, max_sec):
    size = os.path.getsize(tmp_path) if os.path.exists(tmp_path) else 0
    if size > DESKTOP_MAX_AUDIO_BYTES:
        return None, (
            jsonify({'status': 'error', 'success': False, 'error': f'音檔大小超過上限（最大 {DESKTOP_MAX_AUDIO_BYTES // (1024 * 1024)} MB）'}),
            413,
        )
    if size < 1024:
        return None, (
            jsonify({'status': 'error', 'success': False, 'error': '錄音音訊過短或收音無效，請重新錄製'}),
            400,
        )
    dur_sec = _get_audio_duration_sec(tmp_path, size)
    if max_sec and dur_sec > float(max_sec):
        return None, (
            jsonify({'status': 'error', 'success': False, 'error': f'錄音時長（{round(dur_sec, 1)} 秒）超過單次上限（{int(max_sec)} 秒）'}),
            400,
        )
    return {'size_bytes': size, 'duration_sec': dur_sec}, None


def _deduct_desktop_credits(uid, credits_cost, service_name=None, action_type=None, cost_units=0, is_dry_run=0):
    db = get_db()
    dry = 1 if is_dry_run else 0
    cost = 0 if dry else max(0, int(round(credits_cost or 0)))
    units = max(0, int(round(cost_units or 0)))
    if not dry:
        if service_name == 'gemini':
            db.execute(
                "UPDATE users SET credits_used_today = COALESCE(credits_used_today, 0) + ?, tokens_used_today = COALESCE(tokens_used_today, 0) + ? WHERE id = ?",
                (cost, units, uid),
            )
        elif service_name == 'microsoft_speech':
            db.execute(
                "UPDATE users SET credits_used_today = COALESCE(credits_used_today, 0) + ?, ms_duration_used_today = COALESCE(ms_duration_used_today, 0) + ? WHERE id = ?",
                (cost, units, uid),
            )
        else:
            db.execute(
                "UPDATE users SET credits_used_today = COALESCE(credits_used_today, 0) + ? WHERE id = ?",
                (cost, uid),
            )
    if service_name in ('gemini', 'microsoft_speech'):
        if not dry and cost > 0:
            deduct_system_balance(service_name, cost)
        db.execute(
            """
            INSERT INTO api_usage_logs (user_id, service_name, action_type, cost_units, credits_cost, status, is_dry_run)
            VALUES (?, ?, ?, ?, ?, 'success', ?)
            """,
            (uid, service_name, action_type or f"desktop_{service_name}", units, cost, dry),
        )
        if not dry:
            set_api_error_flag(service_name, '')
    db.commit()
    u = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return _format_desktop_user(u)


def _compute_topic_version_hash(mode, topic_meta, segments):
    """計算題組內容的確定性雜湊，供桌面端增量比對更新。"""
    canonical = {
        'mode': mode,
        'topic_id': topic_meta.get('topic_id', ''),
        'title': topic_meta.get('title', ''),
        'category': topic_meta.get('category', ''),
        'direction': topic_meta.get('direction', ''),
        'question_no': int(topic_meta.get('question_no') or 0),
        'visibility': topic_meta.get('visibility', 'class'),
        'segments': segments,
    }
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]


def _build_desktop_topic_payload(cur, mode, topic_row):
    """組裝對外公開的題組結構（嚴格排除 author_name，附受控媒體下載路徑與 version_hash）。"""
    tid = topic_row['topic_id']
    t_keys = topic_row.keys()
    vis = _normalize_visibility(topic_row['visibility'] if 'visibility' in t_keys else 'class')
    quoted_tid = urllib.parse.quote(tid, safe='')

    if mode == 'interpreting':
        meta = {
            'topic_id': tid,
            'title': topic_row['title'] or tid,
            'category': topic_row['category'] or '一般教材',
            'direction': (topic_row['direction'] or 'ko-to-zh').strip(),
            'question_no': int(topic_row['question_no'] or 0) if 'question_no' in t_keys else 0,
            'visibility': vis,
            'created_at': str(topic_row['created_at'] or '') if 'created_at' in t_keys else '',
        }
        seg_rows = cur.execute(
            """
            SELECT id, segment_index, segment_title, audio_path, full_target_text
            FROM interpreting_segments
            WHERE topic_id = ?
            ORDER BY segment_index ASC, id ASC
            """,
            (tid,),
        ).fetchall()
        segments = []
        sentence_count = 0
        for s in seg_rows:
            audio_file = os.path.basename((s['audio_path'] or '').strip().split('?', 1)[0])
            audio_url = (
                f"/api/desktop/media/topic/interpreting/{quoted_tid}/{urllib.parse.quote(audio_file, safe='')}"
                if audio_file else ''
            )
            sent_rows = cur.execute(
                """
                SELECT order_index, start_time, end_time, source_text, target_text
                FROM interpreting_sentences
                WHERE segment_id = ?
                ORDER BY order_index ASC, id ASC
                """,
                (s['id'],),
            ).fetchall()
            sentences = [
                {
                    'order_index': int(sr['order_index'] or 0),
                    'start_time': float(sr['start_time'] or 0.0),
                    'end_time': float(sr['end_time'] or 0.0),
                    'source_text': sr['source_text'] or '',
                    'target_text': sr['target_text'] or '',
                }
                for sr in sent_rows
            ]
            sentence_count += len(sentences)
            segments.append({
                'segment_index': int(s['segment_index'] or 0),
                'segment_title': s['segment_title'] or '',
                'audio_file': audio_file,
                'audio_download_url': audio_url,
                'full_target_text': s['full_target_text'] or '',
                'sentences': sentences,
            })
    else:
        meta = {
            'topic_id': tid,
            'title': topic_row['title'] or tid,
            'category': topic_row['category'] or '一般教材',
            'direction': 'shadowing',
            'question_no': int(topic_row['question_no'] or 0) if 'question_no' in t_keys else 0,
            'visibility': vis,
            'created_at': str(topic_row['created_at'] or '') if 'created_at' in t_keys else '',
        }
        seg_rows = cur.execute(
            """
            SELECT id, segment_index, segment_title, audio_path, male_audio_path,
                   word_timings, male_word_timings, male_sentence_timings
            FROM shadowing_segments
            WHERE topic_id = ?
            ORDER BY segment_index ASC, id ASC
            """,
            (tid,),
        ).fetchall()
        segments = []
        sentence_count = 0
        for s in seg_rows:
            f_file = os.path.basename((s['audio_path'] or '').strip().split('?', 1)[0])
            m_file = os.path.basename((s['male_audio_path'] or '').strip().split('?', 1)[0])
            f_url = (
                f"/api/desktop/media/topic/shadowing/{quoted_tid}/{urllib.parse.quote(f_file, safe='')}"
                if f_file else ''
            )
            m_url = (
                f"/api/desktop/media/topic/shadowing/{quoted_tid}/{urllib.parse.quote(m_file, safe='')}"
                if m_file else ''
            )
            sent_rows = cur.execute(
                """
                SELECT order_index, start_time, end_time, source_text
                FROM shadowing_sentences
                WHERE segment_id = ?
                ORDER BY order_index ASC, start_time ASC, id ASC
                """,
                (s['id'],),
            ).fetchall()
            sentences = [
                {
                    'order_index': int(sr['order_index'] or 0),
                    'start_time': float(sr['start_time'] or 0.0),
                    'end_time': float(sr['end_time'] or 0.0),
                    'source_text': sr['source_text'] or '',
                }
                for sr in sent_rows
            ]
            sentence_count += len(sentences)
            segments.append({
                'segment_index': int(s['segment_index'] or 0),
                'segment_title': s['segment_title'] or '',
                'audio_file': f_file,
                'audio_download_url': f_url,
                'male_audio_file': m_file,
                'male_audio_download_url': m_url,
                'word_timings': s['word_timings'] or '',
                'male_word_timings': s['male_word_timings'] or '',
                'male_sentence_timings': s['male_sentence_timings'] or '',
                'sentences': sentences,
            })

    version_hash = _compute_topic_version_hash(mode, meta, segments)
    summary = {
        **meta,
        'segment_count': len(segments),
        'sentence_count': sentence_count,
        'version_hash': version_hash,
    }
    full_payload = {
        **summary,
        'segments': segments,
    }
    return summary, full_payload


@app.route('/api/desktop/version', methods=['GET'])
def api_desktop_version():
    settings = get_system_settings()
    return jsonify({
        'status': 'ok',
        'min_supported_version': settings['desktop_min_version'],
        'recommended_version': settings['desktop_recommended_version'],
        'release_repo': settings['desktop_release_repo'],
        'notice': settings['desktop_notice'],
        'server_app_version': APP_VERSION,
    })


@app.route('/api/desktop/login', methods=['POST'])
def api_desktop_login():
    client_ip = _get_client_ip()
    rl_key = f"desktop_login:{client_ip}"
    if _is_rate_limited(rl_key, max_hits=10, window_sec=300):
        return jsonify({'status': 'error', 'success': False, 'error': '嘗試登入失敗次數過多，請稍候 5 分鐘後再試'}), 429
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    if not username or not password:
        return jsonify({'status': 'error', 'success': False, 'error': '請輸入帳號與密碼'}), 400
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not u or not check_password_hash(u['password_hash'], password):
        _record_rate_limit_hit(rl_key, window_sec=300)
        return jsonify({'status': 'error', 'success': False, 'error': '帳號或密碼錯誤'}), 401
    _clear_rate_limit(rl_key)
    check_and_refresh_user_quota(u['id'])
    u = db.execute("SELECT * FROM users WHERE id = ?", (u['id'],)).fetchone()
    token = _issue_desktop_token(u)
    return jsonify({'status': 'ok', 'success': True, 'token': token, 'user': _format_desktop_user(u)})


@app.route('/api/desktop/me', methods=['GET'])
def api_desktop_me():
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    return jsonify({'status': 'ok', 'success': True, 'user': user_info})


@app.route('/api/desktop/proxy_interpreting', methods=['POST'])
def api_desktop_proxy_interpreting():
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    guard_err = _check_desktop_proxy_guard(user_info, 'interpreting')
    if guard_err:
        return guard_err
    audio_file = request.files.get('audio')
    if not audio_file:
        return jsonify({'status': 'error', 'success': False, 'error': '未收到錄音檔'}), 400
    direction = (request.form.get('direction') or 'ko-to-zh').strip()
    source_text = (request.form.get('source_text') or '').strip()
    target_text = (request.form.get('target_text') or '').strip()
    settings = get_system_settings()
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    gemini_key = (settings.get('gemini_api_key') or '').strip()
    if not is_dry_run and not gemini_key:
        return jsonify({'status': 'error', 'success': False, 'error': '線上版尚未設定 Gemini API Key'}), 503

    fd, tmp_wav = tempfile.mkstemp(suffix='.wav')
    os.close(fd)
    try:
        _, exceeded = _save_uploaded_audio_limited(audio_file, tmp_wav, DESKTOP_MAX_AUDIO_BYTES)
        if exceeded:
            return jsonify({'status': 'error', 'success': False, 'error': f'音檔大小超過上限（最大 {DESKTOP_MAX_AUDIO_BYTES // (1024 * 1024)} MB）'}), 413
        audio_meta, val_err = _validate_desktop_audio_file(tmp_wav, settings['audio_max_duration_sec'])
        if val_err:
            return val_err

        estimated_tokens = int(audio_meta['duration_sec'] * 32) + 600
        ai_res, in_tok, out_tok = _grade_interpreting_two_stage(
            tmp_wav,
            direction,
            source_text,
            target_text,
            settings,
            is_dry_run=is_dry_run,
            estimated_tokens=estimated_tokens,
        )
        total_tok = in_tok + out_tok
        actual_credits = max(
            1,
            math.ceil(
                (in_tok / 1000.0) * settings['gemini_input_rate_per_1k']
                + (out_tok / 1000.0) * settings['gemini_output_rate_per_1k']
            ),
        )
        charged_credits = 0 if is_dry_run else actual_credits
        updated_user = _deduct_desktop_credits(
            user_info['id'],
            charged_credits,
            service_name='gemini',
            action_type='desktop_interpreting',
            cost_units=total_tok,
            is_dry_run=is_dry_run,
        )
        score = ai_res.get('translation_score', 0)
        norm_dir = 'zh-to-ko' if direction.lower() == 'zh-to-ko' else 'ko-to-zh'
        compat_fb = {
            **ai_res,
            'transcript': ai_res.get('spoken_transcript', ''),
            'score': score,
            'overall_comment': ai_res.get('omission_error', ''),
            'suggested_translation': ai_res.get('polished_text', ''),
        }
        return jsonify({
            'status': 'success',
            'success': True,
            'dry_run': bool(is_dry_run),
            'direction': norm_dir,
            'score': score,
            'translation_score': score,
            'data': ai_res,
            'feedback': compat_fb,
            'credits_cost': charged_credits,
            'remaining_credits': updated_user['remaining_credits'],
            'credits_used_today': updated_user['credits_used_today'],
            'credit_limit': updated_user['credit_limit'],
        })
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        if e.code in (402, 403, 429):
            set_api_error_flag('gemini', f"HTTP {e.code}: {err_body[:160]}")
            get_db().commit()
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端 AI 口譯評分失敗（HTTP {e.code}）：{err_body[:200] or e}'}), 500
    except Exception as e:
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端 AI 口譯評分失敗：{e}'}), 500
    finally:
        if os.path.exists(tmp_wav):
            try:
                os.remove(tmp_wav)
            except Exception:
                pass


@app.route('/api/desktop/proxy_shadowing', methods=['POST'])
def api_desktop_proxy_shadowing():
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    guard_err = _check_desktop_proxy_guard(user_info, 'shadowing')
    if guard_err:
        return guard_err
    audio_file = request.files.get('audio')
    if not audio_file:
        return jsonify({'status': 'error', 'success': False, 'error': '未收到錄音檔'}), 400
    reference_text = (request.form.get('reference_text') or '').strip()
    analysis_mode = (request.form.get('analysis_mode') or 'simple').strip().lower()
    sentences_raw = (request.form.get('sentences') or '').strip()
    settings = get_system_settings()
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    ms_key = (settings.get('ms_speech_key') or '').strip()
    ms_region = (settings.get('ms_speech_region') or 'koreacentral').strip() or 'koreacentral'
    gemini_key = (settings.get('gemini_api_key') or '').strip()
    if not is_dry_run and not ms_key:
        return jsonify({'status': 'error', 'success': False, 'error': '線上版尚未設定 Azure Speech Key'}), 503
    if analysis_mode == 'detailed' and not is_dry_run and not gemini_key:
        return jsonify({'status': 'error', 'success': False, 'error': '線上版尚未設定 Gemini API Key，無法執行深度講評'}), 503

    assess_sentences = []
    if sentences_raw:
        try:
            parsed_sents = json.loads(sentences_raw)
            if isinstance(parsed_sents, list):
                for item in parsed_sents:
                    txt = item.get('source_text', '') if isinstance(item, dict) else str(item or '')
                    cleaned = _strip_cjk_annotations_for_korean(txt)
                    if cleaned:
                        assess_sentences.append({'source_text': cleaned})
        except Exception:
            assess_sentences = []
    clean_ref = _strip_cjk_annotations_for_korean(reference_text)
    if not assess_sentences and clean_ref:
        assess_sentences = [{'source_text': s} for s in _split_korean_sentences(clean_ref) if s.strip()]

    fd, tmp_wav = tempfile.mkstemp(suffix='.wav')
    os.close(fd)
    active_service = 'microsoft_speech'
    try:
        _, exceeded = _save_uploaded_audio_limited(audio_file, tmp_wav, DESKTOP_MAX_AUDIO_BYTES)
        if exceeded:
            return jsonify({'status': 'error', 'success': False, 'error': f'音檔大小超過上限（最大 {DESKTOP_MAX_AUDIO_BYTES // (1024 * 1024)} MB）'}), 413
        audio_meta, val_err = _validate_desktop_audio_file(tmp_wav, settings['ms_max_audio_sec'])
        if val_err:
            return val_err

        if is_dry_run:
            mock_file_path = os.path.join(app.root_path, 'mock_azure_speech_response.json')
            if os.path.exists(mock_file_path):
                with open(mock_file_path, 'r', encoding='utf-8') as mf:
                    mock_resp = json.load(mf)
            else:
                mock_resp = {}
            eval_data = parse_azure_speech_assessment(mock_resp)
        else:
            eval_data = _evaluate_shadowing_adaptive(ms_region, ms_key, tmp_wav, assess_sentences, clean_ref)

        dur_sec_int = max(1, int(round(audio_meta['duration_sec'] or 1.0)))
        ms_credits = max(1, math.ceil(dur_sec_int * settings['ms_rate_per_sec']))
        charged_ms = 0 if is_dry_run else ms_credits
        updated_user = _deduct_desktop_credits(
            user_info['id'],
            charged_ms,
            service_name='microsoft_speech',
            action_type='desktop_shadowing',
            cost_units=dur_sec_int,
            is_dry_run=is_dry_run,
        )

        charged_coach = 0
        if analysis_mode == 'detailed':
            active_service = 'gemini'
            coaching_dict, in_tok, out_tok = _run_shadowing_gemini_coach_core(
                eval_data, reference_text, settings, is_dry_run=is_dry_run, audio_path=tmp_wav
            )
            if isinstance(coaching_dict, dict) and isinstance(coaching_dict.get('prosody_score'), (int, float)):
                eval_data['prosody_score'] = int(round(coaching_dict['prosody_score']))
            coach_actual = max(
                1,
                math.ceil(
                    (in_tok / 1000.0) * settings['gemini_input_rate_per_1k']
                    + (out_tok / 1000.0) * settings['gemini_output_rate_per_1k']
                ),
            )
            charged_coach = 0 if is_dry_run else coach_actual
            updated_user = _deduct_desktop_credits(
                user_info['id'],
                charged_coach,
                service_name='gemini',
                action_type='desktop_shadowing_coach',
                cost_units=in_tok + out_tok,
                is_dry_run=is_dry_run,
            )
            eval_data['gemini_coaching'] = coaching_dict

        total_credits = charged_ms + charged_coach
        return jsonify({
            'status': 'success',
            'success': True,
            'dry_run': bool(is_dry_run),
            'result': eval_data,
            'data': eval_data,
            'credits_cost': total_credits,
            'remaining_credits': updated_user['remaining_credits'],
            'credits_used_today': updated_user['credits_used_today'],
            'credit_limit': updated_user['credit_limit'],
        })
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        if e.code in (402, 403, 429):
            set_api_error_flag(active_service, f"HTTP {e.code}: {err_body[:160]}")
            get_db().commit()
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端發音評測失敗（HTTP {e.code}）：{err_body[:200] or e}'}), 500
    except Exception as e:
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端發音評測失敗：{e}'}), 500
    finally:
        if os.path.exists(tmp_wav):
            try:
                os.remove(tmp_wav)
            except Exception:
                pass


@app.route('/api/desktop/proxy_shadowing_coach', methods=['POST'])
def api_desktop_proxy_shadowing_coach():
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    guard_err = _check_desktop_proxy_guard(user_info, 'shadowing_coach')
    if guard_err:
        return guard_err
    data = request.get_json(silent=True) or {}
    eval_data = data.get('eval_data')
    if isinstance(eval_data, str):
        try:
            eval_data = json.loads(eval_data)
        except Exception:
            eval_data = None
    if not isinstance(eval_data, dict):
        return jsonify({'status': 'error', 'success': False, 'error': '缺少有效的 Azure 發音評測資料（eval_data）'}), 400
    reference_text = (data.get('reference_text') or data.get('ref_text') or '').strip()
    settings = get_system_settings()
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    gemini_key = (settings.get('gemini_api_key') or '').strip()
    if not is_dry_run and not gemini_key:
        return jsonify({'status': 'error', 'success': False, 'error': '線上版尚未設定 Gemini API Key'}), 503

    try:
        coaching_dict, in_tok, out_tok = _run_shadowing_gemini_coach_core(
            eval_data, reference_text, settings, is_dry_run=is_dry_run
        )
        total_tok = in_tok + out_tok
        actual_credits = max(
            1,
            math.ceil(
                (in_tok / 1000.0) * settings['gemini_input_rate_per_1k']
                + (out_tok / 1000.0) * settings['gemini_output_rate_per_1k']
            ),
        )
        charged_credits = 0 if is_dry_run else actual_credits
        updated_user = _deduct_desktop_credits(
            user_info['id'],
            charged_credits,
            service_name='gemini',
            action_type='desktop_shadowing_coach',
            cost_units=total_tok,
            is_dry_run=is_dry_run,
        )
        coaching_clean = {
            'overall_critique': coaching_dict.get('overall_critique', ''),
            'weakness_diagnosis': coaching_dict.get('weakness_diagnosis', ''),
            'action_plan': coaching_dict.get('action_plan', ''),
        }
        return jsonify({
            'status': 'success',
            'success': True,
            'dry_run': bool(is_dry_run),
            'coaching': coaching_clean,
            'credits_cost': charged_credits,
            'remaining_credits': updated_user['remaining_credits'],
            'credits_used_today': updated_user['credits_used_today'],
            'credit_limit': updated_user['credit_limit'],
        })
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        if e.code in (402, 403, 429):
            set_api_error_flag('gemini', f"HTTP {e.code}: {err_body[:160]}")
            get_db().commit()
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端跟讀講評失敗（HTTP {e.code}）：{err_body[:200] or e}'}), 500
    except Exception as e:
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端跟讀講評失敗：{e}'}), 500


@app.route('/api/desktop/proxy_learning_analysis', methods=['POST'])
def api_desktop_proxy_learning_analysis():
    """嚴格無狀態 AI 綜合學習強弱項分析代理：僅記錄 api_usage_logs 與扣共用額度，絕不寫入 learning_analysis_reports。"""
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    content_len = request.content_length or 0
    if content_len > DESKTOP_ANALYSIS_MAX_BODY_BYTES:
        return jsonify({'status': 'error', 'success': False, 'error': f'分析請求內容超過大小上限（最大 {DESKTOP_ANALYSIS_MAX_BODY_BYTES} bytes）'}), 413
    raw_body = request.get_data() or b''
    if len(raw_body) > DESKTOP_ANALYSIS_MAX_BODY_BYTES:
        return jsonify({'status': 'error', 'success': False, 'error': f'分析請求內容超過大小上限（最大 {DESKTOP_ANALYSIS_MAX_BODY_BYTES} bytes）'}), 413

    guard_err = _check_desktop_proxy_guard(user_info, 'learning_analysis')
    if guard_err:
        return guard_err

    try:
        data = json.loads(raw_body.decode('utf-8')) if raw_body else {}
    except Exception:
        return jsonify({'status': 'error', 'success': False, 'error': '請求主體不是合法的 JSON 格式'}), 400
    if not isinstance(data, dict):
        return jsonify({'status': 'error', 'success': False, 'error': '請求主體格式錯誤'}), 400
    summary_payload = data.get('summary_payload')
    if not isinstance(summary_payload, dict) or not summary_payload:
        return jsonify({'status': 'error', 'success': False, 'error': '缺少有效的學習數據摘要（summary_payload）'}), 400

    settings = get_system_settings()
    is_dry_run = 1 if settings['dry_run_mode'] else 0
    gemini_key = (settings.get('gemini_api_key') or '').strip()
    if not is_dry_run and not gemini_key:
        return jsonify({'status': 'error', 'success': False, 'error': '線上版尚未設定 Gemini API Key'}), 503

    try:
        analysis_dict, in_tok, out_tok = _run_learning_analysis_gemini(
            summary_payload, settings, is_dry_run=is_dry_run
        )
        total_tok = in_tok + out_tok
        actual_credits = max(
            1,
            math.ceil(
                (in_tok / 1000.0) * settings['gemini_input_rate_per_1k']
                + (out_tok / 1000.0) * settings['gemini_output_rate_per_1k']
            ),
        )
        charged_credits = 0 if is_dry_run else actual_credits
        updated_user = _deduct_desktop_credits(
            user_info['id'],
            charged_credits,
            service_name='gemini',
            action_type='desktop_learning_analysis',
            cost_units=total_tok,
            is_dry_run=is_dry_run,
        )
        return jsonify({
            'status': 'success',
            'success': True,
            'dry_run': bool(is_dry_run),
            'analysis': analysis_dict,
            'credits_cost': charged_credits,
            'remaining_credits': updated_user['remaining_credits'],
            'credits_used_today': updated_user['credits_used_today'],
            'credit_limit': updated_user['credit_limit'],
        })
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        if e.code in (402, 403, 429):
            set_api_error_flag('gemini', f"HTTP {e.code}: {err_body[:160]}")
            get_db().commit()
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端 AI 學習分析失敗（HTTP {e.code}）：{err_body[:200] or e}'}), 500
    except Exception as e:
        return jsonify({'status': 'error', 'success': False, 'error': f'雲端 AI 學習分析失敗：{e}'}), 500


@app.route('/api/desktop/catalog', methods=['GET'])
def api_desktop_catalog():
    user_info, err = _authenticate_desktop_token_optional()
    if err:
        return err
    allowed = _allowed_visibilities_for_user(user_info)
    db = get_db()
    cur = db.cursor()

    interp_rows = cur.execute("""
        SELECT topic_id, title, category, direction, question_no, visibility, created_at
        FROM interpreting_topics
        ORDER BY CASE WHEN IFNULL(question_no, 0) > 0 THEN 0 ELSE 1 END, question_no ASC, created_at DESC
    """).fetchall()
    interpreting_list = []
    for r in interp_rows:
        if _normalize_visibility(r['visibility']) not in allowed:
            continue
        summary, _ = _build_desktop_topic_payload(cur, 'interpreting', r)
        interpreting_list.append(summary)

    shadow_rows = cur.execute("""
        SELECT topic_id, title, category, question_no, visibility, created_at
        FROM shadowing_topics
        ORDER BY CASE WHEN IFNULL(question_no, 0) > 0 THEN 0 ELSE 1 END, question_no ASC, created_at DESC
    """).fetchall()
    shadowing_list = []
    for r in shadow_rows:
        if _normalize_visibility(r['visibility']) not in allowed:
            continue
        summary, _ = _build_desktop_topic_payload(cur, 'shadowing', r)
        shadowing_list.append(summary)

    return jsonify({
        'status': 'ok',
        'success': True,
        'access_group': user_info['access_group'] if user_info else 'guest',
        'allowed_visibilities': sorted(list(allowed)),
        'interpreting': interpreting_list,
        'shadowing': shadowing_list,
    })


@app.route('/api/desktop/topic/<string:mode>/<path:topic_id>', methods=['GET'])
def api_desktop_topic_detail(mode, topic_id):
    if mode not in ('interpreting', 'shadowing'):
        return jsonify({'status': 'error', 'success': False, 'error': '無效的題庫模式'}), 404
    user_info, err = _authenticate_desktop_token_optional()
    if err:
        return err

    db = get_db()
    cur = db.cursor()
    if mode == 'interpreting':
        row = cur.execute(
            "SELECT topic_id, title, category, direction, question_no, visibility, created_at FROM interpreting_topics WHERE topic_id = ?",
            (topic_id,),
        ).fetchone()
    else:
        row = cur.execute(
            "SELECT topic_id, title, category, question_no, visibility, created_at FROM shadowing_topics WHERE topic_id = ?",
            (topic_id,),
        ).fetchone()

    if not row:
        return jsonify({'status': 'error', 'success': False, 'error': '找不到對應題組'}), 404

    vis = _normalize_visibility(row['visibility'])
    allowed = _allowed_visibilities_for_user(user_info)
    if vis not in allowed:
        if user_info is None:
            return jsonify({'status': 'error', 'success': False, 'error': '此題組需登入具備權限的帳號後才可存取'}), 401
        return jsonify({'status': 'error', 'success': False, 'error': '帳號權限不足，無法存取此題組'}), 403

    _, full_payload = _build_desktop_topic_payload(cur, mode, row)
    return jsonify({
        'status': 'ok',
        'success': True,
        'mode': mode,
        'topic': full_payload,
    })


@app.route('/api/desktop/media/topic/<string:mode>/<path:topic_id>/<path:filename>', methods=['GET'])
def api_desktop_media_topic(mode, topic_id, filename):
    if mode not in ('interpreting', 'shadowing'):
        return jsonify({'status': 'error', 'success': False, 'error': '無效的題庫模式'}), 404
    user_info, err = _authenticate_desktop_token_optional()
    if err:
        return err

    if not filename or '/' in filename or '\\' in filename or '..' in filename or '\x00' in filename or os.path.basename(filename) != filename:
        return jsonify({'status': 'error', 'success': False, 'error': '非法的檔案名稱'}), 403

    db = get_db()
    cur = db.cursor()
    if mode == 'interpreting':
        row = cur.execute("SELECT topic_id, visibility FROM interpreting_topics WHERE topic_id = ?", (topic_id,)).fetchone()
    else:
        row = cur.execute("SELECT topic_id, visibility FROM shadowing_topics WHERE topic_id = ?", (topic_id,)).fetchone()

    if not row:
        return jsonify({'status': 'error', 'success': False, 'error': '找不到對應題組'}), 404

    vis = _normalize_visibility(row['visibility'])
    allowed = _allowed_visibilities_for_user(user_info)
    if vis not in allowed:
        if user_info is None:
            return jsonify({'status': 'error', 'success': False, 'error': '此音檔需登入具備權限的帳號後才可下載'}), 401
        return jsonify({'status': 'error', 'success': False, 'error': '帳號權限不足，無法下載此音檔'}), 403

    registered_files = set()
    if mode == 'interpreting':
        for seg in cur.execute("SELECT audio_path FROM interpreting_segments WHERE topic_id = ?", (topic_id,)).fetchall():
            if seg['audio_path']:
                registered_files.add(os.path.basename(seg['audio_path'].strip().split('?', 1)[0]))
    else:
        for seg in cur.execute("SELECT audio_path, male_audio_path FROM shadowing_segments WHERE topic_id = ?", (topic_id,)).fetchall():
            if seg['audio_path']:
                registered_files.add(os.path.basename(seg['audio_path'].strip().split('?', 1)[0]))
            if seg['male_audio_path']:
                registered_files.add(os.path.basename(seg['male_audio_path'].strip().split('?', 1)[0]))

    if filename not in registered_files:
        return jsonify({'status': 'error', 'success': False, 'error': '該檔案不屬於指定題組'}), 404

    upload_base = os.path.abspath(app.config['UPLOAD_FOLDER'])
    sub_base = os.path.abspath(app.config['SUBMISSION_FOLDER'])
    phys_path = os.path.abspath(os.path.join(upload_base, filename))
    if (
        not phys_path.startswith(upload_base + os.sep)
        or phys_path.startswith(sub_base + os.sep)
        or not os.path.isfile(phys_path)
    ):
        return jsonify({'status': 'error', 'success': False, 'error': '伺服器上找不到該音檔'}), 404

    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, conditional=True)


@app.route('/api/desktop/my_submissions', methods=['GET'])
def api_desktop_my_submissions():
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    cleanup_expired_submissions_and_files()

    since_str = (request.args.get('since') or '').strip()
    try:
        limit = int(request.args.get('limit', 200) or 200)
    except ValueError:
        limit = 200
    limit = max(1, min(500, limit))

    db = get_db()
    cur = db.cursor()
    sub_base = os.path.abspath(app.config['SUBMISSION_FOLDER'])

    def _has_phys_submission_audio(audio_path):
        if not audio_path or not audio_path.startswith('/static/uploads/submissions/'):
            return False
        safe_name = os.path.basename(audio_path.strip().split('?', 1)[0])
        if not safe_name or '..' in safe_name:
            return False
        phys = os.path.abspath(os.path.join(sub_base, safe_name))
        return phys.startswith(sub_base + os.sep) and os.path.isfile(phys)

    interp_sql = """
        SELECT s.id, s.topic_id, s.segment_id, s.mode_type, s.audio_path,
               s.translation_score AS score, s.ai_feedback,
               IFNULL(s.credits_cost, 0) AS credits_cost,
               IFNULL(s.is_dry_run, 0) AS is_dry_run,
               datetime(s.created_at, 'localtime') AS created_at,
               IFNULL(t.title, s.topic_id) AS topic_title,
               IFNULL(t.direction, 'ko-to-zh') AS direction,
               IFNULL(t.category, '一般教材') AS category,
               IFNULL(t.question_no, 0) AS question_no,
               IFNULL(seg.segment_index, 1) AS segment_index,
               IFNULL(seg.segment_title, '') AS segment_title,
               IFNULL(seg.full_target_text, '') AS target_text
        FROM interpreting_submissions s
        LEFT JOIN interpreting_topics t ON s.topic_id = t.topic_id
        LEFT JOIN interpreting_segments seg ON s.segment_id = seg.id
        WHERE s.user_id = ? AND IFNULL(s.is_deleted, 0) = 0
    """
    interp_params = [user_info['id']]
    if since_str:
        interp_sql += " AND datetime(s.created_at, 'localtime') >= ?"
        interp_params.append(since_str)
    interp_sql += " ORDER BY datetime(s.created_at, 'localtime') DESC, s.id DESC LIMIT ?"
    interp_params.append(limit)

    submissions = []
    for r in cur.execute(interp_sql, interp_params).fetchall():
        src_text = ''
        if r['segment_id']:
            s_rows = cur.execute(
                "SELECT source_text FROM interpreting_sentences WHERE segment_id = ? ORDER BY order_index ASC, id ASC",
                (r['segment_id'],),
            ).fetchall()
            src_text = " ".join([sr['source_text'] for sr in s_rows if sr['source_text']])
        try:
            eval_data = json.loads(r['ai_feedback'] or '{}')
            if not isinstance(eval_data, dict):
                eval_data = {}
        except Exception:
            eval_data = {}
        has_audio = _has_phys_submission_audio(r['audio_path'])
        submissions.append({
            'id': int(r['id']),
            'mode': 'interpreting',
            'cloud_source_key': f"cloud:interpreting:{int(r['id'])}",
            'topic_id': r['topic_id'],
            'topic_title': r['topic_title'],
            'direction': r['direction'],
            'category': r['category'],
            'question_no': int(r['question_no'] or 0),
            'segment_id': r['segment_id'],
            'segment_index': int(r['segment_index'] or 1),
            'segment_title': r['segment_title'] or '',
            'mode_type': r['mode_type'] or 'full',
            'source_text': src_text,
            'target_text': r['target_text'] or '',
            'score': r['score'],
            'eval_data': eval_data,
            'credits_cost': int(r['credits_cost'] or 0),
            'is_dry_run': bool(r['is_dry_run']),
            'has_audio': has_audio,
            'audio_download_url': f"/api/desktop/media/submission/interpreting/{int(r['id'])}" if has_audio else '',
            'created_at': str(r['created_at'] or ''),
        })

    shadow_sql = """
        SELECT s.id, s.topic_id, s.segment_id, s.audio_path,
               s.pronunciation_score AS score, s.accuracy_score, s.fluency_score,
               s.word_details,
               IFNULL(s.credits_cost, 0) AS credits_cost,
               IFNULL(s.is_dry_run, 0) AS is_dry_run,
               datetime(s.created_at, 'localtime') AS created_at,
               IFNULL(t.title, s.topic_id) AS topic_title,
               IFNULL(t.category, '一般教材') AS category,
               IFNULL(t.question_no, 0) AS question_no,
               IFNULL(seg.segment_index, 1) AS segment_index,
               IFNULL(seg.segment_title, '') AS segment_title
        FROM shadowing_submissions s
        LEFT JOIN shadowing_topics t ON s.topic_id = t.topic_id
        LEFT JOIN shadowing_segments seg ON s.segment_id = seg.id
        WHERE s.user_id = ? AND IFNULL(s.is_deleted, 0) = 0
    """
    shadow_params = [user_info['id']]
    if since_str:
        shadow_sql += " AND datetime(s.created_at, 'localtime') >= ?"
        shadow_params.append(since_str)
    shadow_sql += " ORDER BY datetime(s.created_at, 'localtime') DESC, s.id DESC LIMIT ?"
    shadow_params.append(limit)

    for r in cur.execute(shadow_sql, shadow_params).fetchall():
        src_text = ''
        if r['segment_id']:
            s_rows = cur.execute(
                "SELECT source_text FROM shadowing_sentences WHERE segment_id = ? ORDER BY order_index ASC, start_time ASC, id ASC",
                (r['segment_id'],),
            ).fetchall()
            src_text = " ".join([sr['source_text'] for sr in s_rows if sr['source_text']])
        try:
            raw_wd = json.loads(r['word_details'] or '[]')
        except Exception:
            raw_wd = []
        if isinstance(raw_wd, dict):
            eval_data = {
                'pronunciation_score': r['score'],
                'accuracy_score': r['accuracy_score'],
                'fluency_score': r['fluency_score'],
                'completeness_score': raw_wd.get('completeness_score', '-'),
                'prosody_score': raw_wd.get('prosody_score', '-'),
                'words': raw_wd.get('words', []),
                'gemini_coaching': raw_wd.get('gemini_coaching'),
            }
        else:
            eval_data = {
                'pronunciation_score': r['score'],
                'accuracy_score': r['accuracy_score'],
                'fluency_score': r['fluency_score'],
                'completeness_score': '-',
                'prosody_score': '-',
                'words': raw_wd if isinstance(raw_wd, list) else [],
                'gemini_coaching': None,
            }
        has_audio = _has_phys_submission_audio(r['audio_path'])
        submissions.append({
            'id': int(r['id']),
            'mode': 'shadowing',
            'cloud_source_key': f"cloud:shadowing:{int(r['id'])}",
            'topic_id': r['topic_id'],
            'topic_title': r['topic_title'],
            'direction': 'shadowing',
            'category': r['category'],
            'question_no': int(r['question_no'] or 0),
            'segment_id': r['segment_id'],
            'segment_index': int(r['segment_index'] or 1),
            'segment_title': r['segment_title'] or '',
            'mode_type': 'shadowing',
            'source_text': src_text,
            'target_text': '',
            'score': r['score'],
            'accuracy_score': r['accuracy_score'],
            'fluency_score': r['fluency_score'],
            'eval_data': eval_data,
            'credits_cost': int(r['credits_cost'] or 0),
            'is_dry_run': bool(r['is_dry_run']),
            'has_audio': has_audio,
            'audio_download_url': f"/api/desktop/media/submission/shadowing/{int(r['id'])}" if has_audio else '',
            'created_at': str(r['created_at'] or ''),
        })

    submissions.sort(key=lambda x: (x.get('created_at') or '', x.get('id') or 0), reverse=True)
    submissions = submissions[:limit]
    return jsonify({
        'status': 'ok',
        'success': True,
        'count': len(submissions),
        'submissions': submissions,
    })


@app.route('/api/desktop/media/submission/<string:mode>/<int:sub_id>', methods=['GET'])
def api_desktop_media_submission(mode, sub_id):
    user_info, err = _authenticate_desktop_token()
    if err:
        return err
    if mode not in ('interpreting', 'shadowing'):
        return jsonify({'status': 'error', 'success': False, 'error': '無效的紀錄類型'}), 404

    db = get_db()
    table = 'interpreting_submissions' if mode == 'interpreting' else 'shadowing_submissions'
    row = db.execute(
        f"SELECT id, user_id, audio_path, IFNULL(is_deleted, 0) AS is_deleted FROM {table} WHERE id = ?",
        (sub_id,),
    ).fetchone()
    if not row or int(row['is_deleted'] or 0) != 0:
        return jsonify({'status': 'error', 'success': False, 'error': '找不到對應的練習紀錄'}), 404
    if int(row['user_id']) != int(user_info['id']):
        return jsonify({'status': 'error', 'success': False, 'error': '權限不足，僅可下載本人的練習錄音'}), 403

    audio_path = (row['audio_path'] or '').strip()
    if not audio_path.startswith('/static/uploads/submissions/'):
        return jsonify({'status': 'error', 'success': False, 'error': '此紀錄未包含有效的錄音檔案'}), 404

    safe_name = os.path.basename(audio_path.split('?', 1)[0])
    if not safe_name or '/' in safe_name or '\\' in safe_name or '..' in safe_name:
        return jsonify({'status': 'error', 'success': False, 'error': '非法的錄音檔名'}), 403

    sub_base = os.path.abspath(app.config['SUBMISSION_FOLDER'])
    phys_path = os.path.abspath(os.path.join(sub_base, safe_name))
    if not phys_path.startswith(sub_base + os.sep) or not os.path.isfile(phys_path):
        return jsonify({'status': 'error', 'success': False, 'error': '伺服器上找不到此錄音檔案'}), 404

    return send_from_directory(app.config['SUBMISSION_FOLDER'], safe_name, conditional=True)


if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
