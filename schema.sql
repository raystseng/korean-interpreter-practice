-- 使用者資料表 (含每日大型語言模型 Token 額度與 Azure 模型跟讀音訊時長限制)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'student',
    token_limit INTEGER DEFAULT 50000,
    tokens_used_today INTEGER DEFAULT 0,
    ms_duration_limit INTEGER DEFAULT 600,
    ms_duration_used_today INTEGER DEFAULT 0,
    credit_limit INTEGER DEFAULT 3000,
    credits_used_today INTEGER DEFAULT 0,
    last_reset_date TEXT DEFAULT '',
    admin_note TEXT DEFAULT '',
    activation_code TEXT DEFAULT '',
    access_group TEXT DEFAULT 'class',
    created_at TEXT DEFAULT ''
);

-- 開通碼管理表 (用於公開註冊與使用者追蹤)
CREATE TABLE IF NOT EXISTS activation_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    label TEXT DEFAULT '',
    max_uses INTEGER DEFAULT 1,
    used_count INTEGER DEFAULT 0,
    token_limit INTEGER DEFAULT 50000,
    ms_duration_limit INTEGER DEFAULT 600,
    credit_limit INTEGER DEFAULT 3000,
    access_group TEXT DEFAULT 'class',
    is_active INTEGER DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 系統設定表 (全域參數與防浪費控制)
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

-- ==================== 逐步口譯專用階層資料表 ====================
-- 題組主表 (Topic)
CREATE TABLE IF NOT EXISTS interpreting_topics (
    topic_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    direction TEXT DEFAULT 'ko-to-zh', -- zh-to-ko / ko-to-zh
    question_no INTEGER DEFAULT 0,
    author_name TEXT DEFAULT '',
    visibility TEXT DEFAULT 'class',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 題組段落表 (Segments：一個題組可包含多個段落音檔與譯文)
CREATE TABLE IF NOT EXISTS interpreting_segments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    topic_id TEXT NOT NULL,
    segment_index INTEGER NOT NULL,
    segment_title TEXT,
    audio_path TEXT,
    full_target_text TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (topic_id) REFERENCES interpreting_topics(topic_id) ON DELETE CASCADE
);

-- 口譯逐句切分表 (Sentences)
CREATE TABLE IF NOT EXISTS interpreting_sentences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    segment_id INTEGER NOT NULL,
    order_index INTEGER,
    start_time REAL,
    end_time REAL,
    source_text TEXT,
    FOREIGN KEY (segment_id) REFERENCES interpreting_segments(id) ON DELETE CASCADE
);

-- 口譯學生提交與評分紀錄
CREATE TABLE IF NOT EXISTS interpreting_submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    group_id TEXT,
    topic_id TEXT NOT NULL,
    segment_id INTEGER,
    mode_type TEXT NOT NULL,          -- 'full' 或 'sentence_merged'
    audio_path TEXT,
    translation_score REAL,
    ai_feedback TEXT,
    credits_cost INTEGER DEFAULT 0,
    is_dry_run INTEGER DEFAULT 0,
    is_deleted INTEGER DEFAULT 0,
    deleted_by TEXT DEFAULT NULL,
    deleted_at TIMESTAMP DEFAULT NULL,
    purge_at TIMESTAMP DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- ==================== 影子跟讀專用階層資料表 ====================
-- 跟讀題組主表 (Topic)
CREATE TABLE IF NOT EXISTS shadowing_topics (
    topic_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    question_no INTEGER DEFAULT 0,
    author_name TEXT DEFAULT '',
    visibility TEXT DEFAULT 'class',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 跟讀題組段落表 (Segments)
CREATE TABLE IF NOT EXISTS shadowing_segments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    topic_id TEXT NOT NULL,
    segment_index INTEGER NOT NULL,
    segment_title TEXT,
    audio_path TEXT NOT NULL,
    male_audio_path TEXT DEFAULT '',
    word_timings TEXT DEFAULT '',
    male_word_timings TEXT DEFAULT '',
    male_sentence_timings TEXT DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (topic_id) REFERENCES shadowing_topics(topic_id) ON DELETE CASCADE
);

-- 跟讀專用 SRT 歌詞字幕表 (Sentences)
CREATE TABLE IF NOT EXISTS shadowing_sentences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    segment_id INTEGER NOT NULL,
    order_index INTEGER,
    start_time REAL,
    end_time REAL,
    source_text TEXT,
    FOREIGN KEY (segment_id) REFERENCES shadowing_segments(id) ON DELETE CASCADE
);

-- 跟讀學生提交與評分紀錄
CREATE TABLE IF NOT EXISTS shadowing_submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    group_id TEXT,
    topic_id TEXT NOT NULL,
    segment_id INTEGER,
    audio_path TEXT,
    pronunciation_score REAL,
    accuracy_score REAL,
    fluency_score REAL,
    word_details TEXT,
    credits_cost INTEGER DEFAULT 0,
    is_dry_run INTEGER DEFAULT 0,
    is_deleted INTEGER DEFAULT 0,
    deleted_by TEXT DEFAULT NULL,
    deleted_at TIMESTAMP DEFAULT NULL,
    purge_at TIMESTAMP DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- 使用者收藏與記錄表
CREATE TABLE IF NOT EXISTS user_bookmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    topic_id TEXT NOT NULL,
    note TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- API 呼叫明細與日誌表 (含 Dry Run 標記)
CREATE TABLE IF NOT EXISTS api_usage_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    service_name TEXT NOT NULL,
    action_type TEXT,
    cost_units INTEGER NOT NULL,
    credits_cost INTEGER DEFAULT 0,
    status TEXT DEFAULT 'success',
    is_dry_run INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- 使用者考題收藏與弱點筆記表
CREATE TABLE IF NOT EXISTS user_topic_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    topic_id TEXT NOT NULL,
    is_bookmarked INTEGER DEFAULT 0,
    note TEXT DEFAULT '',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, topic_id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- AI 學習強弱項分析報告存檔表
CREATE TABLE IF NOT EXISTS learning_analysis_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    total_count INTEGER DEFAULT 0,
    interp_count INTEGER DEFAULT 0,
    shadow_count INTEGER DEFAULT 0,
    sufficiency_level TEXT DEFAULT '',
    sufficiency_label TEXT DEFAULT '',
    report_json TEXT NOT NULL,
    credits_cost INTEGER DEFAULT 0,
    is_dry_run INTEGER DEFAULT 0,
    is_deleted INTEGER DEFAULT 0,
    deleted_by TEXT DEFAULT NULL,
    deleted_at TEXT DEFAULT NULL,
    purge_at TEXT DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- 使用者登入與使用時間日誌表
CREATE TABLE IF NOT EXISTS user_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    login_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    logout_at TEXT DEFAULT '',
    logout_reason TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    user_agent TEXT DEFAULT '',
    FOREIGN KEY (user_id) REFERENCES users(id)
);
