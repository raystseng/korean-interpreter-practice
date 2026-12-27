# -*- coding: utf-8 -*-
"""線上版 × 桌面版整合 API、權限隔離、.zip 教材包與全站視覺回歸自動化測試。"""

import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import wave
import zipfile
from unittest import mock

import app as web_app


def _make_wav_bytes(duration_sec=2.0, sample_rate=16000):
    buf = io.BytesIO()
    n_frames = int(duration_sec * sample_rate)
    with wave.open(buf, 'wb') as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b'\x01\x00' * n_frames)
    return buf.getvalue()


def _make_zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            if isinstance(content, str):
                zf.writestr(name, content.encode('utf-8'))
            else:
                zf.writestr(name, content)
    return buf.getvalue()


class DesktopIntegrationTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix='ai_interp_test_')
        self.orig_db = web_app.DATABASE
        self.orig_upload = web_app.app.config['UPLOAD_FOLDER']
        self.orig_sub = web_app.app.config['SUBMISSION_FOLDER']
        self.orig_upload_global = web_app.UPLOAD_FOLDER
        self.orig_sub_global = web_app.SUBMISSION_FOLDER
        self.orig_testing = web_app.app.config.get('TESTING', False)

        self.db_path = os.path.join(self.tmp_dir, 'test.db')
        self.upload_dir = os.path.join(self.tmp_dir, 'uploads')
        self.sub_dir = os.path.join(self.upload_dir, 'submissions')
        os.makedirs(self.upload_dir, exist_ok=True)
        os.makedirs(self.sub_dir, exist_ok=True)

        web_app.DATABASE = self.db_path
        web_app.UPLOAD_FOLDER = self.upload_dir
        web_app.SUBMISSION_FOLDER = self.sub_dir
        web_app.app.config['UPLOAD_FOLDER'] = self.upload_dir
        web_app.app.config['SUBMISSION_FOLDER'] = self.sub_dir
        web_app.app.config['TESTING'] = True
        web_app._RATE_LIMIT_BUCKETS.clear()
        web_app._LAST_CLEANUP_TS = 0.0

        os.environ['INITIAL_ADMIN_PASSWORD'] = 'adminpass123'
        web_app.init_db()
        self.client = web_app.app.test_client()

    def tearDown(self):
        web_app.DATABASE = self.orig_db
        web_app.UPLOAD_FOLDER = self.orig_upload_global
        web_app.SUBMISSION_FOLDER = self.orig_sub_global
        web_app.app.config['UPLOAD_FOLDER'] = self.orig_upload
        web_app.app.config['SUBMISSION_FOLDER'] = self.orig_sub
        web_app.app.config['TESTING'] = self.orig_testing
        web_app._RATE_LIMIT_BUCKETS.clear()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _db_conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _create_user(self, username, password, role='student', access_group='class', credit_limit=3000, credits_used=0):
        conn = self._db_conn()
        cur = conn.cursor()
        pw_hash = web_app.generate_password_hash(password)
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role, access_group, credit_limit, credits_used_today, last_reset_date)
            VALUES (?, ?, ?, ?, ?, ?, date('now'))
            """,
            (username, pw_hash, role, access_group, credit_limit, credits_used),
        )
        uid = cur.lastrowid
        conn.commit()
        conn.close()
        return uid

    def _desktop_login(self, username, password):
        resp = self.client.post('/api/desktop/login', json={'username': username, 'password': password})
        return resp, resp.get_json()

    def _set_setting(self, key, value):
        conn = self._db_conn()
        conn.execute("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)", (key, value))
        conn.commit()
        conn.close()

    def _web_login(self, username, password):
        return self.client.post('/login', data={'username': username, 'password': password}, follow_redirects=False)

    # 1. 資料庫冪等遷移與預設桌面設定
    def test_init_db_idempotent_migration_and_default_settings(self):
        legacy_db = os.path.join(self.tmp_dir, 'legacy.db')
        conn = sqlite3.connect(legacy_db)
        conn.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash TEXT, role TEXT DEFAULT 'student', token_limit INTEGER DEFAULT 50000, tokens_used_today INTEGER DEFAULT 0, ms_duration_limit INTEGER DEFAULT 600, ms_duration_used_today INTEGER DEFAULT 0, last_reset_date TEXT DEFAULT '');
            CREATE TABLE activation_codes (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE, label TEXT DEFAULT '', max_uses INTEGER DEFAULT 1, used_count INTEGER DEFAULT 0, token_limit INTEGER DEFAULT 50000, ms_duration_limit INTEGER DEFAULT 600, is_active INTEGER DEFAULT 1, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE interpreting_topics (topic_id TEXT PRIMARY KEY, title TEXT, category TEXT, direction TEXT DEFAULT 'ko-to-zh', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE shadowing_topics (topic_id TEXT PRIMARY KEY, title TEXT, category TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            INSERT INTO users (username, password_hash) VALUES ('old_stu', 'hash1');
            INSERT INTO activation_codes (code) VALUES ('OLDCODE1');
            INSERT INTO interpreting_topics (topic_id, title, category) VALUES ('old_i1', '舊口譯題', '一般教材');
            INSERT INTO shadowing_topics (topic_id, title, category) VALUES ('old_s1', '舊跟讀題', '一般教材');
        """)
        conn.commit()
        conn.close()

        web_app.DATABASE = legacy_db
        web_app.init_db()
        web_app.init_db()

        conn = sqlite3.connect(legacy_db)
        conn.row_factory = sqlite3.Row
        self.assertEqual(conn.execute("SELECT access_group FROM users WHERE username='old_stu'").fetchone()['access_group'], 'class')
        self.assertEqual(conn.execute("SELECT access_group FROM activation_codes WHERE code='OLDCODE1'").fetchone()['access_group'], 'class')
        self.assertEqual(conn.execute("SELECT visibility FROM interpreting_topics WHERE topic_id='old_i1'").fetchone()['visibility'], 'class')
        self.assertEqual(conn.execute("SELECT visibility FROM shadowing_topics WHERE topic_id='old_s1'").fetchone()['visibility'], 'class')
        settings = {r['key']: r['value'] for r in conn.execute("SELECT key, value FROM system_settings").fetchall()}
        self.assertEqual(settings['desktop_min_version'], '1.0.0')
        self.assertEqual(settings['desktop_recommended_version'], '1.1.0')
        self.assertEqual(settings['desktop_release_repo'], 'raystseng/hanyeok-studio-releases')
        self.assertEqual(settings['desktop_notice'], '')
        conn.close()

    # 2. 版本檢查、登入、/me 與修改密碼失效
    def test_version_login_me_and_password_change_invalidation(self):
        r_ver = self.client.get('/api/desktop/version')
        self.assertEqual(r_ver.status_code, 200)
        v_data = r_ver.get_json()
        self.assertEqual(v_data['status'], 'ok')
        self.assertEqual(v_data['min_supported_version'], '1.0.0')
        self.assertEqual(v_data['recommended_version'], '1.1.0')
        self.assertEqual(v_data['server_app_version'], web_app.APP_VERSION)

        uid = self._create_user('stu_auth', 'pw1234', access_group='class')

        r_bad = self.client.post('/api/desktop/login', json={'username': 'stu_auth', 'password': 'wrong'})
        self.assertEqual(r_bad.status_code, 401)

        r_ok, ok_data = self._desktop_login('stu_auth', 'pw1234')
        self.assertEqual(r_ok.status_code, 200)
        token = ok_data['token']
        self.assertEqual(ok_data['user']['access_group'], 'class')

        r_me = self.client.get('/api/desktop/me', headers={'X-Desktop-Token': token})
        self.assertEqual(r_me.status_code, 200)
        self.assertEqual(r_me.get_json()['user']['access_group'], 'class')

        # 改密碼後舊 Token 立即失效
        conn = self._db_conn()
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (web_app.generate_password_hash('newpw999'), uid))
        conn.commit()
        conn.close()

        r_me_after = self.client.get('/api/desktop/me', headers={'X-Desktop-Token': token})
        self.assertEqual(r_me_after.status_code, 401)

    # 3. 口譯代理：兩階段評分、大小/時長/速率/額度防護與扣點驗證
    def test_proxy_interpreting_guards_two_stage_and_quota(self):
        uid = self._create_user('stu_interp', 'pw1234', credit_limit=3000)
        self._set_setting('dry_run_mode', '0')
        self._set_setting('gemini_api_key', 'fake-gemini-key')
        _, login_data = self._desktop_login('stu_interp', 'pw1234')
        headers = {'X-Desktop-Token': login_data['token']}

        # 超大音檔 > 15MB -> 413
        oversized = b'0' * (web_app.DESKTOP_MAX_AUDIO_BYTES + 2048)
        r_413 = self.client.post(
            '/api/desktop/proxy_interpreting',
            headers=headers,
            data={'audio': (io.BytesIO(oversized), 'big.wav'), 'direction': 'ko-to-zh'},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_413.status_code, 413)

        # 超短空白檔 (<1024 bytes) -> 400
        r_short = self.client.post(
            '/api/desktop/proxy_interpreting',
            headers=headers,
            data={'audio': (io.BytesIO(b'tiny'), 'tiny.wav'), 'direction': 'ko-to-zh'},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_short.status_code, 400)

        # 超時音檔（200 秒 > 180 秒上限）-> 400
        long_wav = _make_wav_bytes(duration_sec=200.0)
        r_long = self.client.post(
            '/api/desktop/proxy_interpreting',
            headers=headers,
            data={'audio': (io.BytesIO(long_wav), 'long.wav'), 'direction': 'ko-to-zh'},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_long.status_code, 400)

        # 正常兩階段評分（Mock Gemini）
        web_app._RATE_LIMIT_BUCKETS.clear()
        step1_resp = {
            'candidates': [{'content': {'parts': [{'text': json.dumps({
                'spoken_transcript': '各位好，感謝出席會議。',
                'prosody_feedback': '語調平穩自然。',
            }, ensure_ascii=False)}]}}],
            'usageMetadata': {'promptTokenCount': 600, 'candidatesTokenCount': 80},
        }
        step2_resp = {
            'candidates': [{'content': {'parts': [{'text': json.dumps({
                'translation_score': 91,
                'omission_error': '無重大漏譯。',
                'grammar_correction': '語序自然流暢。',
                'better_vocabulary': '齊聚一堂',
                'polished_text': '各位好，非常感謝各位出席今天會議。',
            }, ensure_ascii=False)}]}}],
            'usageMetadata': {'promptTokenCount': 400, 'candidatesTokenCount': 120},
        }
        good_wav = _make_wav_bytes(duration_sec=2.0)
        with mock.patch.object(web_app, 'call_gemini_generate_content', side_effect=[step1_resp, step2_resp]):
            r_ok = self.client.post(
                '/api/desktop/proxy_interpreting',
                headers=headers,
                data={
                    'audio': (io.BytesIO(good_wav), 'ok.wav'),
                    'direction': 'ko-to-zh',
                    'source_text': '안녕하세요. 회의에 참석해 주셔서 감사합니다.',
                    'target_text': '各位好，感謝出席會議。',
                },
                content_type='multipart/form-data',
            )
        self.assertEqual(r_ok.status_code, 200)
        body = r_ok.get_json()
        self.assertTrue(body['success'])
        self.assertEqual(body['status'], 'success')
        self.assertEqual(body['score'], 91)
        self.assertEqual(body['translation_score'], 91)
        for field in (
            'spoken_transcript', 'translation_score', 'omission_error',
            'grammar_correction', 'better_vocabulary', 'prosody_feedback', 'polished_text',
        ):
            self.assertIn(field, body['data'])
        self.assertEqual(body['feedback']['score'], 91)
        self.assertGreater(body['credits_cost'], 0)
        self.assertEqual(body['remaining_credits'], 3000 - body['credits_cost'])

        conn = self._db_conn()
        log_row = conn.execute(
            "SELECT * FROM api_usage_logs WHERE user_id = ? AND action_type = 'desktop_interpreting'",
            (uid,),
        ).fetchone()
        self.assertIsNotNone(log_row)
        self.assertEqual(log_row['credits_cost'], body['credits_cost'])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM interpreting_submissions").fetchone()[0], 0)
        conn.close()

        # 超過每分鐘 12 次速率限制 -> 429
        web_app._RATE_LIMIT_BUCKETS.clear()
        for _ in range(web_app.DESKTOP_PROXY_RATE_MAX_HITS):
            web_app._record_rate_limit_hit(f"desktop_proxy:interpreting:{uid}", window_sec=60)
        r_429 = self.client.post(
            '/api/desktop/proxy_interpreting',
            headers=headers,
            data={'audio': (io.BytesIO(good_wav), 'ok.wav')},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_429.status_code, 429)

        # 額度歸零 -> 402
        web_app._RATE_LIMIT_BUCKETS.clear()
        conn = self._db_conn()
        conn.execute("UPDATE users SET credits_used_today = credit_limit WHERE id = ?", (uid,))
        conn.commit()
        conn.close()
        r_402 = self.client.post(
            '/api/desktop/proxy_interpreting',
            headers=headers,
            data={'audio': (io.BytesIO(good_wav), 'ok.wav')},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_402.status_code, 402)

    # 4. 影子跟讀代理（adaptive + detailed coach）與獨立 coach 代理
    def test_proxy_shadowing_and_coach(self):
        uid = self._create_user('stu_shadow', 'pw1234', credit_limit=5000)
        self._set_setting('dry_run_mode', '0')
        self._set_setting('ms_speech_key', 'fake-ms-key')
        self._set_setting('gemini_api_key', 'fake-gemini-key')
        _, login_data = self._desktop_login('stu_shadow', 'pw1234')
        headers = {'X-Desktop-Token': login_data['token']}

        mock_eval = {
            'pronunciation_score': 86,
            'accuracy_score': 88,
            'fluency_score': 84,
            'completeness_score': 90,
            'prosody_score': 82,
            'words': [{'word': '안녕하세요', 'score': 88, 'error_type': 'None', 'syllables': [], 'phonemes': []}],
        }
        mock_coach_resp = {
            'candidates': [{'content': {'parts': [{'text': json.dumps({
                'overall_critique': '整體語流穩定。',
                'weakness_diagnosis': '收音連讀可再自然。',
                'action_plan': '建議以 0.85x 速度反覆跟讀。',
            }, ensure_ascii=False)}]}}],
            'usageMetadata': {'promptTokenCount': 500, 'candidatesTokenCount': 150},
        }
        wav_2s = _make_wav_bytes(duration_sec=2.0)

        with mock.patch.object(web_app, '_evaluate_shadowing_adaptive', return_value=dict(mock_eval)), \
             mock.patch.object(web_app, 'call_gemini_generate_content', return_value=mock_coach_resp):
            r_det = self.client.post(
                '/api/desktop/proxy_shadowing',
                headers=headers,
                data={
                    'audio': (io.BytesIO(wav_2s), 'shadow.wav'),
                    'reference_text': '안녕하세요',
                    'analysis_mode': 'detailed',
                },
                content_type='multipart/form-data',
            )
        self.assertEqual(r_det.status_code, 200)
        det_body = r_det.get_json()
        self.assertTrue(det_body['success'])
        self.assertEqual(det_body['data']['pronunciation_score'], 86)
        self.assertEqual(det_body['result']['pronunciation_score'], 86)
        self.assertIn('gemini_coaching', det_body['data'])
        self.assertEqual(det_body['data']['gemini_coaching']['overall_critique'], '整體語流穩定。')

        # 單獨呼叫 /api/desktop/proxy_shadowing_coach
        with mock.patch.object(web_app, 'call_gemini_generate_content', return_value=mock_coach_resp):
            r_coach = self.client.post(
                '/api/desktop/proxy_shadowing_coach',
                headers=headers,
                json={'eval_data': mock_eval, 'reference_text': '안녕하세요', 'topic_id': 's1'},
            )
        self.assertEqual(r_coach.status_code, 200)
        c_body = r_coach.get_json()
        self.assertTrue(c_body['success'])
        for k in ('overall_critique', 'weakness_diagnosis', 'action_plan'):
            self.assertIn(k, c_body['coaching'])

        conn = self._db_conn()
        actions = [r['action_type'] for r in conn.execute("SELECT action_type FROM api_usage_logs WHERE user_id = ?", (uid,)).fetchall()]
        self.assertIn('desktop_shadowing', actions)
        self.assertIn('desktop_shadowing_coach', actions)
        conn.close()

    # 5. 無狀態學習分析代理（64KB 上限 + 絕不寫入 learning_analysis_reports）
    def test_proxy_learning_analysis_stateless_and_size_guard(self):
        uid = self._create_user('stu_ana', 'pw1234', credit_limit=5000)
        self._set_setting('dry_run_mode', '0')
        self._set_setting('gemini_api_key', 'fake-gemini-key')
        _, login_data = self._desktop_login('stu_ana', 'pw1234')
        headers = {'X-Desktop-Token': login_data['token']}

        # 超過 64KB -> 413
        huge_body = json.dumps({'summary_payload': {'pad': 'x' * 70000}})
        r_413 = self.client.post(
            '/api/desktop/proxy_learning_analysis',
            headers={**headers, 'Content-Type': 'application/json'},
            data=huge_body,
        )
        self.assertEqual(r_413.status_code, 413)

        mock_ana_resp = {
            'candidates': [{'content': {'parts': [{'text': json.dumps({
                'overall_summary': '近期口譯與跟讀整體穩定進步。',
                'strengths': [{'title': '韓翻中準確度高', 'detail': '平均超過 85 分'}],
                'weaknesses': [{'title': '收音連讀待加強', 'detail': '部分單字音素低於 60 分'}],
                'attention_points': [{'title': '每日跟讀練習', 'detail': '以 0.85x 速度強化弱字'}],
                'data_reliability_note': '目前累積 6 筆紀錄，達基本分析門檻。',
            }, ensure_ascii=False)}]}}],
            'usageMetadata': {'promptTokenCount': 700, 'candidatesTokenCount': 260},
        }
        summary_payload = {
            'record_counts': {'total': 6, 'interpreting': 4, 'shadowing': 2},
            'interpreting_stats': {'overall_avg': 86.0},
            'shadowing_stats': {'pronunciation_avg': 82.0},
        }
        with mock.patch.object(web_app, 'call_gemini_generate_content', return_value=mock_ana_resp):
            r_ok = self.client.post(
                '/api/desktop/proxy_learning_analysis',
                headers=headers,
                json={'summary_payload': summary_payload},
            )
        self.assertEqual(r_ok.status_code, 200)
        body = r_ok.get_json()
        self.assertTrue(body['success'])
        for k in ('overall_summary', 'strengths', 'weaknesses', 'attention_points', 'data_reliability_note'):
            self.assertIn(k, body['analysis'])
        self.assertGreater(body['credits_cost'], 0)

        conn = self._db_conn()
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM learning_analysis_reports").fetchone()[0], 0)
        log_row = conn.execute(
            "SELECT * FROM api_usage_logs WHERE user_id = ? AND action_type = 'desktop_learning_analysis'",
            (uid,),
        ).fetchone()
        self.assertIsNotNone(log_row)
        conn.close()

    # 6. 題庫三級權限、不含 author_name 與受控音檔防護
    def test_catalog_topic_and_media_three_tier_visibility(self):
        self._create_user('ext_u', 'pw1234', role='student', access_group='external')
        self._create_user('cls_u', 'pw1234', role='student', access_group='class')

        # 寫入三份實體測試音檔
        for fname, content in [
            ('pub.mp3', b'PUB-MP3-BYTES'),
            ('cls.mp3', b'CLS-MP3-BYTES'),
            ('adm.mp3', b'ADM-MP3-BYTES'),
            ('other.mp3', b'OTHER-MP3-BYTES'),
        ]:
            with open(os.path.join(self.upload_dir, fname), 'wb') as f:
                f.write(content)

        conn = self._db_conn()
        cur = conn.cursor()
        for tid, vis, fname in [
            ('t_pub', 'public', 'pub.mp3'),
            ('t_cls', 'class', 'cls.mp3'),
            ('t_adm', 'admin', 'adm.mp3'),
        ]:
            cur.execute(
                """
                INSERT INTO interpreting_topics (topic_id, title, category, direction, question_no, author_name, visibility)
                VALUES (?, ?, '一般教材', 'ko-to-zh', 1, '秘密出題人', ?)
                """,
                (tid, f'標題_{vis}', vis),
            )
            cur.execute(
                """
                INSERT INTO interpreting_segments (topic_id, segment_index, segment_title, audio_path, full_target_text)
                VALUES (?, 1, '段落 1', ?, '參考譯文')
                """,
                (tid, f'/static/uploads/{fname}'),
            )
            seg_id = cur.lastrowid
            cur.execute(
                """
                INSERT INTO interpreting_sentences (segment_id, order_index, start_time, end_time, source_text, target_text)
                VALUES (?, 1, 0.0, 2.5, '안녕하세요', '你好')
                """,
                (seg_id,),
            )
        conn.commit()
        conn.close()

        # 未登入 -> 僅見 public，且絕不含 author_name
        r_guest = self.client.get('/api/desktop/catalog')
        self.assertEqual(r_guest.status_code, 200)
        g_json = r_guest.get_json()
        self.assertEqual([t['topic_id'] for t in g_json['interpreting']], ['t_pub'])
        self.assertNotIn('author_name', r_guest.get_data(as_text=True))
        self.assertNotIn('秘密出題人', r_guest.get_data(as_text=True))

        # 無效 Token -> 401（絕不靜默降級）
        self.assertEqual(self.client.get('/api/desktop/catalog', headers={'X-Desktop-Token': 'invalid.tok'}).status_code, 401)

        # 未登入存取 class 題與音檔 -> 401
        self.assertEqual(self.client.get('/api/desktop/topic/interpreting/t_cls').status_code, 401)
        self.assertEqual(self.client.get('/api/desktop/media/topic/interpreting/t_cls/cls.mp3').status_code, 401)

        # 未登入存取 public 題與音檔 -> 200，且 version_hash 與 catalog 一致
        r_pub_topic = self.client.get('/api/desktop/topic/interpreting/t_pub')
        self.assertEqual(r_pub_topic.status_code, 200)
        pub_topic = r_pub_topic.get_json()['topic']
        self.assertNotIn('author_name', pub_topic)
        self.assertEqual(pub_topic['version_hash'], g_json['interpreting'][0]['version_hash'])
        audio_url = pub_topic['segments'][0]['audio_download_url']
        r_pub_audio = self.client.get(audio_url)
        self.assertEqual(r_pub_audio.status_code, 200)
        self.assertEqual(r_pub_audio.data, b'PUB-MP3-BYTES')
        r_pub_audio.close()

        # external 帳號 -> 僅 public，存取 class -> 403
        _, ext_login = self._desktop_login('ext_u', 'pw1234')
        ext_hdr = {'X-Desktop-Token': ext_login['token']}
        r_ext_cat = self.client.get('/api/desktop/catalog', headers=ext_hdr)
        self.assertEqual([t['topic_id'] for t in r_ext_cat.get_json()['interpreting']], ['t_pub'])
        self.assertEqual(self.client.get('/api/desktop/topic/interpreting/t_cls', headers=ext_hdr).status_code, 403)
        self.assertEqual(self.client.get('/api/desktop/media/topic/interpreting/t_cls/cls.mp3', headers=ext_hdr).status_code, 403)

        # class 帳號 -> public + class，存取 admin -> 403，路徑穿越與非所屬音檔 -> 403/404
        _, cls_login = self._desktop_login('cls_u', 'pw1234')
        cls_hdr = {'X-Desktop-Token': cls_login['token']}
        r_cls_cat = self.client.get('/api/desktop/catalog', headers=cls_hdr)
        self.assertEqual({t['topic_id'] for t in r_cls_cat.get_json()['interpreting']}, {'t_pub', 't_cls'})
        self.assertEqual(self.client.get('/api/desktop/topic/interpreting/t_adm', headers=cls_hdr).status_code, 403)
        r_cls_audio = self.client.get('/api/desktop/media/topic/interpreting/t_cls/cls.mp3', headers=cls_hdr)
        self.assertEqual(r_cls_audio.status_code, 200)
        self.assertEqual(r_cls_audio.data, b'CLS-MP3-BYTES')
        r_cls_audio.close()
        self.assertIn(
            self.client.get('/api/desktop/media/topic/interpreting/t_cls/..%2F..%2Fetc%2Fpasswd', headers=cls_hdr).status_code,
            (403, 404),
        )
        self.assertIn(
            self.client.get('/api/desktop/media/topic/interpreting/t_cls/other.mp3', headers=cls_hdr).status_code,
            (403, 404),
        )

        # admin 帳號 -> 全部 3 題
        _, adm_login = self._desktop_login('admin', 'adminpass123')
        adm_hdr = {'X-Desktop-Token': adm_login['token']}
        r_adm_cat = self.client.get('/api/desktop/catalog', headers=adm_hdr)
        self.assertEqual({t['topic_id'] for t in r_adm_cat.get_json()['interpreting']}, {'t_pub', 't_cls', 't_adm'})

    # 7. 線上紀錄拉回與本人錄音嚴格隔離
    def test_my_submissions_and_media_isolation(self):
        uid_a = self._create_user('stu_a', 'pw1234')
        uid_b = self._create_user('stu_b', 'pw1234')

        with open(os.path.join(self.sub_dir, 'rec_a_interp.wav'), 'wb') as f:
            f.write(b'AUDIO-A-INTERP')
        with open(os.path.join(self.sub_dir, 'rec_a_deleted.wav'), 'wb') as f:
            f.write(b'AUDIO-A-DELETED')
        with open(os.path.join(self.sub_dir, 'rec_b_interp.wav'), 'wb') as f:
            f.write(b'AUDIO-B-INTERP')

        conn = self._db_conn()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO interpreting_submissions (user_id, group_id, topic_id, segment_id, mode_type, audio_path, translation_score, ai_feedback, is_deleted)
            VALUES (?, 't1', 't1', NULL, 'full', '/static/uploads/submissions/rec_a_interp.wav', 90, '{"translation_score": 90}', 0)
            """,
            (uid_a,),
        )
        sub_a_id = cur.lastrowid
        cur.execute(
            """
            INSERT INTO interpreting_submissions (user_id, group_id, topic_id, segment_id, mode_type, audio_path, translation_score, ai_feedback, is_deleted)
            VALUES (?, 't1', 't1', NULL, 'full', '/static/uploads/submissions/rec_a_deleted.wav', 70, '{}', 1)
            """,
            (uid_a,),
        )
        sub_a_del_id = cur.lastrowid
        cur.execute(
            """
            INSERT INTO interpreting_submissions (user_id, group_id, topic_id, segment_id, mode_type, audio_path, translation_score, ai_feedback, is_deleted)
            VALUES (?, 't1', 't1', NULL, 'full', '/static/uploads/submissions/rec_b_interp.wav', 80, '{}', 0)
            """,
            (uid_b,),
        )
        conn.commit()
        conn.close()

        _, tok_a = self._desktop_login('stu_a', 'pw1234')
        _, tok_b = self._desktop_login('stu_b', 'pw1234')
        hdr_a = {'X-Desktop-Token': tok_a['token']}
        hdr_b = {'X-Desktop-Token': tok_b['token']}

        r_list = self.client.get('/api/desktop/my_submissions?limit=50', headers=hdr_a)
        self.assertEqual(r_list.status_code, 200)
        subs = r_list.get_json()['submissions']
        self.assertEqual(len(subs), 1)
        self.assertEqual(subs[0]['cloud_source_key'], f'cloud:interpreting:{sub_a_id}')
        self.assertTrue(subs[0]['has_audio'])

        r_own_audio = self.client.get(subs[0]['audio_download_url'], headers=hdr_a)
        self.assertEqual(r_own_audio.status_code, 200)
        self.assertEqual(r_own_audio.data, b'AUDIO-A-INTERP')
        r_own_audio.close()

        # 已軟刪除不可下載
        self.assertEqual(self.client.get(f'/api/desktop/media/submission/interpreting/{sub_a_del_id}', headers=hdr_a).status_code, 404)

        # 學生 B 越權讀取學生 A 錄音 -> 403
        self.assertEqual(self.client.get(f'/api/desktop/media/submission/interpreting/{sub_a_id}', headers=hdr_b).status_code, 403)

    # 8. 後台路由（visibility / access_group / desktop settings）與 .zip 教材包匯入讀回 + ZipSlip 防護
    def test_admin_routes_and_zip_bundle_import_roundtrip(self):
        r_login = self._web_login('admin', 'adminpass123')
        self.assertEqual(r_login.status_code, 302)

        # 後台新增外部試用帳號 + 修改群組 + 開通碼繼承群組
        self.client.post('/admin/add_user', data={
            'username': 'ext_added', 'password': 'pw1234', 'role': 'student',
            'credit_limit': '1000', 'access_group': 'external',
        })
        conn = self._db_conn()
        u_row = conn.execute("SELECT id, access_group FROM users WHERE username = 'ext_added'").fetchone()
        self.assertEqual(u_row['access_group'], 'external')
        conn.close()

        self.client.post(f"/admin/update_user_quota/{u_row['id']}", data={
            'action': 'set_limits', 'credit_limit': '2000', 'admin_note': '升為班級', 'access_group': 'class',
        })
        conn = self._db_conn()
        self.assertEqual(conn.execute("SELECT access_group FROM users WHERE id = ?", (u_row['id'],)).fetchone()['access_group'], 'class')
        conn.close()

        self.client.post('/admin/add_activation_code', data={
            'code': 'EXTDEMO1', 'label': '外部試用碼', 'max_uses': '5', 'credit_limit': '500', 'access_group': 'external',
        })
        # 用新 client 以此開通碼註冊，應自動繼承 access_group='external'
        guest_client = web_app.app.test_client()
        guest_client.post('/register', data={
            'activation_code': 'EXTDEMO1', 'username': 'reg_ext_u', 'password': 'pw1234', 'confirm_password': 'pw1234',
        })
        conn = self._db_conn()
        self.assertEqual(conn.execute("SELECT access_group FROM users WHERE username = 'reg_ext_u'").fetchone()['access_group'], 'external')
        users_count_before = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        conn.close()

        # 更新桌面版本與公告設定並從 /api/desktop/version 讀回
        self.client.post('/admin/update_settings', data={
            'desktop_min_version': '1.0.5',
            'desktop_recommended_version': '1.2.0',
            'desktop_notice': '請升級以啟用雲端題庫訂閱',
        })
        ver_data = self.client.get('/api/desktop/version').get_json()
        self.assertEqual(ver_data['min_supported_version'], '1.0.5')
        self.assertEqual(ver_data['recommended_version'], '1.2.0')
        self.assertEqual(ver_data['notice'], '請升級以啟用雲端題庫訂閱')

        # 惡意 ZipSlip ZIP -> 400 拒絕
        evil_zip = _make_zip_bytes({
            'bundle_manifest.json': json.dumps({'interpreting_topics': [], 'shadowing_topics': []}),
            '../evil.txt': b'pwned',
        })
        r_evil = self.client.post(
            '/admin/import_topic_bundle',
            data={'bundle_file': (io.BytesIO(evil_zip), 'evil.zip')},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_evil.status_code, 400)

        # 嘗試寫入 submissions/ -> 400 拒絕
        evil_sub_zip = _make_zip_bytes({
            'bundle_manifest.json': json.dumps({'interpreting_topics': [], 'shadowing_topics': []}),
            'submissions/hack.wav': b'hack',
        })
        r_evil_sub = self.client.post(
            '/admin/import_topic_bundle',
            data={'bundle_file': (io.BytesIO(evil_sub_zip), 'evil_sub.zip')},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_evil_sub.status_code, 400)

        # 合法桌面版 .zip 教材分享包匯入與讀回
        manifest = {
            'schema_version': 1,
            'interpreting_topics': [{
                'topic_id': 'zip_interp_01',
                'title': 'ZIP 匯入口譯題',
                'category': '分享教材',
                'direction': 'ko-to-zh',
                'question_no': 7,
                'author_name': '桌面作者',
                'segments': [{
                    'segment_index': 1,
                    'segment_title': '段落 1',
                    'audio_file': 'zip_demo_interp.mp3',
                    'full_target_text': '示範參考譯文',
                    'sentences': [{
                        'order_index': 1, 'start_time': 0.0, 'end_time': 3.2,
                        'source_text': '안녕하세요 여러분', 'target_text': '大家好',
                    }],
                }],
            }],
            'shadowing_topics': [{
                'topic_id': 'zip_shadow_01',
                'title': 'ZIP 匯入跟讀題',
                'category': '分享教材',
                'question_no': 8,
                'segments': [{
                    'segment_index': 1,
                    'segment_title': '段落 1',
                    'audio_file': 'zip_shadow_f.mp3',
                    'male_audio_file': 'zip_shadow_m.mp3',
                    'word_timings': '[]',
                    'male_word_timings': '[]',
                    'male_sentence_timings': '[]',
                    'sentences': [{
                        'order_index': 1, 'start_time': 0.0, 'end_time': 2.0, 'source_text': '감사합니다',
                    }],
                }],
            }],
        }
        good_zip = _make_zip_bytes({
            'bundle_manifest.json': json.dumps(manifest, ensure_ascii=False),
            'audio/zip_demo_interp.mp3': b'ZIP-INTERP-AUDIO',
            'audio/zip_shadow_f.mp3': b'ZIP-SHADOW-FEMALE',
            'audio/zip_shadow_m.mp3': b'ZIP-SHADOW-MALE',
        })
        r_imp = self.client.post(
            '/admin/import_topic_bundle',
            headers={'Accept': 'application/json'},
            data={'bundle_file': (io.BytesIO(good_zip), 'share.zip')},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_imp.status_code, 200)
        imp_json = r_imp.get_json()
        self.assertTrue(imp_json['success'])
        self.assertEqual(imp_json['imported']['interpreting_topics'], 1)
        self.assertEqual(imp_json['imported']['shadowing_topics'], 1)

        # 驗證 users 筆數未受影響，且新匯入題組預設 visibility='class'
        conn = self._db_conn()
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], users_count_before)
        self.assertEqual(conn.execute("SELECT visibility FROM interpreting_topics WHERE topic_id='zip_interp_01'").fetchone()['visibility'], 'class')
        conn.close()

        # 後台將該題切換為 public 並再次匯入同一個未指定 visibility 的 .zip，應保留原 visibility='public'
        self.client.post('/admin/edit_topic/interpreting/zip_interp_01', data={
            'title': 'ZIP 匯入口譯題', 'category': '分享教材', 'direction': 'ko-to-zh',
            'question_no': '7', 'author_name': '桌面作者', 'visibility': 'public',
        })
        r_imp2 = self.client.post(
            '/admin/import_topic_bundle',
            headers={'Accept': 'application/json'},
            data={'bundle_file': (io.BytesIO(good_zip), 'share.zip')},
            content_type='multipart/form-data',
        )
        self.assertEqual(r_imp2.status_code, 200)

        # 透過 /api/desktop/topic 與 /api/desktop/media/topic 讀回剛匯入的題組與音檔（已為 public，未登入即可讀回）
        r_read_topic = guest_client.get('/api/desktop/topic/interpreting/zip_interp_01')
        self.assertEqual(r_read_topic.status_code, 200)
        t_payload = r_read_topic.get_json()['topic']
        self.assertEqual(t_payload['visibility'], 'public')
        r_read_audio = guest_client.get(t_payload['segments'][0]['audio_download_url'])
        self.assertEqual(r_read_audio.status_code, 200)
        self.assertEqual(r_read_audio.data, b'ZIP-INTERP-AUDIO')
        r_read_audio.close()

    # 9. 全站風格統一與零交互回歸驗證
    def test_ui_visual_unification_and_zero_interaction_regression(self):
        for pub_path in ('/login', '/register', '/guide', '/privacy'):
            resp = self.client.get(pub_path)
            self.assertEqual(resp.status_code, 200, msg=f'{pub_path} should return 200')
            html = resp.get_data(as_text=True)
            self.assertIn('/static/img/app-icon.svg', html, msg=f'{pub_path} missing app-icon.svg')
            self.assertIn('theme.css', html, msg=f'{pub_path} missing theme.css')
            self.assertIn('data-bs-theme', html, msg=f'{pub_path} missing data-bs-theme')
            self.assertNotIn('navbar-dark', html, msg=f'{pub_path} still contains navbar-dark')

        self._web_login('admin', 'adminpass123')
        for auth_path in ('/', '/history', '/admin'):
            resp = self.client.get(auth_path)
            self.assertEqual(resp.status_code, 200, msg=f'{auth_path} should return 200')
            html = resp.get_data(as_text=True)
            self.assertIn('/static/img/app-icon.svg', html, msg=f'{auth_path} missing app-icon.svg')
            self.assertIn('theme.css', html, msg=f'{auth_path} missing theme.css')
            self.assertIn('data-bs-theme', html, msg=f'{auth_path} missing data-bs-theme')
            self.assertNotIn('navbar-dark', html, msg=f'{auth_path} still contains navbar-dark')

        index_html = self.client.get('/').get_data(as_text=True)
        for core_id in (
            'id="lobby-view"',
            'id="interpreting-view"',
            'id="shadowing-view"',
            'id="interp-submit-all-btn"',
            'id="shadow-submit-btn"',
            'id="nav-credits-badge"',
        ):
            self.assertIn(core_id, index_html, msg=f'index.html missing core element {core_id}')

        admin_html = self.client.get('/admin').get_data(as_text=True)
        for admin_marker in (
            'name="access_group"',
            'name="desktop_min_version"',
            'name="desktop_recommended_version"',
            'name="desktop_notice"',
            'accept=".json,.zip"',
        ):
            self.assertIn(admin_marker, admin_html, msg=f'admin/dashboard.html missing {admin_marker}')


if __name__ == '__main__':
    unittest.main()
