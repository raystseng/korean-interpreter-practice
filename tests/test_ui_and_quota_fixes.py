# -*- coding: utf-8 -*-
"""驗證後台跨日額度刷新、前端 UI 修正、品牌更名、教學與隱私權聲明更新之自動化測試。"""

import datetime
import os
import re
import shutil
import sqlite3
import tempfile
import unittest

import app as web_app


class UiAndQuotaFixesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix='ai_interp_ui_fix_')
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

    def _insert_user(self, username, password, role='student', credit_limit=3000, credits_used=0, last_reset_date=''):
        conn = self._db_conn()
        cur = conn.cursor()
        pw_hash = web_app.generate_password_hash(password)
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role, access_group, credit_limit, credits_used_today, tokens_used_today, ms_duration_used_today, last_reset_date)
            VALUES (?, ?, ?, 'class', ?, ?, 500, 120, ?)
            """,
            (username, pw_hash, role, credit_limit, credits_used, last_reset_date),
        )
        conn.commit()
        uid = cur.lastrowid
        conn.close()
        return uid

    def _login(self, username, password):
        resp = self.client.post('/login', data={'username': username, 'password': password}, follow_redirects=False)
        self.assertIn(resp.status_code, (302, 200))
        return resp

    def test_admin_dashboard_refreshes_stale_user_quotas_and_carries_overdraft(self):
        today_str = datetime.date.today().isoformat()
        yesterday_str = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()

        u_normal = self._insert_user('normal_stale', 'pw1234', credit_limit=3000, credits_used=1250, last_reset_date=yesterday_str)
        u_overdraft = self._insert_user('overdraft_stale', 'pw1234', credit_limit=3000, credits_used=3650, last_reset_date=yesterday_str)
        u_unlimited = self._insert_user('unlimited_stale', 'pw1234', credit_limit=-1, credits_used=9999, last_reset_date=yesterday_str)
        u_today = self._insert_user('active_today', 'pw1234', credit_limit=3000, credits_used=888, last_reset_date=today_str)
        u_empty_date = self._insert_user('empty_date', 'pw1234', credit_limit=3000, credits_used=400, last_reset_date='')

        self._login('admin', 'adminpass123')
        resp = self.client.get('/admin')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        conn = self._db_conn()
        rows = {
            r['id']: dict(r)
            for r in conn.execute("SELECT id, credits_used_today, tokens_used_today, ms_duration_used_today, last_reset_date FROM users").fetchall()
        }
        conn.close()

        self.assertEqual(rows[u_normal]['credits_used_today'], 0)
        self.assertEqual(rows[u_normal]['tokens_used_today'], 0)
        self.assertEqual(rows[u_normal]['ms_duration_used_today'], 0)
        self.assertEqual(rows[u_normal]['last_reset_date'], today_str)

        self.assertEqual(rows[u_overdraft]['credits_used_today'], 650)
        self.assertEqual(rows[u_overdraft]['last_reset_date'], today_str)

        self.assertEqual(rows[u_unlimited]['credits_used_today'], 0)
        self.assertEqual(rows[u_unlimited]['last_reset_date'], today_str)

        self.assertEqual(rows[u_today]['credits_used_today'], 888)
        self.assertEqual(rows[u_today]['tokens_used_today'], 500)
        self.assertEqual(rows[u_today]['last_reset_date'], today_str)

        self.assertEqual(rows[u_empty_date]['credits_used_today'], 0)
        self.assertEqual(rows[u_empty_date]['last_reset_date'], today_str)

        self.assertIn('韓譯札記', html)
        self.assertNotIn('韓語口譯期末考練習系統', html)
        self.assertNotIn('韓語口譯練習系統', html)

    def test_lobby_brand_progress_title_back_button_and_desktop_link(self):
        self._login('admin', 'adminpass123')
        resp = self.client.get('/')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        self.assertIn('韓譯札記', html)
        self.assertIn('口譯練習進度總覽', html)
        self.assertNotIn('口譯備考進度總覽', html)
        self.assertNotIn('韓語口譯期末考練習系統', html)
        self.assertNotIn('韓語口譯練習系統', html)
        self.assertIn('https://github.com/raystseng/hanyeok-studio-releases/releases', html)
        self.assertIn('本機永久保存', html)

        btn_match = re.search(r'<button[^>]*id="nav-back-btn"[^>]*>', html)
        self.assertIsNotNone(btn_match)
        btn_tag = btn_match.group(0)
        self.assertIn('d-none', btn_tag)
        self.assertNotIn('d-lg-inline-flex', btn_tag)
        self.assertNotIn('<span class="d-none d-lg-inline-flex">', html)

    def test_guide_privacy_history_auth_pages_consistency(self):
        for route in ('/login', '/register', '/guide', '/privacy'):
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f'{route} failed')
            html = resp.get_data(as_text=True)
            self.assertIn('韓譯札記', html, f'{route} missing new brand name')
            self.assertNotIn('韓語口譯期末考練習系統', html, f'{route} still has old brand name')
            self.assertNotIn('韓語口譯練習系統', html, f'{route} still has old brand name')

        guide_html = self.client.get('/guide').get_data(as_text=True)
        self.assertIn('id="desktop-app"', guide_html)
        self.assertIn('https://github.com/raystseng/hanyeok-studio-releases/releases', guide_html)
        self.assertIn('口譯練習進度總覽', guide_html)
        self.assertIn('24kHz', guide_html)
        self.assertIn('詳細分析模式（AI）', guide_html)

        privacy_html = self.client.get('/privacy').get_data(as_text=True)
        self.assertIn('IndexedDB', privacy_html)
        self.assertIn('無狀態代理', privacy_html)
        self.assertIn('2026 年 12 月 27 日', privacy_html)

        self._login('admin', 'adminpass123')
        history_html = self.client.get('/history').get_data(as_text=True)
        self.assertIn('韓譯札記', history_html)
        self.assertIn('https://github.com/raystseng/hanyeok-studio-releases/releases', history_html)
        self.assertNotIn('韓語口譯期末考練習系統', history_html)

    def test_theme_css_select_appearance_and_emil_motion_rules(self):
        css_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'static', 'css', 'theme.css')
        with open(css_path, 'r', encoding='utf-8') as f:
            css = f.read()

        self.assertIn('-webkit-appearance: none;', css)
        self.assertIn('-moz-appearance: none;', css)
        self.assertIn('appearance: none;', css)
        self.assertIn('#nav-back-btn:not(.d-none)', css)
        self.assertIn('@media (max-width: 991.98px)', css)
        self.assertIn('.segmented-tabs .btn:hover,', css)
        self.assertIn('.btn-group .btn:hover', css)
        self.assertIn('.btn-danger:hover:not(:disabled):not(.disabled)', css)
        self.assertIn('.search-clear-btn:active {', css)
        self.assertIn('prefers-reduced-motion: reduce', css)
        self.assertNotIn('transition: all', css)

    def test_admin_reset_today_updates_last_reset_date(self):
        today_str = datetime.date.today().isoformat()
        yesterday_str = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        uid = self._insert_user('manual_reset_user', 'pw1234', credit_limit=3000, credits_used=4500, last_reset_date=yesterday_str)

        self._login('admin', 'adminpass123')
        resp = self.client.post(
            f'/admin/update_user_quota/{uid}',
            data={'action': 'reset_today', 'active_tab': 'user-list-section'},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)

        conn = self._db_conn()
        row = conn.execute(
            "SELECT credits_used_today, tokens_used_today, ms_duration_used_today, last_reset_date FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
        conn.close()

        self.assertEqual(row['credits_used_today'], 0)
        self.assertEqual(row['tokens_used_today'], 0)
        self.assertEqual(row['ms_duration_used_today'], 0)
        self.assertEqual(row['last_reset_date'], today_str)

    def test_web_visibility_isolation_across_external_class_admin(self):
        conn = self._db_conn()
        cur = conn.cursor()
        pw_hash = web_app.generate_password_hash('pw1234')
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role, access_group, credit_limit, credits_used_today, last_reset_date)
            VALUES (?, ?, 'student', 'external', 3000, 0, ?)
            """,
            ('ext_web_user', pw_hash, datetime.date.today().isoformat()),
        )
        cur.execute(
            """
            INSERT INTO users (username, password_hash, role, access_group, credit_limit, credits_used_today, last_reset_date)
            VALUES (?, ?, 'student', 'class', 3000, 0, ?)
            """,
            ('cls_web_user', pw_hash, datetime.date.today().isoformat()),
        )

        # 建立 public / class / admin 三種逐步口譯題目與段落
        interp_segs = {}
        for vis in ('public', 'class', 'admin'):
            tid = f'it_{vis}'
            cur.execute(
                "INSERT INTO interpreting_topics (topic_id, title, category, direction, question_no, visibility) VALUES (?, ?, '測試', 'zh-to-ko', 1, ?)",
                (tid, f'口譯-{vis}-標題', vis),
            )
            cur.execute(
                "INSERT INTO interpreting_segments (topic_id, segment_index, audio_path, full_target_text) VALUES (?, 1, ?, 'target')",
                (tid, f'/static/uploads/it_{vis}.mp3'),
            )
            interp_segs[vis] = cur.lastrowid

        # 建立 public / class / admin 三種影子跟讀題目與段落
        shadow_segs = {}
        for vis in ('public', 'class', 'admin'):
            tid = f'sh_{vis}'
            cur.execute(
                "INSERT INTO shadowing_topics (topic_id, title, category, question_no, visibility) VALUES (?, ?, '測試', 1, ?)",
                (tid, f'跟讀-{vis}-標題', vis),
            )
            cur.execute(
                "INSERT INTO shadowing_segments (topic_id, segment_index, audio_path) VALUES (?, 1, ?)",
                (tid, f'/static/uploads/sh_{vis}.mp3'),
            )
            shadow_segs[vis] = cur.lastrowid
        conn.commit()
        conn.close()

        # 未登入預載清單僅回傳 public 音檔
        manifest_anon = self.client.get('/api/public/preload_audio_manifest').get_json()
        self.assertIn('/static/uploads/it_public.mp3', manifest_anon['urls'])
        self.assertIn('/static/uploads/sh_public.mp3', manifest_anon['urls'])
        self.assertNotIn('/static/uploads/it_class.mp3', manifest_anon['urls'])
        self.assertNotIn('/static/uploads/it_admin.mp3', manifest_anon['urls'])
        self.assertNotIn('/static/uploads/sh_class.mp3', manifest_anon['urls'])
        self.assertNotIn('/static/uploads/sh_admin.mp3', manifest_anon['urls'])

        # 外部帳號驗證
        self._login('ext_web_user', 'pw1234')
        ext_html = self.client.get('/').get_data(as_text=True)
        self.assertIn('口譯-public-標題', ext_html)
        self.assertIn('跟讀-public-標題', ext_html)
        self.assertNotIn('口譯-class-標題', ext_html)
        self.assertNotIn('口譯-admin-標題', ext_html)
        self.assertNotIn('跟讀-class-標題', ext_html)
        self.assertNotIn('跟讀-admin-標題', ext_html)
        self.assertIn('逐步口譯題庫 (1)', ext_html)
        self.assertIn('影子跟讀題庫 (1)', ext_html)

        self.assertEqual(self.client.get('/api/interpreting/it_public').status_code, 200)
        self.assertEqual(self.client.get('/api/interpreting/it_class').status_code, 403)
        self.assertEqual(self.client.get('/api/interpreting/it_admin').status_code, 403)
        self.assertEqual(self.client.get(f"/api/interpreting/segment/{interp_segs['class']}").status_code, 403)
        self.assertEqual(self.client.get('/api/shadowing/sh_public').status_code, 200)
        self.assertEqual(self.client.get('/api/shadowing/sh_class').status_code, 403)
        self.assertEqual(self.client.get('/api/shadowing/sh_admin').status_code, 403)
        self.assertEqual(self.client.get(f"/api/shadowing/segment/{shadow_segs['admin']}").status_code, 403)
        self.assertEqual(self.client.post('/api/topic_note', json={'topic_id': 'it_class', 'toggle_bookmark': True}).status_code, 403)
        self.assertEqual(self.client.post('/api/submit_interpreting', data={'topic_id': 'it_class', 'segment_id': interp_segs['class']}).status_code, 403)
        self.assertEqual(self.client.post('/api/submit_shadowing', data={'topic_id': 'sh_class', 'segment_id': shadow_segs['class']}).status_code, 403)
        nav_ext = self.client.get('/api/navigate/interpreting/it_public?dir=next').get_json()
        self.assertFalse(nav_ext['success'])

        manifest_ext = self.client.get('/api/public/preload_audio_manifest').get_json()
        self.assertEqual(sorted(manifest_ext['urls']), ['/static/uploads/it_public.mp3', '/static/uploads/sh_public.mp3'])

        # 班級帳號驗證（public + class，不含 admin）
        self.client.get('/logout')
        self._login('cls_web_user', 'pw1234')
        cls_html = self.client.get('/').get_data(as_text=True)
        self.assertIn('口譯-public-標題', cls_html)
        self.assertIn('口譯-class-標題', cls_html)
        self.assertNotIn('口譯-admin-標題', cls_html)
        self.assertIn('跟讀-public-標題', cls_html)
        self.assertIn('跟讀-class-標題', cls_html)
        self.assertNotIn('跟讀-admin-標題', cls_html)
        self.assertEqual(self.client.get('/api/interpreting/it_class').status_code, 200)
        self.assertEqual(self.client.get('/api/interpreting/it_admin').status_code, 403)
        self.assertEqual(self.client.get('/api/shadowing/sh_class').status_code, 200)
        self.assertEqual(self.client.get('/api/shadowing/sh_admin').status_code, 403)
        nav_cls = self.client.get('/api/navigate/interpreting/it_public?dir=next').get_json()
        self.assertTrue(nav_cls['success'])
        self.assertEqual(nav_cls['target_topic_id'], 'it_class')

        # 管理員驗證（全部可見）
        self.client.get('/logout')
        self._login('admin', 'adminpass123')
        adm_html = self.client.get('/').get_data(as_text=True)
        self.assertIn('口譯-public-標題', adm_html)
        self.assertIn('口譯-class-標題', adm_html)
        self.assertIn('口譯-admin-標題', adm_html)
        self.assertIn('跟讀-admin-標題', adm_html)
        self.assertEqual(self.client.get('/api/interpreting/it_admin').status_code, 200)


if __name__ == '__main__':
    unittest.main()
