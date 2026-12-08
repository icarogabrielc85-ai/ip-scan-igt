#!/usr/bin/env python3
"""
Tests for RTSP Credentials SQLite DB, RFC 2326 / Basic / MD5 Digest Prober,
URL Credential Injection, Substream Conversion, Grid Geometry, M3U Playlist,
and Multi-Camera / Credentials Dialog UI.
"""

import base64
import hashlib
import os
import re
import socket
import sys
import tempfile
import threading
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from PyQt5.QtWidgets import QApplication

app = QApplication.instance() or QApplication(sys.argv)

from core.rtsp_credentials_db import (
    RtspCredentialsDB,
    build_m3u_playlist,
    compute_grid_geometry,
    convert_rtsp_stream_quality,
    extract_rtsp_credentials,
    inject_rtsp_credentials,
    normalize_mac,
    resolve_authenticated_rtsp,
    strip_rtsp_credentials,
    test_rtsp_auth,
)
from ui.rtsp_credentials_dialog import QuickCameraCredDialog, RtspCredentialsDialog


class _MockRtspServer:
    """Minimal local TCP RTSP server supporting open, Basic, and MD5 Digest auth."""

    def __init__(self, auth_mode: str = "digest", expected_user: str = "admin", expected_pass: str = "Cftv@2026!", valid_path: str = "/Streaming/Channels/101"):
        self.auth_mode = auth_mode
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.valid_path = valid_path
        self.realm = "IPCamTest"
        self.nonce = "abcdef123456"
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket):
        try:
            conn.settimeout(2.0)
            while not self._stop.is_set():
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                req = buf.decode("utf-8", errors="ignore")
                first_line = req.splitlines()[0]
                m_req = re.match(r"DESCRIBE\s+(\S+)\s+RTSP", first_line)
                req_uri = m_req.group(1) if m_req else ""
                m_cseq = re.search(r"CSeq:\s*(\d+)", req, re.IGNORECASE)
                cseq = m_cseq.group(1) if m_cseq else "1"

                if self.valid_path and self.valid_path not in req_uri:
                    conn.sendall(f"RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n".encode())
                    continue

                if self.auth_mode == "open":
                    conn.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n".encode())
                    continue

                m_auth = re.search(r"^Authorization:\s*([^\r\n]+)", req, re.IGNORECASE | re.MULTILINE)
                if not m_auth:
                    if self.auth_mode == "basic":
                        hdr = f'Basic realm="{self.realm}"'
                    else:
                        hdr = f'Digest realm="{self.realm}", nonce="{self.nonce}", qop="auth"'
                    conn.sendall(f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: {hdr}\r\n\r\n".encode())
                    continue

                auth_val = m_auth.group(1).strip()
                ok = False
                if self.auth_mode == "basic" and auth_val.lower().startswith("basic "):
                    raw = base64.b64decode(auth_val.split(" ", 1)[1]).decode("utf-8")
                    ok = raw == f"{self.expected_user}:{self.expected_pass}"
                elif self.auth_mode == "digest" and auth_val.lower().startswith("digest "):
                    m_resp = re.search(r'response="([^"]+)"', auth_val)
                    m_nc = re.search(r'nc=([^,\s]+)', auth_val)
                    m_cnonce = re.search(r'cnonce="([^"]+)"', auth_val)
                    m_qop = re.search(r'qop=([^,\s]+)', auth_val)
                    if m_resp:
                        ha1 = hashlib.md5(f"{self.expected_user}:{self.realm}:{self.expected_pass}".encode()).hexdigest()
                        ha2 = hashlib.md5(f"DESCRIBE:{req_uri}".encode()).hexdigest()
                        if m_nc and m_cnonce and m_qop:
                            expected = hashlib.md5(f"{ha1}:{self.nonce}:{m_nc.group(1)}:{m_cnonce.group(1)}:{m_qop.group(1)}:{ha2}".encode()).hexdigest()
                        else:
                            expected = hashlib.md5(f"{ha1}:{self.nonce}:{ha2}".encode()).hexdigest()
                        ok = m_resp.group(1) == expected

                if ok:
                    conn.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n".encode())
                else:
                    conn.sendall(f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n\r\n".encode())
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except Exception:
            pass


class TestRtspCredentials(unittest.TestCase):
    def test_url_helpers_and_special_chars(self):
        url = inject_rtsp_credentials("rtsp://192.168.1.50:554/Streaming/Channels/101", "operador", "S@nha:10#%")
        self.assertIn("operador:S%40nha%3A10%23%25@192.168.1.50:554/Streaming/Channels/101", url)

        u, p = extract_rtsp_credentials(url)
        self.assertEqual(u, "operador")
        self.assertEqual(p, "S@nha:10#%")

        masked = strip_rtsp_credentials(url, mask=True)
        self.assertEqual(masked, "rtsp://operador:***@192.168.1.50:554/Streaming/Channels/101")
        clean = strip_rtsp_credentials(url, mask=False)
        self.assertEqual(clean, "rtsp://192.168.1.50:554/Streaming/Channels/101")

        # Substream / Mainstream conversion
        self.assertEqual(
            convert_rtsp_stream_quality("rtsp://192.168.1.50:554/Streaming/Channels/101", substream=True),
            "rtsp://192.168.1.50:554/Streaming/Channels/102",
        )
        self.assertEqual(
            convert_rtsp_stream_quality("rtsp://192.168.1.50:554/cam/realmonitor?channel=1&subtype=0", substream=True),
            "rtsp://192.168.1.50:554/cam/realmonitor?channel=1&subtype=1",
        )
        self.assertEqual(
            convert_rtsp_stream_quality("rtsp://192.168.1.50:554/stream2", substream=False),
            "rtsp://192.168.1.50:554/stream1",
        )
        self.assertEqual(normalize_mac("aa-bb-cc-11-22-33"), "AA:BB:CC:11:22:33")

    def test_sqlite_crud_binding_and_json_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "rtsp.db")
            db = RtspCredentialsDB(db_path=db_path)

            profiles = db.list_profiles()
            self.assertGreaterEqual(len(profiles), 5)

            pid = db.add_profile(
                label="Condominio Alfa",
                username="igt_admin",
                password="Secret#99",
                client_group="Alfa",
                vendor_hint="Hikvision",
                priority=5,
            )
            self.assertGreater(pid, 0)
            self.assertEqual(db.list_profiles()[0]["id"], pid)

            db.upsert_binding(
                ip="10.0.0.55",
                mac="aa-bb-cc-dd-ee-01",
                vendor="Hikvision",
                profile_id=pid,
                rtsp_url="rtsp://10.0.0.55:554/Streaming/Channels/101",
                verified=True,
            )
            b = db.get_binding(ip="10.0.0.99", mac="AA:BB:CC:DD:EE:01")
            self.assertIsNotNone(b)
            self.assertEqual(b["effective_username"], "igt_admin")
            self.assertEqual(b["effective_password"], "Secret#99")

            # Export and re-import into fresh DB
            dump = db.export_to_dict()
            db2 = RtspCredentialsDB(db_path=os.path.join(tmp, "rtsp2.db"))
            pa, ba = db2.import_from_dict(dump)
            self.assertGreaterEqual(pa, 1)
            self.assertEqual(ba, 1)
            b2 = db2.get_binding(mac="AA:BB:CC:DD:EE:01")
            self.assertEqual(b2["effective_password"], "Secret#99")

    def test_rtsp_auth_basic_digest_and_auto_resolve(self):
        srv_digest = _MockRtspServer(auth_mode="digest", expected_user="tecnico", expected_pass="Igt#2026")
        srv_basic = _MockRtspServer(auth_mode="basic", expected_user="camuser", expected_pass="123456")
        try:
            url_d = f"rtsp://127.0.0.1:{srv_digest.port}/Streaming/Channels/101"
            ok_no, code_no, _ = test_rtsp_auth(url_d, "", "")
            self.assertFalse(ok_no)
            self.assertEqual(code_no, 401)

            ok_bad, code_bad, _ = test_rtsp_auth(url_d, "tecnico", "errada")
            self.assertFalse(ok_bad)
            self.assertEqual(code_bad, 401)

            ok_good, code_good, _ = test_rtsp_auth(url_d, "tecnico", "Igt#2026")
            self.assertTrue(ok_good)
            self.assertEqual(code_good, 200)

            url_b = f"rtsp://127.0.0.1:{srv_basic.port}/Streaming/Channels/101"
            ok_b, code_b, _ = test_rtsp_auth(url_b, "camuser", "123456")
            self.assertTrue(ok_b)
            self.assertEqual(code_b, 200)

            # Auto-resolve from SQLite DB saves binding automatically
            with tempfile.TemporaryDirectory() as tmp:
                db = RtspCredentialsDB(db_path=os.path.join(tmp, "auto.db"))
                pid = db.add_profile(label="Cliente IGT", username="tecnico", password="Igt#2026", vendor_hint="Hikvision", priority=1)
                res = resolve_authenticated_rtsp(
                    ip="127.0.0.1",
                    base_url=f"rtsp://127.0.0.1:{srv_digest.port}/",
                    mac="11:22:33:44:55:66",
                    vendor="Hikvision",
                    auto_probe=True,
                    substream=True,
                    db=db,
                )
                self.assertTrue(res["authenticated"])
                self.assertEqual(res["source"], "auto_match")
                self.assertEqual(res["profile_id"], pid)
                self.assertIn("tecnico:Igt%232026@127.0.0.1", res["url"])
                self.assertIn("Channels/102", res["url"])

                # Second call uses saved binding directly
                res2 = resolve_authenticated_rtsp(
                    ip="127.0.0.1",
                    base_url=f"rtsp://127.0.0.1:{srv_digest.port}/",
                    mac="11:22:33:44:55:66",
                    auto_probe=False,
                    db=db,
                )
                self.assertEqual(res2["source"], "binding")
                self.assertIn("tecnico:Igt%232026@", res2["url"])
        finally:
            srv_digest.close()
            srv_basic.close()

    def test_grid_geometry_and_m3u(self):
        rects4 = compute_grid_geometry(4, (0, 0, 1920, 1080))
        self.assertEqual(len(rects4), 4)
        self.assertEqual(rects4[0], (0, 0, 960, 540))
        self.assertEqual(rects4[3], (960, 540, 960, 540))

        rects9 = compute_grid_geometry(9, (0, 0, 1920, 1080))
        self.assertEqual(len(rects9), 9)
        self.assertEqual(rects9[0][2], 640)
        self.assertEqual(rects9[0][3], 360)

        m3u = build_m3u_playlist([("Portaria", "rtsp://admin:123@10.0.0.10:554/102")])
        self.assertIn("#EXTM3U", m3u)
        self.assertIn("#EXTINF:-1,Portaria", m3u)
        self.assertIn("rtsp://admin:123@10.0.0.10:554/102", m3u)

    def test_dialogs_render_dark_and_light(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = RtspCredentialsDB(db_path=os.path.join(tmp, "ui.db"))
            cams = [
                {"ip": "192.168.1.101", "mac": "AA:BB:CC:00:00:01", "vendor": "Hikvision", "rtsp_url": "rtsp://192.168.1.101:554/Streaming/Channels/101"},
                {"ip": "192.168.1.102", "mac": "AA:BB:CC:00:00:02", "vendor": "Intelbras", "rtsp_url": "rtsp://192.168.1.102:554/cam/realmonitor?channel=1&subtype=0"},
            ]
            for is_dark in (True, False):
                dlg = RtspCredentialsDialog(cameras=cams, is_dark=is_dark, initial_tab=2, db=db)
                self.assertEqual(dlg.tabs.count(), 3)
                self.assertEqual(dlg.tbl_wall.rowCount(), 2)
                dlg.close()
                dlg.deleteLater()

                qd = QuickCameraCredDialog(ip="192.168.1.101", mac="AA:BB:CC:00:00:01", vendor="Hikvision", is_dark=is_dark, db=db)
                qd.close()
                qd.deleteLater()


if __name__ == "__main__":
    unittest.main()
