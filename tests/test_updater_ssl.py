#!/usr/bin/env python3
"""Testes automatizados da verificação SSL e seleção de assets no Auto-Updater."""

import io
import json
import os
import ssl
import sys
import unittest
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core import updater_engine


class _FakeHttpResponse:
    def __init__(self, payload: dict):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestUpdaterSsl(unittest.TestCase):
    def test_build_updater_ssl_context_is_strict_and_loaded(self):
        ctx = updater_engine.build_updater_ssl_context()
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        stats = ctx.cert_store_stats()
        self.assertGreater(stats.get("x509_ca", 0), 0)

    def test_windows_asset_selection_skips_cameraie_and_passes_ssl_context(self):
        captured_kwargs = {}

        def fake_urlopen(req, timeout=8, **kwargs):
            captured_kwargs.update(kwargs)
            return _FakeHttpResponse({
                "tag_name": "v9.9.9",
                "name": "IP Scan IGT v9.9.9",
                "body": "Release de teste",
                "assets": [
                    {
                        "name": "CameraIE_Configurador_IGT.exe",
                        "browser_download_url": "https://example.com/CameraIE_Configurador_IGT.exe",
                    },
                    {
                        "name": "IPScanIGT-Setup-9.9.9.exe",
                        "browser_download_url": "https://example.com/IPScanIGT-Setup-9.9.9.exe",
                    },
                    {
                        "name": "IPScanIGT.exe",
                        "browser_download_url": "https://example.com/IPScanIGT.exe",
                    },
                ],
            })

        with mock.patch("core.updater_engine.is_git_repository", return_value=False), \
             mock.patch("core.updater_engine.platform.system", return_value="Windows"), \
             mock.patch("core.updater_engine.urllib.request.urlopen", side_effect=fake_urlopen):
            res = updater_engine.check_for_updates(repo_dir="/tmp")

        self.assertIsNone(res["error"])
        self.assertTrue(res["has_update"])
        self.assertEqual(res["asset_name"], "IPScanIGT-Setup-9.9.9.exe")
        self.assertIn("context", captured_kwargs)
        self.assertIsInstance(captured_kwargs["context"], ssl.SSLContext)
        self.assertEqual(captured_kwargs["context"].verify_mode, ssl.CERT_REQUIRED)

    def test_clean_env_and_restart_application(self):
        from core.config_paths import build_clean_subprocess_env

        fake_env = {
            "PATH": "/usr/bin",
            "LD_LIBRARY_PATH": "/tmp/_MEI12345:/usr/local/lib",
            "LD_LIBRARY_PATH_ORIG": "/usr/lib/x86_64-linux-gnu",
            "_MEIPASS2": "/tmp/_MEI12345",
            "QT_PLUGIN_PATH": "/tmp/_MEI12345/PyQt5/Qt5/plugins",
        }
        with mock.patch.dict(os.environ, fake_env, clear=True):
            cleaned = build_clean_subprocess_env()
            self.assertEqual(cleaned["LD_LIBRARY_PATH"], "/usr/lib/x86_64-linux-gnu")
            self.assertNotIn("_MEIPASS2", cleaned)
            self.assertNotIn("QT_PLUGIN_PATH", cleaned)
            self.assertNotIn("LD_LIBRARY_PATH_ORIG", cleaned)

        with mock.patch("core.updater_engine.subprocess.Popen") as mock_popen, \
             mock.patch("core.updater_engine.QApplication.quit") as mock_quit:
            updater_engine.restart_application()
            mock_popen.assert_called_once()
            mock_quit.assert_called_once()
            popen_kwargs = mock_popen.call_args[1]
            self.assertIn("env", popen_kwargs)
            self.assertNotIn("_MEIPASS2", popen_kwargs["env"])


if __name__ == "__main__":
    unittest.main()
