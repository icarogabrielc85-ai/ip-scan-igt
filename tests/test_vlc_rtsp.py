#!/usr/bin/env python3
"""
Unit tests for VLC installation dialog and RTSP right-click copy features.
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

from PyQt5.QtCore import QPoint, Qt
from PyQt5.QtWidgets import QApplication

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

app = QApplication.instance()
if not app:
    app = QApplication(sys.argv)

from core.onvif_engine import (
    _VLC_RTSP_SUPPORT_CACHE,
    find_video_player,
    is_ffplay_installed,
    is_vlc_installed,
    is_vlc_rtsp_capable,
    launch_multi_rtsp_wall,
    launch_video_player,
    vlc_supports_rtsp,
)
from core.scanner_engine import HostRecord
from ui.vlc_install_dialog import (
    VlcInstallDialog,
    detect_os_family,
    get_vlc_direct_url,
    get_vlc_install_command,
    show_vlc_install_dialog,
)


class TestVlcInstallAndRtspCopy(unittest.TestCase):

    def test_vlc_helpers_and_urls(self):
        family = detect_os_family()
        self.assertIn(family, ["windows", "debian", "fedora", "arch", "suse", "generic_linux"])

        cmd = get_vlc_install_command()
        self.assertTrue(len(cmd) > 0)
        self.assertTrue("vlc" in cmd.lower())

        url = get_vlc_direct_url()
        self.assertTrue(url.startswith("https://www.videolan.org/vlc/"))

    def test_vlc_dialog_widgets_and_copy_actions(self):
        sample_rtsp = "rtsp://192.168.1.100:554/Streaming/Channels/101"
        dlg = VlcInstallDialog(rtsp_url=sample_rtsp, is_dark=True)
        try:
            self.assertEqual(dlg.txt_rtsp.text(), sample_rtsp)

            # Test copying RTSP URL
            dlg._copy_rtsp()
            self.assertEqual(QApplication.clipboard().text(), sample_rtsp)

            # Test copying install command
            dlg._copy_install_command()
            self.assertEqual(QApplication.clipboard().text(), dlg.install_cmd)

            # Test direct link
            with patch("PyQt5.QtGui.QDesktopServices.openUrl") as mock_open:
                dlg._open_direct_link()
                mock_open.assert_called_once()
        finally:
            dlg.deleteLater()

    def test_onvif_engine_player_detection(self):
        # Test detection functions don't crash
        vlc_ok = is_vlc_installed()
        self.assertIsInstance(vlc_ok, bool)

        ffplay_ok = is_ffplay_installed()
        self.assertIsInstance(ffplay_ok, bool)

    def test_main_copy_rtsp_address(self):
        import main
        stub = MagicMock()
        stub.records = {}
        stub.fav_records = {}
        stub.lbl_stats = MagicMock()

        rec = HostRecord(ip="192.168.1.50")
        rec.rtsp_url = "rtsp://192.168.1.50:554/live/ch0"

        url = main.MainWindow.copy_rtsp_address(stub, rec)
        self.assertEqual(url, "rtsp://192.168.1.50:554/live/ch0")
        self.assertEqual(QApplication.clipboard().text(), "rtsp://192.168.1.50:554/live/ch0")
        stub.lbl_stats.setText.assert_called()

    def test_main_launch_rtsp_triggers_installer_dialog(self):
        import main
        stub = MagicMock()
        stub.records = {}
        stub.fav_records = {}
        stub.is_dark_mode = True

        with patch("core.onvif_engine.launch_video_player", return_value=False), \
             patch("ui.vlc_install_dialog.show_vlc_install_dialog") as mock_show:
            main.MainWindow.launch_rtsp_stream(stub, "rtsp://192.168.1.20:554/", ip="192.168.1.20")
            mock_show.assert_called_once()
            self.assertIn("rtsp://192.168.1.20:554/", mock_show.call_args[1]["rtsp_url"])

    def test_launch_video_player_flatpak_and_preferred_override(self):
        with patch("core.onvif_engine.find_video_player", return_value=("flatpak:org.videolan.VLC", "vlc")), \
             patch("core.onvif_engine.subprocess.Popen") as mock_popen:
            ok = launch_video_player("rtsp://192.168.1.10:554/live", preferred_override="vlc")
            self.assertTrue(ok)
            cmd = mock_popen.call_args[0][0]
            self.assertEqual(cmd[:3], ["flatpak", "run", "org.videolan.VLC"])
            self.assertNotIn("--rtsp-tcp", cmd)
            self.assertIn("rtsp://192.168.1.10:554/live", cmd)
            self.assertIn("env", mock_popen.call_args[1])

        with patch("core.onvif_engine.find_video_player", return_value=("/usr/bin/vlc", "vlc")), \
             patch("core.onvif_engine.subprocess.Popen") as mock_popen:
            ok = launch_video_player("rtsp://192.168.1.10:554/live", preferred_override="vlc")
            self.assertTrue(ok)
            cmd = mock_popen.call_args[0][0]
            self.assertEqual(cmd[0], "/usr/bin/vlc")
            self.assertNotIn("--rtsp-tcp", cmd)
            self.assertIn(":rtsp-tcp", cmd)

        with patch("core.onvif_engine.find_video_player", return_value=("/usr/bin/ffplay", "ffplay")) as mock_find, \
             patch("core.onvif_engine.subprocess.Popen") as mock_popen:
            ok = launch_video_player("rtsp://192.168.1.10:554/live", preferred_override="ffplay")
            self.assertTrue(ok)
            mock_find.assert_called_with(preferred="ffplay")
            cmd = mock_popen.call_args[0][0]
            self.assertEqual(cmd[0], "/usr/bin/ffplay")

    def test_vlc_live555_capability_detection_and_ffplay_fallback(self):
        fake_no_live555 = MagicMock(stdout="  avformat  Avformat demuxer\n  access_realrtsp Real RTSP\n", stderr="")
        fake_with_live555 = MagicMock(stdout="  live555  RTP/RTSP/SDP demuxer\n  avformat  Avformat\n", stderr="")

        _VLC_RTSP_SUPPORT_CACHE.clear()
        try:
            with patch("core.onvif_engine.IS_WINDOWS", False), \
                 patch("core.onvif_engine.sys.platform", "linux"), \
                 patch("core.onvif_engine.subprocess.run", return_value=fake_no_live555):
                self.assertFalse(vlc_supports_rtsp("/usr/bin/vlc"))

            _VLC_RTSP_SUPPORT_CACHE.clear()
            with patch("core.onvif_engine.IS_WINDOWS", False), \
                 patch("core.onvif_engine.sys.platform", "linux"), \
                 patch("core.onvif_engine.subprocess.run", return_value=fake_with_live555):
                self.assertTrue(vlc_supports_rtsp("/usr/bin/vlc"))

            # Fallback to ffplay when VLC lacks live555 and ffplay is available
            with patch("core.onvif_engine.IS_WINDOWS", False), \
                 patch("core.onvif_engine.vlc_supports_rtsp", return_value=False), \
                 patch("core.onvif_engine.shutil.which", side_effect=lambda x: f"/usr/bin/{x}" if x in ("vlc", "ffplay") else None), \
                 patch("core.onvif_engine.os.path.exists", return_value=True), \
                 patch("core.onvif_engine.os.access", return_value=True):
                path, ptype = find_video_player(preferred="vlc", require_rtsp=True)
                self.assertEqual((path, ptype), ("/usr/bin/ffplay", "ffplay"))
                self.assertFalse(is_vlc_rtsp_capable())

            # Without ffplay and without live555, require_rtsp returns (None, "")
            with patch("core.onvif_engine.IS_WINDOWS", False), \
                 patch("core.onvif_engine.vlc_supports_rtsp", return_value=False), \
                 patch("core.onvif_engine.shutil.which", side_effect=lambda x: "/usr/bin/vlc" if x == "vlc" else None), \
                 patch("core.onvif_engine.os.path.exists", side_effect=lambda p: p == "/usr/bin/vlc"), \
                 patch("core.onvif_engine.os.access", side_effect=lambda p, m: p == "/usr/bin/vlc"):
                path, ptype = find_video_player(preferred="vlc", require_rtsp=True)
                self.assertEqual((path, ptype), (None, ""))
        finally:
            _VLC_RTSP_SUPPORT_CACHE.clear()

    def test_launch_multi_rtsp_wall_playlist_falls_back_to_ffplay_grid(self):
        entries = [
            ("Cam 1", "rtsp://192.168.111.201:554/stream"),
            ("Cam 2", "rtsp://192.168.111.202:554/stream"),
        ]
        with patch("core.onvif_engine.find_video_player", side_effect=lambda preferred="auto": ("/usr/bin/ffplay", "ffplay")), \
             patch("core.onvif_engine.subprocess.Popen") as mock_popen:
            count, player = launch_multi_rtsp_wall(entries, mode="playlist")
            self.assertEqual(count, 2)
            self.assertEqual(player, "ffplay")
            self.assertEqual(mock_popen.call_count, 2)
            self.assertEqual(mock_popen.call_args_list[0][0][0][0], "/usr/bin/ffplay")

    def test_vlc_dialog_install_finished_callbacks(self):
        sample_rtsp = "rtsp://192.168.1.100:554/live"
        dlg = VlcInstallDialog(rtsp_url=sample_rtsp, is_dark=False)
        try:
            # Failure with pkexec_unavailable falls back to terminal
            with patch("ui.vlc_install_dialog.launch_in_terminal", return_value=True) as mock_term:
                dlg._on_install_finished(False, "pkexec_unavailable")
                mock_term.assert_called_once_with(dlg.install_cmd)
                self.assertFalse(dlg.install_success)

            # Success launches player and marks install_success
            with patch("ui.vlc_install_dialog.launch_video_player", return_value=True) as mock_play:
                dlg._on_install_finished(True, "ok")
                self.assertTrue(dlg.install_success)
                mock_play.assert_called_once()
        finally:
            dlg.deleteLater()

    def test_i18n_vlc_keys_complete_for_all_languages(self):
        from core.i18n import SUPPORTED_LANGUAGES, TRANSLATIONS

        required_keys = [
            "ctx_copy_rtsp",
            "vlc_dialog_title",
            "vlc_dialog_desc",
            "vlc_btn_install_auto",
            "vlc_btn_direct_link",
            "vlc_btn_copy_rtsp",
            "vlc_btn_copy_cmd",
            "vlc_rtsp_copied",
            "vlc_cmd_copied",
            "vlc_installing",
            "vlc_install_success",
            "vlc_install_failed",
            "vlc_btn_play_now",
            "vlc_btn_use_ffplay",
            "vlc_rtsp_label",
            "vlc_btn_close",
            "vlc_opening_download",
            "vlc_terminal_opened",
            "vlc_install_manual_hint",
        ]
        lang_codes = [code for code, _ in SUPPORTED_LANGUAGES] if isinstance(SUPPORTED_LANGUAGES, list) else list(SUPPORTED_LANGUAGES.keys())
        for key in required_keys:
            self.assertIn(key, TRANSLATIONS, f"Chave i18n ausente: {key}")
            for lang in lang_codes:
                self.assertIn(lang, TRANSLATIONS[key], f"Idioma {lang} ausente na chave {key}")
                self.assertTrue(TRANSLATIONS[key][lang].strip(), f"Tradução vazia: {key}.{lang}")


if __name__ == "__main__":
    unittest.main()
