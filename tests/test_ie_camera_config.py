#!/usr/bin/env python3
"""Testes automatizados do Configurador IE / Edge para Câmeras CFTV — IP Scan IGT."""

import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from unittest.mock import patch

from PyQt5.QtWidgets import QApplication, QDialog

import main
from core.ie_camera_config_engine import (
    INSTALL_STEPS,
    extract_host_from_url,
    get_environment_status,
    load_camera_site_list,
    normalize_camera_url,
    save_camera_site_list,
)
from ui.ie_camera_config_dialog import IeCameraConfigDialog, IeCameraConfirmDialog


class TestIeCameraConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(sys.argv)

    def test_url_normalization_and_host_extraction(self):
        self.assertEqual(normalize_camera_url("http://192.168.1.108/"), "192.168.1.108")
        self.assertEqual(normalize_camera_url("https://meudvr.ddns.net:8080/"), "meudvr.ddns.net:8080")
        self.assertEqual(extract_host_from_url("192.168.1.64:8000/doc/page/login.asp"), "192.168.1.64")
        self.assertEqual(extract_host_from_url("meudvr.ddns.net:8080"), "meudvr.ddns.net")

    def test_schema_v2_xml_generation_and_versioning(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            xml_file = os.path.join(tmpdir, "sites_cameras.xml")
            ver1, entries1 = load_camera_site_list(xml_file)
            self.assertEqual(ver1, 1)
            self.assertGreaterEqual(len(entries1), 4)

            entries1.append({"url": "http://192.168.1.250:8080/", "compat_mode": "IE8Enterprise"})
            entries1.append({"url": "192.168.1.250:8080", "compat_mode": "Default"})  # duplicado
            ver2 = save_camera_site_list(entries1, xml_path=xml_file)
            self.assertEqual(ver2, 2)

            root = ET.parse(xml_file).getroot()
            self.assertEqual(root.tag, "site-list")
            self.assertEqual(root.attrib.get("version"), "2")
            urls = [el.attrib.get("url") for el in root.findall("site")]
            self.assertEqual(urls.count("192.168.1.250:8080"), 1)

            open_ins = root.findall(".//open-in")
            self.assertTrue(len(open_ins) >= 5)
            for oi in open_ins:
                self.assertEqual(oi.text, "IE11")
                self.assertEqual(oi.attrib.get("allow-redirect"), "true")

    def test_environment_status_safe(self):
        st = get_environment_status()
        self.assertIn("os_label", st)
        self.assertIn("camera_count", st)
        self.assertIn("edge_ie_mode_active", st)

    def test_dialog_ui_dark_and_light(self):
        for dark in (True, False):
            dlg = IeCameraConfigDialog(
                is_dark=dark,
                standalone=True,
                suggested_ips=["192.168.1.99"],
            )
            try:
                self.assertTrue(dlg.btn_install.isEnabled())
                self.assertTrue(dlg.btn_restore.isEnabled())
                self.assertEqual(dlg.progress_bar.value(), 0)
                self.assertEqual(dlg.tbl_steps.rowCount(), len(INSTALL_STEPS))

                # Testar adição, salvamento e remoção de câmera na lista
                dlg.btn_toggle_sites.setChecked(True)
                QApplication.processEvents()
                before_rows = dlg.tbl_sites.rowCount()
                dlg.txt_camera_url.setText("http://192.168.10.55:8080/")
                dlg._on_add_camera()
                self.assertEqual(dlg.tbl_sites.rowCount(), before_rows + 1)

                dlg.tbl_sites.selectRow(before_rows)
                dlg._on_remove_camera()
                self.assertEqual(dlg.tbl_sites.rowCount(), before_rows)

                dlg.btn_toggle_log.setChecked(True)
                QApplication.processEvents()
                dlg._append_log("OK", "Teste de log executado.")
                self.assertIn("Teste de log executado", dlg.txt_log.toPlainText())
            finally:
                dlg.close()
                dlg.deleteLater()
                QApplication.processEvents()

    def test_confirm_dialog_and_mainwindow_integration(self):
        for dark in (True, False):
            cdlg = IeCameraConfirmDialog(is_dark=dark)
            try:
                self.assertEqual(cdlg.btn_ok.text(), "OK")
                self.assertEqual(cdlg.btn_cancel.text(), "Cancelar")
                self.assertIn("ActiveX", cdlg.lbl_explanation.text())
                self.assertIn("Modo IE", cdlg.lbl_explanation.text())
                self.assertIn("Backup", cdlg.lbl_explanation.text())
            finally:
                cdlg.close()
                cdlg.deleteLater()
                QApplication.processEvents()

        win = main.MainWindow()
        try:
            self.assertTrue(hasattr(win, "btn_ie_mode"))
            self.assertTrue(hasattr(win, "act_ie_config"))
            self.assertTrue(hasattr(win, "open_ie_camera_config_dialog"))

            # Cancelar na janela explicativa NÃO deve abrir IeCameraConfigDialog
            with patch("ui.ie_camera_config_dialog.IeCameraConfirmDialog.exec_", return_value=QDialog.Rejected), \
                 patch("ui.ie_camera_config_dialog.IeCameraConfigDialog.exec_") as mock_cfg_exec:
                win.open_ie_camera_config_dialog()
                mock_cfg_exec.assert_not_called()

            # OK na janela explicativa DEVE abrir IeCameraConfigDialog
            with patch("ui.ie_camera_config_dialog.IeCameraConfirmDialog.exec_", return_value=QDialog.Accepted), \
                 patch("ui.ie_camera_config_dialog.IeCameraConfigDialog.exec_", return_value=QDialog.Accepted) as mock_cfg_exec:
                win.open_ie_camera_config_dialog()
                mock_cfg_exec.assert_called_once()
        finally:
            win._force_quit = True
            win.close()
            win.deleteLater()
            QApplication.processEvents()


if __name__ == "__main__":
    unittest.main()
