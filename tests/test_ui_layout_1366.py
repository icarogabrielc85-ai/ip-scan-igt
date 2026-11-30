#!/usr/bin/env python3
"""Testes de layout UI/UX em resolução 1366x768 (notebooks) — IP Scan IGT."""

import os
import sys
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from PyQt5.QtWidgets import QApplication

import main


class TestUiLayout1366(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(sys.argv)

    def test_1366x768_fits_without_overflow(self):
        win = main.MainWindow()
        try:
            win.show()
            QApplication.processEvents()
            win.showNormal()
            win.resize(1366, 768)
            QApplication.processEvents()

            self.assertEqual(win.size().width(), 1366)
            self.assertLessEqual(
                win.top_bar.minimumSizeHint().width(),
                1366,
                f"topBar minSizeHint excede 1366px: {win.top_bar.minimumSizeHint().width()}",
            )
            self.assertLessEqual(
                win.ribbon_bar.sizeHint().width(),
                1366,
                f"ribbonBar sizeHint excede 1366px: {win.ribbon_bar.sizeHint().width()}",
            )
            self.assertEqual(
                win.ribbon_scroll.horizontalScrollBar().maximum(),
                0,
                f"ribbonScroll precisou de barra horizontal em 1366px (max={win.ribbon_scroll.horizontalScrollBar().maximum()})",
            )

            expected_widgets = [
                "btn_start",
                "combo_iface",
                "btn_subnet",
                "txt_start_ip",
                "txt_end_ip",
                "combo_mask",
                "txt_search",
                "btn_theme",
                "combo_lang",
                "btn_update",
                "btn_wifi_test",
                "btn_cable_test",
                "btn_switch_port",
                "btn_net_test",
                "btn_sadp",
                "btn_camera_cfg",
                "btn_ie_mode",
                "chk_onvif",
                "btn_nmap",
                "btn_security_menu",
                "btn_report",
                "btn_panel_toggle",
                "btn_expand",
                "btn_collapse",
                "kpi_online",
                "kpi_latency",
                "kpi_services",
                "kpi_cves",
            ]
            for attr in expected_widgets:
                w = getattr(win, attr)
                self.assertTrue(w.isVisible(), f"Widget {attr} não está visível em 1366x768")
                right_edge = w.mapTo(win, w.rect().topRight()).x()
                self.assertLessEqual(
                    right_edge,
                    1366,
                    f"Widget {attr} ultrapassou 1366px (right_edge={right_edge})",
                )

            # Menu Segurança agrupado
            sec_menu = win._build_security_menu()
            try:
                labels = [a.text() for a in sec_menu.actions() if not a.isSeparator()]
                self.assertGreaterEqual(len(labels), 5)
                blob = " ".join(labels)
                self.assertIn("Watchdog", blob)
                self.assertIn("Network Guard", blob)
                self.assertIn("Snapshots", blob)
                self.assertIn("Traceroute", blob)
            finally:
                sec_menu.deleteLater()

            # Alternância Claro / Escuro mantendo layout sem estouro
            win.toggle_theme()
            QApplication.processEvents()
            self.assertLessEqual(win.top_bar.minimumSizeHint().width(), 1366)
            self.assertLessEqual(win.ribbon_bar.sizeHint().width(), 1366)
            self.assertEqual(win.ribbon_scroll.horizontalScrollBar().maximum(), 0)
        finally:
            win.close()
            win.deleteLater()
            QApplication.processEvents()


if __name__ == "__main__":
    unittest.main()
