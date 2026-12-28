#!/usr/bin/env python3
"""
Testes automatizados para os recursos da v2.17.0:
- Motor e UI do Dossiê Completo de Hardware da Placa de Rede (NIC Hardware Inspector)
- Controles de Minimizar/Maximizar do painel inferior e submenu Download na MainWindow
- Inclusão e destaque automático do DNS da máquina no Benchmark de DNS
"""
import os
import sys
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PyQt5.QtWidgets import QApplication

_APP = QApplication.instance() or QApplication(sys.argv)


class TestNicHardwareAndV217(unittest.TestCase):
    def test_nic_engine_helpers(self):
        from core.nic_hardware_engine import (
            _decode_usb_speed,
            _decode_wol,
            _format_speed_mbps,
            _parse_max_speed_from_modes,
            _parse_pcie_speed_and_width,
            format_bytes_human,
            format_rate_human,
        )

        gen, desc, mbs = _parse_pcie_speed_and_width("8.0 GT/s PCIe", "4")
        self.assertIn("PCIe 3.0", gen)
        self.assertIn("8.0 GT/s", desc)
        self.assertIn("4 pistas", desc)
        self.assertAlmostEqual(mbs, 3940.0, delta=5.0)

        usb_label, usb_mbps = _decode_usb_speed("5000")
        self.assertEqual(usb_mbps, 5000)
        self.assertIn("USB 3.0", usb_label)

        self.assertEqual(_parse_max_speed_from_modes(["10baseT/Full", "100baseT/Full", "1000baseT/Full"]), 1000)
        self.assertEqual(_format_speed_mbps(2500), "2.5 Gbps (2500 Mb/s)")
        self.assertEqual(_format_speed_mbps(1000), "1 Gbps (1000 Mb/s)")
        self.assertEqual(_decode_wol("d"), "Desativado (d)")
        self.assertIn("MagicPacket", _decode_wol("g"))
        self.assertEqual(format_bytes_human(1024 * 1024), "1.00 MB")
        self.assertEqual(format_rate_human(2048), "2.0 KB/s")

    def test_nic_engine_collection_and_report(self):
        from core.nic_hardware_engine import format_nic_report_text, get_all_nic_hardware_info

        nics = get_all_nic_hardware_info(include_loopback=True)
        self.assertIsInstance(nics, list)
        self.assertGreaterEqual(len(nics), 1)

        sample = nics[0]
        for key in ("interface", "friendly_name", "category", "hardware", "form_factor", "driver", "capabilities", "network", "stats"):
            self.assertIn(key, sample)

        report = format_nic_report_text(sample)
        self.assertIn("DOSSIÊ COMPLETO DA PLACA DE REDE", report)
        self.assertIn(sample["interface"], report)

    def test_nic_widget_and_dialog_lifecycle(self):
        from core.nic_hardware_engine import get_all_nic_hardware_info
        from ui.nic_hardware_dialog import NicHardwareDialog, NicHardwareWidget

        sample_nics = get_all_nic_hardware_info(include_loopback=True)
        self.assertGreaterEqual(len(sample_nics), 1)

        widget = NicHardwareWidget(is_dark=False, auto_load=False, embedded=True)
        widget._on_nics_loaded(sample_nics)
        _APP.processEvents()

        self.assertEqual(widget.nic_list.count(), len(sample_nics))
        self.assertIsNotNone(widget.get_selected_nic())

        # Alternância de tema Dark/Light
        widget.apply_theme(True)
        _APP.processEvents()
        widget.apply_theme(False)
        _APP.processEvents()

        # Telemetria ao vivo
        widget._update_live_stat_widgets(
            {
                "rx_bytes": 10240,
                "tx_bytes": 20480,
                "rx_packets": 100,
                "tx_packets": 200,
                "rx_errors": 0,
                "tx_errors": 0,
                "rx_dropped": 0,
                "tx_dropped": 0,
                "collisions": 0,
                "rx_crc_errors": 0,
                "rx_frame_errors": 0,
            },
            1500.0,
            3000.0,
        )
        widget.cleanup()
        widget.deleteLater()
        _APP.processEvents()

        with patch("ui.nic_hardware_dialog.get_all_nic_hardware_info", return_value=sample_nics):
            dlg = NicHardwareDialog(current_interface=sample_nics[0]["interface"], is_dark=True)
            _APP.processEvents()
            dlg.accept()
            dlg.deleteLater()
            _APP.processEvents()

    def test_mainwindow_nic_tab_panel_controls_and_download_menu(self):
        import main

        win = main.MainWindow()
        try:
            # Aba Placa de Rede presente
            tab_titles = [win.main_tabs.tabText(i) for i in range(win.main_tabs.count())]
            self.assertTrue(any("Placa de Rede" in t for t in tab_titles))

            # Submenu Download em Ajuda
            self.assertTrue(hasattr(win, "menu_help_download"))
            self.assertTrue(hasattr(win, "act_download_releases"))
            self.assertTrue(hasattr(win, "act_download_repo"))

            # Controles Minimizar / Maximizar / Restaurar do painel inferior
            win.set_bottom_panel_visible(True)
            _APP.processEvents()
            win.toggle_minimize_bottom_panel()
            self.assertEqual(win._bottom_panel_state, "minimized")
            self.assertEqual(win.btn_min_panel.text(), "▴")

            win.toggle_minimize_bottom_panel()
            self.assertEqual(win._bottom_panel_state, "normal")
            self.assertEqual(win.btn_min_panel.text(), "−")

            win.toggle_maximize_bottom_panel()
            self.assertEqual(win._bottom_panel_state, "maximized")
            self.assertEqual(win.btn_max_panel.text(), "❐")

            win.toggle_maximize_bottom_panel()
            self.assertEqual(win._bottom_panel_state, "normal")
            self.assertEqual(win.btn_max_panel.text(), "□")
        finally:
            win._force_quit = True
            win.close()
            win.deleteLater()
            _APP.processEvents()

    def test_local_dns_benchmark_injection_and_dedup(self):
        from ui.internet_test_dialog import InternetQualityDialog, InternetTestWorker

        base_targets = [
            {"provider": "Cloudflare", "ip": "1.1.1.1", "category": "Global", "feature": "Rápido", "icon": "☁️"},
            {"provider": "Google DNS", "ip": "8.8.8.8", "category": "Global", "feature": "Estável", "icon": "🔍"},
        ]

        emitted_rows = []
        emitted_summary = []

        worker = InternetTestWorker(gateway_ip="192.168.1.1", dns_targets=base_targets)
        worker.target_tested.connect(lambda r: emitted_rows.append(r))
        worker.finished.connect(lambda s: emitted_summary.append(s))

        with patch("ui.internet_test_dialog.get_public_ip_info", return_value={"ip": "203.0.113.10", "isp": "TestISP"}), \
             patch("ui.internet_test_dialog.get_interface_configured_dns", return_value=["192.168.1.1", "1.1.1.1"]), \
             patch("ui.internet_test_dialog.query_dns_latency", return_value=(12.5, True)), \
             patch("ui.internet_test_dialog.ping_target_stats", return_value=(8.0, 10.0, 12.0, 0.0)):
            worker.run()

        ips = [r["ip"] for r in emitted_rows]
        # 192.168.1.1 injetado (local-only), 1.1.1.1 marcado local sem duplicar, 8.8.8.8 normal
        self.assertEqual(ips.count("1.1.1.1"), 1)
        self.assertEqual(ips.count("192.168.1.1"), 1)
        self.assertEqual(ips.count("8.8.8.8"), 1)

        by_ip = {r["ip"]: r for r in emitted_rows}
        self.assertTrue(by_ip["192.168.1.1"]["is_local_dns"])
        self.assertTrue(by_ip["192.168.1.1"]["is_local_only"])
        self.assertTrue(by_ip["1.1.1.1"]["is_local_dns"])
        self.assertFalse(by_ip["1.1.1.1"]["is_local_only"])
        self.assertFalse(by_ip["8.8.8.8"]["is_local_dns"])

        self.assertEqual(len(emitted_summary), 1)
        self.assertEqual([d["ip"] for d in emitted_summary[0]["local_dns_results"]], ["192.168.1.1", "1.1.1.1"])

        # Valida renderização na tabela sem exceções
        dlg = InternetQualityDialog(gateway_ip="192.168.1.1", is_dark=True)
        try:
            dlg.table.setRowCount(0)
            for row in emitted_rows:
                dlg.on_target_tested(row)
            dlg.on_finished(emitted_summary[0])
            _APP.processEvents()
            self.assertEqual(dlg.table.rowCount(), 3)
            texts = [dlg.table.item(r, 0).text() for r in range(dlg.table.rowCount())]
            self.assertTrue(any("[EM USO]" in t for t in texts))
            self.assertTrue(any("DNS DA MÁQUINA" in t for t in texts))
        finally:
            dlg.close()
            dlg.deleteLater()
            _APP.processEvents()


if __name__ == "__main__":
    unittest.main(verbosity=2)
