#!/usr/bin/env python3
"""
Teste de Ciclo de Vida e Estabilidade de Threads do Diálogo Wi-Fi e Diagnóstico de Cabo.
Garante que fechamentos rápidos, cliques múltiplos e destruição de diálogos não geram SIGABRT
ou 'QThread: Destroyed while thread is still running'.
"""

import sys
import os
import unittest
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import QTimer

# Adiciona o diretório raiz ao path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.wifi_diagnostic_engine import (
    NearbyWifiNetwork,
    WifiDiagResult,
    analyze_channel_recommendations,
    audit_wifi_security,
    compute_wifi_health_score,
    deduce_wifi_standard,
    freq_to_band_and_channel,
    get_demo_wifi_result,
    measure_gateway_wifi_ping,
    LocalWifiDiagWorker,
)
from ui.cable_diagnostic_dialog import CableDiagnosticDialog
from ui.wifi_diagnostic_dialog import WifiDiagnosticDialog
from ui.wifi_spectrum_widget import WifiSpectrumWidget, WifiTimeSeriesWidget


app = QApplication.instance()
if not app:
    app = QApplication(sys.argv)


class TestWifiLifecycleAndStability(unittest.TestCase):
    def test_deduce_wifi_standard_no_false_wifi7(self):
        """Verifica se a presença da palavra 'beacon' em 'iw dev link' não classifica como Wi-Fi 7."""
        raw_iw_link = """
        Connected to 54:71:dd:ca:9e:b4 (on wlx54e6fc8d7cd4)
            SSID: NSA Almoxarifado
            freq: 2462.0
            RX: 32491425 bytes (109343 packets)
            TX: 142937 bytes (1866 packets)
            signal: -22 dBm
            rx bitrate: 1.0 MBit/s
            tx bitrate: 54.0 MBit/s MCS 3 40MHz
            bss flags: CTS-protection short-preamble short-slot-time
            dtim period: 1
            beacon int: 100
        """
        std = deduce_wifi_standard(2462, 54.0, "WPA2", raw_proto=raw_iw_link)
        self.assertNotIn("Wi-Fi 7", std)
        self.assertIn("Wi-Fi 4", std)

    def test_deduce_wifi_standard_real_wifi7(self):
        """Verifica se padrões reais de Wi-Fi 7 são classificados corretamente."""
        raw_wifi7 = "802.11be Extreme Throughput EHT-MCS 11 320MHz"
        std = deduce_wifi_standard(6100, 2400.0, "WPA3", raw_proto=raw_wifi7)
        self.assertIn("Wi-Fi 7", std)

    def test_deduce_wifi_standard_real_wifi6(self):
        """Verifica Wi-Fi 6."""
        raw_wifi6 = "802.11ax High Efficiency HE-MCS 11 80MHz"
        std = deduce_wifi_standard(5180, 1201.0, "WPA3", raw_proto=raw_wifi6)
        self.assertIn("Wi-Fi 6", std)

    def test_worker_stop_and_wait(self):
        """Testa parada cooperativa do LocalWifiDiagWorker."""
        worker = LocalWifiDiagWorker(interface_name="wlx54e6fc8d7cd4", force_demo=False)
        worker.start()
        # Para imediatamente
        worker.stop()
        finished = worker.wait(3000)
        self.assertTrue(finished)

    def test_dialog_close_mid_scan(self):
        """Testa fechamento imediato do WifiDiagnosticDialog durante a execução do worker sem crash."""
        dlg = WifiDiagnosticDialog(is_dark=True)
        # Worker deve estar executando ou prestes a executar
        dlg.run_wifi_measurement()
        # Fechamento imediato
        dlg.close()
        # Se chegou aqui sem SIGABRT, a limpeza de thread funcionou
        self.assertIsNone(dlg.wifi_worker)

    def test_dialog_multiple_clicks_protection(self):
        """Garante que cliques repetidos não sobrescrevem a thread ativa."""
        dlg = WifiDiagnosticDialog(is_dark=True)
        dlg.run_wifi_measurement()
        initial_worker = dlg.wifi_worker
        # Clique repetido imediato
        dlg.run_wifi_measurement()
        dlg.scan_nearby_wifi_action()
        # O worker deve ser o mesmo objeto, não re-instanciado
        self.assertIs(dlg.wifi_worker, initial_worker)
        dlg.close()

    def test_freq_to_band_and_channel_24_5_6(self):
        """Valida cálculo de faixa e canal para 2.4 GHz, 5 GHz e 6 GHz."""
        self.assertEqual(freq_to_band_and_channel(2412), ("2.4 GHz", 1))
        self.assertEqual(freq_to_band_and_channel(2437), ("2.4 GHz", 6))
        self.assertEqual(freq_to_band_and_channel(2462), ("2.4 GHz", 11))
        self.assertEqual(freq_to_band_and_channel(5180), ("5 GHz", 36))
        self.assertEqual(freq_to_band_and_channel(5745), ("5 GHz", 149))
        self.assertEqual(freq_to_band_and_channel(5955), ("6 GHz", 1))
        self.assertEqual(freq_to_band_and_channel(5975), ("6 GHz", 5))
        self.assertEqual(freq_to_band_and_channel(6135), ("6 GHz", 37))

    def test_channel_recommendations_scoring(self):
        """Valida ranking de canais 2.4/5/6 GHz com detecção de congestionamento e flags DFS/PSC."""
        nets = [
            NearbyWifiNetwork("Viz1", "00:11:22:33:44:01", 90, -52, 6, 2437, "WPA2", channel_width_mhz=20),
            NearbyWifiNetwork("Viz2", "00:11:22:33:44:02", 85, -56, 6, 2437, "WPA2", channel_width_mhz=20),
            NearbyWifiNetwork("Viz5", "00:11:22:33:44:03", 80, -60, 36, 5180, "WPA3", channel_width_mhz=80),
            NearbyWifiNetwork("Viz6", "00:11:22:33:44:04", 75, -63, 37, 6135, "WPA3", channel_width_mhz=160),
        ]
        recs = analyze_channel_recommendations(nets)
        self.assertIn("2.4 GHz", recs)
        self.assertIn("5 GHz", recs)
        self.assertIn("6 GHz", recs)

        scores_24 = {r["channel"]: r for r in recs["2.4 GHz"]}
        self.assertLess(scores_24[6]["score"], scores_24[1]["score"])
        self.assertLess(scores_24[6]["score"], scores_24[11]["score"])

        scores_5 = {r["channel"]: r for r in recs["5 GHz"]}
        self.assertTrue(scores_5[52]["is_dfs"])
        self.assertFalse(scores_5[149]["is_dfs"])
        self.assertLess(scores_5[36]["score"], scores_5[149]["score"])

        scores_6 = {r["channel"]: r for r in recs["6 GHz"]}
        self.assertTrue(scores_6[5]["is_psc"])
        self.assertLess(scores_6[37]["score"], scores_6[165]["score"])

    def test_security_audit_and_health_score(self):
        """Valida detecção de rede aberta/WEP, Evil Twin (mismatch de segurança) e Health Score."""
        res = WifiDiagResult(
            has_hardware=True,
            is_connected=True,
            ssid="CorpNet",
            bssid="AA:BB:CC:DD:EE:01",
            signal_percent=85,
            signal_dbm=-57,
            noise_dbm=-95,
            snr_db=38,
            frequency_band="5 GHz",
            frequency_mhz=5180,
            channel=36,
            security="WPA3-SAE",
            ping_gateway_ms=2.0,
            jitter_ms=0.5,
            packet_loss_pct=0.0,
            nearby_networks=[
                NearbyWifiNetwork("CorpNet", "AA:BB:CC:DD:EE:01", 85, -57, 36, 5180, "WPA3-SAE", in_use=True),
                NearbyWifiNetwork("CorpNet", "AA:BB:CC:DD:EE:99", 70, -65, 6, 2437, "Aberta", in_use=False),
                NearbyWifiNetwork("LegacyWEP", "11:22:33:44:55:66", 50, -75, 1, 2412, "WEP", in_use=False),
            ],
        )
        findings, roaming = audit_wifi_security(res)
        titles = [f["title"] for f in findings]
        self.assertTrue(any("Evil Twin" in t for t in titles))
        self.assertTrue(any("WEP" in t for t in titles))
        self.assertTrue(any(g["has_security_mismatch"] for g in roaming))

        score, qoe = compute_wifi_health_score(res)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)
        for key in ("voip", "streaming_4k", "gaming", "work"):
            self.assertIn(key, qoe)

    def test_spectrum_and_dialog_tabs_offscreen(self):
        """Valida renderização dos gráficos 2.4/5/6 GHz, abas do WifiDiagnosticDialog e encerramento limpo."""
        demo = get_demo_wifi_result()

        spec = WifiSpectrumWidget(is_dark=True)
        spec.resize(800, 360)
        spec.set_networks(demo.nearby_networks, demo.channel_recommendations)
        for band in ("2.4 GHz", "5 GHz", "6 GHz"):
            spec.set_band(band)
            spec.repaint()
            app.processEvents()
        spec.close()

        ts = WifiTimeSeriesWidget(is_dark=False)
        ts.resize(600, 220)
        ts.add_sample(-52, 2.4)
        ts.add_sample(-55, 3.1)
        ts.repaint()
        app.processEvents()
        ts.close()

        dlg = WifiDiagnosticDialog(is_dark=True)
        dlg.resize(1100, 760)
        dlg.show()
        dlg._on_wifi_diag_success(demo)
        app.processEvents()

        self.assertEqual(dlg.tabs.count(), 4)
        self.assertEqual(dlg.table_nearby.rowCount(), len(demo.nearby_networks))
        self.assertGreater(dlg.table_channel_ranking.rowCount(), 0)
        self.assertGreater(dlg.table_audit.rowCount(), 0)

        for band in ("2.4 GHz", "5 GHz", "6 GHz"):
            dlg.select_spectrum_band(band)
            app.processEvents()
            self.assertIn(band, dlg.lbl_rank_title.text())

        dlg.reject()
        app.processEvents()
        self.assertIsNone(dlg.wifi_worker)
        self.assertIsNone(dlg.stability_worker)
        self.assertIsNone(dlg.live_worker)
        self.assertFalse(dlg.live_timer.isActive())


if __name__ == "__main__":
    unittest.main()
