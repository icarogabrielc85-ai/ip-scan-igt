#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests for the Speed Test Engine, Bufferbloat Grading, Steady-State Math,
Speedometer/Chart Widgets, History Persistence, and Tabbed Dialog Integration.
"""

import os
import sys
import tempfile
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import QApplication

app = QApplication.instance()
if not app:
    app = QApplication(sys.argv)

import core.speed_test_engine as speed_engine
from core.speed_test_engine import (
    SPEED_PROFILES,
    SpeedTestWorker,
    append_speed_history,
    calculate_qoe,
    clear_speed_history,
    compute_steady_speed,
    evaluate_bufferbloat,
    load_speed_history,
)
from ui.internet_test_dialog import (
    InternetQualityDialog,
    SpeedChartWidget,
    SpeedHistoryDialog,
    SpeedometerWidget,
)


def test_calculate_qoe():
    print("\n[TEST 1] Testando Matriz de Avaliação de Experiência Real (QoE)...")

    qoe_fast = calculate_qoe(ping=15.0, jitter=2.0, download=100.0, upload=50.0, loaded_ping_down=18.0, loaded_ping_up=19.0)
    assert "⭐⭐⭐⭐⭐" in qoe_fast["streaming"]["score"]
    assert "Excelente" in qoe_fast["streaming"]["status"]
    assert "⭐⭐⭐⭐⭐" in qoe_fast["gaming"]["score"]
    assert "Ultra Baixo Ping" in qoe_fast["gaming"]["status"]
    assert "⭐⭐⭐⭐⭐" in qoe_fast["calls"]["score"]
    assert "HD Cristalino" in qoe_fast["calls"]["status"]
    assert qoe_fast["transfer"]["mbs"] == 12.5
    assert qoe_fast["bufferbloat"]["grade"] == "A+"

    qoe_slow = calculate_qoe(ping=120.0, jitter=25.0, download=4.0, upload=0.8, loaded_ping_down=550.0, loaded_ping_up=600.0)
    assert "⭐⭐" in qoe_slow["streaming"]["score"]
    assert "Limitado" in qoe_slow["streaming"]["status"]
    assert "⭐⭐" in qoe_slow["gaming"]["score"]
    assert "Alto Lag" in qoe_slow["gaming"]["status"]
    assert "⭐⭐" in qoe_slow["calls"]["score"]
    assert "Instável" in qoe_slow["calls"]["status"]
    assert qoe_slow["bufferbloat"]["grade"] == "F"
    print(" -> QoE Fibra + Conexão Instável + Bufferbloat OK.")


def test_bufferbloat_and_steady_math():
    print("\n[TEST 2] Testando Bufferbloat (A+..F) e cálculo steady-state...")

    assert evaluate_bufferbloat(15.0, 17.0, 18.0)["grade"] == "A+"
    assert evaluate_bufferbloat(15.0, 35.0, 28.0)["grade"] == "A"
    assert evaluate_bufferbloat(15.0, 60.0, 50.0)["grade"] == "B"
    assert evaluate_bufferbloat(15.0, 150.0, 120.0)["grade"] == "C"
    assert evaluate_bufferbloat(15.0, 320.0, 250.0)["grade"] == "D"
    assert evaluate_bufferbloat(15.0, 480.0, 500.0)["grade"] == "F"
    assert evaluate_bufferbloat(15.0, None, None)["grade"] == "—"

    # Trimmed mean removes extreme outliers (5 Mbps startup dip and 999 Mbps burst)
    samples = [5.0, 98.0, 100.0, 102.0, 101.0, 99.0, 100.0, 103.0, 97.0, 999.0]
    avg, peak, min_v, stab = compute_steady_speed(samples, steady_bytes=12_500_000, steady_duration=1.0)
    assert 95.0 <= avg <= 105.0, f"Média aparada inesperada: {avg}"
    assert peak == 999.0
    assert min_v == 5.0
    assert stab > 95.0
    print(f" -> Trimmed mean={avg} Mbps, estabilidade={stab}% OK.")


def test_speedometer_and_chart_widgets():
    print("\n[TEST 3] Testando SpeedometerWidget e SpeedChartWidget...")

    gauge_dark = SpeedometerWidget(is_dark=True)
    gauge_dark.resize(320, 260)
    gauge_dark.set_phase("DOWNLOAD", unit="Mbps", sub_text="Pico: 125.0 Mbps")
    gauge_dark.set_value(95.4)
    pix_dark = QPixmap(320, 260)
    gauge_dark.render(pix_dark)
    assert not pix_dark.isNull()

    gauge_light = SpeedometerWidget(is_dark=False)
    gauge_light.resize(320, 260)
    gauge_light.set_phase("UPLOAD", unit="Mbps", sub_text="Pico: 45.0 Mbps")
    gauge_light.set_value(38.2)
    pix_light = QPixmap(320, 260)
    gauge_light.render(pix_light)
    assert not pix_light.isNull()

    gauge_dark.set_value(350.0)
    assert gauge_dark._max_value >= 500.0
    gauge_dark.set_value(1800.0)
    assert gauge_dark._max_value >= 2500.0

    chart = SpeedChartWidget(is_dark=True)
    chart.resize(400, 120)
    for v in (40.0, 85.0, 120.0, 118.0):
        chart.add_sample("download", v, streams=6, bytes_mb=50.0)
    for v in (20.0, 45.0, 48.0):
        chart.add_sample("upload", v, streams=4, bytes_mb=22.0)
    pix_chart = QPixmap(400, 120)
    chart.render(pix_chart)
    assert not pix_chart.isNull()
    print(" -> Speedometer (>1Gbps) + SpeedChartWidget Dark/Light OK.")


def test_speed_history_persistence():
    print("\n[TEST 4] Testando Persistência de Histórico e SpeedHistoryDialog...")

    with tempfile.TemporaryDirectory() as tmpdir:
        hist_path = os.path.join(tmpdir, "speed_history.json")
        with patch.object(speed_engine, "SPEED_HISTORY_FILE", hist_path):
            assert load_speed_history() == []
            summary = {
                "timestamp": "08/12/2026 02:00:00",
                "profile": "standard",
                "connection_mode": "multi",
                "meta": {"ip": "186.1.2.3", "isp": "Fibra Teste", "server": "São Paulo (GRU)"},
                "ping": 12.4,
                "jitter": 1.8,
                "bufferbloat": {"grade": "A+"},
                "download": 450.2,
                "download_peak": 489.0,
                "upload": 220.5,
                "upload_peak": 240.1,
                "download_bytes_mb": 320.0,
                "upload_bytes_mb": 160.0,
            }
            items = append_speed_history(summary)
            assert len(items) == 1
            assert items[0]["download"] == 450.2
            assert load_speed_history()[0]["bufferbloat_grade"] == "A+"

            dlg = SpeedHistoryDialog(is_dark=True)
            assert dlg.table.rowCount() == 1
            dlg._clear_history()
            assert dlg.table.rowCount() == 0
            assert load_speed_history() == []
            dlg.close()
            dlg.deleteLater()
    print(" -> Histórico persistente e SpeedHistoryDialog OK.")


def test_worker_mocked_execution():
    print("\n[TEST 5] Testando SpeedTestWorker (fluxo completo mockado)...")

    worker = SpeedTestWorker(profile="fast", connection_mode="single")
    assert worker.profile == "fast"
    assert worker.connection_mode == "single"
    assert "fast" in SPEED_PROFILES

    phases = []
    summaries = []
    worker.phase_changed.connect(phases.append)
    worker.finished.connect(summaries.append)

    fake_meta = {"ip": "203.0.113.10", "isp": "ISP Test", "city": "SP", "country": "BR", "server": "SP (GRU)"}
    fake_ping = {"min": 8.0, "median": 10.0, "avg": 10.2, "max": 13.0, "p95": 12.5, "jitter": 1.1, "loss_pct": 0.0}
    fake_dl = {
        "avg": 320.5,
        "peak": 350.0,
        "min": 290.0,
        "stability": 94.5,
        "total_bytes": 180_000_000,
        "bytes_mb": 180.0,
        "streams": 6,
        "loaded_ping": 14.0,
        "series": [290.0, 320.5, 350.0],
    }
    fake_ul = {
        "avg": 140.2,
        "peak": 155.0,
        "min": 120.0,
        "stability": 91.0,
        "total_bytes": 80_000_000,
        "bytes_mb": 80.0,
        "streams": 4,
        "loaded_ping": 18.0,
        "series": [120.0, 140.2, 155.0],
    }

    with patch.object(worker, "_fetch_meta", return_value=fake_meta), \
         patch.object(worker, "_measure_idle_ping", return_value=fake_ping), \
         patch.object(worker, "_run_download_phase", return_value=fake_dl), \
         patch.object(worker, "_run_upload_phase", return_value=fake_ul):
        worker.run()

    assert phases == ["meta", "ping", "download", "upload", "finished"]
    assert len(summaries) == 1
    s = summaries[0]
    assert s["download"] == 320.5
    assert s["upload"] == 140.2
    assert s["ping"] == 10.0
    assert s["bufferbloat"]["grade"] == "A"
    assert s["download_streams"] == 6
    assert s["upload_streams"] == 4
    assert s["download_bytes_mb"] == 180.0
    print(" -> Fluxo completo do SpeedTestWorker OK.")


def test_upload_plan_scaling():
    print("\n[TEST 6] Testando escalonamento adaptativo de conexões de Upload...")

    w_multi = SpeedTestWorker(profile="standard", connection_mode="multi")
    init_slow, max_slow, ps_slow, _ = w_multi._choose_upload_plan(32, download_mbps=10.0, idle_ping_ms=30.0)
    assert init_slow == 4 and max_slow <= 8 and ps_slow == 4 * 1024 * 1024

    init_mid, max_mid, ps_mid, _ = w_multi._choose_upload_plan(32, download_mbps=60.0, idle_ping_ms=20.0)
    assert init_mid == 8 and max_mid <= 16 and ps_mid == 10 * 1024 * 1024

    init_fiber, max_fiber, ps_fiber, _ = w_multi._choose_upload_plan(32, download_mbps=800.0, idle_ping_ms=28.0)
    assert init_fiber >= 20 and max_fiber == 32 and ps_fiber >= 25 * 1024 * 1024

    w_single = SpeedTestWorker(profile="standard", connection_mode="single")
    init_s, max_s, _, _ = w_single._choose_upload_plan(32, download_mbps=800.0, idle_ping_ms=28.0)
    assert init_s == 1 and max_s == 1
    print(f" -> Plano fibra 800M: {init_fiber}..{max_fiber} streams, single={init_s} OK.")


def test_dialog_tabs_and_controls():
    print("\n[TEST 7] Testando Integração Completa de Abas (Speed Test + DNS Benchmark)...")

    dlg = InternetQualityDialog(parent=None, gateway_ip="192.168.1.1", is_dark=True)
    assert dlg is not None
    assert dlg.tabs.count() == 2
    assert "Speed Test" in dlg.tabs.tabText(0)
    assert "DNS" in dlg.tabs.tabText(1)

    assert dlg.speedometer is not None
    assert dlg.speed_chart is not None
    assert dlg.combo_speed_mode is not None
    assert dlg.combo_speed_profile is not None
    assert dlg.btn_speed_history is not None
    assert dlg.card_speed_ping is not None
    assert dlg.card_speed_down is not None
    assert dlg.card_speed_up is not None
    assert dlg.card_speed_bufferbloat is not None
    assert dlg.card_speed_transfer is not None
    assert dlg.card_speed_stability is not None
    assert dlg.card_speed_qoe is not None
    assert dlg.btn_speed_toggle is not None
    assert dlg.speed_prog_bar is not None

    assert dlg.table.columnCount() == 7
    assert dlg.card_wan is not None
    assert dlg.card_gw is not None
    assert dlg.card_dns is not None
    assert dlg.card_fastest is not None
    assert dlg.btn_restart is not None

    dlg.tabs.setCurrentIndex(1)
    app.processEvents()
    assert dlg.worker is not None, "Troca para aba DNS deveria disparar worker de benchmark!"

    dlg.close()
    app.processEvents()
    assert dlg.speed_worker is None
    assert dlg.worker is None
    print(" -> Integração completa e encerramento limpo OK.")


if __name__ == "__main__":
    print("==================================================================")
    print("     TESTES DO SPEED TEST & UI/UX DA QUALIDADE DA INTERNET        ")
    print("==================================================================")
    test_calculate_qoe()
    test_bufferbloat_and_steady_math()
    test_speedometer_and_chart_widgets()
    test_speed_history_persistence()
    test_worker_mocked_execution()
    test_upload_plan_scaling()
    test_dialog_tabs_and_controls()
    print("\n==================================================================")
    print("  TODOS OS TESTES DE SPEED TEST FORAM CONCLUÍDOS COM 100% SUCESSO! ")
    print("==================================================================")
