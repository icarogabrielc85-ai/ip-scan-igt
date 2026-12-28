#!/usr/bin/env python3
"""
Testes Automatizados para o Motor e Diálogo de Diagnóstico de Cabo de Rede e Wi-Fi.
"""
import os
import sys

# Garante raiz do projeto no path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PyQt5.QtWidgets import QApplication

from core.cable_diagnostic_engine import (
    TDR_COMPATIBLE_NICS,
    CableDiagResult,
    assess_nic_tdr_compatibility,
    diagnose_nic_cable,
    get_nic_hardware_info,
)
from core.scanner_engine import get_all_network_interfaces
from core.wifi_diagnostic_engine import (
    WifiDiagResult,
    diagnose_wifi,
    get_demo_wifi_result,
    get_wifi_interfaces,
)
from ui.cable_diagnostic_dialog import CableDiagnosticDialog
from ui.wifi_diagnostic_dialog import WifiDiagnosticDialog


def _find_active_wired_interface() -> tuple[str, str]:
    """Localiza dinamicamente uma interface Ethernet ativa não-loopback com link UP."""
    for iface in get_all_network_interfaces():
        name = iface.get("name", "")
        if not name or iface.get("is_loopback") or name == "lo":
            continue
        operstate_file = f"/sys/class/net/{name}/operstate"
        wireless_dir = f"/sys/class/net/{name}/wireless"
        if os.path.exists(operstate_file) and not os.path.exists(wireless_dir):
            try:
                with open(operstate_file, "r", encoding="utf-8") as f:
                    if f.read().strip().lower() == "up":
                        return name, iface.get("gateway", "") or ""
            except Exception:
                pass
    return "", ""


def run_tests():
    print("=" * 68)
    print("      TESTES: DIAGNÓSTICO E MEDIÇÃO DE CABO E WI-FI (NIC / WLAN)    ")
    print("=" * 68)

    active_iface, active_gw = _find_active_wired_interface()

    # 1. Teste de Hardware da Placa Ethernet
    print("\n[TEST 1] Extração de Hardware e Driver da Placa de Rede...")
    probe_iface = active_iface or "lo"
    hw = get_nic_hardware_info(probe_iface)
    assert isinstance(hw, dict)
    assert "model" in hw and "driver" in hw
    print(f" -> ({probe_iface}) Modelo: {hw['model']} | Driver: {hw['driver']} OK.")

    # 2. Teste de Diagnóstico Físico do Cabo
    if active_iface:
        print(f"\n[TEST 2] Diagnóstico Físico do Cabo na Interface Local ({active_iface})...")
        res = diagnose_nic_cable(active_iface, active_gw)
        assert isinstance(res, CableDiagResult)
        assert res.interface_name == active_iface
        assert res.link_up is True, f"Link físico da placa {active_iface} deve estar UP"
        kernel_speed_pos = False
        try:
            with open(f"/sys/class/net/{active_iface}/speed", "r", encoding="utf-8") as f:
                raw_sp = f.read().strip()
            kernel_speed_pos = raw_sp.isdigit() and int(raw_sp) > 0
        except Exception:
            pass
        if kernel_speed_pos:
            assert res.speed_mbps > 0, f"Velocidade esperada > 0 Mbps, obteve {res.speed_mbps}"
        else:
            assert res.speed_mbps >= 0, f"Velocidade esperada >= 0 Mbps em NIC virtual, obteve {res.speed_mbps}"
        assert res.cable_length_m >= 0.0
        print(f" -> Diagnóstico: {res.format_summary()} OK.")
    else:
        print("\n[TEST 2] Sem interface Ethernet com link UP no ambiente; validando estrutura CableDiagResult...")
        res = diagnose_nic_cable("eth_none_test")
        assert isinstance(res, CableDiagResult)

    # 3. Teste com Interface Inexistente / Desconectada
    print("\n[TEST 3] Diagnóstico em Interface Inexistente (Circuito Aberto)...")
    res_fake = diagnose_nic_cable("eth_fake99")
    assert res_fake.link_up is False
    assert "Desconectado" in res_fake.pairs_status
    print(" -> Detecção correta de interface desconectada OK.")

    # 4. Teste do Motor de Diagnóstico Wi-Fi
    print("\n[TEST 4] Teste do Motor de Diagnóstico Wi-Fi...")
    wifi_ifaces = get_wifi_interfaces()
    print(f" -> Interfaces Wi-Fi detectadas no host: {wifi_ifaces}")
    wifi_res = diagnose_wifi()
    assert isinstance(wifi_res, WifiDiagResult)

    demo_res = get_demo_wifi_result()
    assert demo_res.has_hardware is True
    assert demo_res.is_connected is True
    assert demo_res.ssid == "IGT-Enterprise-Wi-Fi6"
    assert demo_res.signal_percent == 94
    assert demo_res.signal_dbm == -48
    assert "Wi-Fi 6" in demo_res.wifi_standard
    assert len(demo_res.nearby_networks) >= 3
    print(f" -> Wi-Fi Demo: {demo_res.ssid} • {demo_res.signal_percent}% • {demo_res.wifi_standard} OK.")

    # 5. Teste de Interface Gráfica CableDiagnosticDialog (Ambas as Abas)
    print("\n[TEST 5] Renderização Gráfica do CableDiagnosticDialog (Cabo & Wi-Fi)...")
    app = QApplication.instance() or QApplication(sys.argv)
    dlg = CableDiagnosticDialog(initial_iface=active_iface, is_dark=True, initial_tab="cable")
    dlg.resize(980, 720)
    dlg.show()
    app.processEvents()

    assert dlg.stack.currentIndex() == 0
    assert dlg.lbl_big_length.text() != ""
    assert dlg.combo_iface.count() >= 0
    assert dlg.table_tdr_compat.rowCount() == len(TDR_COMPATIBLE_NICS)
    assert len(TDR_COMPATIBLE_NICS) >= 5
    assert assess_nic_tdr_compatibility("Marvell Alaska 88E1512", "marvell", is_linux=True)["status"] == "compatible"
    assert assess_nic_tdr_compatibility("Realtek RTL8111/8168", "r8169", is_linux=True)["status"] == "unsupported"
    assert assess_nic_tdr_compatibility("Intel I219-V", "e1000e", is_linux=True)["status"] == "unsupported"
    assert assess_nic_tdr_compatibility("Marvell 88E1512", "marvell", is_linux=False)["status"] == "unsupported"

    dlg._on_cable_diag_success(
        CableDiagResult(
            interface_name="enp8s0",
            nic_model="Realtek RTL8111/8168/8411",
            nic_driver="r8169",
            link_up=True,
            speed_mbps=1000,
            duplex="Full",
        )
    )
    app.processEvents()
    assert "Sem Suporte" in dlg.lbl_tdr_compat_badge.text()
    assert "r8169" in dlg.lbl_tdr_compat_summary.text()

    dlg.switch_to_wifi()
    app.processEvents()
    assert dlg.stack.currentIndex() == 1

    dlg._on_wifi_diag_success(demo_res)
    app.processEvents()
    assert "-48 dBm" in dlg.lbl_big_signal.text()
    assert "IGT-Enterprise-Wi-Fi6" in dlg.lbl_wifi_ssid_bssid.text()
    assert dlg.table_nearby.rowCount() == len(demo_res.nearby_networks)

    dlg.switch_to_cable()
    app.processEvents()
    assert dlg.stack.currentIndex() == 0

    dlg.close()
    print(" -> Navegação entre abas Cabo e Wi-Fi e renderização validadas OK.")

    # 6. Teste da Janela Dedicada de Wi-Fi (WifiDiagnosticDialog)
    print("\n[TEST 6] Renderização Gráfica do WifiDiagnosticDialog (Tela Dedicada)...")
    dlg_wifi = WifiDiagnosticDialog(is_dark=False)
    dlg_wifi.resize(980, 720)
    dlg_wifi.show()
    app.processEvents()

    assert dlg_wifi.combo_wifi_iface is not None
    dlg_wifi._on_wifi_diag_success(demo_res)
    app.processEvents()
    assert "-48 dBm" in dlg_wifi.lbl_big_signal.text()
    assert "IGT-Enterprise-Wi-Fi6" in dlg_wifi.lbl_wifi_ssid_bssid.text()
    assert dlg_wifi.table_nearby.rowCount() == len(demo_res.nearby_networks)
    dlg_wifi.close()
    print(" -> Janela dedicada de Wi-Fi e renderização validadas OK.")

    print("\n" + "=" * 68)
    print("   TODOS OS TESTES DE CABO E WI-FI CONCLUÍDOS COM 100% SUCESSO!   ")
    print("=" * 68)


if __name__ == "__main__":
    run_tests()
