#!/usr/bin/env python3
"""
Executor Unificado da Suíte de Testes — IP Scan IGT.

Isola automaticamente HOME e XDG_CONFIG_HOME em diretório temporário para nunca
modificar ~/.config/linux-ipscan e executa todos os testes sob QT_QPA_PLATFORM=offscreen.
"""

import argparse
import os
import subprocess
import sys
import tempfile
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CORE_TESTS = [
    "tests/test_ui_layout_1366.py",
    "tests/test_cctv_discovery.py",
    "tests/test_cctv_maintenance.py",
    "tests/test_ie_camera_config.py",
    "tests/test_updater_ssl.py",
    "tests/test_wifi_lifecycle.py",
    "tests/test_nmap_dialog.py",
    "tests/test_speed_test.py",
    "tests/test_subnet_autodetect.py",
    "tests/test_lldp_switch.py",
    "tests/test_cable_diagnostic.py",
    "tests/test_user_flow.py",
    "tests/test_audit_regressions.py",
    "tests/test_vlc_rtsp.py",
    "tests/test_rtsp_credentials.py",
    "tests/test_dhcp_detector.py",
    "tests/test_nic_hardware.py",
]

STRESS_TEST = "tests/stress_test_50_cycles.py"


def main() -> int:
    parser = argparse.ArgumentParser(description="Runner unificado dos testes IP Scan IGT")
    parser.add_argument("--stress", action="store_true", help="Inclui o stress test de 50 ciclos")
    parser.add_argument("--verbose", action="store_true", help="Exibe saída completa de cada suíte")
    args = parser.parse_args()

    scripts = list(CORE_TESTS)
    if args.stress:
        scripts.append(STRESS_TEST)

    results = []
    any_failed = False

    with tempfile.TemporaryDirectory(prefix="ipscan_test_home_") as tmp_home:
        config_home = os.path.join(tmp_home, ".config")
        os.makedirs(config_home, exist_ok=True)

        env = os.environ.copy()
        env["HOME"] = tmp_home
        env["XDG_CONFIG_HOME"] = config_home
        env["QT_QPA_PLATFORM"] = "offscreen"
        env["IPSCAN_TEST_ISOLATED_HOME"] = "1"
        env["PYTHONUNBUFFERED"] = "1"

        print(f"Executando {len(scripts)} suítes em HOME isolado ({tmp_home})...\n")

        for rel_script in scripts:
            abs_script = os.path.join(PROJECT_ROOT, rel_script)
            t0 = time.monotonic()
            proc = subprocess.run(
                [sys.executable, abs_script],
                cwd=PROJECT_ROOT,
                env=env,
                capture_output=not args.verbose,
                text=True,
                timeout=300,
            )
            elapsed = time.monotonic() - t0
            passed = proc.returncode == 0
            results.append((rel_script, passed, elapsed, proc.returncode))

            status_lbl = "PASS" if passed else f"FAIL (rc={proc.returncode})"
            print(f"[{status_lbl:<12}] {rel_script:<38} ({elapsed:.2f}s)")

            if not passed:
                any_failed = True
                if not args.verbose:
                    if proc.stdout:
                        print("--- STDOUT ---")
                        print(proc.stdout.rstrip())
                    if proc.stderr:
                        print("--- STDERR ---")
                        print(proc.stderr.rstrip())

    print("\n" + "=" * 68)
    passed_count = sum(1 for _, ok, _, _ in results if ok)
    total_time = sum(t for _, _, t, _ in results)
    print(f"RESUMO: {passed_count}/{len(results)} suítes aprovadas em {total_time:.2f}s")
    print("=" * 68)

    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
