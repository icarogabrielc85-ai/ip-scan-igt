#!/usr/bin/env python3
"""
Suíte de Testes de Regressão da Auditoria — IP Scan IGT.

Valida programaticamente cada defeito crítico corrigido e invariantes de higiene
do repositório sem depender de privilégios root, hardware físico específico ou rede externa.
"""

import ast
import atexit
import concurrent.futures
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

# Garante isolamento do HOME real do usuário (~/.config/linux-ipscan) mesmo quando
# executado diretamente fora do runner tests/run_all.py.
if not os.environ.get("IPSCAN_TEST_ISOLATED_HOME"):
    _ISOLATED_HOME = tempfile.mkdtemp(prefix="ipscan_audit_home_")
    os.makedirs(os.path.join(_ISOLATED_HOME, ".config"), exist_ok=True)
    os.environ["HOME"] = _ISOLATED_HOME
    os.environ["XDG_CONFIG_HOME"] = os.path.join(_ISOLATED_HOME, ".config")
    os.environ["IPSCAN_TEST_ISOLATED_HOME"] = "1"
    atexit.register(lambda: shutil.rmtree(_ISOLATED_HOME, ignore_errors=True))

from PyQt5.QtWidgets import QApplication  # noqa: E402

import main  # noqa: E402
from core.cable_diagnostic_engine import (  # noqa: E402
    diagnose_nic_cable,
    parse_ethtool_cable_test_output,
    parse_native_tdr_output,
    run_nic_hardware_tdr,
)
from core.i18n import SUPPORTED_LANGUAGES, TRANSLATIONS  # noqa: E402
from core.lldp_engine import (  # noqa: E402
    _parse_airoha_cable_cur_xml,
    probe_switch_web_airoha,
)
from core.oui_db import OuiDatabase  # noqa: E402
from core.updater_engine import (  # noqa: E402
    UpdateCancelledError,
    _extract_binary_from_deb,
    _get_desktop_dir,
    apply_update,
    download_file_with_progress,
    should_restart_after_update,
)
from ui.cable_diagnostic_dialog import CableDiagnosticDialog  # noqa: E402
from ui.internet_test_dialog import InternetQualityDialog  # noqa: E402
from ui.lldp_dialog import LLDPSwitchDialog  # noqa: E402
from ui.nmap_dialog import NmapDialog  # noqa: E402
from ui.ssh_dialog import (  # noqa: E402
    _is_valid_ssh_host,
    _is_valid_ssh_user,
    open_terminal_ssh,
)
from ui.traceroute_dialog import TracerouteDialog  # noqa: E402
from ui.wifi_diagnostic_dialog import WifiDiagnosticDialog  # noqa: E402


_APP = QApplication.instance() or QApplication(sys.argv)


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict = None):
        self._body = body
        self.status = status
        self.headers = headers or {}
        self._bio = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._bio.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _build_synthetic_ar_deb(deb_path: str, member_path: str, payload: bytes) -> None:
    """Constrói um arquivo .deb válido (formato ar + data.tar.xz) sem depender de dpkg-deb."""
    def _ar_entry(name: str, data: bytes) -> bytes:
        header = (
            f"{name:<16}"
            f"{0:<12}"
            f"{0:<6}"
            f"{0:<6}"
            f"{'100644':<8}"
            f"{len(data):<10}"
            "`\n"
        ).encode("ascii")
        out = bytearray(header + data)
        if len(out) % 2 == 1:
            out.append(ord("\n"))
        return bytes(out)

    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as tf:
        ctrl_bytes = b"Package: ipscan-igt\nVersion: 2.12.5\nArchitecture: amd64\n"
        info = tarfile.TarInfo("control")
        info.size = len(ctrl_bytes)
        tf.addfile(info, io.BytesIO(ctrl_bytes))

    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:xz") as tf:
        info = tarfile.TarInfo(member_path)
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))

    with open(deb_path, "wb") as f:
        f.write(b"!<arch>\n")
        f.write(_ar_entry("debian-binary", b"2.0\n"))
        f.write(_ar_entry("control.tar.gz", ctrl_buf.getvalue()))
        f.write(_ar_entry("data.tar.xz", data_buf.getvalue()))


class TestAuditRegressions(unittest.TestCase):
    def test_launch_rtsp_stream_extracts_ip_without_nameerror(self):
        stub_rec = SimpleNamespace(rtsp_url="")
        stub = SimpleNamespace(
            records={"192.168.10.20": stub_rec},
            fav_records={},
        )
        seen = {}

        def _fake_onvif(ip):
            seen["onvif_ip"] = ip
            return f"rtsp://{ip}:554/Streaming/Channels/101"

        def _fake_player(url, title=""):
            seen["player_url"] = url
            seen["player_title"] = title
            return True

        with patch("core.onvif_engine.get_onvif_stream_uri", side_effect=_fake_onvif), \
             patch("core.onvif_engine.launch_video_player", side_effect=_fake_player):
            main.MainWindow.launch_rtsp_stream(stub, "rtsp://192.168.10.20:554/", ip="")

        self.assertEqual(seen.get("onvif_ip"), "192.168.10.20")
        self.assertEqual(seen.get("player_url"), "rtsp://192.168.10.20:554/Streaming/Channels/101")
        self.assertIn("192.168.10.20", seen.get("player_title", ""))
        self.assertEqual(stub_rec.rtsp_url, "rtsp://192.168.10.20:554/Streaming/Channels/101")

    def test_i18n_complete_placeholders_and_ast_keys(self):
        langs = list(SUPPORTED_LANGUAGES.keys())
        self.assertEqual(len(langs), 9)

        for key, entry in TRANSLATIONS.items():
            pt_ph = sorted(re.findall(r"\{[a-zA-Z0-9_:]+\}", entry.get("pt_BR", "")))
            for lang in langs:
                val = entry.get(lang, "")
                self.assertTrue(bool(val and str(val).strip()), f"Chave i18n '{key}' vazia para idioma '{lang}'")
                lang_ph = sorted(re.findall(r"\{[a-zA-Z0-9_:]+\}", val))
                self.assertEqual(
                    lang_ph,
                    pt_ph,
                    f"Placeholders divergentes em '{key}' ({lang}): esperado {pt_ph}, obtido {lang_ph}",
                )

        py_files = [os.path.join(PROJECT_ROOT, "main.py")]
        for sub in ("core", "ui"):
            sub_dir = os.path.join(PROJECT_ROOT, sub)
            for fn in os.listdir(sub_dir):
                if fn.endswith(".py"):
                    py_files.append(os.path.join(sub_dir, fn))

        missing_keys = []
        for path in py_files:
            with open(path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "tr":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        key = node.args[0].value
                        if key not in TRANSLATIONS:
                            missing_keys.append(f"{os.path.basename(path)}:{node.lineno}:{key}")

        self.assertEqual(missing_keys, [], f"Chaves tr() ausentes em i18n: {missing_keys}")

    def test_oui_db_thread_safe_concurrent_cache(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = os.path.join(tmpdir, "oui_online_cache.json")
            db = OuiDatabase(online_cache_file=cache_file)

            def _fake_urlopen(req, timeout=1.5):
                prefix = req.full_url.split("/macs/")[1].split("/")[0]
                return _FakeHTTPResponse(f"Vendor_{prefix}".encode("utf-8"), status=200)

            db.ensure_loaded()
            prefixes = []
            idx = 1
            while len(prefixes) < 24:
                candidate = f"D4{idx:04X}"
                idx += 1
                if candidate not in db.vendors:
                    prefixes.append(candidate)
            macs = [f"{p[0:2]}:{p[2:4]}:{p[4:6]}:11:22:33" for p in prefixes]

            with patch("core.scanner_engine.robust_urlopen", side_effect=_fake_urlopen):
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(db.lookup_online, macs * 2))

            self.assertEqual(len(results), len(macs) * 2)
            for idx, p in enumerate(prefixes):
                self.assertEqual(results[idx], f"Vendor_{p}")
                self.assertEqual(db.lookup(macs[idx]), f"Vendor_{p}")

            self.assertTrue(os.path.exists(cache_file))
            with open(cache_file, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(len(saved), len(prefixes))
            leftover_tmp = [n for n in os.listdir(tmpdir) if ".tmp." in n]
            self.assertEqual(leftover_tmp, [])

    def test_updater_frozen_protection_cancel_and_deb_extract(self):
        exec_before_mtime = os.path.getmtime(sys.executable)

        with tempfile.TemporaryDirectory() as tmpdir:
            # 1. Falha esperada sem URL de download
            ok_empty, _ = apply_update({"is_git": False, "is_frozen": False}, tmpdir)
            self.assertFalse(ok_empty)

            # 2. Cancelamento cooperativo imediato
            ok_cancel, msg_cancel = apply_update(
                {"is_git": False, "is_frozen": False, "download_url": "https://example.invalid/IPScanIGT"},
                tmpdir,
                cancel_check=lambda: True,
            )
            self.assertFalse(ok_cancel)
            self.assertIn("cancel", msg_cancel.lower())

            with patch(
                "core.updater_engine.urllib.request.urlopen",
                return_value=_FakeHTTPResponse(b"chunkdata", headers={"content-length": "9"}),
            ):
                with self.assertRaises(UpdateCancelledError):
                    download_file_with_progress(
                        "https://example.invalid/file",
                        os.path.join(tmpdir, "aborted.bin"),
                        cancel_check=lambda: True,
                    )

            # 3. Proteção não-frozen: não altera sys.executable e não solicita restart
            def _fake_download(url, dest_path, progress_callback=None, cancel_check=None):
                with open(dest_path, "wb") as f:
                    f.write(b"#!/bin/sh\necho fake-bin\n")
                return True

            non_frozen_info = {
                "is_git": False,
                "is_frozen": False,
                "download_url": "https://example.invalid/IPScanIGT",
                "asset_name": "IPScanIGT",
            }
            with patch("core.updater_engine.download_file_with_progress", side_effect=_fake_download):
                ok_nonfrozen, msg_nf = apply_update(non_frozen_info, tmpdir)

            self.assertTrue(ok_nonfrozen)
            self.assertIn("Python", msg_nf)
            self.assertFalse(should_restart_after_update(non_frozen_info))
            self.assertEqual(os.path.getmtime(sys.executable), exec_before_mtime)

            # 4. Extração de binário a partir de .deb (data.tar.xz)
            deb_path = os.path.join(tmpdir, "ipscan-igt_test_amd64.deb")
            out_bin = os.path.join(tmpdir, "IPScanIGT_extracted")
            sentinel = b"\x7fELF-IPScanIGT-test-binary"
            _build_synthetic_ar_deb(deb_path, "./usr/local/bin/IPScanIGT", sentinel)

            extracted = _extract_binary_from_deb(deb_path, out_bin)
            self.assertTrue(extracted)
            with open(out_bin, "rb") as f:
                self.assertEqual(f.read(), sentinel)
            self.assertTrue(bool(os.stat(out_bin).st_mode & stat.S_IXUSR))

            # 5. _get_desktop_dir não lança exceção
            self.assertIsInstance(_get_desktop_dir(), str)

    def test_airoha_switch_web_probe_no_false_port_16(self):
        def _make_urlopen(fdb_payload: bytes):
            def _fake_urlopen(req, timeout=2.5):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if url.endswith("/logon.cgi"):
                    return _FakeHTTPResponse(b"var allow = 1;", headers={"Set-Cookie": "Cookies=abc123; Path=/"})
                if url.endswith("/sys_SystemInfoRpm.html"):
                    return _FakeHTTPResponse(b'sysnameStr: ["SW-LAB"]\nmacStr: ["00:11:22:33:44:55"]\n')
                if url.endswith("/portCur.xml"):
                    # 24 portas com múltiplas portas UP (portas 1 e 10)
                    links = ["1" if i in (1, 10) else "0" for i in range(1, 25)]
                    return _FakeHTTPResponse((",".join(links) + "&0,0").encode("utf-8"))
                if "freshdynamicmac.cgi" in url:
                    return _FakeHTTPResponse(b"ok")
                if url.endswith("/dynamicmacentry.xml"):
                    return _FakeHTTPResponse(fdb_payload)
                if "cable_diag" in url or "PortTdr" in url:
                    return _FakeHTTPResponse(b"")
                raise AssertionError(f"Unexpected URL: {url}")
            return _fake_urlopen

        # Caso A: MAC local ausente na FDB e >1 porta UP -> não fabrica porta 16
        fdb_without_local = b"header0;header1;1,deadbeef0001,2;1,deadbeef0002,400;"
        with patch("urllib.request.urlopen", side_effect=_make_urlopen(fdb_without_local)):
            res_a = probe_switch_web_airoha("192.0.2.2", local_mac="aa:bb:cc:dd:ee:ff")
        self.assertIsNotNone(res_a)
        self.assertEqual(res_a["detected_port"], 0)
        self.assertNotIn("connected", res_a["status_map"].values())

        # Caso B: MAC local presente na FDB com bitmask 0x80 (1 << 7 = porta 7)
        fdb_with_local = b"header0;header1;1,deadbeef0001,2;1,aabbccddeeff,80;"
        with patch("urllib.request.urlopen", side_effect=_make_urlopen(fdb_with_local)):
            res_b = probe_switch_web_airoha("192.0.2.2", local_mac="aa:bb:cc:dd:ee:ff")
        self.assertIsNotNone(res_b)
        self.assertEqual(res_b["detected_port"], 7)
        self.assertEqual(res_b["status_map"].get(7), "connected")

    def test_ssh_dialog_validation_and_credential_safety(self):
        for bad_host in ("192.168.1.1; id", "$(whoami)", "`id`", "1.2.3.4 && ls", "-oProxyCommand=id", "host\nid"):
            self.assertFalse(_is_valid_ssh_host(bad_host), f"Host inválido aceito: {bad_host!r}")
        for bad_user in ("root; id", "$(id)", "-oProxyCommand=x", "user\nroot"):
            self.assertFalse(_is_valid_ssh_user(bad_user), f"Usuário inválido aceito: {bad_user!r}")

        self.assertTrue(_is_valid_ssh_host("192.168.1.10"))
        self.assertTrue(_is_valid_ssh_host("switch-core.local"))
        self.assertTrue(_is_valid_ssh_user("admin"))

        with patch("ui.ssh_dialog.subprocess.Popen") as popen_mock:
            self.assertFalse(open_terminal_ssh("192.168.1.1; id", "root", "pw"))
            popen_mock.assert_not_called()

        secret = "s3cr3t!Pass#9"

        # Modo sshpass -e (sem -p <senha> na linha de comando)
        captured = {}

        def _fake_popen(cmd, env=None, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = dict(env or {})
            return SimpleNamespace(pid=9999)

        with patch("ui.ssh_dialog.subprocess.Popen", side_effect=_fake_popen), \
             patch("ui.ssh_dialog.shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("sshpass", "konsole") else None):
            launched = open_terminal_ssh("192.168.1.50", "admin", secret, port=2222)

        self.assertTrue(launched)
        self.assertIn("sshpass", captured["cmd"])
        self.assertIn("-e", captured["cmd"])
        self.assertNotIn(secret, captured["cmd"])
        self.assertEqual(captured["env"].get("SSHPASS"), secret)

        # Modo SSH_ASKPASS fallback (sem texto claro em arquivo no disco)
        captured_askpass = {}

        def _fake_popen_askpass(cmd, env=None, **kwargs):
            captured_askpass["cmd"] = cmd
            captured_askpass["env"] = dict(env or {})
            return SimpleNamespace(pid=9998)

        with patch("ui.ssh_dialog.subprocess.Popen", side_effect=_fake_popen_askpass), \
             patch("ui.ssh_dialog.shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name == "konsole" else None):
            launched_ap = open_terminal_ssh("192.168.1.50", "admin", secret, port=22)

        askpass_path = captured_askpass.get("env", {}).get("SSH_ASKPASS", "")
        try:
            self.assertTrue(launched_ap)
            self.assertTrue(askpass_path and os.path.exists(askpass_path))
            with open(askpass_path, "r", encoding="utf-8") as f:
                script_content = f.read()
            self.assertIn("IPSCAN_SSH_PASS", script_content)
            self.assertNotIn(secret, script_content)
            self.assertEqual(captured_askpass["env"].get("IPSCAN_SSH_PASS"), secret)
        finally:
            if askpass_path and os.path.exists(askpass_path):
                os.unlink(askpass_path)

    def test_dialog_lifecycles_close_reject_accept(self):
        # 1. InternetQualityDialog
        for action in ("close", "reject", "accept"):
            dlg = InternetQualityDialog(gateway_ip="127.0.0.1", is_dark=True)
            _APP.processEvents()
            getattr(dlg, action)()
            _APP.processEvents()
            self.assertIsNone(dlg.speed_worker)
            self.assertIsNone(dlg.worker)

        # 2. NmapDialog
        for action in ("close", "reject"):
            dlg = NmapDialog(target="127.0.0.1", hostname="localhost", is_dark=True)
            _APP.processEvents()
            getattr(dlg, action)()
            _APP.processEvents()
            self.assertIsNone(dlg.scan_thread)

        # 3. LLDPSwitchDialog
        for action in ("close", "reject"):
            dlg = LLDPSwitchDialog(gateway_ip="127.0.0.1", is_dark=True)
            _APP.processEvents()
            getattr(dlg, action)()
            _APP.processEvents()
            self.assertIsNone(dlg.sniffer_worker)
            self.assertIsNone(dlg.snmp_worker)
            self.assertIsNone(dlg.cable_worker)

        # 4. TracerouteDialog
        for action in ("close", "reject"):
            dlg = TracerouteDialog(target_ip="127.0.0.1", local_ip="127.0.0.1", gateway_ip="127.0.0.1", is_dark=False)
            _APP.processEvents()
            getattr(dlg, action)()
            _APP.processEvents()
            self.assertIsNone(dlg.worker)

        # 5. CableDiagnosticDialog
        for action in ("close", "reject"):
            dlg = CableDiagnosticDialog(initial_iface="lo", is_dark=True, initial_tab="cable")
            _APP.processEvents()
            getattr(dlg, action)()
            _APP.processEvents()
            self.assertIsNone(dlg.cable_worker)
            self.assertIsNone(dlg.wifi_worker)

        # 6. WifiDiagnosticDialog
        for action in ("close", "reject"):
            dlg = WifiDiagnosticDialog(is_dark=True)
            _APP.processEvents()
            getattr(dlg, action)()
            _APP.processEvents()
            self.assertIsNone(dlg.wifi_worker)

    def test_native_c_l2_sniffer_compiles_and_filters(self):
        c_path = os.path.join(PROJECT_ROOT, "native", "l2_sniffer.c")
        with open(c_path, "r", encoding="utf-8") as f:
            src = f.read()

        for token in (
            "0x88CC",
            "0xaa",
            "0x03",
            "0x0c",
            "0x20",
            "CLOCK_MONOTONIC",
            "sigaction",
            "--cable-test",
            "--arp-scan",
            "ARP_SCAN_DONE",
            "ETHTOOL_MSG_CABLE_TEST_ACT",
        ):
            self.assertIn(token, src)

        gcc = shutil.which("gcc")
        if gcc:
            with tempfile.TemporaryDirectory() as tmpdir:
                out_bin = os.path.join(tmpdir, "l2_sniffer_test")
                proc = subprocess.run(
                    [gcc, "-O2", "-Wall", "-Wextra", "-Werror", c_path, "-o", out_bin],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 0, f"gcc falhou:\n{proc.stderr}")

                tdr_probe = subprocess.run(
                    [out_bin, "--cable-test", "lo"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotIn("Linux headers lack", tdr_probe.stderr)
                self.assertIn(tdr_probe.returncode, (1, 6))

    def test_static_ast_and_repo_hygiene(self):
        moved_modules = {
            "config_paths", "version", "i18n", "oui_db", "scanner_engine", "cve_engine",
            "snmp_engine", "onvif_engine", "upnp_engine", "nmap_engine", "nmap_scripts_db",
            "nmap_scripts_i18n", "lldp_engine", "cable_diagnostic_engine", "wifi_diagnostic_engine",
            "network_guard_engine", "snapshot_engine", "watchdog_engine", "updater_engine",
            "ui_theme", "topology_widget", "switch_visual_widget", "interface_dialog",
            "internet_test_dialog", "nmap_dialog", "lldp_dialog", "cable_diagnostic_dialog",
            "wifi_diagnostic_dialog", "traceroute_dialog", "ssh_dialog", "video_config_dialog",
            "system_doctor_dialog", "manual_dialog",
        }

        py_files = [os.path.join(PROJECT_ROOT, "main.py")]
        for sub in ("core", "ui", "tests"):
            sub_dir = os.path.join(PROJECT_ROOT, sub)
            for fn in sorted(os.listdir(sub_dir)):
                if fn.endswith(".py"):
                    py_files.append(os.path.join(sub_dir, fn))

        bad_imports = []
        for path in py_files:
            with open(path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in moved_modules:
                            bad_imports.append(f"{os.path.relpath(path, PROJECT_ROOT)}:{node.lineno}:import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    if node.module in moved_modules:
                        bad_imports.append(f"{os.path.relpath(path, PROJECT_ROOT)}:{node.lineno}:from {node.module}")

        self.assertEqual(bad_imports, [], f"Imports legados sem pacote core./ui.: {bad_imports}")

        # Verifica ausência de caminhos pessoais hardcoded
        forbidden = "/home/" + "icaro"
        scan_dirs = ("core", "ui", "packaging", "docs", "tests")
        hits = []
        root_files = [os.path.join(PROJECT_ROOT, "main.py")]
        for d in scan_dirs:
            dpath = os.path.join(PROJECT_ROOT, d)
            for fn in sorted(os.listdir(dpath)):
                if fn.endswith((".py", ".md", ".sh", ".spec", ".iss", ".wxs")):
                    root_files.append(os.path.join(dpath, fn))

        for path in root_files:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                if forbidden in f.read():
                    hits.append(os.path.relpath(path, PROJECT_ROOT))

        self.assertEqual(hits, [], f"Caminhos pessoais hardcoded encontrados em: {hits}")

        # Garante que setcap não é aplicado em binários onefile PyInstaller (causa erro PYI /proc/<ppid>/exe)
        for rel_sh in ("instalar_linux.sh", os.path.join("packaging", "build_deb.sh")):
            with open(os.path.join(PROJECT_ROOT, rel_sh), "r", encoding="utf-8") as f:
                for lineno, line in enumerate(f, start=1):
                    if "setcap" in line and "cap_net_raw" in line and ("IPScanIGT" in line or "ip-scan-igt" in line):
                        self.fail(f"{rel_sh}:{lineno} aplica setcap ao binário PyInstaller: {line.strip()}")

    def test_tdr_no_fake_8m_and_hardware_parsers(self):
        # 1. Passivo não fabrica 8.0m mesmo em link 1000Mbps ativo
        with patch("core.cable_diagnostic_engine.platform.system", return_value="Linux"), \
             patch("core.cable_diagnostic_engine.subprocess.check_output", return_value="Speed: 1000Mb/s\nDuplex: Full\nLink detected: yes\n"):
            passive_res = diagnose_nic_cable("lo", gateway_ip="127.0.0.1", run_hardware_tdr=False)
        self.assertTrue(passive_res.link_up)
        self.assertEqual(passive_res.cable_length_m, 0.0)
        self.assertFalse(passive_res.tdr_performed)
        self.assertTrue(bool(passive_res.tdr_message))

        # 2. Parser nativo C (--cable-test)
        parsed_open = parse_native_tdr_output("TDR_PAIR:0:2\nTDR_LENGTH_CM:0:1420\nTDR_DONE\n")
        self.assertEqual(parsed_open["cable_length_m"], 14.2)
        self.assertEqual(parsed_open["pairs_state"].get("A"), "Aberto")
        self.assertEqual(parsed_open["pair_lengths_m"].get("A"), 14.2)

        parsed_ok = parse_native_tdr_output("TDR_PAIR:0:1\nTDR_PAIR:1:1\nTDR_DONE\n")
        self.assertEqual(parsed_ok["cable_length_m"], 0.0)
        self.assertEqual(parsed_ok["pairs_state"].get("A"), "Normal")

        # 3. Parser ethtool --cable-test
        parsed_ethtool = parse_ethtool_cable_test_output(
            "Cable test completed for device enp7s0.\n"
            "Pair A, fault length: 23.50m\n"
            "Pair A code Open Circuit\n"
        )
        self.assertEqual(parsed_ethtool["cable_length_m"], 23.5)
        self.assertEqual(parsed_ethtool["pairs_state"].get("A"), "Aberto")

        # 4. run_nic_hardware_tdr tratando ERROR_UNSUPPORTED e ERROR_PERMISSION
        with patch("core.cable_diagnostic_engine.platform.system", return_value="Linux"), \
             patch("core.lldp_engine.find_l2_sniffer_binary", return_value="/tmp/ipscan-l2-sniffer"), \
             patch("core.cable_diagnostic_engine.shutil.which", return_value=None):
            with patch(
                "core.cable_diagnostic_engine.subprocess.run",
                return_value=SimpleNamespace(returncode=6, stdout="", stderr="ERROR_UNSUPPORTED: Operation not supported"),
            ):
                unsup = run_nic_hardware_tdr("eth0")
            self.assertIs(unsup["supported"], False)
            self.assertEqual(unsup["cable_length_m"], 0.0)

            with patch(
                "core.cable_diagnostic_engine.subprocess.run",
                return_value=SimpleNamespace(returncode=1, stdout="", stderr="ERROR_PERMISSION: Operation not permitted"),
            ):
                perm = run_nic_hardware_tdr("eth0")
            self.assertTrue(perm["permission_error"])
            self.assertEqual(perm["cable_length_m"], 0.0)

        # 5. Parser Airoha /cableCur.xml ignora pares 0.0 na média
        airoha_tdr = _parse_airoha_cable_cur_xml("0,0&235,235,0,0&2,2,0,0&0")
        self.assertIsNotNone(airoha_tdr)
        self.assertEqual(airoha_tdr["cable_length_m"], 23.5)

        # 6. LLDPSwitchDialog.run_cable_test dispara CableDiagWorker real (não diagnose_nic_cable)
        dlg = LLDPSwitchDialog(gateway_ip="192.0.2.1", is_dark=True)
        try:
            _APP.processEvents()
            dlg.edit_switch_ip.setText("192.0.2.1")
            with patch("core.lldp_engine.CableDiagWorker.start") as mock_start, \
                 patch("core.cable_diagnostic_engine.diagnose_nic_cable") as mock_nic:
                dlg.run_cable_test(port_override=5)
                mock_start.assert_called_once()
                mock_nic.assert_not_called()
            self.assertIsNotNone(dlg.cable_worker)
            self.assertEqual(dlg.cable_worker.port_num, 5)
        finally:
            dlg.close()
            _APP.processEvents()

    def test_scan_ignores_stale_arp_cache_and_windows_unreachable_ping(self):
        from core.scanner_engine import (
            parse_active_arp_scan_output,
            probe_ping,
            read_arp_states,
            scan_single_ip,
        )

        local_info = {"ip": "192.168.10.10", "mac": "AA:BB:CC:DD:EE:01", "hostname": "pc-local"}
        stale_arp = {"192.168.10.50": "11:22:33:44:55:66"}

        # 1. Equipamento desligado presente no cache ARP do SO NÃO deve aparecer online (sem live_arp_map)
        with patch("core.scanner_engine.probe_ping", return_value=(False, -1.0, -1, "")), \
             patch("core.scanner_engine._lookup_fresh_reachable_mac", return_value=""):
            dead_no_live = scan_single_ip("192.168.10.50", stale_arp, local_info, live_arp_map=None)
        self.assertIsNone(dead_no_live)

        # 2. Equipamento desligado presente no cache ARP do SO NÃO deve aparecer online (com live_arp_map vazio)
        with patch("core.scanner_engine.probe_ping", return_value=(False, -1.0, -1, "")):
            dead_with_live = scan_single_ip("192.168.10.50", stale_arp, local_info, live_arp_map={})
        self.assertIsNone(dead_with_live)

        # 3. Host ligado com firewall bloqueando ICMP/TCP que respondeu à sonda ARP L2 ativa DEVE aparecer online
        live_map = {"192.168.10.55": ("DE:AD:BE:EF:00:55", 0.42)}
        with patch("core.scanner_engine.probe_ping", return_value=(False, -1.0, -1, "")), \
             patch("core.scanner_engine.scan_host_ports", return_value=[]), \
             patch("core.scanner_engine.probe_snmp", return_value=SimpleNamespace(enabled=False)), \
             patch("core.scanner_engine.probe_upnp_unicast", return_value=None), \
             patch("core.scanner_engine.resolve_netbios", return_value=("", "", "")), \
             patch("core.scanner_engine.resolve_mdns_or_llmnr", return_value=""), \
             patch("core.scanner_engine.socket.gethostbyaddr", side_effect=OSError()), \
             patch("core.scanner_engine.OUI_DB.lookup", return_value="VendorTest"), \
             patch("core.scanner_engine.OUI_DB.lookup_online", return_value=""):
            live_rec = scan_single_ip("192.168.10.55", {}, local_info, live_arp_map=live_map)
        self.assertIsNotNone(live_rec)
        self.assertTrue(live_rec.alive)
        self.assertEqual(live_rec.ping_method, "ARP-L2")
        self.assertEqual(live_rec.mac, "DE:AD:BE:EF:00:55")
        self.assertAlmostEqual(live_rec.rtt_ms, 0.42, places=2)

        # 4. Parser da saída --arp-scan exige ARP_SCAN_DONE
        self.assertIsNone(parse_active_arp_scan_output("ARP_ALIVE:192.168.10.55:DE:AD:BE:EF:00:55:0.42\n"))
        parsed = parse_active_arp_scan_output(
            "ARP_ALIVE:192.168.10.55:de:ad:be:ef:00:55:0.42\n"
            "ARP_SCAN_DONE\n"
        )
        self.assertEqual(parsed, {"192.168.10.55": ("DE:AD:BE:EF:00:55", 0.42)})

        # 5. Windows ping.exe com exit code 0 + "Host de destino inacessível" NÃO deve marcar vivo
        fake_win_unreachable = SimpleNamespace(
            returncode=0,
            stdout="Resposta de 192.168.10.10: Host de destino inacessível.\n",
            stderr="",
        )
        with patch("core.scanner_engine.subprocess.run", return_value=fake_win_unreachable), \
             patch("core.scanner_engine.socket.create_connection", side_effect=OSError("timeout")):
            alive_win, rtt_win, _, _ = probe_ping("192.168.10.99", timeout_ms=200, fallback_ports=[80])
        self.assertFalse(alive_win)
        self.assertEqual(rtt_win, -1.0)

        # 6. read_arp_states ignora FAILED/INCOMPLETE do ip neigh e Flags 0x0 do /proc/net/arp
        fake_neigh = (
            "192.168.10.1 dev eth0 lladdr aa:bb:cc:dd:ee:11 REACHABLE\n"
            "192.168.10.2 dev eth0 lladdr aa:bb:cc:dd:ee:22 FAILED\n"
            "192.168.10.3 dev eth0 INCOMPLETE\n"
        )
        fake_proc_arp = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.10.2     0x1         0x2         aa:bb:cc:dd:ee:22     *        eth0\n"
            "192.168.10.4     0x1         0x0         aa:bb:cc:dd:ee:44     *        eth0\n"
            "192.168.10.5     0x1         0x2         aa:bb:cc:dd:ee:55     *        eth0\n"
        )
        with patch("core.scanner_engine.IS_WINDOWS", False), \
             patch("core.scanner_engine.subprocess.check_output", return_value=fake_neigh), \
             patch("builtins.open", return_value=io.StringIO(fake_proc_arp)):
            states = read_arp_states(force_refresh=True)
        self.assertIn("192.168.10.1", states)
        self.assertEqual(states["192.168.10.1"], ("AA:BB:CC:DD:EE:11", "REACHABLE"))
        self.assertNotIn("192.168.10.2", states)
        self.assertNotIn("192.168.10.3", states)
        self.assertNotIn("192.168.10.4", states)
        self.assertIn("192.168.10.5", states)

        # 7. lookup_mac_for_ip encontra MAC recém-resolvido mesmo com cache global quente (<0.6s)
        from core.scanner_engine import lookup_mac_for_ip
        fresh_proc = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.111.149  0x1         0x2         5a:63:56:cc:c6:1a     *        enp8s0\n"
        )
        with patch("core.scanner_engine.IS_WINDOWS", False), \
             patch("core.scanner_engine.read_arp_table", return_value={"192.168.111.1": "44:6D:7F:64:FE:1E"}), \
             patch("builtins.open", return_value=io.StringIO(fresh_proc)):
            found_mac = lookup_mac_for_ip("192.168.111.149")
        self.assertEqual(found_mac, "5A:63:56:CC:C6:1A")


if __name__ == "__main__":
    unittest.main(verbosity=2)
