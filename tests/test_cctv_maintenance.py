#!/usr/bin/env python3
"""Testes automatizados de manutenção e recuperação CFTV (ISAPI, ONVIF, SADP, Hardware)."""

import base64
import http.server
import os
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QApplication

from core.cctv_discovery_engine import CctvDevice, parse_sadp_xml
from core.cctv_maintenance_engine import (
    HARDWARE_RECOVERY_GUIDES,
    build_hikvision_recovery_xml,
    build_sadp_get_encrypt_xml,
    build_sadp_reset_password_xml,
    build_sadp_update_xml,
    build_support_dossier_text,
    build_wsse_header,
    export_recovery_bundle,
    format_sadp_mac,
    isapi_factory_reset,
    onvif_factory_reset,
    parse_isapi_response_status,
    parse_onvif_fault,
    parse_sadp_operation_response,
)
from ui.cctv_discovery_dialog import CctvDiscoveryDialog


class _MockCameraHandler(http.server.BaseHTTPRequestHandler):
    requests_log = []
    use_fallback_404 = False
    force_onvif_fault = False

    def log_message(self, format, *args):
        return

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="ignore")
        auth = self.headers.get("Authorization", "")
        _MockCameraHandler.requests_log.append(("PUT", self.path, auth, body))

        if not auth:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Camera"')
            self.end_headers()
            return

        if _MockCameraHandler.use_fallback_404 and "/ISAPI/System/factoryReset" in self.path:
            self.send_response(404)
            self.end_headers()
            return

        resp_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<ResponseStatus version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">'
            "<requestURL>/ISAPI/System/factoryReset</requestURL>"
            "<statusCode>1</statusCode>"
            "<statusString>OK</statusString>"
            "<subStatusCode>ok</subStatusCode>"
            "</ResponseStatus>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(resp_xml)))
        self.end_headers()
        self.wfile.write(resp_xml)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="ignore")
        _MockCameraHandler.requests_log.append(("POST", self.path, "", body))

        if "GetSystemDateAndTime" in body:
            resp = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
                'xmlns:tt="http://www.onvif.org/ver10/schema">'
                "<s:Body><tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
                "<tt:UTCDateTime><tt:Time><tt:Hour>12</tt:Hour><tt:Minute>0</tt:Minute><tt:Second>0</tt:Second></tt:Time>"
                "<tt:Date><tt:Year>2026</tt:Year><tt:Month>11</tt:Month><tt:Day>30</tt:Day></tt:Date></tt:UTCDateTime>"
                "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse></s:Body></s:Envelope>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/soap+xml")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
            return

        if _MockCameraHandler.force_onvif_fault:
            fault = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
                "<s:Body><s:Fault><s:Reason><s:Text xml:lang=\"en\">Not Authorized</s:Text></s:Reason></s:Fault></s:Body>"
                "</s:Envelope>"
            ).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/soap+xml")
            self.send_header("Content-Length", str(len(fault)))
            self.end_headers()
            self.wfile.write(fault)
            return

        resp = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
            "<s:Body><tds:SetSystemFactoryDefaultResponse/></s:Body></s:Envelope>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/soap+xml")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


class TestCctvMaintenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(sys.argv)
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCameraHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _MockCameraHandler.requests_log.clear()
        _MockCameraHandler.use_fallback_404 = False
        _MockCameraHandler.force_onvif_fault = False

    def test_isapi_basic_and_full_reset(self):
        res_basic = isapi_factory_reset("127.0.0.1", mode="basic", port=self.port, username="admin", password="secret")
        self.assertTrue(res_basic.ok, res_basic.message)
        self.assertIn("/ISAPI/System/factoryReset?mode=basic", _MockCameraHandler.requests_log[-1][1])
        expected_auth = "Basic " + base64.b64encode(b"admin:secret").decode("ascii")
        self.assertEqual(_MockCameraHandler.requests_log[-1][2], expected_auth)

        _MockCameraHandler.use_fallback_404 = True
        res_full = isapi_factory_reset("127.0.0.1", mode="full", port=self.port, username="admin", password="secret")
        self.assertTrue(res_full.ok, res_full.message)
        self.assertIn("/ISAPI/System/factoryDefault?mode=full", _MockCameraHandler.requests_log[-1][1])

        sc, ss, sub = parse_isapi_response_status("<ResponseStatus><statusCode>7</statusCode><statusString>Reboot Required</statusString><subStatusCode>ok</subStatusCode></ResponseStatus>")
        self.assertEqual((sc, ss, sub), (7, "Reboot Required", "ok"))

    def test_onvif_factory_reset_and_fault(self):
        res = onvif_factory_reset(
            "127.0.0.1",
            factory_default="Hard",
            port=self.port,
            xaddrs=f"http://127.0.0.1:{self.port}/onvif/device_service",
            username="admin",
            password="123",
        )
        self.assertTrue(res.ok, res.message)
        last_body = _MockCameraHandler.requests_log[-1][3]
        self.assertIn("<tds:FactoryDefault>Hard</tds:FactoryDefault>", last_body)
        self.assertIn("PasswordDigest", last_body)

        _MockCameraHandler.force_onvif_fault = True
        res_fault = onvif_factory_reset("127.0.0.1", factory_default="Soft", port=self.port, username="admin", password="wrong")
        self.assertFalse(res_fault.ok)
        self.assertIn("Not Authorized", res_fault.message)

        wsse = build_wsse_header("admin", "pass123")
        self.assertIn("wsse:UsernameToken", wsse)
        self.assertEqual(parse_onvif_fault("<Fault><Reason><Text>Bad Auth</Text></Reason></Fault>"), "Bad Auth")

    def test_sadp_multicast_builders_and_parsers(self):
        self.assertEqual(format_sadp_mac("00:12:42:46:8F:C8"), "00-12-42-46-8f-c8")

        uid, update_bytes = build_sadp_update_xml(
            mac="00:12:42:46:8F:C8",
            new_ip="192.168.10.50",
            new_mask="255.255.255.0",
            new_gateway="192.168.10.1",
            password="Admin123",
            http_port=8080,
            cmd_port=8000,
            dhcp=False,
            req_uuid="TEST-UPD-1",
        )
        self.assertEqual(uid, "TEST-UPD-1")
        root = ET.fromstring(update_bytes.decode("utf-8"))
        self.assertEqual(root.findtext("Types"), "update")
        self.assertEqual(root.findtext("MAC"), "00-12-42-46-8f-c8")
        self.assertEqual(root.findtext("IPv4Address"), "192.168.10.50")
        self.assertEqual(root.findtext("HttpPort"), "8080")
        self.assertEqual(root.findtext("DHCP"), "false")

        _, enc_bytes = build_sadp_get_encrypt_xml("00:12:42:46:8F:C8", req_uuid="TEST-ENC-1")
        self.assertIn(b"<Types>getencryptstring</Types>", enc_bytes)

        _, rst_bytes = build_sadp_reset_password_xml("00:12:42:46:8F:C8", "KEY-999", "NovaSenha123")
        self.assertIn(b"<Types>reset</Types>", rst_bytes)
        self.assertIn(b"<Code>KEY-999</Code>", rst_bytes)

        parsed = parse_sadp_operation_response(
            "<ProbeMatch><Uuid>TEST-UPD-1</Uuid><Types>update</Types><MAC>00-12-42-46-8f-c8</MAC><Result>success</Result></ProbeMatch>"
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["Result"], "success")

        # Verificar campos adicionais no parse_sadp_xml
        dev = parse_sadp_xml(
            "<ProbeMatch><MAC>00-12-42-46-8f-c8</MAC><IPv4Address>192.168.1.64</IPv4Address>"
            "<DeviceSN>SN-TEST-01</DeviceSN><EncryptString>ENC-ABC-123</EncryptString></ProbeMatch>"
        )
        self.assertIsNotNone(dev)
        self.assertEqual(dev.encrypt_string, "ENC-ABC-123")

    def test_recovery_export_and_hardware_guides(self):
        dev = CctvDevice(
            mac="00:12:42:46:8F:C8",
            ip="192.168.1.64",
            vendor="Hikvision",
            model="DS-2CD2043G2-I",
            serial="DS-2CD2043G2-I20260101AAWR123456789",
            firmware="V5.7.10",
            boot_time="2026-11-30 10:00:00",
            encrypt_string="CHALLENGE-XYZ",
        )
        xml_out = build_hikvision_recovery_xml(dev)
        root = ET.fromstring(xml_out)
        self.assertEqual(root.tag, "ExportFile")
        self.assertEqual(root.findtext("EncryptString"), "CHALLENGE-XYZ")

        dossier = build_support_dossier_text(dev)
        self.assertIn("DS-2CD2043G2-I20260101AAWR123456789", dossier)
        self.assertIn("CHALLENGE-XYZ", dossier)

        with tempfile.TemporaryDirectory() as tmpdir:
            xml_path = os.path.join(tmpdir, "rec.xml")
            txt_path = os.path.join(tmpdir, "rec.txt")
            self.assertTrue(export_recovery_bundle(dev, xml_path, fmt="xml").ok)
            self.assertTrue(export_recovery_bundle(dev, txt_path, fmt="txt").ok)
            self.assertTrue(os.path.isfile(xml_path))
            self.assertTrue(os.path.isfile(txt_path))

        self.assertGreaterEqual(len(HARDWARE_RECOVERY_GUIDES), 4)
        for guide in HARDWARE_RECOVERY_GUIDES.values():
            self.assertTrue(guide["physical_button_steps"])
            self.assertTrue(guide["board_jumper_steps"])
            self.assertTrue(guide["tftp_recovery_steps"])
            self.assertTrue(guide["spi_uart_steps"])

    def test_dialog_5_tabs_and_autofill(self):
        dlg = CctvDiscoveryDialog(initial_iface="", is_dark=True, auto_scan=False)
        try:
            self.assertEqual(dlg.tabs.count(), 5)
            self.assertTrue(dlg.chk_proto_sadp.isChecked())
            self.assertTrue(dlg.chk_proto_onvif.isChecked())

            dev = CctvDevice(
                ip="10.99.0.50",
                mask="255.255.255.0",
                gateway="10.99.0.1",
                mac="00:12:42:46:8F:C8",
                model="DS-2CD3T20D",
                serial="SN-AUTO-1",
                protocol="SADP + ONVIF",
                http_port=8080,
                cmd_port=8000,
                xaddrs="http://10.99.0.50:8080/onvif/device_service",
                encrypt_string="ENC-AUTO-99",
                in_subnet=False,
            )
            dlg._on_scan_finished([dev], "")
            dlg.table.selectRow(0)
            QApplication.processEvents()

            self.assertEqual(dlg.txt_mcast_mac.text(), "00:12:42:46:8F:C8")
            self.assertEqual(dlg.txt_mcast_ip.text(), "10.99.0.50")
            self.assertEqual(dlg.txt_reset_ip.text(), "10.99.0.50")
            self.assertEqual(dlg.txt_reset_xaddrs.text(), "http://10.99.0.50:8080/onvif/device_service")
            self.assertEqual(dlg.txt_rec_serial.text(), "SN-AUTO-1")
            self.assertEqual(dlg.txt_rec_encrypt.text(), "ENC-AUTO-99")

            # Testar troca de fabricante na aba Hardware e timer
            dlg.cmb_hw_brand.setCurrentIndex(1)
            self.assertIn("Intelbras", dlg.txt_hw_guide.toPlainText())
            dlg._on_toggle_hw_timer()
            self.assertTrue(dlg._hw_timer.isActive())
            dlg._on_toggle_hw_timer()
            self.assertFalse(dlg._hw_timer.isActive())
        finally:
            dlg.close()
            dlg.deleteLater()
            QApplication.processEvents()

    def test_discovery_table_sorting_and_column_organization(self):
        dlg = CctvDiscoveryDialog(initial_iface="", is_dark=True, auto_scan=False)
        try:
            devs = [
                CctvDevice(ip="192.168.1.108", mac="AA:BB:CC:00:00:03", model="VIP-Z", serial="SN-300", protocol="DHDiscover", http_port=8080, in_subnet=True),
                CctvDevice(ip="192.168.1.9", mac="AA:BB:CC:00:00:01", model="Cam-A", serial="SN-100", protocol="SADP", http_port=80, in_subnet=False),
                CctvDevice(ip="192.168.1.64", mac="AA:BB:CC:00:00:02", model="DS-M", serial="SN-200", protocol="ONVIF", http_port=81, in_subnet=True),
            ]
            dlg._on_scan_finished(devs, "")

            # Padrão: IP numérico crescente (9 -> 64 -> 108)
            ips_asc = [dlg.table.item(r, 2).text() for r in range(3)]
            self.assertEqual(ips_asc, ["192.168.1.9", "192.168.1.64", "192.168.1.108"])

            # Clicar no cabeçalho de IP novamente -> alterna para Decrescente (108 -> 64 -> 9)
            dlg._on_table_header_clicked(2)
            ips_desc = [dlg.table.item(r, 2).text() for r in range(3)]
            self.assertEqual(ips_desc, ["192.168.1.108", "192.168.1.64", "192.168.1.9"])
            self.assertEqual(dlg.btn_sort_order.text(), "▼ Decrescente")
            self.assertIn("Classificando por: IP da Câmera (Decrescente", dlg.lbl_status.text())

            # Selecionar linha 0 após ordenação decrescente deve preencher abas com 192.168.1.108
            dlg.table.selectRow(0)
            QApplication.processEvents()
            self.assertEqual(dlg.txt_mcast_ip.text(), "192.168.1.108")
            self.assertEqual(dlg.txt_rec_serial.text(), "SN-300")

            # Ordenar por Modelo (col 6) crescente e decrescente via combo/botão
            dlg.cmb_sort_col.setCurrentIndex(6)
            dlg._toggle_sort_order()  # agora crescente
            models_asc = [dlg.table.item(r, 6).text() for r in range(3)]
            self.assertEqual(models_asc, ["Cam-A", "DS-M", "VIP-Z"])

            # Ordenar por Status IP (col 0), MAC (col 5), Serial (col 7), Portas (col 9)
            dlg.sort_devices(5, Qt.DescendingOrder)
            self.assertEqual(dlg.table.item(0, 5).text(), "AA:BB:CC:00:00:03")
            dlg.sort_devices(7, Qt.AscendingOrder)
            self.assertEqual(dlg.table.item(0, 7).text(), "SN-100")
            dlg.sort_devices(0, Qt.AscendingOrder)
            self.assertEqual(dlg.table.item(0, 2).text(), "192.168.1.9")
            dlg.sort_devices(9, Qt.DescendingOrder)
            self.assertEqual(dlg.table.item(0, 2).text(), "192.168.1.108")

            # Organização de colunas (reordenável, ocultar/exibir, restaurar padrão)
            hdr = dlg.table.horizontalHeader()
            self.assertTrue(hdr.sectionsMovable())
            dlg.table.setColumnHidden(4, True)
            hdr.moveSection(0, 3)
            dlg.reset_columns_layout()
            self.assertFalse(dlg.table.isColumnHidden(4))
            self.assertEqual(hdr.visualIndex(0), 0)
            self.assertEqual(dlg.cmb_sort_col.currentIndex(), 2)
            self.assertEqual(dlg.btn_sort_order.text(), "▲ Crescente")
        finally:
            dlg.close()
            dlg.deleteLater()
            QApplication.processEvents()


if __name__ == "__main__":
    unittest.main()
