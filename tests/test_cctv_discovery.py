#!/usr/bin/env python3
"""Testes automatizados da descoberta CFTV em Camada 2 (SADP / Dahua / ONVIF)."""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from PyQt5.QtWidgets import QApplication

from core.cctv_discovery_engine import (
    CctvDevice,
    cctv_device_to_host_record,
    is_ip_in_subnet,
    normalize_mac,
    parse_dahua_packet,
    parse_l2_cctv_line,
    parse_onvif_probe_match,
    parse_sadp_xml,
)
from ui.cctv_discovery_dialog import CctvDiscoveryDialog


SAMPLE_SADP_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    "<ProbeMatch>"
    "<Uuid>TEST-UUID-01</Uuid>"
    "<Types>inquiry</Types>"
    "<DeviceType>21056</DeviceType>"
    "<DeviceDescription>DS-2CD3T20D-I3</DeviceDescription>"
    "<DeviceSN>DS-2CD3T20D-I320160428AAWR591940669</DeviceSN>"
    "<CommandPort>8000</CommandPort>"
    "<HttpPort>80</HttpPort>"
    "<MAC>00-12-42-46-8f-c8</MAC>"
    "<IPv4Address>192.168.1.64</IPv4Address>"
    "<IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>"
    "<IPv4Gateway>192.168.1.1</IPv4Gateway>"
    "<DHCP>false</DHCP>"
    "<Activated>true</Activated>"
    "<SoftwareVersion>V5.3.9build 160613</SoftwareVersion>"
    "<AnalogChannelNum>0</AnalogChannelNum>"
    "<DigitalChannelNum>1</DigitalChannelNum>"
    "</ProbeMatch>"
)

SAMPLE_ONVIF_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
    "<SOAP-ENV:Body><d:ProbeMatches><d:ProbeMatch>"
    "<d:Scopes>onvif://www.onvif.org/name/VIP-1230-B onvif://www.onvif.org/hardware/Intelbras</d:Scopes>"
    "<d:XAddrs>http://10.20.30.40:8080/onvif/device_service</d:XAddrs>"
    "</d:ProbeMatch></d:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>"
)


class TestCctvDiscovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(sys.argv)

    def test_parse_sadp_xml_and_ignore_outgoing_probe(self):
        probe_only = '<?xml version="1.0"?><Probe><Uuid>X</Uuid><Types>inquiry</Types></Probe>'
        self.assertIsNone(parse_sadp_xml(probe_only))

        dev = parse_sadp_xml(SAMPLE_SADP_XML, source_ip="192.168.1.64", via_l2_raw=True)
        self.assertIsNotNone(dev)
        self.assertEqual(dev.protocol, "SADP")
        self.assertEqual(dev.ip, "192.168.1.64")
        self.assertEqual(dev.mask, "255.255.255.0")
        self.assertEqual(dev.gateway, "192.168.1.1")
        self.assertEqual(dev.mac, "00:12:42:46:8F:C8")
        self.assertEqual(dev.model, "DS-2CD3T20D-I3")
        self.assertEqual(dev.http_port, 80)
        self.assertEqual(dev.cmd_port, 8000)
        self.assertFalse(dev.dhcp)
        self.assertTrue(dev.activated)
        self.assertTrue(dev.via_l2_raw)

    def test_parse_dahua_packet(self):
        outgoing = b"\x20\x00\x00\x00DHIP" + b"\x00" * 24 + b'{"method":"DHDiscover.search","params":{"mac":"","uni":1}}\n'
        self.assertIsNone(parse_dahua_packet(outgoing))

        body = json.dumps({
            "method": "client.notifyDevInfo",
            "params": {
                "mac": "3c:ef:8c:11:22:33",
                "deviceInfo": {
                    "DeviceType": "VIP 3230 B G2",
                    "Vendor": "Intelbras",
                    "SerialNo": "SN-INT-998877",
                    "Version": "2.800.00IB",
                    "HttpPort": 80,
                    "Port": 37777,
                    "Init": 1,
                    "IPv4Address": {
                        "IPAddress": "172.16.50.10",
                        "SubnetMask": "255.255.255.0",
                        "DefaultGateway": "172.16.50.1",
                        "DhcpEnable": False,
                    },
                },
            },
        }).encode("utf-8")
        pkt = struct.pack("<I4sIIIIII", 32, b"DHIP", 0, 1, len(body), 0, len(body), 0) + body
        dev = parse_dahua_packet(pkt, source_ip="172.16.50.10", via_l2_raw=True)
        self.assertIsNotNone(dev)
        self.assertEqual(dev.protocol, "DHDiscover")
        self.assertEqual(dev.vendor, "Intelbras")
        self.assertEqual(dev.ip, "172.16.50.10")
        self.assertEqual(dev.mac, "3C:EF:8C:11:22:33")
        self.assertEqual(dev.cmd_port, 37777)
        self.assertTrue(dev.activated)

    def test_parse_onvif_and_l2_hex_line(self):
        onv = parse_onvif_probe_match(SAMPLE_ONVIF_XML, source_ip="10.20.30.40", src_mac="aa-bb-cc-dd-ee-ff")
        self.assertIsNotNone(onv)
        self.assertEqual(onv.ip, "10.20.30.40")
        self.assertEqual(onv.http_port, 8080)
        self.assertEqual(onv.mac, "AA:BB:CC:DD:EE:FF")
        self.assertIn("VIP-1230-B", onv.model)

        hex_payload = SAMPLE_SADP_XML.encode("utf-8").hex()
        line = f"CCTV_PKT:00:12:42:46:8f:c8:192.168.1.64:37020:37020:{hex_payload}"
        l2_dev = parse_l2_cctv_line(line)
        self.assertIsNotNone(l2_dev)
        self.assertTrue(l2_dev.via_l2_raw)
        self.assertEqual(l2_dev.ip, "192.168.1.64")
        self.assertEqual(normalize_mac("0012.4246.8fc8"), "00:12:42:46:8F:C8")

    def test_subnet_check_and_host_record_mapping(self):
        self.assertTrue(is_ip_in_subnet("192.168.111.201", "192.168.111.46", "24"))
        self.assertFalse(is_ip_in_subnet("192.168.1.64", "192.168.111.46", "24"))
        self.assertFalse(is_ip_in_subnet("192.168.1.64", "", "24"))

        dev = CctvDevice(
            mac="00:12:42:46:8F:C8",
            ip="192.168.1.64",
            mask="255.255.255.0",
            gateway="192.168.1.1",
            vendor="Hikvision",
            model="DS-2CD3T20D-I3",
            serial="SN123",
            firmware="V5.3.9",
            protocol="SADP",
            in_subnet=False,
            via_l2_raw=True,
        )
        rec = cctv_device_to_host_record(dev)
        self.assertTrue(rec.alive)
        self.assertEqual(rec.ip, "192.168.1.64")
        self.assertIn("FORA DA FAIXA", rec.comment)
        self.assertTrue(any(r.title == "RTSP" for r in rec.resources))

    def test_native_c_compiles_with_discover_cctv(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc não encontrado")
        c_src = os.path.join(PROJECT_ROOT, "native", "l2_sniffer.c")
        with tempfile.TemporaryDirectory() as tmpd:
            out_bin = os.path.join(tmpd, "l2_sniffer_test")
            res = subprocess.run(
                [gcc, "-O2", "-Wall", "-Wextra", "-Werror", c_src, "-o", out_bin],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            arg_err = subprocess.run(
                [out_bin, "--discover-cctv", ""],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(arg_err.returncode, 0)

    def test_dialog_filtering_and_send_signal(self):
        dlg = CctvDiscoveryDialog(initial_iface="", is_dark=True, auto_scan=False)
        emitted = []
        dlg.devices_added_to_main.connect(emitted.append)

        devs = [
            CctvDevice(ip="192.168.1.64", mac="00:12:42:00:00:01", model="Cam Out", protocol="SADP", in_subnet=False, via_l2_raw=True),
            CctvDevice(ip="192.168.111.201", mac="00:12:42:46:8F:C8", model="DS-2CD3T20D-I3", protocol="SADP", in_subnet=True, via_l2_raw=True),
        ]
        dlg._on_scan_finished(devs, "")
        self.assertEqual(dlg.table.rowCount(), 2)

        dlg.chk_out_of_subnet.setChecked(True)
        self.assertEqual(dlg.table.rowCount(), 1)
        self.assertEqual(dlg.table.item(0, 2).text(), "192.168.1.64")

        dlg.send_to_main_table()
        self.assertEqual(len(emitted), 1)
        self.assertEqual(len(emitted[0]), 1)
        self.assertEqual(emitted[0][0].ip, "192.168.1.64")
        dlg.reject()
        dlg.deleteLater()


if __name__ == "__main__":
    unittest.main()
