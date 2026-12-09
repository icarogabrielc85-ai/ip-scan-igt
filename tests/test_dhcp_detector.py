#!/usr/bin/env python3
"""
Testes unitários e de UI para o Detector de DHCP Intruso (Rogue DHCP Detector).
"""

import os
import socket
import struct
import sys
import tempfile
import unittest
from typing import Optional

from PyQt5.QtWidgets import QApplication

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

app = QApplication.instance()
if not app:
    app = QApplication(sys.argv)

from core.dhcp_detector_engine import (
    DHCP_MAGIC_COOKIE,
    DhcpDetectorStore,
    DhcpServerOffer,
    build_dhcp_discover,
    build_l2_dhcp_discover_frame,
    classify_dhcp_servers,
    format_lease_time,
    get_demo_dhcp_scan,
    ip_checksum,
    parse_dhcp_packet,
    parse_l2_dhcp_frame,
)
from ui.dhcp_detector_dialog import DhcpDetectorDialog


def _build_mock_dhcp_offer_bytes(
    xid: int,
    yiaddr: str = "192.168.111.150",
    server_id: str = "192.168.111.254",
    mask: str = "255.255.255.0",
    routers=None,
    dns=None,
    lease_sec: int = 7200,
    domain: str = "corp.local",
    tftp: str = "",
    bootfile: str = "",
) -> bytes:
    routers = routers if routers is not None else [server_id]
    dns = dns if dns is not None else [server_id, "1.1.1.1"]

    hdr = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        2,  # BOOTREPLY
        1,
        6,
        0,
        xid & 0xFFFFFFFF,
        0,
        0x8000,
        b"\x00\x00\x00\x00",
        socket.inet_aton(yiaddr),
        b"\x00\x00\x00\x00",
        b"\x00\x00\x00\x00",
        b"\x02\x49\x47\x01\x02\x03" + b"\x00" * 10,
        b"\x00" * 64,
        b"\x00" * 128,
    )
    opts = bytearray(DHCP_MAGIC_COOKIE)
    opts += b"\x35\x01\x02"  # Option 53 = DHCPOFFER
    opts += b"\x36\x04" + socket.inet_aton(server_id)
    opts += b"\x01\x04" + socket.inet_aton(mask)
    if routers:
        r_bytes = b"".join(socket.inet_aton(r) for r in routers)
        opts += struct.pack("!BB", 3, len(r_bytes)) + r_bytes
    if dns:
        d_bytes = b"".join(socket.inet_aton(d) for d in dns)
        opts += struct.pack("!BB", 6, len(d_bytes)) + d_bytes
    opts += b"\x33\x04" + struct.pack("!I", lease_sec)
    opts += b"\x3a\x04" + struct.pack("!I", lease_sec // 2)
    opts += b"\x3b\x04" + struct.pack("!I", (lease_sec * 7) // 8)
    if domain:
        db = domain.encode("utf-8")
        opts += struct.pack("!BB", 15, len(db)) + db
    if tftp:
        tb = tftp.encode("utf-8")
        opts += struct.pack("!BB", 66, len(tb)) + tb
    if bootfile:
        bb = bootfile.encode("utf-8")
        opts += struct.pack("!BB", 67, len(bb)) + bb
    opts += b"\xff"
    pkt = bytearray(hdr + opts)
    if len(pkt) < 300:
        pkt.extend(b"\x00" * (300 - len(pkt)))
    return bytes(pkt)


def _wrap_in_l2_frame(
    dhcp_payload: bytes,
    src_mac: bytes = b"\xDC\x9F\xDB\x12\x4A\x01",
    src_ip: str = "192.168.111.254",
    vlan_id: Optional[int] = None,
) -> bytes:
    udp = struct.pack("!HHHH", 67, 68, 8 + len(dhcp_payload), 0)
    ip0 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + 8 + len(dhcp_payload),
        1234,
        0,
        64,
        socket.IPPROTO_UDP,
        0,
        socket.inet_aton(src_ip),
        b"\xff\xff\xff\xff",
    )
    csum = ip_checksum(ip0)
    ip_hdr = ip0[:10] + struct.pack("!H", csum) + ip0[12:]
    if vlan_id is not None:
        eth = b"\xff" * 6 + src_mac + struct.pack("!HH", 0x8100, vlan_id) + struct.pack("!H", 0x0800)
    else:
        eth = b"\xff" * 6 + src_mac + struct.pack("!H", 0x0800)
    return eth + ip_hdr + udp + dhcp_payload


class TestDhcpDetector(unittest.TestCase):

    def test_build_and_parse_dhcp_packet_and_l2_frame(self):
        xid = 0x1A2B3C4D
        mac = bytes.fromhex("024947112233")
        disc = build_dhcp_discover(xid=xid, chaddr=mac)
        self.assertGreaterEqual(len(disc), 300)
        self.assertEqual(disc[0], 1)
        self.assertEqual(disc[236:240], DHCP_MAGIC_COOKIE)

        l2_disc = build_l2_dhcp_discover_frame(mac, xid=xid)
        self.assertGreaterEqual(len(l2_disc), 342)
        self.assertEqual(l2_disc[12:14], b"\x08\x00")

        raw_offer = _build_mock_dhcp_offer_bytes(
            xid=xid,
            yiaddr="192.168.111.180",
            server_id="192.168.111.254",
            lease_sec=7200,
            domain="igt.lan",
        )
        offer = parse_dhcp_packet(raw_offer, src_ip="192.168.111.254", src_mac="DC:9F:DB:12:4A:01", response_ms=4.2)
        self.assertIsNotNone(offer)
        self.assertEqual(offer.server_ip, "192.168.111.254")
        self.assertEqual(offer.offered_ip, "192.168.111.180")
        self.assertEqual(offer.subnet_mask, "255.255.255.0")
        self.assertEqual(offer.routers, ["192.168.111.254"])
        self.assertEqual(offer.dns_servers, ["192.168.111.254", "1.1.1.1"])
        self.assertEqual(offer.domain_name, "igt.lan")
        self.assertEqual(offer.lease_time_sec, 7200)
        self.assertEqual(offer.renewal_t1_sec, 3600)
        self.assertEqual(format_lease_time(7200), "2h")

        # L2 frame with 802.1Q VLAN tag and off-subnet rogue IP still extracts exact Ethernet MAC
        rogue_payload = _build_mock_dhcp_offer_bytes(
            xid=xid,
            yiaddr="192.168.0.105",
            server_id="192.168.0.1",
            routers=["192.168.0.1"],
            dns=["192.168.0.1"],
        )
        l2_frame = _wrap_in_l2_frame(rogue_payload, src_mac=bytes.fromhex("C025E944128A"), src_ip="192.168.0.1", vlan_id=10)
        l2_offer = parse_l2_dhcp_frame(l2_frame, expected_xid=xid, response_ms=3.1)
        self.assertIsNotNone(l2_offer)
        self.assertEqual(l2_offer.src_mac, "C0:25:E9:44:12:8A")
        self.assertEqual(l2_offer.server_ip, "192.168.0.1")
        self.assertEqual(l2_offer.offered_ip, "192.168.0.105")

    def test_store_persistence_and_classification(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "dhcp_detector.json")
            store = DhcpDetectorStore(storage_path=db_path)
            store.add_authorized("192.168.111.254", mac="DC:9F:DB:12:4A:01", label="Core Router", subnet="192.168.111.0/24")

            reloaded = DhcpDetectorStore(storage_path=db_path)
            self.assertEqual(len(reloaded.authorized_servers), 1)
            self.assertIsNotNone(reloaded.find_authorized("192.168.111.254", "dc:9f:db:12:4a:01"))

            # 1. Single healthy whitelisted server
            legit = DhcpServerOffer(
                server_ip="192.168.111.254",
                src_ip="192.168.111.254",
                src_mac="DC:9F:DB:12:4A:01",
                offered_ip="192.168.111.120",
                subnet_mask="255.255.255.0",
                routers=["192.168.111.254"],
            )
            verdict, _ = classify_dhcp_servers(
                [legit],
                store=reloaded,
                local_ip="192.168.111.46",
                local_cidr="24",
                local_gateway="192.168.111.254",
            )
            self.assertEqual(verdict, "HEALTHY")
            self.assertEqual(legit.status, "AUTHORIZED")

            # 2. Rogue off-subnet router added alongside legitimate DHCP
            rogue = DhcpServerOffer(
                server_ip="192.168.0.1",
                src_ip="192.168.0.1",
                src_mac="C0:25:E9:44:12:8A",
                offered_ip="192.168.0.102",
                subnet_mask="255.255.255.0",
                routers=["192.168.0.1"],
            )
            verdict, _ = classify_dhcp_servers(
                [legit, rogue],
                store=reloaded,
                local_ip="192.168.111.46",
                local_cidr="24",
                local_gateway="192.168.111.254",
            )
            self.assertEqual(verdict, "ROGUE_DETECTED")
            self.assertEqual(legit.status, "AUTHORIZED")
            self.assertEqual(rogue.status, "ROGUE")

            # 3. MAC spoofing on whitelisted server IP
            spoofed = DhcpServerOffer(
                server_ip="192.168.111.254",
                src_ip="192.168.111.254",
                src_mac="AA:BB:CC:DD:EE:FF",
                offered_ip="192.168.111.200",
                subnet_mask="255.255.255.0",
                routers=["192.168.111.254"],
            )
            verdict, _ = classify_dhcp_servers(
                [spoofed],
                store=reloaded,
                local_ip="192.168.111.46",
                local_cidr="24",
                local_gateway="192.168.111.254",
            )
            self.assertEqual(verdict, "ROGUE_DETECTED")
            self.assertEqual(spoofed.status, "ROGUE")

            # 4. PXE/TFTP unexpected option without whitelist -> SUSPICIOUS
            empty_store = DhcpDetectorStore(storage_path=os.path.join(tmpdir, "empty.json"))
            pxe_srv = DhcpServerOffer(
                server_ip="192.168.111.254",
                src_ip="192.168.111.254",
                src_mac="DC:9F:DB:12:4A:01",
                offered_ip="192.168.111.120",
                routers=["192.168.111.254"],
                tftp_server="192.168.111.66",
                bootfile_name="pxelinux.0",
            )
            verdict, _ = classify_dhcp_servers(
                [pxe_srv],
                store=empty_store,
                local_ip="192.168.111.46",
                local_cidr="24",
                local_gateway="192.168.111.254",
            )
            self.assertEqual(pxe_srv.status, "SUSPICIOUS")
            self.assertEqual(verdict, "MULTIPLE_SERVERS")

            self.assertTrue(reloaded.remove_authorized(ip="192.168.111.254"))
            self.assertEqual(len(reloaded.authorized_servers), 0)

    def test_dialog_ui_dark_light_demo_and_whitelist_actions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = DhcpDetectorStore(storage_path=os.path.join(tmpdir, "ui_dhcp.json"))
            for dark in (True, False):
                dlg = DhcpDetectorDialog(
                    initial_iface="lo",
                    local_info={"name": "lo", "ip": "192.168.111.46", "cidr": "24", "gateway": "192.168.111.254"},
                    is_dark=dark,
                    store=store,
                )
                try:
                    dlg.run_demo_simulation()
                    self.assertEqual(dlg.servers_table.rowCount(), 2)
                    self.assertIn("INTRUSO", dlg.servers_table.item(0, 0).text())
                    self.assertEqual(dlg.kpi_total_val.text(), "2")
                    self.assertEqual(dlg.kpi_rogue_val.text(), "1")

                    # Select second server and authorize it in store
                    dlg.servers_table.selectRow(1)
                    dlg.authorize_selected_server()
                    self.assertGreaterEqual(len(store.authorized_servers), 1)
                    self.assertGreaterEqual(dlg.whitelist_table.rowCount(), 1)
                finally:
                    dlg.close()
                    dlg.deleteLater()

    def test_demo_simulation_adapts_to_any_subnet(self):
        scenarios = [
            ("eth0", "10.1.0.21", "16", ""),
            ("eth0", "192.168.0.50", "24", "192.168.0.1"),
            ("eth0", "192.168.111.46", "24", "192.168.111.254"),
            ("eth0", "172.16.5.10", "24", "172.16.5.1"),
        ]
        for iface, ip, cidr, gw in scenarios:
            res = get_demo_dhcp_scan(iface=iface, local_ip=ip, local_cidr=cidr, local_gateway=gw)
            self.assertEqual(res.verdict, "ROGUE_DETECTED", f"Falhou em {ip}/{cidr}")
            self.assertEqual(len(res.servers), 2)
            self.assertEqual(res.servers[0].status, "ROGUE")
            self.assertEqual(res.servers[1].status, "AUTHORIZED")
            self.assertEqual(sum(1 for s in res.servers if s.status in ("ROGUE", "SUSPICIOUS")), 1)


if __name__ == "__main__":
    unittest.main()
