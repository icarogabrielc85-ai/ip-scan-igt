#!/usr/bin/env python3
"""
Motor de Detecção de Servidores DHCP Intrusos (Rogue DHCP Detector) — IP Scan IGT.

Envia sondas RFC 2131/2132 DHCPDISCOVER (com MAC sintético administrado localmente para
não afetar o lease ativo da máquina) via UDP porta 68 ou socket L2 AF_PACKET (com
elevação Polkit/pkexec quando necessário no Linux), coleta todos os DHCPOFFER
respondendo na rede, enriquece com fabricante (OUI), compara com a Whitelist e com a
sub-rede local para identificar roteadores invasores, spoofing de MAC e opções PXE/TFTP.
"""

import ipaddress
import json
import os
import random
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from PyQt5.QtCore import QThread, pyqtSignal

from core.config_paths import build_clean_subprocess_env, get_config_file
from core.oui_db import OuiDatabase

IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"
DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
DHCP_DETECTOR_FILE = get_config_file("dhcp_detector.json")

_DHCP_MSG_TYPE_NAMES = {
    1: "DHCPDISCOVER",
    2: "DHCPOFFER",
    3: "DHCPREQUEST",
    4: "DHCPDECLINE",
    5: "DHCPACK",
    6: "DHCPNAK",
    7: "DHCPRELEASE",
    8: "DHCPINFORM",
}


def normalize_mac(mac: str) -> str:
    if not mac:
        return ""
    clean = mac.strip().upper().replace("-", ":")
    if clean in ("N/D", "N/A", "UNKNOWN", "DESCONHECIDO", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    parts = clean.split(":")
    if len(parts) == 6 and all(len(p) == 2 for p in parts):
        return clean
    return clean


def format_lease_time(seconds: int) -> str:
    """Formats DHCP lease seconds into a compact human-readable string."""
    if not seconds or seconds <= 0:
        return "N/D"
    if seconds == 0xFFFFFFFF:
        return "Infinito"
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if mins and not days:
        parts.append(f"{mins}m")
    if secs and not days and not hours:
        parts.append(f"{secs}s")
    return " ".join(parts) if parts else f"{seconds}s"


@dataclass
class DhcpServerOffer:
    """Represents a decoded DHCPOFFER (or BOOTREPLY) from a DHCP server on the LAN."""

    server_ip: str
    src_ip: str = ""
    src_mac: str = ""
    vendor: str = ""
    offered_ip: str = ""
    subnet_mask: str = ""
    routers: List[str] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list)
    domain_name: str = ""
    broadcast_addr: str = ""
    ntp_servers: List[str] = field(default_factory=list)
    lease_time_sec: int = 0
    renewal_t1_sec: int = 0
    rebinding_t2_sec: int = 0
    tftp_server: str = ""
    bootfile_name: str = ""
    message_type: str = "DHCPOFFER"
    xid: int = 0
    response_ms: float = 0.0
    offer_count: int = 1
    capture_method: str = "UDP/68"
    status: str = "UNVERIFIED"  # "AUTHORIZED" | "ROGUE" | "SUSPICIOUS" | "UNVERIFIED"
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_ip": self.server_ip,
            "src_ip": self.src_ip,
            "src_mac": self.src_mac,
            "vendor": self.vendor,
            "offered_ip": self.offered_ip,
            "subnet_mask": self.subnet_mask,
            "routers": list(self.routers),
            "dns_servers": list(self.dns_servers),
            "domain_name": self.domain_name,
            "broadcast_addr": self.broadcast_addr,
            "ntp_servers": list(self.ntp_servers),
            "lease_time_sec": int(self.lease_time_sec or 0),
            "renewal_t1_sec": int(self.renewal_t1_sec or 0),
            "rebinding_t2_sec": int(self.rebinding_t2_sec or 0),
            "tftp_server": self.tftp_server,
            "bootfile_name": self.bootfile_name,
            "message_type": self.message_type,
            "xid": int(self.xid or 0),
            "response_ms": round(float(self.response_ms or 0.0), 2),
            "offer_count": int(self.offer_count or 1),
            "capture_method": self.capture_method,
            "status": self.status,
            "reasons": list(self.reasons),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DhcpServerOffer":
        return cls(
            server_ip=str(data.get("server_ip", "")),
            src_ip=str(data.get("src_ip", "")),
            src_mac=str(data.get("src_mac", "")),
            vendor=str(data.get("vendor", "")),
            offered_ip=str(data.get("offered_ip", "")),
            subnet_mask=str(data.get("subnet_mask", "")),
            routers=list(data.get("routers", []) or []),
            dns_servers=list(data.get("dns_servers", []) or []),
            domain_name=str(data.get("domain_name", "")),
            broadcast_addr=str(data.get("broadcast_addr", "")),
            ntp_servers=list(data.get("ntp_servers", []) or []),
            lease_time_sec=int(data.get("lease_time_sec", 0) or 0),
            renewal_t1_sec=int(data.get("renewal_t1_sec", 0) or 0),
            rebinding_t2_sec=int(data.get("rebinding_t2_sec", 0) or 0),
            tftp_server=str(data.get("tftp_server", "")),
            bootfile_name=str(data.get("bootfile_name", "")),
            message_type=str(data.get("message_type", "DHCPOFFER")),
            xid=int(data.get("xid", 0) or 0),
            response_ms=float(data.get("response_ms", 0.0) or 0.0),
            offer_count=int(data.get("offer_count", 1) or 1),
            capture_method=str(data.get("capture_method", "UDP/68")),
            status=str(data.get("status", "UNVERIFIED")),
            reasons=list(data.get("reasons", []) or []),
        )


@dataclass
class DhcpScanResult:
    """Aggregated outcome of a Rogue DHCP scan."""

    interface: str = ""
    local_ip: str = ""
    local_cidr: str = ""
    local_gateway: str = ""
    local_lease: Dict[str, Any] = field(default_factory=dict)
    servers: List[DhcpServerOffer] = field(default_factory=list)
    capture_method: str = ""
    verdict: str = "NO_RESPONSE"  # "ROGUE_DETECTED" | "MULTIPLE_SERVERS" | "HEALTHY" | "NO_RESPONSE" | "PERMISSION_REQUIRED"
    summary: str = ""
    elapsed_sec: float = 0.0
    error: str = ""
    timestamp: str = ""


def generate_probe_mac() -> bytes:
    """
    Generates a synthetic locally-administered unicast MAC address (02:49:47:xx:xx:xx)
    so DHCPDISCOVER probes never disturb or renew the host's real DHCP lease.
    """
    return bytes([0x02, 0x49, 0x47, random.randint(0, 255), random.randint(0, 255), random.randint(1, 254)])


def build_dhcp_discover(xid: int, chaddr: bytes, hostname: str = "ipscan-igt-probe") -> bytes:
    """Builds an RFC 2131/2132 DHCPDISCOVER payload (padded to >= 300 bytes)."""
    mac6 = (chaddr + b"\x00" * 6)[:6]
    # Header: op=1(BOOTREQUEST), htype=1(Ethernet), hlen=6, hops=0, xid, secs=0, flags=0x8000 (Broadcast)
    header = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        1,
        1,
        6,
        0,
        xid & 0xFFFFFFFF,
        0,
        0x8000,
        b"\x00\x00\x00\x00",  # ciaddr
        b"\x00\x00\x00\x00",  # yiaddr
        b"\x00\x00\x00\x00",  # siaddr
        b"\x00\x00\x00\x00",  # giaddr
        mac6 + b"\x00" * 10,  # chaddr (16 bytes)
        b"\x00" * 64,         # sname
        b"\x00" * 128,        # file
    )

    options = bytearray()
    options += DHCP_MAGIC_COOKIE
    # Option 53: DHCP Message Type = 1 (DHCPDISCOVER)
    options += b"\x35\x01\x01"
    # Option 55: Parameter Request List (Mask, Router, DNS, Domain, Broadcast, NTP, Lease, ServerID, T1, T2, TFTP, Bootfile, Classless Static Routes)
    param_list = bytes([1, 3, 6, 15, 28, 42, 51, 54, 58, 59, 66, 67, 121])
    options += struct.pack("!BB", 55, len(param_list)) + param_list
    if hostname:
        hn_bytes = hostname.encode("ascii", errors="ignore")[:32]
        if hn_bytes:
            options += struct.pack("!BB", 12, len(hn_bytes)) + hn_bytes
    options += b"\xff"  # End option

    pkt = bytearray(header + options)
    if len(pkt) < 300:
        pkt.extend(b"\x00" * (300 - len(pkt)))
    return bytes(pkt)


def _decode_ip4_list(raw: bytes) -> List[str]:
    ips = []
    for i in range(0, len(raw) - (len(raw) % 4), 4):
        try:
            ips.append(socket.inet_ntoa(raw[i : i + 4]))
        except Exception:
            pass
    return ips


def parse_dhcp_packet(
    data: bytes,
    src_ip: str = "",
    src_mac: str = "",
    response_ms: float = 0.0,
    capture_method: str = "UDP/68",
) -> Optional[DhcpServerOffer]:
    """Parses a raw BOOTP/DHCP payload into a DhcpServerOffer, or returns None if invalid."""
    if not data or len(data) < 240:
        return None
    op = data[0]
    if op != 2:  # BOOTREPLY only
        return None
    if data[236:240] != DHCP_MAGIC_COOKIE:
        return None

    xid = struct.unpack("!I", data[4:8])[0]
    yiaddr = socket.inet_ntoa(data[16:20])
    siaddr = socket.inet_ntoa(data[20:24])
    bootfile_hdr = data[108:236].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()

    server_id = ""
    subnet_mask = ""
    routers: List[str] = []
    dns_servers: List[str] = []
    domain_name = ""
    broadcast_addr = ""
    ntp_servers: List[str] = []
    lease_time_sec = 0
    t1_sec = 0
    t2_sec = 0
    tftp_server = ""
    bootfile_opt = ""
    msg_type_num = 2

    idx = 240
    n = len(data)
    while idx < n:
        code = data[idx]
        idx += 1
        if code == 0:
            continue
        if code == 255:
            break
        if idx >= n:
            break
        length = data[idx]
        idx += 1
        if idx + length > n:
            break
        val = data[idx : idx + length]
        idx += length

        if code == 1 and length >= 4:
            subnet_mask = socket.inet_ntoa(val[:4])
        elif code == 3 and length >= 4:
            routers = _decode_ip4_list(val)
        elif code == 6 and length >= 4:
            dns_servers = _decode_ip4_list(val)
        elif code == 15:
            domain_name = val.split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
        elif code == 28 and length >= 4:
            broadcast_addr = socket.inet_ntoa(val[:4])
        elif code == 42 and length >= 4:
            ntp_servers = _decode_ip4_list(val)
        elif code == 51 and length >= 4:
            lease_time_sec = struct.unpack("!I", val[:4])[0]
        elif code == 53 and length >= 1:
            msg_type_num = val[0]
        elif code == 54 and length >= 4:
            server_id = socket.inet_ntoa(val[:4])
        elif code == 58 and length >= 4:
            t1_sec = struct.unpack("!I", val[:4])[0]
        elif code == 59 and length >= 4:
            t2_sec = struct.unpack("!I", val[:4])[0]
        elif code == 66:
            tftp_server = val.split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
        elif code == 67:
            bootfile_opt = val.split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()

    if not tftp_server and siaddr and siaddr != "0.0.0.0" and siaddr != server_id:
        tftp_server = siaddr

    resolved_server = server_id or src_ip or (routers[0] if routers else "") or siaddr
    if not resolved_server or resolved_server == "0.0.0.0":
        return None

    return DhcpServerOffer(
        server_ip=resolved_server,
        src_ip=src_ip or resolved_server,
        src_mac=normalize_mac(src_mac),
        offered_ip="" if yiaddr == "0.0.0.0" else yiaddr,
        subnet_mask=subnet_mask,
        routers=routers,
        dns_servers=dns_servers,
        domain_name=domain_name,
        broadcast_addr=broadcast_addr,
        ntp_servers=ntp_servers,
        lease_time_sec=lease_time_sec,
        renewal_t1_sec=t1_sec,
        rebinding_t2_sec=t2_sec,
        tftp_server=tftp_server,
        bootfile_name=bootfile_opt or bootfile_hdr,
        message_type=_DHCP_MSG_TYPE_NAMES.get(msg_type_num, f"TYPE_{msg_type_num}"),
        xid=xid,
        response_ms=response_ms,
        capture_method=capture_method,
    )


def ip_checksum(data: bytes) -> int:
    """Computes RFC 1071 IPv4 header checksum."""
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_l2_dhcp_discover_frame(src_mac: bytes, xid: int, hostname: str = "ipscan-igt-probe") -> bytes:
    """Builds a full Ethernet + IPv4 (0.0.0.0 -> 255.255.255.255) + UDP (68 -> 67) + DHCPDISCOVER frame."""
    mac6 = (src_mac + b"\x00" * 6)[:6]
    dhcp_payload = build_dhcp_discover(xid=xid, chaddr=mac6, hostname=hostname)
    udp_len = 8 + len(dhcp_payload)
    udp_hdr = struct.pack("!HHHH", DHCP_CLIENT_PORT, DHCP_SERVER_PORT, udp_len, 0)

    total_len = 20 + udp_len
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        random.randint(1, 65535),
        0,
        64,
        socket.IPPROTO_UDP,
        0,
        b"\x00\x00\x00\x00",
        b"\xff\xff\xff\xff",
    )
    csum = ip_checksum(ip_hdr_no_csum)
    ip_hdr = ip_hdr_no_csum[:10] + struct.pack("!H", csum) + ip_hdr_no_csum[12:]
    eth_hdr = b"\xff\xff\xff\xff\xff\xff" + mac6 + struct.pack("!H", 0x0800)
    return eth_hdr + ip_hdr + udp_hdr + dhcp_payload


def parse_l2_dhcp_frame(
    frame: bytes,
    expected_xid: Optional[int] = None,
    response_ms: float = 0.0,
) -> Optional[DhcpServerOffer]:
    """Parses a raw Ethernet L2 frame carrying an IPv4/UDP/68 DHCPOFFER reply."""
    if not frame or len(frame) < 14 + 20 + 8 + 240:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    l3_off = 14
    if eth_type == 0x8100:  # 802.1Q VLAN tag
        if len(frame) < 18 + 20 + 8 + 240:
            return None
        eth_type = struct.unpack("!H", frame[16:18])[0]
        l3_off = 18
    if eth_type != 0x0800:
        return None

    ip_ver_ihl = frame[l3_off]
    if (ip_ver_ihl >> 4) != 4:
        return None
    ihl = (ip_ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < l3_off + ihl + 8 + 240:
        return None
    if frame[l3_off + 9] != socket.IPPROTO_UDP:
        return None

    src_ip = socket.inet_ntoa(frame[l3_off + 12 : l3_off + 16])
    udp_off = l3_off + ihl
    src_port, dst_port = struct.unpack("!HH", frame[udp_off : udp_off + 4])
    if src_port != DHCP_SERVER_PORT or dst_port != DHCP_CLIENT_PORT:
        return None

    src_mac = ":".join(f"{b:02X}" for b in frame[6:12])
    dhcp_bytes = frame[udp_off + 8 :]
    offer = parse_dhcp_packet(
        dhcp_bytes,
        src_ip=src_ip,
        src_mac=src_mac,
        response_ms=response_ms,
        capture_method="L2 Raw (AF_PACKET)",
    )
    if offer and expected_xid is not None and offer.xid != (expected_xid & 0xFFFFFFFF):
        return None
    return offer


def lookup_arp_mac(ip: str) -> str:
    """Looks up the MAC address for an IPv4 host from the OS ARP cache without elevating privileges."""
    if not ip:
        return ""
    if not IS_WINDOWS:
        try:
            with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                for line in f.read().splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == ip:
                        mac = normalize_mac(parts[3])
                        if mac:
                            return mac
        except Exception:
            pass
    else:
        try:
            kwargs: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 1.5}
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            res = subprocess.run(["arp", "-a", ip], **kwargs)
            m = re.search(r"([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", res.stdout or "")
            if m:
                return normalize_mac(m.group(1))
        except Exception:
            pass
    return ""


def enrich_offer_vendor(offer: DhcpServerOffer, oui_db: Optional[OuiDatabase] = None) -> None:
    """Fills missing MAC (via ARP) and hardware vendor (via OUI DB) on a DhcpServerOffer."""
    if not offer.src_mac:
        offer.src_mac = lookup_arp_mac(offer.src_ip or offer.server_ip)
    if offer.src_mac and (not offer.vendor or offer.vendor == "Desconhecido"):
        db = oui_db or OuiDatabase()
        v = db.lookup(offer.src_mac)
        if v and v != "Desconhecido":
            offer.vendor = v
    if not offer.vendor:
        offer.vendor = "Desconhecido"


def read_local_dhcp_lease(iface: str = "") -> Dict[str, Any]:
    """
    Reads the local interface's currently active DHCP lease details without requiring root.
    Supports NetworkManager (`nmcli`), systemd-networkd, dhclient on Linux, and `ipconfig /all` on Windows.
    """
    lease: Dict[str, Any] = {
        "dhcp_enabled": False,
        "server_ip": "",
        "router": "",
        "dns_servers": [],
        "domain": "",
        "lease_time_sec": 0,
        "ip_address": "",
        "subnet_mask": "",
        "source": "",
    }

    if IS_WINDOWS:
        try:
            kwargs: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 3.0}
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            res = subprocess.run(["ipconfig", "/all"], **kwargs)
            txt = res.stdout or ""
            # Match DHCP Server IPv4 inside the output
            for line in txt.splitlines():
                low = line.lower()
                if "dhcp server" in low or "servidor dhcp" in low:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        lease["server_ip"] = m.group(1)
                        lease["dhcp_enabled"] = True
                        lease["source"] = "ipconfig"
                        break
        except Exception:
            pass
        return lease

    # Linux 1: nmcli (no root needed)
    if shutil.which("nmcli") and iface:
        try:
            res = subprocess.run(
                ["nmcli", "-t", "-f", "ALL", "device", "show", iface],
                capture_output=True,
                text=True,
                timeout=2.0,
                env=build_clean_subprocess_env(),
            )
            if res.returncode == 0 and res.stdout:
                for line in res.stdout.splitlines():
                    if "DHCP4.OPTION" not in line or "=" not in line:
                        continue
                    _, kv = line.split(":", 1)
                    key, val = kv.split("=", 1)
                    k = key.strip().lower()
                    v = val.strip()
                    lease["dhcp_enabled"] = True
                    lease["source"] = "NetworkManager"
                    if k == "dhcp_server_identifier":
                        lease["server_ip"] = v
                    elif k == "routers":
                        lease["router"] = v.split()[0]
                    elif k == "domain_name_servers":
                        lease["dns_servers"] = [x for x in v.split() if x]
                    elif k == "domain_name":
                        lease["domain"] = v
                    elif k == "dhcp_lease_time" and v.isdigit():
                        lease["lease_time_sec"] = int(v)
                    elif k == "ip_address":
                        lease["ip_address"] = v
                    elif k == "subnet_mask":
                        lease["subnet_mask"] = v
                if lease["server_ip"]:
                    return lease
        except Exception:
            pass

    # Linux 2: systemd-networkd lease files
    try:
        lease_dir = "/run/systemd/netif/leases"
        if os.path.isdir(lease_dir):
            for fname in os.listdir(lease_dir):
                fpath = os.path.join(lease_dir, fname)
                if os.path.isfile(fpath):
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            if line.startswith("SERVER_ADDRESS="):
                                lease["server_ip"] = line.split("=", 1)[1].strip()
                                lease["dhcp_enabled"] = True
                                lease["source"] = "systemd-networkd"
                            elif line.startswith("ROUTER="):
                                lease["router"] = line.split("=", 1)[1].strip()
                            elif line.startswith("DNS="):
                                lease["dns_servers"] = line.split("=", 1)[1].strip().split()
                            elif line.startswith("ADDRESS="):
                                lease["ip_address"] = line.split("=", 1)[1].strip()
                    if lease["server_ip"]:
                        return lease
    except Exception:
        pass

    return lease


def _merge_offer(offers_by_key: Dict[Tuple[str, str], DhcpServerOffer], offer: DhcpServerOffer) -> None:
    key = (offer.server_ip, offer.src_mac or offer.src_ip)
    existing = offers_by_key.get(key)
    if existing is None:
        offers_by_key[key] = offer
    else:
        existing.offer_count += 1
        if offer.response_ms > 0 and (existing.response_ms <= 0 or offer.response_ms < existing.response_ms):
            existing.response_ms = offer.response_ms
        if not existing.src_mac and offer.src_mac:
            existing.src_mac = offer.src_mac
        if not existing.offered_ip and offer.offered_ip:
            existing.offered_ip = offer.offered_ip


def probe_dhcp_udp(
    timeout_sec: float = 5.0,
    iface: str = "",
    broadcast_targets: Optional[List[str]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> Tuple[List[DhcpServerOffer], str]:
    """
    Sends 2 waves of DHCPDISCOVER via UDP/68 -> 255.255.255.255:67 and listens for DHCPOFFERs.
    Raises PermissionError when the OS denies binding UDP port 68 as an unprivileged user.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except Exception:
            pass
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if iface and not IS_WINDOWS and hasattr(socket, "SO_BINDTODEVICE"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode("utf-8") + b"\x00")
        except Exception:
            pass

    try:
        sock.bind(("", DHCP_CLIENT_PORT))
    except PermissionError:
        sock.close()
        raise
    except OSError as e:
        sock.close()
        if getattr(e, "errno", 0) == 13:
            raise PermissionError(str(e))
        raise

    sock.setblocking(False)
    xid = random.randint(0x10000000, 0xFFFFFFFF)
    probe_mac = generate_probe_mac()
    discover_pkt = build_dhcp_discover(xid=xid, chaddr=probe_mac)
    targets = ["255.255.255.255"]
    if broadcast_targets:
        for b in broadcast_targets:
            if b and b not in targets:
                targets.append(b)

    offers: Dict[Tuple[str, str], DhcpServerOffer] = {}
    t_start = time.monotonic()
    last_send = 0.0
    waves_sent = 0

    try:
        while True:
            if cancel_check and cancel_check():
                break
            now = time.monotonic()
            elapsed = now - t_start
            if elapsed >= timeout_sec:
                break
            if waves_sent == 0 or (waves_sent == 1 and (now - last_send) >= 1.2):
                for tgt in targets:
                    try:
                        sock.sendto(discover_pkt, (tgt, DHCP_SERVER_PORT))
                    except Exception:
                        pass
                last_send = now
                waves_sent += 1

            wait = min(0.25, max(0.02, timeout_sec - (time.monotonic() - t_start)))
            readable, _, _ = select.select([sock], [], [], wait)
            if not readable:
                continue
            try:
                data, addr = sock.recvfrom(4096)
            except Exception:
                continue
            resp_ms = (time.monotonic() - last_send) * 1000.0
            offer = parse_dhcp_packet(
                data,
                src_ip=addr[0],
                src_mac="",
                response_ms=max(0.5, resp_ms),
                capture_method="UDP/68",
            )
            if offer and offer.xid == xid:
                _merge_offer(offers, offer)
    finally:
        sock.close()

    return list(offers.values()), "UDP/68"


def probe_dhcp_l2_linux(
    iface: str,
    timeout_sec: float = 5.0,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> List[DhcpServerOffer]:
    """
    Uses a Linux AF_PACKET raw L2 socket bound to `iface` to send DHCPDISCOVER and capture
    every DHCPOFFER directly from the wire (captures true L2 MAC + off-subnet rogue routers).
    Raises PermissionError if CAP_NET_RAW / root is unavailable.
    """
    if IS_WINDOWS or not hasattr(socket, "AF_PACKET"):
        raise OSError("AF_PACKET unsupported on this OS")

    raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    raw_sock.bind((iface, 0))
    raw_sock.setblocking(False)

    xid = random.randint(0x10000000, 0xFFFFFFFF)
    probe_mac = generate_probe_mac()
    frame = build_l2_dhcp_discover_frame(probe_mac, xid=xid)

    offers: Dict[Tuple[str, str], DhcpServerOffer] = {}
    t_start = time.monotonic()
    last_send = 0.0
    waves_sent = 0

    try:
        while True:
            if cancel_check and cancel_check():
                break
            now = time.monotonic()
            if (now - t_start) >= timeout_sec:
                break
            if waves_sent == 0 or (waves_sent == 1 and (now - last_send) >= 1.2):
                try:
                    raw_sock.send(frame)
                except Exception:
                    pass
                last_send = now
                waves_sent += 1

            wait = min(0.25, max(0.02, timeout_sec - (time.monotonic() - t_start)))
            readable, _, _ = select.select([raw_sock], [], [], wait)
            if not readable:
                continue
            try:
                pkt = raw_sock.recv(4096)
            except Exception:
                continue
            resp_ms = (time.monotonic() - last_send) * 1000.0
            offer = parse_l2_dhcp_frame(pkt, expected_xid=xid, response_ms=max(0.5, resp_ms))
            if offer:
                _merge_offer(offers, offer)
    finally:
        raw_sock.close()

    return list(offers.values())


# Self-contained stdlib probe executed by pkexec /usr/bin/python3 on Linux when unprivileged
_ELEVATED_LINUX_PROBE_SCRIPT = r'''
import json, random, select, socket, struct, sys, time

iface = sys.argv[1] if len(sys.argv) > 1 else ""
timeout_sec = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0
COOKIE = b"\x63\x82\x53\x63"

def csum(d):
    if len(d) % 2: d += b"\x00"
    s = sum((d[i] << 8) + d[i+1] for i in range(0, len(d), 2))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def build_discover(xid, mac):
    hdr = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000,
                      b"\x00"*4, b"\x00"*4, b"\x00"*4, b"\x00"*4, mac + b"\x00"*10, b"\x00"*64, b"\x00"*128)
    opts = bytearray(COOKIE + b"\x35\x01\x01\x37\x0d\x01\x03\x06\x0f\x1c\x2a\x33\x36\x3a\x3b\x42\x43\x79\x0c\x10ipscan-igt-probe\xff")
    pkt = bytearray(hdr + opts)
    if len(pkt) < 300: pkt.extend(b"\x00" * (300 - len(pkt)))
    return bytes(pkt)

def parse_dhcp(data, src_ip="", src_mac="", resp_ms=0.0, method="L2 Raw"):
    if len(data) < 240 or data[0] != 2 or data[236:240] != COOKIE:
        return None
    xid = struct.unpack("!I", data[4:8])[0]
    yiaddr = socket.inet_ntoa(data[16:20])
    siaddr = socket.inet_ntoa(data[20:24])
    bf_hdr = data[108:236].split(b"\x00", 1)[0].decode("ascii", "ignore").strip()
    sid = mask = dom = bcast = tftp = bf_opt = ""
    routers = dns = ntp = []
    lease = t1 = t2 = 0
    mtype = 2
    i, n = 240, len(data)
    while i < n:
        c = data[i]; i += 1
        if c == 0: continue
        if c == 255 or i >= n: break
        l = data[i]; i += 1
        if i + l > n: break
        v = data[i:i+l]; i += l
        if c == 1 and l >= 4: mask = socket.inet_ntoa(v[:4])
        elif c == 3 and l >= 4: routers = [socket.inet_ntoa(v[j:j+4]) for j in range(0, l-(l%4), 4)]
        elif c == 6 and l >= 4: dns = [socket.inet_ntoa(v[j:j+4]) for j in range(0, l-(l%4), 4)]
        elif c == 15: dom = v.split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        elif c == 28 and l >= 4: bcast = socket.inet_ntoa(v[:4])
        elif c == 42 and l >= 4: ntp = [socket.inet_ntoa(v[j:j+4]) for j in range(0, l-(l%4), 4)]
        elif c == 51 and l >= 4: lease = struct.unpack("!I", v[:4])[0]
        elif c == 53 and l >= 1: mtype = v[0]
        elif c == 54 and l >= 4: sid = socket.inet_ntoa(v[:4])
        elif c == 58 and l >= 4: t1 = struct.unpack("!I", v[:4])[0]
        elif c == 59 and l >= 4: t2 = struct.unpack("!I", v[:4])[0]
        elif c == 66: tftp = v.split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        elif c == 67: bf_opt = v.split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
    if not tftp and siaddr not in ("", "0.0.0.0", sid): tftp = siaddr
    srv = sid or src_ip or (routers[0] if routers else "") or siaddr
    if not srv or srv == "0.0.0.0": return None
    return {
        "server_ip": srv, "src_ip": src_ip or srv, "src_mac": src_mac,
        "offered_ip": "" if yiaddr == "0.0.0.0" else yiaddr,
        "subnet_mask": mask, "routers": routers, "dns_servers": dns,
        "domain_name": dom, "broadcast_addr": bcast, "ntp_servers": ntp,
        "lease_time_sec": lease, "renewal_t1_sec": t1, "rebinding_t2_sec": t2,
        "tftp_server": tftp, "bootfile_name": bf_opt or bf_hdr,
        "message_type": {2:"DHCPOFFER",5:"DHCPACK",6:"DHCPNAK"}.get(mtype, "DHCPOFFER"),
        "xid": xid, "response_ms": round(resp_ms, 2), "capture_method": method
    }

offers = {}
xid = random.randint(0x10000000, 0xFFFFFFFF)
mac = bytes([0x02, 0x49, 0x47, random.randint(0,255), random.randint(0,255), random.randint(1,254)])
disc = build_discover(xid, mac)
method_used = "L2 Raw (AF_PACKET)"

if iface:
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        s.bind((iface, 0))
        s.setblocking(False)
        udp_hdr = struct.pack("!HHHH", 68, 67, 8 + len(disc), 0)
        ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 8 + len(disc), random.randint(1,65535), 0, 64, 17, 0, b"\x00"*4, b"\xff"*4)
        ip = ip0[:10] + struct.pack("!H", csum(ip0)) + ip0[12:]
        frame = b"\xff"*6 + mac + b"\x08\x00" + ip + udp_hdr + disc
        t0 = time.monotonic(); last = 0.0; waves = 0
        while (time.monotonic() - t0) < timeout_sec:
            now = time.monotonic()
            if waves == 0 or (waves == 1 and now - last >= 1.2):
                s.send(frame); last = now; waves += 1
            r, _, _ = select.select([s], [], [], min(0.2, max(0.02, timeout_sec - (time.monotonic() - t0))))
            if not r: continue
            pkt = s.recv(4096)
            if len(pkt) < 14+20+8+240: continue
            et = struct.unpack("!H", pkt[12:14])[0]; l3 = 14
            if et == 0x8100 and len(pkt) >= 18+20+8+240:
                et = struct.unpack("!H", pkt[16:18])[0]; l3 = 18
            if et != 0x0800 or pkt[l3+9] != 17: continue
            ihl = (pkt[l3] & 0x0f) * 4; u = l3 + ihl
            sp, dp = struct.unpack("!HH", pkt[u:u+4])
            if sp != 67 or dp != 68: continue
            sip = socket.inet_ntoa(pkt[l3+12:l3+16])
            smac = ":".join(f"{b:02X}" for b in pkt[6:12])
            o = parse_dhcp(pkt[u+8:], sip, smac, max(0.5, (time.monotonic()-last)*1000.0), method_used)
            if o and o["xid"] == xid:
                k = o["server_ip"] + "|" + o["src_mac"]
                if k in offers: offers[k]["offer_count"] += 1
                else: o["offer_count"] = 1; offers[k] = o
        s.close()
        print(json.dumps({"method": method_used, "offers": list(offers.values())}))
        sys.exit(0)
    except Exception:
        pass

method_used = "UDP/68 (Root)"
us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
us.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
us.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
if iface and hasattr(socket, "SO_BINDTODEVICE"):
    try: us.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\x00")
    except Exception: pass
us.bind(("", 68))
us.setblocking(False)
t0 = time.monotonic(); last = 0.0; waves = 0
while (time.monotonic() - t0) < timeout_sec:
    now = time.monotonic()
    if waves == 0 or (waves == 1 and now - last >= 1.2):
        try: us.sendto(disc, ("255.255.255.255", 67))
        except Exception: pass
        last = now; waves += 1
    r, _, _ = select.select([us], [], [], min(0.2, max(0.02, timeout_sec - (time.monotonic() - t0))))
    if not r: continue
    d, a = us.recvfrom(4096)
    o = parse_dhcp(d, a[0], "", max(0.5, (time.monotonic()-last)*1000.0), method_used)
    if o and o["xid"] == xid:
        k = o["server_ip"] + "|" + o["src_ip"]
        if k in offers: offers[k]["offer_count"] += 1
        else: o["offer_count"] = 1; offers[k] = o
us.close()
print(json.dumps({"method": method_used, "offers": list(offers.values())}))
'''


def probe_dhcp_elevated_linux(
    iface: str,
    timeout_sec: float = 5.0,
    cancel_check: Optional[Callable[[], bool]] = None,
    proc_holder: Optional[List[subprocess.Popen]] = None,
) -> Tuple[List[DhcpServerOffer], str, str]:
    """
    Runs the standalone DHCP L2/UDP probe via `pkexec python3 -c ...` on Linux so non-root GUI
    users (including PyInstaller single-file builds) can still capture off-subnet Rogue DHCP
    offers and true Ethernet source MACs cleanly.
    Returns (offers, method_used, error_code_or_msg).
    """
    pkexec = shutil.which("pkexec")
    py_bin = shutil.which("python3") or "/usr/bin/python3"
    if not pkexec:
        return [], "", "pkexec_unavailable"

    cmd = [pkexec, py_bin, "-c", _ELEVATED_LINUX_PROBE_SCRIPT, iface or "", f"{max(2.0, float(timeout_sec)):.1f}"]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=build_clean_subprocess_env(),
    )
    if proc_holder is not None:
        proc_holder.append(proc)

    deadline = time.monotonic() + float(timeout_sec) + 25.0  # allow Polkit prompt time
    while proc.poll() is None:
        if cancel_check and cancel_check():
            try:
                proc.terminate()
            except Exception:
                pass
            return [], "", "cancelled"
        if time.monotonic() > deadline:
            try:
                proc.kill()
            except Exception:
                pass
            return [], "", "timeout"
        time.sleep(0.1)

    stdout, stderr = proc.communicate()
    if proc.returncode in (126, 127):
        return [], "", "polkit_cancelled"
    if proc.returncode != 0:
        return [], "", (stderr or stdout or f"exit={proc.returncode}").strip()

    try:
        payload = json.loads((stdout or "").strip().splitlines()[-1])
        method = payload.get("method", "L2 Raw (pkexec)")
        offers = [DhcpServerOffer.from_dict(x) for x in payload.get("offers", [])]
        return offers, method, ""
    except Exception as e:
        return [], "", f"Falha ao decodificar saída da sonda: {e}"


class DhcpDetectorStore:
    """Persistent whitelist of authorized DHCP servers and scan history."""

    def __init__(self, storage_path: str = DHCP_DETECTOR_FILE):
        self.storage_path = storage_path
        self.authorized_servers: List[Dict[str, Any]] = []
        self.history: List[Dict[str, Any]] = []
        self.load()

    def load(self) -> None:
        if not os.path.exists(self.storage_path):
            return
        try:
            with open(self.storage_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.authorized_servers = list(data.get("authorized_servers", []) or [])
                self.history = list(data.get("history", []) or [])
        except Exception:
            pass

    def save(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
            data = {
                "authorized_servers": self.authorized_servers,
                "history": self.history[:100],
            }
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception:
            pass

    def find_authorized(self, server_ip: str = "", mac: str = "") -> Optional[Dict[str, Any]]:
        norm_mac = normalize_mac(mac)
        for entry in self.authorized_servers:
            e_ip = (entry.get("ip") or "").strip()
            e_mac = normalize_mac(entry.get("mac") or "")
            if e_ip and server_ip and e_ip == server_ip:
                return entry
            if norm_mac and e_mac and e_mac == norm_mac:
                return entry
        return None

    def add_authorized(self, ip: str, mac: str = "", label: str = "", subnet: str = "") -> None:
        ip = (ip or "").strip()
        if not ip:
            return
        norm_mac = normalize_mac(mac)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        for entry in self.authorized_servers:
            if (entry.get("ip") or "").strip() == ip:
                if norm_mac:
                    entry["mac"] = norm_mac
                if label:
                    entry["label"] = label
                if subnet:
                    entry["subnet"] = subnet
                entry["updated_at"] = ts
                self.save()
                return
        self.authorized_servers.append({
            "ip": ip,
            "mac": norm_mac,
            "label": label or "DHCP Oficial",
            "subnet": subnet,
            "added_at": ts,
        })
        self.save()

    def remove_authorized(self, ip: str = "", mac: str = "") -> bool:
        norm_mac = normalize_mac(mac)
        before = len(self.authorized_servers)
        self.authorized_servers = [
            e for e in self.authorized_servers
            if not (
                (ip and (e.get("ip") or "").strip() == ip)
                or (norm_mac and normalize_mac(e.get("mac") or "") == norm_mac)
            )
        ]
        if len(self.authorized_servers) != before:
            self.save()
            return True
        return False

    def append_history(self, result: DhcpScanResult) -> None:
        entry = {
            "timestamp": result.timestamp or time.strftime("%Y-%m-%d %H:%M:%S"),
            "interface": result.interface,
            "verdict": result.verdict,
            "server_count": len(result.servers),
            "rogue_count": sum(1 for s in result.servers if s.status in ("ROGUE", "SUSPICIOUS")),
            "servers": [
                f"{s.server_ip} ({s.src_mac or 'sem MAC'}) [{s.status}]" for s in result.servers
            ],
            "summary": result.summary,
        }
        self.history.insert(0, entry)
        self.history = self.history[:100]
        self.save()

    def clear_history(self) -> None:
        self.history = []
        self.save()


def classify_dhcp_servers(
    offers: List[DhcpServerOffer],
    store: Optional[DhcpDetectorStore],
    local_ip: str = "",
    local_cidr: str = "",
    local_gateway: str = "",
    local_lease: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
    """
    Classifies discovered DHCP servers against the authorized whitelist, active local lease,
    subnet alignment, and multi-server conflicts. Mutates `offer.status` and `offer.reasons`
    in-place and returns `(verdict, summary)`.
    """
    if not offers:
        return "NO_RESPONSE", "Nenhum servidor DHCP respondeu às sondas DHCPDISCOVER."

    has_whitelist = bool(store and store.authorized_servers)
    local_net: Optional[ipaddress.IPv4Network] = None
    if local_ip and local_cidr:
        try:
            local_net = ipaddress.ip_network(f"{local_ip}/{local_cidr}", strict=False)
        except Exception:
            local_net = None

    active_srv_ip = (local_lease or {}).get("server_ip", "")
    multi = len(offers) > 1

    for offer in offers:
        reasons: List[str] = []
        is_rogue = False
        is_suspicious = False
        auth_entry = store.find_authorized(offer.server_ip, offer.src_mac) if store else None

        # 1. Whitelist verification
        if auth_entry:
            expected_mac = normalize_mac(auth_entry.get("mac") or "")
            expected_ip = (auth_entry.get("ip") or "").strip()
            actual_mac = normalize_mac(offer.src_mac)
            if expected_mac and actual_mac and expected_mac != actual_mac:
                is_rogue = True
                reasons.append(
                    f"Possível DHCP Spoofing: IP {offer.server_ip} autorizado para MAC {expected_mac}, mas respondeu MAC {actual_mac}"
                )
            elif expected_ip and expected_ip != offer.server_ip:
                is_rogue = True
                reasons.append(
                    f"MAC autorizado {actual_mac} respondendo por IP inesperado ({offer.server_ip} vs {expected_ip})"
                )
            else:
                reasons.append(f"Servidor autorizado na Whitelist ({auth_entry.get('label', 'Oficial')})")
        elif has_whitelist:
            is_rogue = True
            reasons.append("Servidor NÃO autorizado na Whitelist da rede")

        # 2. Offered IP vs local interface subnet mismatch
        if local_net is not None and offer.offered_ip:
            try:
                offered_addr = ipaddress.ip_address(offer.offered_ip)
                if offered_addr not in local_net:
                    is_rogue = True
                    reasons.append(
                        f"Sub-rede conflitante: oferece IP {offer.offered_ip} fora da rede local {local_net}"
                    )
            except Exception:
                pass

        # 3. Gateway offered differs from active interface gateway
        if local_gateway and offer.routers and local_gateway not in offer.routers:
            if not auth_entry:
                is_suspicious = True
            reasons.append(
                f"Gateway diferente do ativo ({', '.join(offer.routers)} vs {local_gateway})"
            )

        # 4. Multiple DHCP servers responding simultaneously
        if multi:
            if auth_entry and not is_rogue:
                reasons.append("Múltiplos servidores DHCP ativos na mesma camada L2")
            elif not has_whitelist:
                if active_srv_ip and offer.server_ip == active_srv_ip and not is_rogue:
                    is_suspicious = True
                    reasons.append("Corresponde ao lease atual, porém há outro DHCP competindo na rede")
                else:
                    is_rogue = True
                    reasons.append("Servidor concorrente em rede com múltiplos DHCPs (provável intruso)")

        # 5. Unexpected PXE / TFTP boot injection
        if (offer.tftp_server or offer.bootfile_name) and not auth_entry:
            is_suspicious = True
            reasons.append(
                f"Anuncia boot PXE/TFTP (Opt 66={offer.tftp_server or '-'}, Opt 67={offer.bootfile_name or '-'})"
            )

        if is_rogue:
            offer.status = "ROGUE"
        elif auth_entry:
            offer.status = "AUTHORIZED"
        elif is_suspicious:
            offer.status = "SUSPICIOUS"
        else:
            offer.status = "UNVERIFIED"
            if active_srv_ip and offer.server_ip == active_srv_ip:
                reasons.append("Corresponde ao servidor DHCP do lease atual desta placa")
            else:
                reasons.append("Único servidor DHCP detectado (adicione à Whitelist após validar)")

        offer.reasons = reasons

    rogue_count = sum(1 for o in offers if o.status == "ROGUE")
    susp_count = sum(1 for o in offers if o.status == "SUSPICIOUS")

    if rogue_count > 0:
        rogue_ips = ", ".join(o.server_ip for o in offers if o.status == "ROGUE")
        return "ROGUE_DETECTED", f"ALERTA CRÍTICO: {rogue_count} servidor(es) DHCP intruso(s) detectado(s): {rogue_ips}"
    if multi or susp_count > 0:
        return "MULTIPLE_SERVERS", f"Atenção: {len(offers)} servidor(es) ou configuração suspeita detectada"
    if has_whitelist and all(o.status == "AUTHORIZED" for o in offers):
        return "HEALTHY", f"Rede saudável: apenas DHCP autorizado respondendo ({offers[0].server_ip})"
    return "HEALTHY", f"1 servidor DHCP detectado ({offers[0].server_ip}) — sem conflitos"


def get_demo_dhcp_scan(
    iface: str = "eth0",
    local_ip: str = "192.168.111.46",
    local_cidr: str = "24",
    local_gateway: str = "192.168.111.254",
) -> DhcpScanResult:
    """Returns a realistic Rogue DHCP simulation (legitimate server + rogue home router)."""
    eff_ip = (local_ip or "").strip() or "192.168.111.46"
    eff_cidr = str(local_cidr or "").strip() or "24"
    try:
        local_net = ipaddress.ip_network(f"{eff_ip}/{eff_cidr}", strict=False)
        if not isinstance(local_net, ipaddress.IPv4Network):
            raise ValueError("IPv4 required")
    except Exception:
        eff_ip = "192.168.111.46"
        eff_cidr = "24"
        local_net = ipaddress.ip_network(f"{eff_ip}/{eff_cidr}", strict=False)

    legit_mask = str(local_net.netmask)
    legit_bcast = str(local_net.broadcast_address)
    legit_subnet = str(local_net)

    legit_srv_ip = ""
    if local_gateway:
        try:
            gw_addr = ipaddress.ip_address(local_gateway.strip())
            if isinstance(gw_addr, ipaddress.IPv4Address) and gw_addr in local_net:
                legit_srv_ip = str(gw_addr)
        except Exception:
            legit_srv_ip = ""

    if not legit_srv_ip:
        if local_net.num_addresses <= 2:
            legit_srv_ip = eff_ip
        else:
            cand = local_net.network_address + 1
            if str(cand) == eff_ip:
                cand = local_net.broadcast_address - 1
            legit_srv_ip = str(cand)

    if local_net.num_addresses <= 2:
        legit_offered_ip = eff_ip
    else:
        offset = min(184, local_net.num_addresses - 2)
        offered_cand = local_net.network_address + offset
        if str(offered_cand) in (eff_ip, legit_srv_ip):
            for host in local_net.hosts():
                h_str = str(host)
                if h_str not in (eff_ip, legit_srv_ip):
                    offered_cand = host
                    break
        legit_offered_ip = str(offered_cand)

    rogue_srv_ip = "192.168.0.1"
    rogue_offered_ip = "192.168.0.104"
    rogue_bcast = "192.168.0.255"
    if any(
        ipaddress.ip_address(addr) in local_net
        for addr in (rogue_srv_ip, rogue_offered_ip, rogue_bcast)
    ):
        rogue_srv_ip = "192.168.88.1"
        rogue_offered_ip = "192.168.88.104"
        rogue_bcast = "192.168.88.255"

    legit = DhcpServerOffer(
        server_ip=legit_srv_ip,
        src_ip=legit_srv_ip,
        src_mac="DC:9F:DB:12:4A:01",
        vendor="Ubiquiti Inc.",
        offered_ip=legit_offered_ip,
        subnet_mask=legit_mask,
        routers=[legit_srv_ip],
        dns_servers=[legit_srv_ip, "1.1.1.1"],
        domain_name="home.arpa",
        broadcast_addr=legit_bcast,
        lease_time_sec=7200,
        renewal_t1_sec=3600,
        rebinding_t2_sec=6300,
        response_ms=8.4,
        offer_count=2,
        capture_method="Simulação L2",
    )
    rogue = DhcpServerOffer(
        server_ip=rogue_srv_ip,
        src_ip=rogue_srv_ip,
        src_mac="C0:25:E9:44:12:8A",
        vendor="TP-Link Technologies",
        offered_ip=rogue_offered_ip,
        subnet_mask="255.255.255.0",
        routers=[rogue_srv_ip],
        dns_servers=[rogue_srv_ip, "8.8.8.8"],
        domain_name="lan",
        broadcast_addr=rogue_bcast,
        lease_time_sec=7200,
        renewal_t1_sec=3600,
        rebinding_t2_sec=6300,
        response_ms=3.9,
        offer_count=2,
        capture_method="Simulação L2",
    )
    offers = [legit, rogue]
    temp_store = DhcpDetectorStore(storage_path=os.devnull)
    temp_store.authorized_servers = [
        {"ip": legit.server_ip, "mac": legit.src_mac, "label": "Gateway Principal", "subnet": legit_subnet}
    ]
    verdict, summary = classify_dhcp_servers(
        offers,
        store=temp_store,
        local_ip=eff_ip,
        local_cidr=eff_cidr,
        local_gateway=legit_srv_ip,
        local_lease={"server_ip": legit.server_ip},
    )
    prio = {"ROGUE": 0, "SUSPICIOUS": 1, "UNVERIFIED": 2, "AUTHORIZED": 3}
    offers.sort(key=lambda o: (prio.get(o.status, 4), o.server_ip))
    return DhcpScanResult(
        interface=iface,
        local_ip=eff_ip,
        local_cidr=eff_cidr,
        local_gateway=legit_srv_ip,
        local_lease={"dhcp_enabled": True, "server_ip": legit.server_ip, "source": "Simulação"},
        servers=offers,
        capture_method="Simulação (Modo Demonstração)",
        verdict=verdict,
        summary=summary,
        elapsed_sec=0.25,
        timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
    )


class DhcpScanWorker(QThread):
    """Background worker executing DHCP discovery without freezing the Qt event loop."""

    progress = pyqtSignal(str)
    scan_finished = pyqtSignal(object)

    def __init__(
        self,
        interface: str,
        timeout_sec: float = 5.0,
        local_ip: str = "",
        local_cidr: str = "",
        local_gateway: str = "",
        broadcast_ip: str = "",
        store: Optional[DhcpDetectorStore] = None,
        use_elevated_fallback: bool = True,
    ):
        super().__init__()
        self.interface = interface
        self.timeout_sec = max(2.0, float(timeout_sec))
        self.local_ip = local_ip
        self.local_cidr = local_cidr
        self.local_gateway = local_gateway
        self.broadcast_ip = broadcast_ip
        self.store = store or DhcpDetectorStore()
        self.use_elevated_fallback = use_elevated_fallback
        self._stop_requested = False
        self._proc_holder: List[subprocess.Popen] = []

    def stop(self) -> None:
        self._stop_requested = True
        for proc in list(self._proc_holder):
            try:
                if proc.poll() is None:
                    proc.terminate()
            except Exception:
                pass

    def _is_cancelled(self) -> bool:
        return self._stop_requested or self.isInterruptionRequested()

    def run(self) -> None:
        t0 = time.monotonic()
        self.progress.emit(f"Lendo lease DHCP ativo da interface {self.interface}...")
        local_lease = read_local_dhcp_lease(self.interface)
        bcast_targets = [self.broadcast_ip] if self.broadcast_ip else []

        offers: List[DhcpServerOffer] = []
        method_used = ""
        err_msg = ""
        perm_denied = False

        # On Linux, if we already hold raw L2 permissions (root/CAP_NET_RAW), use L2 first
        if not IS_WINDOWS and self.interface and hasattr(socket, "AF_PACKET"):
            try:
                self.progress.emit(f"Enviando sonda L2 DHCPDISCOVER em {self.interface}...")
                offers = probe_dhcp_l2_linux(self.interface, self.timeout_sec, cancel_check=self._is_cancelled)
                method_used = "L2 Raw (AF_PACKET)"
            except PermissionError:
                perm_denied = True
            except Exception as e:
                err_msg = str(e)

        # Direct UDP port 68 (works directly on Windows and root/cap_net_bind Linux)
        if not method_used and not self._is_cancelled():
            try:
                self.progress.emit("Enviando sonda UDP porta 68 (DHCPDISCOVER broadcast)...")
                offers, method_used = probe_dhcp_udp(
                    timeout_sec=self.timeout_sec,
                    iface=self.interface,
                    broadcast_targets=bcast_targets,
                    cancel_check=self._is_cancelled,
                )
                perm_denied = False
            except PermissionError:
                perm_denied = True
            except Exception as e:
                err_msg = str(e)

        # Linux Polkit elevation fallback (runs standalone python3 L2 probe)
        if perm_denied and not IS_WINDOWS and self.use_elevated_fallback and not self._is_cancelled():
            self.progress.emit("Solicitando permissão elevada (Polkit) para captura L2/UDP porta 68...")
            el_offers, el_method, el_err = probe_dhcp_elevated_linux(
                iface=self.interface,
                timeout_sec=self.timeout_sec,
                cancel_check=self._is_cancelled,
                proc_holder=self._proc_holder,
            )
            if not el_err:
                offers = el_offers
                method_used = el_method
                perm_denied = False
                err_msg = ""
            else:
                err_msg = el_err

        # Enrich MAC & hardware vendor via ARP + IEEE OUI
        oui_db = OuiDatabase()
        for offer in offers:
            enrich_offer_vendor(offer, oui_db=oui_db)

        if perm_denied and not offers:
            if err_msg == "polkit_cancelled":
                summary = "Autorização Polkit cancelada pelo usuário. Use 'sudo' ou autorize quando solicitado."
            elif err_msg == "pkexec_unavailable":
                summary = "Porta UDP 68 / Raw Socket requer privilégios de administrador (pkexec indisponível)."
            else:
                summary = "Permissão negada na porta UDP 68 / L2 Raw Socket. Execute como Administrador/root."
            res = DhcpScanResult(
                interface=self.interface,
                local_ip=self.local_ip,
                local_cidr=self.local_cidr,
                local_gateway=self.local_gateway,
                local_lease=local_lease,
                servers=[],
                capture_method=method_used or "Sem permissão",
                verdict="PERMISSION_REQUIRED",
                summary=summary,
                elapsed_sec=round(time.monotonic() - t0, 2),
                error=err_msg,
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
            )
            self.scan_finished.emit(res)
            return

        verdict, summary = classify_dhcp_servers(
            offers,
            store=self.store,
            local_ip=self.local_ip,
            local_cidr=self.local_cidr,
            local_gateway=self.local_gateway,
            local_lease=local_lease,
        )

        # Sort ROGUE/SUSPICIOUS first, then AUTHORIZED/UNVERIFIED
        prio = {"ROGUE": 0, "SUSPICIOUS": 1, "UNVERIFIED": 2, "AUTHORIZED": 3}
        offers.sort(key=lambda o: (prio.get(o.status, 4), o.server_ip))

        res = DhcpScanResult(
            interface=self.interface,
            local_ip=self.local_ip,
            local_cidr=self.local_cidr,
            local_gateway=self.local_gateway,
            local_lease=local_lease,
            servers=offers,
            capture_method=method_used or "UDP/68",
            verdict=verdict,
            summary=summary,
            elapsed_sec=round(time.monotonic() - t0, 2),
            error=err_msg,
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
        )
        self.store.append_history(res)
        self.scan_finished.emit(res)
