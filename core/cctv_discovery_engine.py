"""
CCTV Layer-2 & Multicast Discovery Engine (SADP / Dahua / ONVIF)
Descobre câmeras IP, NVRs e DVRs na rede local mesmo quando estão
em outra faixa IP (sub-rede diferente), com rp_filter restritivo ou
em interfaces USB sem endereço IPv4 configurado.
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import struct
import subprocess
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from PyQt5.QtCore import QThread, pyqtSignal

from core.lldp_engine import find_l2_sniffer_binary
from core.onvif_engine import WS_DISCOVERY_PROBE, parse_onvif_scopes
from core.oui_db import OUI_DB
from core.scanner_engine import HostRecord, ResourceItem

SADP_MCAST_IP = "239.255.255.250"
SADP_PORT = 37020

DAHUA_MCAST_IP = "239.255.255.251"
DAHUA_PORT = 37810

ONVIF_MCAST_IP = "239.255.255.250"
ONVIF_PORT = 3702

SADP_PROBE_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b"<Probe><Uuid>IPSCAN-IGT-SADP-PROBE-0001</Uuid><Types>inquiry</Types></Probe>"
)

_L2_PKT_RE = re.compile(
    r"^CCTV_PKT:([0-9a-fA-F:]{17}):(\d+\.\d+\.\d+\.\d+):(\d+):(\d+):([0-9a-fA-F]+)$"
)


@dataclass
class CctvDevice:
    mac: str = ""
    ip: str = ""
    mask: str = ""
    gateway: str = ""
    vendor: str = ""
    model: str = ""
    serial: str = ""
    firmware: str = ""
    protocol: str = "SADP"
    http_port: int = 80
    cmd_port: int = 8000
    rtsp_port: int = 554
    dhcp: Optional[bool] = None
    activated: Optional[bool] = None
    xaddrs: str = ""
    in_subnet: bool = True
    via_l2_raw: bool = False
    channels: int = 0
    boot_time: str = ""
    raw_source_ip: str = ""
    extra_protocols: List[str] = field(default_factory=list)
    encrypt_string: str = ""
    reset_ability: str = ""
    sadp_fields: Dict[str, str] = field(default_factory=dict)
    raw_xml: str = ""


def normalize_mac(mac: str) -> str:
    """Normaliza qualquer representação de MAC para XX:XX:XX:XX:XX:XX."""
    if not mac:
        return ""
    hex_chars = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(hex_chars) != 12:
        return mac.strip().upper()
    pairs = [hex_chars[i : i + 2].upper() for i in range(0, 12, 2)]
    return ":".join(pairs)


def is_ip_in_subnet(ip: str, local_ip: str, prefix: str | int) -> bool:
    """Retorna True se `ip` pertence à sub-rede `local_ip/prefix`."""
    if not ip or not local_ip or local_ip in ("0.0.0.0", "127.0.0.1"):
        return False
    try:
        addr = ipaddress.IPv4Address(ip.strip())
        net = ipaddress.IPv4Network(f"{local_ip.strip()}/{str(prefix).strip()}", strict=False)
        return addr in net
    except Exception:
        return False


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    if ":" in tag:
        return tag.split(":", 1)[1]
    return tag


def _safe_int(val: str, default: int) -> int:
    try:
        num = int(str(val).strip())
        return num if num > 0 else default
    except Exception:
        return default


def _parse_bool_str(val: Optional[str]) -> Optional[bool]:
    if val is None:
        return None
    s = str(val).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return None


def parse_sadp_xml(
    raw: bytes | str,
    source_ip: str = "",
    src_mac: str = "",
    via_l2_raw: bool = False,
) -> Optional[CctvDevice]:
    """Faz parsing de pacotes XML de resposta Hikvision SADP (<ProbeMatch>)."""
    text = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = text.strip("\x00 \r\n\t")
    if "<ProbeMatch" not in text:
        return None

    fields: Dict[str, str] = {}
    try:
        root = ET.fromstring(text)
        for elem in root.iter():
            tag = _strip_ns(elem.tag)
            if elem.text and elem.text.strip():
                fields[tag] = elem.text.strip()
    except ET.ParseError:
        # Fallback simples caso o XML venha truncado
        for tag in (
            "IPv4Address",
            "IPv4SubnetMask",
            "IPv4Gateway",
            "MAC",
            "DeviceDescription",
            "DeviceType",
            "DeviceSN",
            "SoftwareVersion",
            "CommandPort",
            "HttpPort",
            "DHCP",
            "Activated",
            "AnalogChannelNum",
            "DigitalChannelNum",
            "BootTime",
        ):
            m = re.search(rf"<{tag}>([^<]+)</{tag}>", text)
            if m:
                fields[tag] = m.group(1).strip()

    ip = fields.get("IPv4Address", "").strip() or source_ip.strip()
    mac = normalize_mac(fields.get("MAC", "") or src_mac)
    if not ip and not mac:
        return None

    oui_vendor = OUI_DB.lookup(mac) if mac else ""
    vendor = "Hikvision"
    if oui_vendor and "hikvision" not in oui_vendor.lower() and oui_vendor not in ("Unknown", "Desconhecido"):
        vendor = f"Hikvision ({oui_vendor})"

    model = fields.get("DeviceDescription", "") or fields.get("DeviceType", "") or "Hikvision Device"
    analog_ch = _safe_int(fields.get("AnalogChannelNum", "0"), 0)
    digital_ch = _safe_int(fields.get("DigitalChannelNum", "0"), 0)

    return CctvDevice(
        mac=mac,
        ip=ip,
        mask=fields.get("IPv4SubnetMask", ""),
        gateway=fields.get("IPv4Gateway", ""),
        vendor=vendor,
        model=model,
        serial=fields.get("DeviceSN", ""),
        firmware=fields.get("SoftwareVersion", ""),
        protocol="SADP",
        http_port=_safe_int(fields.get("HttpPort", "80"), 80),
        cmd_port=_safe_int(fields.get("CommandPort", "8000"), 8000),
        rtsp_port=554,
        dhcp=_parse_bool_str(fields.get("DHCP")),
        activated=_parse_bool_str(fields.get("Activated")),
        via_l2_raw=via_l2_raw,
        channels=analog_ch + digital_ch,
        boot_time=fields.get("BootTime", ""),
        raw_source_ip=source_ip,
        encrypt_string=fields.get("EncryptString", "") or fields.get("Encrypt", ""),
        reset_ability=fields.get("ResetAbility", "") or fields.get("PasswordResetModeSecond", ""),
        sadp_fields=fields,
        raw_xml=text,
    )


def parse_dahua_packet(
    raw: bytes | str,
    source_ip: str = "",
    src_mac: str = "",
    via_l2_raw: bool = False,
) -> Optional[CctvDevice]:
    """Faz parsing de respostas DHIP / DHDiscover (Dahua / Intelbras)."""
    if isinstance(raw, (bytes, bytearray)):
        start_idx = raw.find(b"{")
        if start_idx < 0:
            return None
        text = raw[start_idx:].decode("utf-8", errors="ignore")
    else:
        start_idx = raw.find("{")
        if start_idx < 0:
            return None
        text = raw[start_idx:]

    text = text.strip("\x00 \r\n\t")
    # Garante corte no último '}' caso haja padding binário
    end_idx = text.rfind("}")
    if end_idx >= 0:
        text = text[: end_idx + 1]

    try:
        data = json.loads(text)
    except Exception:
        return None

    if not isinstance(data, dict):
        return None

    # Ignora eco de request DHDiscover.search sem deviceInfo
    params = data.get("params") if isinstance(data.get("params"), dict) else data
    dev_info = params.get("deviceInfo") if isinstance(params.get("deviceInfo"), dict) else None
    if not dev_info:
        if "mac" in params and not params.get("mac") and data.get("method") == "DHDiscover.search":
            return None
        if any(k in params for k in ("IPv4Address", "DeviceType", "SerialNo", "Mac")):
            dev_info = params
        else:
            return None

    ipv4 = dev_info.get("IPv4Address") if isinstance(dev_info.get("IPv4Address"), dict) else {}
    ip = str(ipv4.get("IPAddress") or dev_info.get("IP") or source_ip or "").strip()
    mac = normalize_mac(str(dev_info.get("Mac") or params.get("mac") or src_mac or ""))
    if not ip and not mac:
        return None

    raw_vendor = str(dev_info.get("Vendor") or "").strip()
    model = str(dev_info.get("DeviceType") or dev_info.get("DetailType") or dev_info.get("MachineName") or "Dahua / Intelbras")
    if "intelbras" in raw_vendor.lower() or "intelbras" in model.lower():
        vendor = "Intelbras"
    elif raw_vendor:
        vendor = f"{raw_vendor} (DHDiscover)"
    else:
        oui_v = OUI_DB.lookup(mac) if mac else ""
        vendor = oui_v if oui_v and oui_v not in ("Unknown", "Desconhecido") else "Dahua / Intelbras"

    dhcp_raw = ipv4.get("DhcpEnable")
    dhcp = bool(dhcp_raw) if isinstance(dhcp_raw, bool) else _parse_bool_str(str(dhcp_raw)) if dhcp_raw is not None else None
    init_val = dev_info.get("Init")
    activated = None
    if isinstance(init_val, (int, bool)):
        activated = bool(init_val)

    return CctvDevice(
        mac=mac,
        ip=ip,
        mask=str(ipv4.get("SubnetMask") or ""),
        gateway=str(ipv4.get("DefaultGateway") or ""),
        vendor=vendor,
        model=model,
        serial=str(dev_info.get("SerialNo") or ""),
        firmware=str(dev_info.get("Version") or ""),
        protocol="DHDiscover",
        http_port=_safe_int(str(dev_info.get("HttpPort", 80)), 80),
        cmd_port=_safe_int(str(dev_info.get("Port", dev_info.get("TcpPort", 37777))), 37777),
        rtsp_port=_safe_int(str(dev_info.get("RtspPort", 554)), 554),
        dhcp=dhcp,
        activated=activated,
        via_l2_raw=via_l2_raw,
        raw_source_ip=source_ip,
    )


def parse_onvif_probe_match(
    raw: bytes | str,
    source_ip: str = "",
    src_mac: str = "",
    via_l2_raw: bool = False,
) -> Optional[CctvDevice]:
    """Faz parsing de resposta ONVIF WS-Discovery (<ProbeMatches> / <ProbeMatch>)."""
    text = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
    if "ProbeMatches" not in text and "ProbeMatch" not in text:
        return None
    if "<d:Probe>" in text or "<Probe>" in text:
        if "XAddrs" not in text and "ProbeMatch" not in text:
            return None

    xaddrs = ""
    scopes_str = ""
    m_xaddr = re.search(r"<[^:>]*:?XAddrs[^>]*>(.*?)</[^:>]*:?XAddrs>", text, re.DOTALL | re.IGNORECASE)
    if m_xaddr:
        xaddrs = m_xaddr.group(1).strip()

    m_scopes = re.search(r"<[^:>]*:?Scopes[^>]*>(.*?)</[^:>]*:?Scopes>", text, re.DOTALL | re.IGNORECASE)
    if m_scopes:
        scopes_str = m_scopes.group(1).strip()

    if not xaddrs and not source_ip:
        return None

    parsed_ip = source_ip.strip()
    http_port = 80
    first_url = xaddrs.split()[0] if xaddrs else ""
    if first_url:
        try:
            u = urllib.parse.urlparse(first_url)
            if u.hostname:
                parsed_ip = u.hostname
            if u.port:
                http_port = u.port
            elif u.scheme == "https":
                http_port = 443
        except Exception:
            pass

    scopes = parse_onvif_scopes(scopes_str)
    mac = normalize_mac(src_mac)
    oui_v = OUI_DB.lookup(mac) if mac else ""
    vendor = scopes.get("manufacturer") or (oui_v if oui_v and oui_v not in ("Unknown", "Desconhecido") else "ONVIF")
    model = scopes.get("name") or scopes.get("hardware") or "ONVIF Device"

    return CctvDevice(
        mac=mac,
        ip=parsed_ip,
        vendor=vendor,
        model=model,
        protocol="ONVIF",
        http_port=http_port,
        cmd_port=0,
        rtsp_port=554,
        xaddrs=xaddrs,
        via_l2_raw=via_l2_raw,
        raw_source_ip=source_ip,
    )


def parse_l2_cctv_line(line: str) -> Optional[CctvDevice]:
    """Faz parsing de linha `CCTV_PKT:<mac>:<ip>:<sport>:<dport>:<hex>` do l2_sniffer."""
    m = _L2_PKT_RE.match((line or "").strip())
    if not m:
        return None

    src_mac = normalize_mac(m.group(1))
    src_ip = m.group(2)
    src_port = int(m.group(3))
    dst_port = int(m.group(4))
    try:
        payload = bytes.fromhex(m.group(5))
    except ValueError:
        return None

    if src_port == SADP_PORT or dst_port == SADP_PORT or b"CommandPort" in payload or b"DeviceDescription" in payload:
        dev = parse_sadp_xml(payload, source_ip=src_ip, src_mac=src_mac, via_l2_raw=True)
        if dev:
            return dev

    if src_port in (DAHUA_PORT, 5050) or dst_port == DAHUA_PORT or b"DHIP" in payload or b"DHDiscover" in payload:
        dev = parse_dahua_packet(payload, source_ip=src_ip, src_mac=src_mac, via_l2_raw=True)
        if dev:
            return dev

    if src_port == ONVIF_PORT or dst_port == 43702 or b"ProbeMatches" in payload or b"XAddrs" in payload:
        dev = parse_onvif_probe_match(payload, source_ip=src_ip, src_mac=src_mac, via_l2_raw=True)
        if dev:
            return dev

    return None


def _create_udp_discovery_socket(
    local_ip: str = "",
    bind_port: int = 0,
    mcast_group: str = "",
    iface_name: str = "",
) -> socket.socket:
    """Cria socket UDP preparado para multicast/broadcast com fallback seguro."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4)

    valid_local_ip = bool(local_ip and local_ip not in ("0.0.0.0", "127.0.0.1"))
    if valid_local_ip:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        except OSError:
            pass

    if platform.system() == "Linux" and iface_name:
        try:
            # SO_BINDTODEVICE = 25 no Linux (funciona com root/CAP_NET_RAW; ignora se EPERM)
            sock.setsockopt(socket.SOL_SOCKET, 25, (iface_name + "\0").encode("utf-8"))
        except OSError:
            pass

    bind_ip = "" if bind_port > 0 else (local_ip if valid_local_ip else "")
    try:
        sock.bind((bind_ip, bind_port))
    except OSError:
        sock.bind((local_ip if valid_local_ip else "", 0))

    if mcast_group:
        try:
            if valid_local_ip:
                mreq = struct.pack("4s4s", socket.inet_aton(mcast_group), socket.inet_aton(local_ip))
            else:
                mreq = struct.pack("4sl", socket.inet_aton(mcast_group), socket.INADDR_ANY)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass

    return sock


def _run_udp_loop(
    sock: socket.socket,
    probes: List[tuple[bytes, tuple[str, int]]],
    parser: Callable[[bytes, str], Optional[CctvDevice]],
    timeout: float,
    cancel_cb: Optional[Callable[[], bool]] = None,
) -> List[CctvDevice]:
    results: List[CctvDevice] = []
    seen_keys: set[str] = set()
    deadline = time.monotonic() + max(0.3, timeout)
    resent = False

    try:
        for payload, dest in probes:
            try:
                sock.sendto(payload, dest)
            except OSError:
                pass

        while time.monotonic() < deadline:
            if cancel_cb and cancel_cb():
                break
            rem = deadline - time.monotonic()
            if not resent and timeout >= 1.5 and rem <= timeout * 0.55:
                resent = True
                for payload, dest in probes:
                    try:
                        sock.sendto(payload, dest)
                    except OSError:
                        pass
            sock.settimeout(min(0.25, max(0.05, rem)))
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break

            dev = parser(data, addr[0])
            if dev:
                key = dev.mac or dev.ip
                if key and key not in seen_keys:
                    seen_keys.add(key)
                    results.append(dev)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return results


def discover_sadp_udp(
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 2.2,
    cancel_cb: Optional[Callable[[], bool]] = None,
) -> List[CctvDevice]:
    """Descoberta Hikvision SADP via socket UDP multicast (porta 37020)."""
    sock = _create_udp_discovery_socket(local_ip, SADP_PORT, SADP_MCAST_IP, iface_name)
    return _run_udp_loop(
        sock,
        [(SADP_PROBE_XML, (SADP_MCAST_IP, SADP_PORT))],
        lambda data, src: parse_sadp_xml(data, source_ip=src, via_l2_raw=False),
        timeout,
        cancel_cb=cancel_cb,
    )


def _build_dahua_dhip_probe() -> bytes:
    json_body = b'{"method":"DHDiscover.search","params":{"mac":"","uni":1}}\n'
    jlen = len(json_body)
    hdr = struct.pack("<I4sIIIIII", 32, b"DHIP", 0, 0, jlen, 0, jlen, 0)
    return hdr + json_body


def discover_dahua_udp(
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 2.0,
    cancel_cb: Optional[Callable[[], bool]] = None,
) -> List[CctvDevice]:
    """Descoberta Dahua / Intelbras via UDP multicast + broadcast (porta 37810)."""
    sock = _create_udp_discovery_socket(local_ip, DAHUA_PORT, DAHUA_MCAST_IP, iface_name)
    probe = _build_dahua_dhip_probe()
    return _run_udp_loop(
        sock,
        [(probe, (DAHUA_MCAST_IP, DAHUA_PORT)), (probe, ("255.255.255.255", DAHUA_PORT))],
        lambda data, src: parse_dahua_packet(data, source_ip=src, via_l2_raw=False),
        timeout,
        cancel_cb=cancel_cb,
    )


def discover_onvif_udp(
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 1.8,
    cancel_cb: Optional[Callable[[], bool]] = None,
) -> List[CctvDevice]:
    """Descoberta ONVIF WS-Discovery via UDP multicast (porta 3702)."""
    sock = _create_udp_discovery_socket(local_ip, 0, "", iface_name)
    return _run_udp_loop(
        sock,
        [(WS_DISCOVERY_PROBE, (ONVIF_MCAST_IP, ONVIF_PORT))],
        lambda data, src: parse_onvif_probe_match(data, source_ip=src, via_l2_raw=False),
        timeout,
        cancel_cb=cancel_cb,
    )


def discover_cctv_l2_native(
    iface_name: str,
    timeout: float = 2.5,
    cancel_cb: Optional[Callable[[], bool]] = None,
    proc_holder: Optional[List[subprocess.Popen]] = None,
) -> tuple[List[CctvDevice], str]:
    """Executa captura nativa em Camada 2 via `ipscan-l2-sniffer --discover-cctv`.

    Retorna `(dispositivos, mensagem_erro_ou_vazia)`.
    """
    if platform.system() != "Linux" or not iface_name:
        return [], ""

    binary = find_l2_sniffer_binary()
    if not binary:
        return [], "Binário nativo ipscan-l2-sniffer não encontrado (usando fallback UDP)."

    sec = max(1, min(15, int(round(timeout))))
    devices: List[CctvDevice] = []
    try:
        proc = subprocess.Popen(
            [binary, "--discover-cctv", iface_name, str(sec)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except Exception as exc:
        return [], str(exc)

    if proc_holder is not None:
        proc_holder.append(proc)

    try:
        if proc.stdout is not None:
            for line in proc.stdout:
                if cancel_cb and cancel_cb():
                    proc.terminate()
                    break
                dev = parse_l2_cctv_line(line)
                if dev:
                    devices.append(dev)
        stderr_out = ""
        if proc.stderr is not None:
            stderr_out = proc.stderr.read().strip()
        proc.wait(timeout=2)
        if proc.returncode not in (0, None) and stderr_out and not devices:
            return [], stderr_out
        return devices, ""
    except subprocess.TimeoutExpired:
        proc.kill()
        return devices, ""
    except Exception as exc:
        try:
            proc.kill()
        except Exception:
            pass
        return devices, str(exc)


def _merge_cctv_device(existing: CctvDevice, incoming: CctvDevice) -> CctvDevice:
    """Mescla duas detecções do mesmo equipamento (ex: SADP + ONVIF)."""
    protos = []
    for p in existing.protocol.split(" + ") + incoming.protocol.split(" + "):
        p = p.strip()
        if p and p not in protos:
            protos.append(p)
    # Prioridade visual: SADP > DHDiscover > ONVIF
    order = {"SADP": 0, "DHDiscover": 1, "ONVIF": 2}
    protos.sort(key=lambda x: order.get(x, 9))

    prefer_inc = (existing.protocol == "ONVIF" and incoming.protocol != "ONVIF")

    def pick(a: str, b: str) -> str:
        if prefer_inc:
            return b or a
        return a or b

    existing.protocol = " + ".join(protos)
    existing.mac = existing.mac or incoming.mac
    existing.ip = pick(existing.ip, incoming.ip)
    existing.mask = pick(existing.mask, incoming.mask)
    existing.gateway = pick(existing.gateway, incoming.gateway)
    existing.vendor = pick(existing.vendor, incoming.vendor)
    existing.model = pick(existing.model, incoming.model)
    existing.serial = pick(existing.serial, incoming.serial)
    existing.firmware = pick(existing.firmware, incoming.firmware)
    existing.xaddrs = existing.xaddrs or incoming.xaddrs
    existing.boot_time = existing.boot_time or incoming.boot_time
    existing.raw_source_ip = existing.raw_source_ip or incoming.raw_source_ip
    existing.via_l2_raw = existing.via_l2_raw or incoming.via_l2_raw
    existing.channels = max(existing.channels, incoming.channels)
    existing.encrypt_string = existing.encrypt_string or incoming.encrypt_string
    existing.reset_ability = existing.reset_ability or incoming.reset_ability
    if incoming.sadp_fields and not existing.sadp_fields:
        existing.sadp_fields = dict(incoming.sadp_fields)
    existing.raw_xml = existing.raw_xml or incoming.raw_xml
    if existing.cmd_port <= 0 and incoming.cmd_port > 0:
        existing.cmd_port = incoming.cmd_port
    if existing.http_port == 80 and incoming.http_port not in (0, 80):
        existing.http_port = incoming.http_port
    if existing.dhcp is None:
        existing.dhcp = incoming.dhcp
    if existing.activated is None:
        existing.activated = incoming.activated
    return existing


def _ip_sort_key(dev: CctvDevice) -> tuple:
    try:
        ip_int = int(ipaddress.IPv4Address(dev.ip))
    except Exception:
        ip_int = 0
    return (1 if dev.in_subnet else 0, ip_int, dev.mac)


def discover_all_cctv_devices(
    iface_name: str = "",
    local_ip: str = "",
    prefix: str = "24",
    timeout: float = 2.5,
    cancel_cb: Optional[Callable[[], bool]] = None,
    proc_holder: Optional[List[subprocess.Popen]] = None,
    enable_sadp: bool = True,
    enable_onvif: bool = True,
    enable_dahua: bool = True,
) -> tuple[List[CctvDevice], str]:
    """Executa descoberta multi-protocolo (SADP + Dahua/Intelbras + ONVIF + L2 Raw).

    Retorna `(lista_deduplicada, aviso_l2_se_houver)`.
    """
    all_raw: List[CctvDevice] = []
    l2_warning = ""

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_sadp = pool.submit(discover_sadp_udp, local_ip, iface_name, timeout, cancel_cb) if enable_sadp else None
        f_dahua = pool.submit(discover_dahua_udp, local_ip, iface_name, timeout, cancel_cb) if enable_dahua else None
        f_onvif = pool.submit(discover_onvif_udp, local_ip, iface_name, min(timeout, 2.0), cancel_cb) if enable_onvif else None
        f_l2 = (
            pool.submit(discover_cctv_l2_native, iface_name, timeout, cancel_cb, proc_holder)
            if (platform.system() == "Linux" and iface_name and (enable_sadp or enable_dahua or enable_onvif))
            else None
        )

        for fut in (f_sadp, f_dahua, f_onvif):
            if fut is None:
                continue
            try:
                all_raw.extend(fut.result())
            except Exception:
                pass

        if f_l2 is not None:
            try:
                l2_devs, l2_warning = f_l2.result()
                for d in l2_devs:
                    if d.protocol == "SADP" and not enable_sadp:
                        continue
                    if d.protocol == "DHDiscover" and not enable_dahua:
                        continue
                    if d.protocol == "ONVIF" and not enable_onvif:
                        continue
                    all_raw.append(d)
            except Exception as exc:
                l2_warning = str(exc)

    merged: Dict[str, CctvDevice] = {}
    for dev in all_raw:
        key = dev.mac or dev.ip
        if not key:
            continue
        if key in merged:
            _merge_cctv_device(merged[key], dev)
        else:
            merged[key] = dev

    result = list(merged.values())
    for dev in result:
        dev.in_subnet = is_ip_in_subnet(dev.ip, local_ip, prefix)

    result.sort(key=_ip_sort_key)
    return result, l2_warning


def cctv_device_to_host_record(dev: CctvDevice) -> HostRecord:
    """Converte um CctvDevice descoberto em HostRecord compatível com a tabela principal."""
    is_nvr = ("NVR" in (dev.model or "").upper()) or ("DVR" in (dev.model or "").upper()) or dev.channels > 1
    dev_type = "NVR / DVR (L2/SADP)" if is_nvr else "Câmera IP (L2/SADP)"
    subnet_tag = "Na Faixa" if dev.in_subnet else "FORA DA FAIXA"

    ports: List[int] = []
    for p in (dev.http_port, dev.rtsp_port, dev.cmd_port):
        if p and p > 0 and p not in ports:
            ports.append(p)

    resources: List[ResourceItem] = []
    if dev.ip:
        http_p = dev.http_port or 80
        scheme = "https" if http_p == 443 else "http"
        resources.append(
            ResourceItem(
                icon="🌐",
                title="Web / HTTP",
                detail=f"Porta {http_p} ({dev.model or dev.vendor})",
                url=f"{scheme}://{dev.ip}:{http_p}",
            )
        )
        rtsp_p = dev.rtsp_port or 554
        resources.append(
            ResourceItem(
                icon="🎥",
                title="RTSP",
                detail=f"Stream Principal (Porta {rtsp_p})",
                url=f"rtsp://{dev.ip}:{rtsp_p}/Streaming/Channels/101",
            )
        )

    notes_parts = [
        f"Proto: {dev.protocol}",
        f"Status IP: {subnet_tag}",
    ]
    if dev.mask:
        notes_parts.append(f"Máscara: {dev.mask}")
    if dev.gateway:
        notes_parts.append(f"GW: {dev.gateway}")
    if dev.serial:
        notes_parts.append(f"SN: {dev.serial}")
    if dev.via_l2_raw:
        notes_parts.append("Captura L2 Raw")

    rtsp_p = dev.rtsp_port or 554
    rtsp_link = f"rtsp://{dev.ip}:{rtsp_p}/Streaming/Channels/101" if dev.ip else ""
    http_p = dev.http_port or 80
    scheme = "https" if http_p == 443 else "http"

    return HostRecord(
        ip=dev.ip,
        alive=True,
        rtt_ms=0.5,
        ping_method=f"{dev.protocol} L2",
        mac=dev.mac,
        vendor=dev.vendor or "Hikvision / CCTV",
        hostname=f"{dev.model or dev.vendor} [{dev.protocol}]",
        device_type=dev_type,
        os_family=dev.firmware or "Embedded CCTV",
        open_ports=ports,
        resources=resources,
        comment=" | ".join(notes_parts),
        onvif_url=dev.xaddrs.split()[0] if dev.xaddrs else (f"{scheme}://{dev.ip}:{http_p}" if dev.ip else ""),
        onvif_model=dev.model or "",
        onvif_type=dev_type,
        rtsp_url=rtsp_link,
    )


class CctvDiscoveryWorker(QThread):
    """Worker assíncrono para varredura SADP / DHDiscover / ONVIF / L2."""

    progress_updated = pyqtSignal(int, str)
    scan_finished = pyqtSignal(list, str)
    error_occurred = pyqtSignal(str)

    def __init__(
        self,
        iface_name: str = "",
        local_ip: str = "",
        prefix: str = "24",
        timeout: float = 2.6,
        enable_sadp: bool = True,
        enable_onvif: bool = True,
        enable_dahua: bool = True,
        parent=None,
    ):
        super().__init__(parent)
        self.iface_name = iface_name
        self.local_ip = local_ip
        self.prefix = prefix
        self.timeout = timeout
        self.enable_sadp = enable_sadp
        self.enable_onvif = enable_onvif
        self.enable_dahua = enable_dahua
        self._is_running = True
        self._procs: List[subprocess.Popen] = []

    def stop(self):
        self._is_running = False
        for p in list(self._procs):
            try:
                if p.poll() is None:
                    p.terminate()
            except Exception:
                pass

    def _is_cancelled(self) -> bool:
        return not self._is_running

    def run(self):
        try:
            self.progress_updated.emit(
                20,
                f"Enviando sondas SADP (37020), Dahua/Intelbras (37810) e ONVIF (3702) em {self.iface_name or 'rede'}...",
            )
            devices, warning = discover_all_cctv_devices(
                iface_name=self.iface_name,
                local_ip=self.local_ip,
                prefix=self.prefix,
                timeout=self.timeout,
                cancel_cb=self._is_cancelled,
                proc_holder=self._procs,
                enable_sadp=self.enable_sadp,
                enable_onvif=self.enable_onvif,
                enable_dahua=self.enable_dahua,
            )
            if self._is_running:
                self.progress_updated.emit(100, f"Concluído: {len(devices)} equipamento(s) CFTV encontrado(s).")
            self.scan_finished.emit(devices, warning)
        except Exception as exc:
            self.error_occurred.emit(str(exc))
