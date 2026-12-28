#!/usr/bin/env python3
"""
Motor de Inspeção Profunda de Hardware de Placas de Rede (NIC Hardware Inspector) — IP Scan IGT.

Coleta informações completas de todas as placas de rede (Ethernet PCIe, USB, Wi-Fi, Virtuais)
sem necessidade de privilégios de root, incluindo:
- Marca/Fabricante, Chipset/Controlador, Placa/Subsistema OEM, Revisão e IDs PCI/USB
- Formato físico, tamanho estimado do conector/slot, barramento (PCIe Gen/Lanes, USB versão/energia),
  largura de banda do barramento, detecção de gargalos, IRQ, grupo IOMMU e regiões de memória (BARs)
- Driver de kernel, versão, firmware, módulos disponíveis e recursos do driver
- Capacidades físicas: velocidade máxima suportada, modos suportados/anunciados/parceiro,
  porta física, transceiver, PHY, MDI-X, Jumbo Frames (min/max MTU), filas TX/RX, Qdisc,
  offloads de hardware (TSO/GSO/GRO/Checksum/VLAN/RSS), Ring Buffers, WoL, EEE, PTP e Wi-Fi
- Configuração de rede (IPv4, IPv6, Gateway, DNS por interface, MAC atual/permanente, OUI)
  e telemetria em tempo real (bytes, pacotes, erros, descartes, colisões, CRC)
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None

from core.oui_db import OUI_DB
from core.scanner_engine import get_all_network_interfaces

IS_WINDOWS = platform.system().lower() == "windows"

# PCIe per-lane effective payload bandwidth (MB/s) considering 8b/10b (Gen1/2) and 128b/130b (Gen3+)
_PCIE_SPEED_MAP = {
    "2.5": ("PCIe 1.0 (Gen 1)", 250.0),
    "5.0": ("PCIe 2.0 (Gen 2)", 500.0),
    "5": ("PCIe 2.0 (Gen 2)", 500.0),
    "8.0": ("PCIe 3.0 (Gen 3)", 985.0),
    "8": ("PCIe 3.0 (Gen 3)", 985.0),
    "16.0": ("PCIe 4.0 (Gen 4)", 1969.0),
    "16": ("PCIe 4.0 (Gen 4)", 1969.0),
    "32.0": ("PCIe 5.0 (Gen 5)", 3938.0),
    "32": ("PCIe 5.0 (Gen 5)", 3938.0),
    "64.0": ("PCIe 6.0 (Gen 6)", 7563.0),
}

_PCIE_SLOT_SIZES = {
    1: "Conector PCIe x1 (18 pinos/lado • ~25 mm) — Low-Profile / Full-Height",
    2: "Conector PCIe x2 (~30 mm) ou M.2 / Slot x4",
    4: "Conector PCIe x4 (32 pinos/lado • ~39 mm) — Placa PCIe / M.2",
    8: "Conector PCIe x8 (49 pinos/lado • ~56 mm) — Placa Servidor / Alta Velocidade",
    16: "Conector PCIe x16 (82 pinos/lado • ~89 mm) — Placa Full-Length",
}

_PCI_VENDOR_FALLBACK = {
    "8086": "Intel Corporation",
    "10ec": "Realtek Semiconductor Co., Ltd.",
    "14e4": "Broadcom Inc.",
    "1969": "Qualcomm Atheros",
    "168c": "Qualcomm Atheros",
    "17cb": "Qualcomm Technologies, Inc.",
    "14c3": "MEDIATEK Corp.",
    "15b3": "NVIDIA / Mellanox Technologies",
    "11ab": "Marvell Technology Group Ltd.",
    "1d6a": "Aquantia Corp. (Marvell)",
    "1924": "AMD / Solarflare Communications",
    "1425": "Chelsio Communications Inc.",
    "1077": "QLogic / Marvell Corp.",
    "103c": "Hewlett-Packard Company (HP/HPE)",
    "1028": "Dell Inc.",
    "17aa": "Lenovo",
    "1043": "ASUSTeK Computer Inc.",
    "1458": "Gigabyte Technology Co., Ltd.",
    "1462": "Micro-Star International (MSI)",
    "1849": "ASRock Incorporation",
    "15ad": "VMware",
    "1af4": "Red Hat, Inc. (VirtIO)",
    "10de": "NVIDIA Corporation",
    "1022": "Advanced Micro Devices (AMD)",
    "0bda": "Realtek Semiconductor Corp.",
    "0b95": "ASIX Electronics Corp.",
    "2357": "TP-Link Technologies",
    "05ac": "Apple, Inc.",
    "0424": "Microchip / SMSC",
    "13b1": "Linksys",
    "2001": "D-Link Corp.",
    "0846": "NetGear, Inc.",
}

_WOL_FLAG_LABELS = {
    "p": "PHY (Atividade física)",
    "u": "Unicast",
    "m": "Multicast",
    "b": "Broadcast",
    "a": "ARP",
    "g": "MagicPacket (WoL padrão)",
    "s": "SecureOn (MagicPacket c/ senha)",
    "f": "Wake on Filter",
    "d": "Desativado",
}

_PORT_LABELS = {
    "Twisted Pair": "Par Trançado (RJ-45 / Cobre)",
    "TP": "Par Trançado (RJ-45 / Cobre)",
    "FIBRE": "Fibra Óptica (SFP / LC)",
    "MII": "MII (Media Independent Interface / RJ-45)",
    "Direct Attach Copper": "DAC (Cabo Cobre Direto SFP+/QSFP)",
    "DA": "DAC (Cabo Cobre Direto)",
    "AUI": "AUI",
    "BNC": "BNC Coaxial",
    "Other": "Outro / Integrado",
}


def _win_subprocess_kwargs() -> Dict[str, Any]:
    if not IS_WINDOWS:
        return {}
    kwargs: Dict[str, Any] = {}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = subprocess.SW_HIDE
    kwargs["startupinfo"] = si
    return kwargs


def _run_cmd(cmd: List[str], timeout: float = 2.0) -> str:
    try:
        out = subprocess.check_output(
            cmd,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            **_win_subprocess_kwargs(),
        )
        return out
    except Exception:
        return ""


def _read_sysfs(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except Exception:
        return ""


def _clean_hex_id(raw: str) -> str:
    if not raw:
        return ""
    s = raw.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s.zfill(4) if re.fullmatch(r"[0-9a-f]{1,4}", s) else s


def _decode_wol(flags: str) -> str:
    if not flags:
        return "N/D"
    f = flags.strip().lower()
    if f == "d":
        return "Desativado (d)"
    parts = [_WOL_FLAG_LABELS.get(ch, ch) for ch in f if ch.isalpha()]
    return ", ".join(parts) if parts else flags


def _parse_max_speed_from_modes(modes: List[str]) -> Optional[int]:
    max_mbps = 0
    for mode in modes:
        m = re.search(r"(\d+)(?:base|G)", mode, re.IGNORECASE)
        if m:
            val = int(m.group(1))
            if val > max_mbps:
                max_mbps = val
    return max_mbps if max_mbps > 0 else None


def _format_speed_mbps(mbps: Optional[int]) -> str:
    if mbps is None or mbps <= 0:
        return "N/D"
    if mbps >= 1000:
        gbps = mbps / 1000.0
        if gbps.is_integer():
            return f"{int(gbps)} Gbps ({mbps} Mb/s)"
        return f"{gbps:.1f} Gbps ({mbps} Mb/s)"
    return f"{mbps} Mb/s"


def format_bytes_human(num_bytes: int) -> str:
    try:
        val = float(num_bytes)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(val) < 1024.0:
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} PB"


def format_rate_human(bytes_per_sec: float) -> str:
    if bytes_per_sec <= 0:
        return "0 B/s"
    if bytes_per_sec < 1024:
        return f"{bytes_per_sec:.0f} B/s"
    if bytes_per_sec < 1024 * 1024:
        return f"{bytes_per_sec / 1024:.1f} KB/s"
    return f"{bytes_per_sec / (1024 * 1024):.2f} MB/s"


def _parse_pcie_speed_and_width(speed_raw: str, width_raw: str) -> Tuple[str, str, Optional[float]]:
    """
    Converts sysfs current_link_speed (e.g. '2.5 GT/s PCIe') and current_link_width ('1')
    into (generation_str, formatted_speed_str, effective_mb_s).
    """
    gen_str = ""
    speed_gt = ""
    per_lane_mbs = 0.0
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*GT/s", speed_raw or "", re.IGNORECASE)
    if m:
        speed_gt = m.group(1)
        info = _PCIE_SPEED_MAP.get(speed_gt) or _PCIE_SPEED_MAP.get(speed_gt.rstrip("0").rstrip("."))
        if info:
            gen_str, per_lane_mbs = info
        else:
            gen_str = f"PCIe ({speed_gt} GT/s)"

    width_int = None
    try:
        w = int(str(width_raw).strip())
        if w > 0:
            width_int = w
    except Exception:
        pass

    if speed_gt and width_int:
        total_mbs = per_lane_mbs * width_int if per_lane_mbs > 0 else 0.0
        if total_mbs >= 1000:
            bw_str = f"~{total_mbs / 1000:.2f} GB/s ({total_mbs * 8 / 1000:.1f} Gbps)"
        elif total_mbs > 0:
            bw_str = f"~{total_mbs:.0f} MB/s ({total_mbs * 8 / 1000:.1f} Gbps)"
        else:
            bw_str = ""
        desc = f"{speed_gt} GT/s × {width_int} {'pista' if width_int == 1 else 'pistas'}"
        if bw_str:
            desc += f" ({bw_str})"
        return gen_str, desc, total_mbs if total_mbs > 0 else None
    if speed_gt:
        return gen_str, f"{speed_gt} GT/s", None
    return gen_str, "", None


def _decode_usb_speed(speed_mbps_str: str) -> Tuple[str, Optional[int]]:
    try:
        sp = int(float(speed_mbps_str.strip()))
    except Exception:
        return "", None
    labels = {
        1: "1.5 Mbps (USB 1.0 Low-Speed)",
        12: "12 Mbps (USB 1.1 Full-Speed)",
        480: "480 Mbps (USB 2.0 High-Speed)",
        5000: "5 Gbps / 5000 Mbps (USB 3.0 / 3.2 Gen 1 SuperSpeed)",
        10000: "10 Gbps / 10000 Mbps (USB 3.1 / 3.2 Gen 2 SuperSpeed+)",
        20000: "20 Gbps / 20000 Mbps (USB 3.2 Gen 2×2)",
        40000: "40 Gbps (USB4 / Thunderbolt)",
    }
    return labels.get(sp, f"{sp} Mbps"), sp


def _parse_udev_properties(iface: str) -> Dict[str, str]:
    out = _run_cmd(["udevadm", "info", "-q", "property", "-p", f"/sys/class/net/{iface}"], timeout=1.5)
    props: Dict[str, str] = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def _parse_lspci_device(pci_slot: str) -> Dict[str, Any]:
    """Parses `lspci -s <slot> -nnv` without requiring root."""
    result: Dict[str, Any] = {
        "class_desc": "",
        "device_line": "",
        "revision": "",
        "subsystem_vendor": "",
        "subsystem_model": "",
        "subsystem_ids": "",
        "irq": "",
        "iommu_group": "",
        "memory_regions": [],
        "kernel_driver": "",
        "kernel_modules": "",
    }
    if not pci_slot or not shutil.which("lspci"):
        return result

    out = _run_cmd(["lspci", "-s", pci_slot, "-nnv"], timeout=1.5)
    if not out:
        return result

    lines = out.splitlines()
    if lines:
        # Example: 08:00.0 Ethernet controller [0200]: Intel Corporation 82572EI ... [8086:10b9] (rev 06)
        first = lines[0]
        m_cls = re.match(r"^[0-9a-fA-F:\.]+\s+([^:]+):\s+(.*)$", first)
        if m_cls:
            result["class_desc"] = m_cls.group(1).strip()
            dev_part = m_cls.group(2).strip()
            m_rev = re.search(r"\(rev\s+([^)]+)\)", dev_part)
            if m_rev:
                result["revision"] = f"rev {m_rev.group(1).strip()}"
            result["device_line"] = dev_part

    for line in lines[1:]:
        s = line.strip()
        if s.startswith("Subsystem:"):
            sub = s[len("Subsystem:"):].strip()
            m_id = re.search(r"\[([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\]", sub)
            if m_id:
                result["subsystem_ids"] = m_id.group(1).lower()
                sub_clean = sub[: m_id.start()].strip()
            else:
                sub_clean = sub
            # Often formatted as "Hewlett-Packard Company 110T PCIe Gigabit Server Adapter"
            result["subsystem_model"] = sub_clean
        elif s.startswith("Flags:"):
            m_irq = re.search(r"IRQ\s+(\d+)", s)
            if m_irq:
                result["irq"] = m_irq.group(1)
            m_iommu = re.search(r"IOMMU group\s+(\d+)", s)
            if m_iommu:
                result["iommu_group"] = f"Grupo {m_iommu.group(1)}"
        elif s.startswith(("Memory at ", "I/O ports at ", "Expansion ROM at ")):
            result["memory_regions"].append(s)
        elif s.startswith("Kernel driver in use:"):
            result["kernel_driver"] = s.split(":", 1)[1].strip()
        elif s.startswith("Kernel modules:"):
            result["kernel_modules"] = s.split(":", 1)[1].strip()

    return result


def _parse_ethtool_driver(iface: str) -> Dict[str, Any]:
    out = _run_cmd(["ethtool", "-i", iface], timeout=1.5)
    res: Dict[str, Any] = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            res[k.strip().lower()] = v.strip()
    return res


def _parse_ethtool_main(iface: str) -> Dict[str, Any]:
    out = _run_cmd(["ethtool", iface], timeout=1.5)
    data: Dict[str, Any] = {
        "supported_ports": [],
        "supported_link_modes": [],
        "advertised_link_modes": [],
        "partner_link_modes": [],
        "pause_support": "",
        "auto_neg_supported": "",
        "fec_modes": "",
        "speed_str": "",
        "speed_mbps": None,
        "duplex": "",
        "auto_negotiation": "",
        "port": "",
        "phyad": "",
        "transceiver": "",
        "mdix": "",
        "wol_supported": "",
        "wol_active": "",
        "link_detected": None,
    }
    if not out:
        return data

    current_list_key: Optional[str] = None
    for raw_line in out.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("Settings for "):
            continue

        # Continuation lines for multi-line link modes
        if current_list_key and ":" not in stripped:
            tokens = [t for t in stripped.split() if re.search(r"base|T/|X/|KX|KR|SR|LR|CR|DR", t, re.IGNORECASE)]
            if tokens:
                data[current_list_key].extend(tokens)
                continue
            else:
                current_list_key = None

        if ":" in stripped:
            current_list_key = None
            k, v = stripped.split(":", 1)
            kl = k.strip().lower()
            v = v.strip()
            if kl == "supported ports":
                ports = re.findall(r"[A-Za-z0-9\-]+", v.strip("[] "))
                data["supported_ports"] = ports
            elif kl == "supported link modes":
                if v and v.lower() != "not reported":
                    data["supported_link_modes"].extend(v.split())
                current_list_key = "supported_link_modes"
            elif kl == "advertised link modes":
                if v and v.lower() != "not reported":
                    data["advertised_link_modes"].extend(v.split())
                current_list_key = "advertised_link_modes"
            elif kl == "link partner advertised link modes":
                if v and v.lower() != "not reported":
                    data["partner_link_modes"].extend(v.split())
                current_list_key = "partner_link_modes"
            elif kl == "supported pause frame use":
                data["pause_support"] = v
            elif kl == "supports auto-negotiation":
                data["auto_neg_supported"] = v
            elif kl == "supported fec modes":
                data["fec_modes"] = v
            elif kl == "speed":
                data["speed_str"] = v
                m = re.search(r"(\d+)\s*Mb/s", v, re.IGNORECASE)
                if m:
                    data["speed_mbps"] = int(m.group(1))
            elif kl == "duplex":
                data["duplex"] = "" if "unknown" in v.lower() else v
            elif kl == "auto-negotiation":
                data["auto_negotiation"] = "Ativada (ON)" if v.lower() == "on" else ("Desativada (OFF)" if v.lower() == "off" else v)
            elif kl == "port":
                data["port"] = _PORT_LABELS.get(v, v)
            elif kl == "phyad":
                data["phyad"] = v
            elif kl == "transceiver":
                data["transceiver"] = "Interno" if v.lower() == "internal" else ("Externo" if v.lower() == "external" else v)
            elif kl == "mdi-x":
                data["mdix"] = "" if "unknown" in v.lower() else v
            elif kl == "supports wake-on":
                data["wol_supported"] = v
            elif kl == "wake-on":
                data["wol_active"] = v
            elif kl == "link detected":
                data["link_detected"] = v.lower() == "yes"

    return data


def _parse_ethtool_offloads(iface: str) -> Dict[str, str]:
    """Returns curated key hardware offload features from `ethtool -k`."""
    out = _run_cmd(["ethtool", "-k", iface], timeout=1.5)
    wanted = {
        "rx-checksumming": "RX Checksum",
        "tx-checksumming": "TX Checksum",
        "scatter-gather": "Scatter-Gather",
        "tcp-segmentation-offload": "TSO (TCP Seg. Offload)",
        "generic-segmentation-offload": "GSO (Generic Seg.)",
        "generic-receive-offload": "GRO (Generic Recv.)",
        "large-receive-offload": "LRO (Large Recv.)",
        "rx-vlan-offload": "RX VLAN HW Offload",
        "tx-vlan-offload": "TX VLAN HW Offload",
        "receive-hashing": "RSS / Receive Hashing",
        "ntuple-filters": "NTuple HW Filters",
        "highdma": "HighDMA (64-bit DMA)",
        "rx-udp_tunnel-offload": "UDP Tunnel Offload",
        "tx-gre-segmentation": "GRE Offload",
        "hw-tc-offload": "TC Hardware Offload",
    }
    found: Dict[str, str] = {}
    for line in out.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        if kl in wanted:
            found[wanted[kl]] = v.strip()
    return found


def _parse_ethtool_rings(iface: str) -> Dict[str, str]:
    out = _run_cmd(["ethtool", "-g", iface], timeout=1.5)
    rings: Dict[str, str] = {}
    section = ""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Pre-set maximums"):
            section = "max"
        elif s.startswith("Current hardware settings"):
            section = "cur"
        elif ":" in s and section:
            k, v = s.split(":", 1)
            kl = k.strip().lower()
            v = v.strip()
            if kl in ("rx", "tx", "rx mini", "rx jumbo") and v.lower() != "n/a":
                rings[f"{section}_{kl.replace(' ', '_')}"] = v
    return rings


def _parse_ethtool_channels(iface: str) -> Dict[str, str]:
    out = _run_cmd(["ethtool", "-l", iface], timeout=1.5)
    ch: Dict[str, str] = {}
    section = ""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Pre-set maximums"):
            section = "max"
        elif s.startswith("Current hardware settings"):
            section = "cur"
        elif ":" in s and section:
            k, v = s.split(":", 1)
            kl = k.strip().lower()
            v = v.strip()
            if kl in ("rx", "tx", "other", "combined") and v.lower() != "n/a":
                ch[f"{section}_{kl}"] = v
    return ch


def _parse_ethtool_timestamping(iface: str) -> Tuple[str, List[str]]:
    out = _run_cmd(["ethtool", "-T", iface], timeout=1.5)
    ptp_clock = ""
    caps: List[str] = []
    in_caps = False
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Capabilities:"):
            in_caps = True
            continue
        if s.startswith("PTP Hardware Clock:"):
            in_caps = False
            ptp_clock = s.split(":", 1)[1].strip()
        elif ":" in s:
            in_caps = False
        elif in_caps and s:
            caps.append(s)
    return ptp_clock, caps


def _parse_ethtool_eee(iface: str) -> str:
    out = _run_cmd(["ethtool", "--show-eee", iface], timeout=1.5)
    if not out:
        return ""
    for line in out.splitlines():
        s = line.strip()
        if s.lower().startswith("eee status:"):
            val = s.split(":", 1)[1].strip()
            if "not supported" in val.lower():
                return "Não suportado"
            return val
    return ""


def _parse_ip_link_details(iface: str) -> Dict[str, Any]:
    out = _run_cmd(["ip", "-d", "link", "show", iface], timeout=1.5)
    info: Dict[str, Any] = {
        "flags": [],
        "qdisc": "",
        "min_mtu": None,
        "max_mtu": None,
        "num_tx_queues": None,
        "num_rx_queues": None,
        "gso_max_size": None,
        "tso_max_size": None,
        "gro_max_size": None,
    }
    if not out:
        return info

    m_flags = re.search(r"<([^>]+)>", out)
    if m_flags:
        info["flags"] = [f.strip() for f in m_flags.group(1).split(",") if f.strip()]

    m_qdisc = re.search(r"\bqdisc\s+(\S+)", out)
    if m_qdisc:
        info["qdisc"] = m_qdisc.group(1)

    for key, pat in (
        ("min_mtu", r"\bminmtu\s+(\d+)"),
        ("max_mtu", r"\bmaxmtu\s+(\d+)"),
        ("num_tx_queues", r"\bnumtxqueues\s+(\d+)"),
        ("num_rx_queues", r"\bnumrxqueues\s+(\d+)"),
        ("gso_max_size", r"\bgso_max_size\s+(\d+)"),
        ("tso_max_size", r"\btso_max_size\s+(\d+)"),
        ("gro_max_size", r"\bgro_max_size\s+(\d+)"),
    ):
        m = re.search(pat, out)
        if m:
            info[key] = int(m.group(1))
    return info


_USB_WIFI_CHIPSET_MAP = {
    "0bda:c832": "RTL8852CU (Wi-Fi 6 AX3000)",
    "0bda:b832": "RTL8832BU / RTL8852BU (Wi-Fi 6 AX1800)",
    "0bda:b852": "RTL8852BU (Wi-Fi 6 AX1800)",
    "0bda:b812": "RTL8812BU (Wi-Fi 5 AC1200)",
    "0bda:c811": "RTL8811CU (Wi-Fi 5 AC600)",
    "0bda:8812": "RTL8812AU (Wi-Fi 5 AC1200)",
    "0bda:8179": "RTL8188EUS (Wi-Fi 4 N150)",
    "0bda:8176": "RTL8188CUS (Wi-Fi 4 N150)",
    "0e8d:7961": "MediaTek MT7921AU (Wi-Fi 6E AX1800)",
    "0e8d:7612": "MediaTek MT7612U (Wi-Fi 5 AC1200)",
    "2357:0138": "Realtek RTL8822BU / TP-Link Archer T3U Plus",
    "2357:012d": "Realtek RTL8822BU / TP-Link Archer T3U",
}


def _parse_wifi_capabilities(iface: str) -> Dict[str, Any]:
    """Extracts Wi-Fi PHY standards, bands, MIMO streams, channel width, max PHY rate and modes via `iw`."""
    wifi: Dict[str, Any] = {}
    if not os.path.exists(f"/sys/class/net/{iface}/wireless") and not os.path.exists(f"/sys/class/net/{iface}/phy80211"):
        return wifi
    if not shutil.which("iw"):
        return {"is_wifi": True}

    wifi["is_wifi"] = True
    link_out = _run_cmd(["iw", "dev", iface, "link"], timeout=1.5)
    if link_out and "Not connected" not in link_out:
        m_ssid = re.search(r"SSID:\s*(.+)", link_out)
        m_freq = re.search(r"freq:\s*(\d+(?:\.\d+)?)", link_out)
        m_sig = re.search(r"signal:\s*(-?\d+\s*dBm)", link_out)
        m_tx = re.search(r"tx bitrate:\s*(.+)", link_out)
        if m_ssid:
            wifi["ssid"] = m_ssid.group(1).strip()
        if m_freq:
            wifi["frequency_mhz"] = m_freq.group(1).strip()
        if m_sig:
            wifi["signal"] = m_sig.group(1).strip()
        if m_tx:
            wifi["tx_bitrate"] = m_tx.group(1).strip()

    phy_name = _read_sysfs(f"/sys/class/net/{iface}/phy80211/name")
    if phy_name:
        phy_out = _run_cmd(["iw", "phy", phy_name, "info"], timeout=1.5)
        if phy_out:
            bands = []
            if re.search(r"24\d{2}(?:\.\d+)?\s*MHz", phy_out):
                bands.append("2.4 GHz")
            if re.search(r"5[1-8]\d{2}(?:\.\d+)?\s*MHz", phy_out):
                bands.append("5 GHz")
            if re.search(r"6[0-9]\d{2}(?:\.\d+)?\s*MHz", phy_out):
                bands.append("6 GHz")
            wifi["bands"] = bands

            has_ht = "HT Capabilities" in phy_out or "HT Max RX data rate" in phy_out
            has_vht = "VHT Capabilities" in phy_out or "VHT RX MCS set" in phy_out
            has_he = "HE Iftypes" in phy_out or "HE MAC Capabilities" in phy_out or "HE PHY Capabilities" in phy_out
            has_eht = "EHT MAC Capabilities" in phy_out

            standards = ["802.11a/b/g"]
            if has_ht:
                standards.append("Wi-Fi 4 (802.11n)")
            if has_vht:
                standards.append("Wi-Fi 5 (802.11ac)")
            if has_he:
                standards.append("Wi-Fi 6E (802.11ax)" if "6 GHz" in bands else "Wi-Fi 6 (802.11ax)")
            if has_eht:
                standards.append("Wi-Fi 7 (802.11be)")
            wifi["standards"] = standards

            # Detect max spatial streams (MIMO)
            max_streams = 1
            for m_st in re.finditer(r"(\d+)\s+streams:\s+MCS\s+\d+-\d+", phy_out):
                n_st = int(m_st.group(1))
                if n_st > max_streams:
                    max_streams = n_st
            if max_streams == 1:
                m_mcs = re.search(r"HT TX/RX MCS rate indexes supported:\s*0-(\d+)", phy_out)
                if m_mcs:
                    hi = int(m_mcs.group(1))
                    if hi >= 23:
                        max_streams = 3
                    elif hi >= 15:
                        max_streams = 2
            wifi["mimo"] = f"{max_streams}×{max_streams} MIMO"

            # Detect max channel width
            if "320 MHz" in phy_out:
                ch_width = 320
            elif "160 MHz" in phy_out or "160MHz" in phy_out:
                ch_width = 160
            elif has_vht or has_he:
                ch_width = 80
            elif "HT40" in phy_out:
                ch_width = 40
            else:
                ch_width = 20
            wifi["max_channel_width"] = f"{ch_width} MHz"

            # Modulation
            if "4096-QAM" in phy_out or has_eht:
                wifi["modulation"] = "4096-QAM"
            elif "1024-QAM" in phy_out or has_he:
                wifi["modulation"] = "1024-QAM"
            elif has_vht:
                wifi["modulation"] = "256-QAM"
            elif has_ht:
                wifi["modulation"] = "64-QAM"

            # Estimate theoretical max Wi-Fi PHY speed (Mbps)
            est_mbps = None
            if has_eht:
                est_mbps = int(1441 * max_streams * (ch_width / 80.0))
            elif has_he:
                # 1 stream 80MHz 1024-QAM = 600.5 Mbps; 160MHz = 1201 Mbps
                est_mbps = int(round(600.5 * max_streams * (ch_width / 80.0)))
            elif has_vht:
                # 1 stream 80MHz 256-QAM = 433.3 Mbps
                est_mbps = int(round(433.3 * max_streams * (ch_width / 80.0)))
            elif has_ht:
                est_mbps = 150 * max_streams if ch_width >= 40 else 72 * max_streams
            if est_mbps:
                wifi["max_phy_mbps"] = est_mbps

            modes = []
            in_modes = False
            for line in phy_out.splitlines():
                s = line.strip()
                if s.startswith("Supported interface modes:"):
                    in_modes = True
                    continue
                if in_modes:
                    if s.startswith("*"):
                        modes.append(s.lstrip("* ").strip())
                    else:
                        in_modes = False
            wifi["supported_modes"] = modes

    return wifi


def _get_interface_dns_linux(iface: str) -> List[str]:
    dns: List[str] = []
    out = _run_cmd(["resolvectl", "dns", iface], timeout=1.2)
    for m in re.finditer(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out):
        ip = m.group(1)
        if ip not in dns and not ip.startswith("127."):
            dns.append(ip)
    if not dns and shutil.which("nmcli"):
        out2 = _run_cmd(["nmcli", "-t", "-f", "IP4.DNS", "dev", "show", iface], timeout=1.2)
        for m in re.finditer(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out2):
            ip = m.group(1)
            if ip not in dns and not ip.startswith("127."):
                dns.append(ip)
    return dns


def _find_pci_slot_label(pci_addr: str) -> str:
    slots_root = "/sys/bus/pci/slots"
    if not pci_addr or not os.path.isdir(slots_root):
        return ""
    addr_short = pci_addr.rsplit(".", 1)[0]
    try:
        for slot_name in os.listdir(slots_root):
            slot_addr = _read_sysfs(os.path.join(slots_root, slot_name, "address"))
            if slot_addr and (slot_addr == addr_short or slot_addr == pci_addr):
                return f"Slot físico #{slot_name}"
    except Exception:
        pass
    return ""


def get_nic_live_stats(iface: str) -> Dict[str, int]:
    """Fast lightweight reader for real-time RX/TX byte/packet/error counters."""
    stats: Dict[str, int] = {
        "rx_bytes": 0,
        "tx_bytes": 0,
        "rx_packets": 0,
        "tx_packets": 0,
        "rx_errors": 0,
        "tx_errors": 0,
        "rx_dropped": 0,
        "tx_dropped": 0,
        "collisions": 0,
        "rx_crc_errors": 0,
        "rx_frame_errors": 0,
        "rx_fifo_errors": 0,
        "tx_carrier_errors": 0,
    }
    if not IS_WINDOWS:
        stat_dir = f"/sys/class/net/{iface}/statistics"
        if os.path.isdir(stat_dir):
            for key in list(stats.keys()):
                raw = _read_sysfs(os.path.join(stat_dir, key))
                if raw.isdigit():
                    stats[key] = int(raw)
            return stats

    if psutil is not None:
        try:
            counters = psutil.net_io_counters(pernic=True)
            c = counters.get(iface)
            if c:
                stats["rx_bytes"] = int(c.bytes_recv)
                stats["tx_bytes"] = int(c.bytes_sent)
                stats["rx_packets"] = int(c.packets_recv)
                stats["tx_packets"] = int(c.packets_sent)
                stats["rx_errors"] = int(c.errin)
                stats["tx_errors"] = int(c.errout)
                stats["rx_dropped"] = int(c.dropin)
                stats["tx_dropped"] = int(c.dropout)
        except Exception:
            pass
    return stats


def _collect_linux_nic_info(iface: str, base_net: Optional[Dict] = None) -> Dict[str, Any]:
    sys_net = f"/sys/class/net/{iface}"
    dev_link = os.path.realpath(os.path.join(sys_net, "device")) if os.path.exists(os.path.join(sys_net, "device")) else ""
    is_virtual = not bool(dev_link) or "/devices/virtual/" in os.path.realpath(sys_net)

    udev = _parse_udev_properties(iface)
    eth_drv = _parse_ethtool_driver(iface)
    eth_main = _parse_ethtool_main(iface)
    offloads = _parse_ethtool_offloads(iface)
    rings = _parse_ethtool_rings(iface)
    channels = _parse_ethtool_channels(iface)
    ptp_clock, ts_caps = _parse_ethtool_timestamping(iface)
    eee_status = _parse_ethtool_eee(iface)
    ip_link = _parse_ip_link_details(iface)
    wifi_info = _parse_wifi_capabilities(iface)

    # Permanent MAC
    perm_mac = ""
    perm_out = _run_cmd(["ethtool", "-P", iface], timeout=1.2)
    m_pm = re.search(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", perm_out)
    if m_pm and m_pm.group(1).lower() != "00:00:00:00:00:00":
        perm_mac = m_pm.group(1).upper()

    cur_mac = _read_sysfs(os.path.join(sys_net, "address")).upper()
    if not cur_mac and base_net:
        cur_mac = (base_net.get("mac") or "").upper()
    oui_vendor = OUI_DB.lookup(cur_mac) if cur_mac and cur_mac != "00:00:00:00:00:00" else ""
    if (not oui_vendor or oui_vendor == "Desconhecido") and udev.get("ID_OUI_FROM_DATABASE"):
        oui_vendor = udev["ID_OUI_FROM_DATABASE"]

    # Determine Bus & Hardware details
    bus_type = "Virtual (Kernel / Software)"
    bus_address = eth_drv.get("bus-info", "")
    vendor_id = _clean_hex_id(udev.get("ID_VENDOR_ID", ""))
    device_id = _clean_hex_id(udev.get("ID_MODEL_ID", ""))
    sub_vid = ""
    sub_did = ""
    chipset_vendor = udev.get("ID_VENDOR_FROM_DATABASE", "")
    chipset_model = udev.get("ID_MODEL_FROM_DATABASE", "")
    board_vendor = ""
    board_model = ""
    revision = ""
    pci_class = ""
    serial_number = udev.get("ID_USB_SERIAL_SHORT") or udev.get("ID_SERIAL_SHORT") or ""
    pcie_gen = ""
    bus_speed_cur = ""
    bus_speed_max = ""
    pcie_cur_width = None
    pcie_max_width = None
    usb_version = ""
    usb_power = ""
    usb_speed_mbps = None
    irq = ""
    iommu_group = ""
    numa_node = ""
    slot_label = ""
    memory_regions: List[str] = []
    kernel_modules = ""
    bottleneck_warning = ""

    id_bus = (udev.get("ID_BUS") or "").lower()
    if not is_virtual and (id_bus == "pci" or "/pci" in dev_link) and "/usb" not in dev_link:
        bus_type = "PCI Express (PCIe)"
        pci_slot = os.path.basename(dev_link) if re.match(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:", os.path.basename(dev_link)) else bus_address
        bus_address = pci_slot or bus_address
        vendor_id = vendor_id or _clean_hex_id(_read_sysfs(os.path.join(dev_link, "vendor")))
        device_id = device_id or _clean_hex_id(_read_sysfs(os.path.join(dev_link, "device")))
        sub_vid = _clean_hex_id(_read_sysfs(os.path.join(dev_link, "subsystem_vendor")))
        sub_did = _clean_hex_id(_read_sysfs(os.path.join(dev_link, "subsystem_device")))

        cur_sp_raw = _read_sysfs(os.path.join(dev_link, "current_link_speed"))
        cur_w_raw = _read_sysfs(os.path.join(dev_link, "current_link_width"))
        max_sp_raw = _read_sysfs(os.path.join(dev_link, "max_link_speed"))
        max_w_raw = _read_sysfs(os.path.join(dev_link, "max_link_width"))
        pcie_gen, bus_speed_cur, cur_mbs = _parse_pcie_speed_and_width(cur_sp_raw, cur_w_raw)
        max_gen, bus_speed_max, max_mbs = _parse_pcie_speed_and_width(max_sp_raw, max_w_raw)
        if not pcie_gen and max_gen:
            pcie_gen = max_gen
        try:
            pcie_cur_width = int(cur_w_raw)
        except Exception:
            pass
        try:
            pcie_max_width = int(max_w_raw)
        except Exception:
            pass
        if cur_mbs and max_mbs and cur_mbs < max_mbs * 0.9:
            bottleneck_warning = (
                f"⚠️ Link PCIe operando abaixo do máximo: atual {bus_speed_cur} vs suportado {bus_speed_max}."
            )

        numa_raw = _read_sysfs(os.path.join(dev_link, "numa_node"))
        if numa_raw and numa_raw != "-1":
            numa_node = f"Nó NUMA {numa_raw}"
        elif numa_raw == "-1":
            numa_node = "Único (Sistema UMA / Sem NUMA)"

        slot_label = _find_pci_slot_label(bus_address)

        lspci = _parse_lspci_device(bus_address)
        pci_class = lspci["class_desc"] or udev.get("ID_PCI_SUBCLASS_FROM_DATABASE", "")
        revision = lspci["revision"]
        irq = lspci["irq"]
        iommu_group = lspci["iommu_group"]
        memory_regions = lspci["memory_regions"]
        kernel_modules = lspci["kernel_modules"]

        if lspci["subsystem_model"]:
            board_model = lspci["subsystem_model"]
            board_vendor = _PCI_VENDOR_FALLBACK.get(sub_vid, "")
        if not chipset_vendor:
            chipset_vendor = _PCI_VENDOR_FALLBACK.get(vendor_id, "")
        if not chipset_model and lspci["device_line"]:
            chipset_model = re.sub(r"\[[0-9a-fA-F]{4}:[0-9a-fA-F]{4}\]", "", lspci["device_line"]).strip()
    elif not is_virtual and (id_bus == "usb" or "/usb" in dev_link):
        bus_type = "USB (Adaptador Externo)"
        # Walk up from usb interface (e.g. 3-4:1.0) to usb device directory (e.g. 3-4)
        usb_dev_dir = os.path.dirname(dev_link) if ":" in os.path.basename(dev_link) else dev_link
        vendor_id = vendor_id or _clean_hex_id(_read_sysfs(os.path.join(usb_dev_dir, "idVendor")))
        device_id = device_id or _clean_hex_id(_read_sysfs(os.path.join(usb_dev_dir, "idProduct")))
        usb_manuf = _read_sysfs(os.path.join(usb_dev_dir, "manufacturer"))
        usb_prod = _read_sysfs(os.path.join(usb_dev_dir, "product"))
        usb_ver_raw = _read_sysfs(os.path.join(usb_dev_dir, "version")).strip()
        usb_speed_raw = _read_sysfs(os.path.join(usb_dev_dir, "speed")).strip()
        usb_power = _read_sysfs(os.path.join(usb_dev_dir, "bMaxPower")).strip()
        usb_rev = _read_sysfs(os.path.join(usb_dev_dir, "bcdDevice")).strip()
        if usb_rev:
            revision = f"bcdDevice {usb_rev}"
        if usb_ver_raw:
            usb_version = f"USB {usb_ver_raw}"
        bus_speed_cur, usb_speed_mbps = _decode_usb_speed(usb_speed_raw)
        if not chipset_vendor:
            chipset_vendor = usb_manuf or _PCI_VENDOR_FALLBACK.get(vendor_id, "")
        if not chipset_model:
            chipset_model = usb_prod or udev.get("ID_USB_MODEL", "").replace("_", " ")
        known_usb_chip = _USB_WIFI_CHIPSET_MAP.get(f"{vendor_id}:{device_id}")
        if known_usb_chip and known_usb_chip.split()[0].lower() not in (chipset_model or "").lower():
            chipset_model = f"{known_usb_chip} — {chipset_model}" if chipset_model else known_usb_chip
        if usb_prod and usb_prod not in chipset_model:
            board_model = usb_prod
        if usb_manuf:
            board_vendor = usb_manuf
        bus_address = f"Porta USB {os.path.basename(usb_dev_dir)}" + (f" ({bus_address})" if bus_address else "")
        pci_class = "Adaptador de Rede USB"

    # Determine Category, Form Factor & Physical Size
    is_wifi = bool(wifi_info.get("is_wifi")) or "wireless" in (pci_class or "").lower() or "wi-fi" in (chipset_model or "").lower()
    if is_virtual:
        name_l = iface.lower()
        if name_l == "lo":
            category = "Loopback"
            form_factor = "Interface Loopback do Sistema"
        elif any(k in name_l for k in ("docker", "veth", "br-", "virbr", "cni", "podman")):
            category = "Virtual / Container / Bridge"
            form_factor = "Bridge / Rede Virtual de Containers ou VMs"
        elif any(k in name_l for k in ("wg", "tun", "tap", "tailscale", "zt", "nordlynx", "proton")):
            category = "VPN / Túnel"
            form_factor = "Interface de Túnel Criptografado (VPN)"
        else:
            category = "Interface Virtual"
            form_factor = "Interface de Rede Virtual (Kernel / Software)"
        physical_size = "N/A (Interface emulada em software)"
    elif is_wifi:
        category = "Wi-Fi / Wireless"
        if "USB" in bus_type:
            form_factor = "Adaptador Wi-Fi USB Externo (Dongle / Antena USB)"
            physical_size = "Conector USB Externo (Tipo-A / Tipo-C)"
        else:
            form_factor = "Módulo Wi-Fi PCIe — M.2 (NGFF 2230 Key E/A+E) ou Mini-PCIe"
            physical_size = "Módulo compacto M.2 2230 (22 × 30 mm) ou Half Mini-PCIe (26,8 × 30 mm)"
    elif "USB" in bus_type:
        category = "Ethernet USB"
        form_factor = f"Adaptador Ethernet USB Externo ({usb_version or 'USB'})"
        physical_size = "Dongle / Adaptador Externo USB (Conector USB + Porta RJ-45)"
    else:
        category = "Ethernet PCIe"
        width_ref = pcie_max_width or pcie_cur_width or 1
        sub_differs = bool(sub_vid and vendor_id and sub_vid != vendor_id)
        is_server_card = any(k in (board_model + " " + chipset_model).lower() for k in ("server", "adapter", "card", "pcie", "pro/1000", "i350", "x540", "x550", "x710"))
        if sub_differs and is_server_card:
            form_factor = f"Placa Offboard / Add-in PCIe x{width_ref} ({pcie_gen or 'PCIe'})"
        elif sub_differs:
            form_factor = f"Controlador PCIe x{width_ref} — Integrada (Onboard OEM) ou Placa Add-in"
        else:
            form_factor = f"Controlador Ethernet PCIe x{width_ref} ({pcie_gen or 'PCIe'}) — Onboard ou Placa PCIe"
        physical_size = _PCIE_SLOT_SIZES.get(width_ref, f"Conector PCIe x{width_ref}")

    # Max speed capability & USB bottleneck check
    max_speed_mbps = _parse_max_speed_from_modes(eth_main["supported_link_modes"])
    if max_speed_mbps is None and wifi_info.get("max_phy_mbps"):
        max_speed_mbps = int(wifi_info["max_phy_mbps"])
    if "USB" in bus_type and usb_speed_mbps and max_speed_mbps and max_speed_mbps >= 800 and usb_speed_mbps <= 480:
        bottleneck_warning = (
            f"⚠️ Gargalo USB 2.0 detectado: placa capaz de {_format_speed_mbps(max_speed_mbps)} conectada em barramento de "
            f"{usb_speed_mbps} Mbps. Conecte em uma porta USB 3.0/3.2 (azul/SS) para atingir a velocidade total."
        )

    # Link status & speed
    operstate = _read_sysfs(os.path.join(sys_net, "operstate")) or "unknown"
    link_up = eth_main["link_detected"]
    if link_up is None:
        link_up = operstate.lower() == "up" or (base_net.get("link_up", False) if base_net else False)

    cur_speed_mbps = eth_main["speed_mbps"]
    if cur_speed_mbps is None:
        raw_sp = _read_sysfs(os.path.join(sys_net, "speed"))
        try:
            sp_i = int(raw_sp)
            if sp_i > 0:
                cur_speed_mbps = sp_i
        except Exception:
            pass
    wifi_tx_label = ""
    if cur_speed_mbps is None and wifi_info.get("tx_bitrate"):
        m_wsp = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*MBit/s", wifi_info["tx_bitrate"], re.IGNORECASE)
        if m_wsp:
            wifi_tx_label = f"{m_wsp.group(1)} Mb/s (Wi-Fi)"
            try:
                cur_speed_mbps = int(round(float(m_wsp.group(1))))
            except Exception:
                pass

    mtu = ip_link.get("mtu")
    if mtu is None:
        raw_mtu = _read_sysfs(os.path.join(sys_net, "mtu"))
        mtu = int(raw_mtu) if raw_mtu.isdigit() else 1500
    min_mtu = ip_link.get("min_mtu")
    max_mtu = ip_link.get("max_mtu")
    if max_mtu is not None and max_mtu >= 9000:
        jumbo_label = f"Sim (até {max_mtu:,} bytes)".replace(",", ".")
    elif max_mtu is not None and max_mtu > 1500:
        jumbo_label = f"Parcial (até {max_mtu:,} bytes)".replace(",", ".")
    elif max_mtu is not None:
        jumbo_label = f"Não (máx. {max_mtu} bytes)"
    else:
        jumbo_label = "N/D"

    flaps_raw = _read_sysfs(os.path.join(sys_net, "carrier_changes"))
    carrier_changes = int(flaps_raw) if flaps_raw.isdigit() else None
    txq_raw = _read_sysfs(os.path.join(sys_net, "tx_queue_len"))
    tx_queue_len = int(txq_raw) if txq_raw.isdigit() else None

    # IPv4 & IPv6 addresses via psutil
    ipv4_list: List[Dict[str, str]] = []
    ipv6_list: List[str] = []
    if psutil is not None:
        try:
            addrs = psutil.net_if_addrs().get(iface, [])
            for a in addrs:
                if a.family == socket.AF_INET and a.address:
                    ipv4_list.append({
                        "ip": a.address,
                        "netmask": a.netmask or "",
                        "broadcast": a.broadcast or "",
                    })
                elif a.family == socket.AF_INET6 and a.address:
                    ipv6_list.append(a.address.split("%")[0])
        except Exception:
            pass

    gateway = (base_net.get("gateway") if base_net else "") or ""
    cidr = (base_net.get("cidr") if base_net else None)
    subnet_range = (
        f"{base_net['start_ip']} – {base_net['end_ip']}"
        if base_net and base_net.get("start_ip") and base_net.get("end_ip")
        else ""
    )
    dns_servers = _get_interface_dns_linux(iface)

    # Build rich friendly name
    if board_model and chipset_model and board_model.lower() not in chipset_model.lower():
        friendly_name = f"{chipset_vendor} {chipset_model}" if chipset_vendor and chipset_vendor.lower() not in chipset_model.lower() else chipset_model
    elif chipset_model:
        friendly_name = f"{chipset_vendor} {chipset_model}" if chipset_vendor and chipset_vendor.lower() not in chipset_model.lower() else chipset_model
    elif board_model:
        friendly_name = board_model
    else:
        friendly_name = f"{iface} ({category})"

    return {
        "interface": iface,
        "friendly_name": friendly_name.strip(),
        "category": category,
        "is_physical": not is_virtual,
        "is_default": bool(base_net.get("is_default")) if base_net else False,
        "hardware": {
            "chipset_vendor": chipset_vendor or "N/D",
            "chipset_model": chipset_model or "N/D",
            "board_vendor": board_vendor or chipset_vendor or "N/D",
            "board_model": board_model or "N/D",
            "revision": revision or "N/D",
            "vendor_device_id": f"{vendor_id}:{device_id}" if vendor_id and device_id else "N/D",
            "subsystem_id": f"{sub_vid}:{sub_did}" if sub_vid and sub_did else "N/D",
            "pci_class": pci_class or category,
            "serial_number": serial_number or "N/D",
            "oui_vendor": oui_vendor or "N/D",
        },
        "form_factor": {
            "bus_type": bus_type,
            "bus_address": bus_address or "N/D",
            "form_factor": form_factor,
            "physical_size": physical_size,
            "pcie_generation": pcie_gen or "N/D",
            "bus_speed_current": bus_speed_cur or "N/D",
            "bus_speed_max": bus_speed_max or "N/D",
            "usb_version": usb_version or "N/D",
            "usb_power": usb_power or "N/D",
            "irq": irq or "N/D",
            "iommu_group": iommu_group or "N/D",
            "numa_node": numa_node or "N/D",
            "slot_label": slot_label or "N/D",
            "memory_regions": memory_regions,
            "bottleneck_warning": bottleneck_warning,
        },
        "driver": {
            "name": eth_drv.get("driver") or udev.get("ID_NET_DRIVER") or "N/D",
            "version": eth_drv.get("version") or "N/D",
            "firmware_version": eth_drv.get("firmware-version") or "N/D",
            "expansion_rom": eth_drv.get("expansion-rom-version") or "N/D",
            "kernel_modules": kernel_modules or eth_drv.get("driver") or "N/D",
            "link_file": udev.get("ID_NET_LINK_FILE") or "N/D",
            "naming_scheme": udev.get("ID_NET_NAMING_SCHEME") or "N/D",
            "supports_statistics": eth_drv.get("supports-statistics", ""),
            "supports_selftest": eth_drv.get("supports-test", ""),
            "supports_eeprom": eth_drv.get("supports-eeprom-access", ""),
            "supports_regdump": eth_drv.get("supports-register-dump", ""),
            "supports_priv_flags": eth_drv.get("supports-priv-flags", ""),
        },
        "capabilities": {
            "link_up": bool(link_up),
            "operstate": operstate.upper(),
            "speed_mbps": cur_speed_mbps,
            "speed_label": wifi_tx_label or (_format_speed_mbps(cur_speed_mbps) if link_up and cur_speed_mbps else ("Link UP" if link_up else "Sem Link")),
            "max_speed_mbps": max_speed_mbps,
            "max_speed_label": _format_speed_mbps(max_speed_mbps) if max_speed_mbps else "N/D",
            "duplex": eth_main["duplex"] or "N/D",
            "auto_negotiation": eth_main["auto_negotiation"] or "N/D",
            "port_type": eth_main["port"] or ("Wireless 802.11" if is_wifi else "N/D"),
            "supported_ports": eth_main["supported_ports"],
            "transceiver": eth_main["transceiver"] or "N/D",
            "phy_address": eth_main["phyad"] or "N/D",
            "mdix": eth_main["mdix"] or "N/D",
            "mtu": mtu,
            "min_mtu": min_mtu,
            "max_mtu": max_mtu,
            "jumbo_frames": jumbo_label,
            "carrier_changes": carrier_changes,
            "tx_queue_len": tx_queue_len,
            "qdisc": ip_link.get("qdisc") or "N/D",
            "num_tx_queues": ip_link.get("num_tx_queues"),
            "num_rx_queues": ip_link.get("num_rx_queues"),
            "gso_max_size": ip_link.get("gso_max_size"),
            "tso_max_size": ip_link.get("tso_max_size"),
            "gro_max_size": ip_link.get("gro_max_size"),
            "supported_link_modes": eth_main["supported_link_modes"],
            "advertised_link_modes": eth_main["advertised_link_modes"],
            "partner_link_modes": eth_main["partner_link_modes"],
            "pause_support": eth_main["pause_support"] or "N/D",
            "fec_modes": eth_main["fec_modes"] or "N/D",
            "wol_supported": _decode_wol(eth_main["wol_supported"]),
            "wol_active": _decode_wol(eth_main["wol_active"]),
            "eee_status": eee_status or "N/D",
            "ring_buffers": rings,
            "channels": channels,
            "ptp_clock": ptp_clock or "N/D",
            "timestamping_caps": ts_caps,
            "offloads": offloads,
            "wifi": wifi_info,
        },
        "network": {
            "mac_address": cur_mac or "N/D",
            "permanent_mac": perm_mac or cur_mac or "N/D",
            "ipv4_addresses": ipv4_list,
            "ipv6_addresses": ipv6_list,
            "cidr": cidr,
            "subnet_range": subnet_range or "N/D",
            "gateway": gateway or "N/D",
            "dns_servers": dns_servers,
            "flags": ip_link.get("flags", []),
        },
        "stats": get_nic_live_stats(iface),
    }


def _collect_windows_all_nics(base_map: Dict[str, Dict]) -> List[Dict[str, Any]]:
    """Collects comprehensive Windows NIC hardware info via a single silent PowerShell call."""
    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$adapters = Get-NetAdapter -IncludeHidden | Where-Object { $_.HardwareInterface -eq $true -or $_.Status -eq 'Up' }
$hwMap = @{}
foreach ($h in (Get-NetAdapterHardwareInfo)) { $hwMap[$h.Name] = $h }
$rssMap = @{}
foreach ($r in (Get-NetAdapterRss)) { $rssMap[$r.Name] = $r }
$dnsMap = @{}
foreach ($d in (Get-DnsClientServerAddress -AddressFamily IPv4)) { $dnsMap[$d.InterfaceAlias] = $d.ServerAddresses }
$out = @()
foreach ($a in $adapters) {
    $hw = $hwMap[$a.Name]
    $rss = $rssMap[$a.Name]
    $out += [PSCustomObject]@{
        Name = $a.Name
        InterfaceDescription = $a.InterfaceDescription
        Status = "$($a.Status)"
        MacAddress = $a.MacAddress
        PermanentAddress = $a.PermanentAddress
        LinkSpeed = $a.LinkSpeed
        Speed = $a.Speed
        FullDuplex = $a.FullDuplex
        MediaType = "$($a.MediaType)"
        PhysicalMediaType = "$($a.PhysicalMediaType)"
        MtuSize = $a.MtuSize
        DriverFileName = $a.DriverFileName
        DriverVersionString = $a.DriverVersionString
        DriverDate = "$($a.DriverDate)"
        DriverProvider = $a.DriverProvider
        PnPDeviceID = $a.PnPDeviceID
        Virtual = [bool]$a.Virtual
        HardwareInterface = [bool]$a.HardwareInterface
        ConnectorPresent = [bool]$a.ConnectorPresent
        BusNumber = if ($hw) { $hw.BusNumber } else { $null }
        DeviceNumber = if ($hw) { $hw.DeviceNumber } else { $null }
        FunctionNumber = if ($hw) { $hw.FunctionNumber } else { $null }
        SlotNumber = if ($hw) { $hw.SlotNumber } else { $null }
        PcieCurrentLinkSpeed = if ($hw) { "$($hw.PciCurrentLinkSpeed)" } else { "" }
        PcieCurrentLinkWidth = if ($hw) { "$($hw.PciCurrentLinkWidth)" } else { "" }
        PcieMaxLinkSpeed = if ($hw) { "$($hw.PciMaxLinkSpeed)" } else { "" }
        PcieMaxLinkWidth = if ($hw) { "$($hw.PciMaxLinkWidth)" } else { "" }
        NumaNode = if ($hw) { $hw.NumaNode } else { $null }
        RssEnabled = if ($rss) { [bool]$rss.Enabled } else { $null }
        RssQueues = if ($rss) { $rss.NumberOfReceiveQueues } else { $null }
        DnsServers = if ($dnsMap[$a.Name]) { @($dnsMap[$a.Name]) } else { @() }
    }
}
$out | ConvertTo-Json -Depth 4 -Compress
"""
    raw = _run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script], timeout=6.0)
    parsed: List[Dict[str, Any]] = []
    if raw.strip():
        try:
            obj = json.loads(raw)
            parsed = [obj] if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
        except Exception:
            parsed = []

    results: List[Dict[str, Any]] = []
    for item in parsed:
        name = str(item.get("Name") or "").strip()
        if not name:
            continue
        desc = str(item.get("InterfaceDescription") or name)
        pnp = str(item.get("PnPDeviceID") or "")
        vid = did = sub_id = ""
        m_v = re.search(r"(?:VEN|VID)_([0-9A-Fa-f]{4})", pnp)
        m_d = re.search(r"(?:DEV|PID)_([0-9A-Fa-f]{4})", pnp)
        m_s = re.search(r"SUBSYS_([0-9A-Fa-f]{8})", pnp)
        if m_v:
            vid = m_v.group(1).lower()
        if m_d:
            did = m_d.group(1).lower()
        if m_s:
            s8 = m_s.group(1).lower()
            sub_id = f"{s8[4:]}:{s8[:4]}"

        is_virtual = bool(item.get("Virtual")) or not bool(item.get("HardwareInterface"))
        is_usb = pnp.upper().startswith("USB\\")
        is_wifi = "802.11" in str(item.get("PhysicalMediaType") or "") or "wi-fi" in desc.lower() or "wireless" in desc.lower()

        if is_virtual:
            bus_type = "Virtual (Software / Hypervisor)"
            category = "Interface Virtual"
            form_factor = "Interface Virtual Windows"
            phys_size = "N/A (Software)"
        elif is_usb:
            bus_type = "USB (Adaptador Externo)"
            category = "Wi-Fi USB" if is_wifi else "Ethernet USB"
            form_factor = "Adaptador USB Externo (Dongle)"
            phys_size = "Conector USB Externo (Tipo-A / Tipo-C)"
        elif is_wifi:
            bus_type = "PCI Express (PCIe)"
            category = "Wi-Fi / Wireless"
            form_factor = "Módulo Wi-Fi PCIe — M.2 2230 ou Mini-PCIe"
            phys_size = "Módulo M.2 2230 (22 × 30 mm)"
        else:
            bus_type = "PCI Express (PCIe)"
            category = "Ethernet PCIe"
            w_raw = str(item.get("PcieMaxLinkWidth") or item.get("PcieCurrentLinkWidth") or "1")
            w_int = int(re.sub(r"\D", "", w_raw) or 1)
            form_factor = f"Controlador / Placa Ethernet PCIe x{w_int}"
            phys_size = _PCIE_SLOT_SIZES.get(w_int, f"Conector PCIe x{w_int}")

        bus_num = item.get("BusNumber")
        dev_num = item.get("DeviceNumber")
        fn_num = item.get("FunctionNumber")
        bus_addr = (
            f"PCI Bus {bus_num}, Dev {dev_num}, Fn {fn_num}"
            if bus_num is not None and dev_num is not None
            else (pnp or "N/D")
        )

        speed_bps = item.get("Speed")
        speed_mbps = int(speed_bps // 1_000_000) if isinstance(speed_bps, (int, float)) and speed_bps > 0 else None
        link_up = str(item.get("Status") or "").lower() == "up"
        mac = str(item.get("MacAddress") or "").replace("-", ":").upper()
        perm_mac = str(item.get("PermanentAddress") or "").replace("-", ":").upper()
        oui = OUI_DB.lookup(mac) if mac else "N/D"
        base_net = base_map.get(name, {})

        ipv4_list = []
        ipv6_list = []
        if psutil is not None:
            for a in psutil.net_if_addrs().get(name, []):
                if a.family == socket.AF_INET and a.address:
                    ipv4_list.append({"ip": a.address, "netmask": a.netmask or "", "broadcast": a.broadcast or ""})
                elif a.family == socket.AF_INET6 and a.address:
                    ipv6_list.append(a.address.split("%")[0])

        vendor_name = str(item.get("DriverProvider") or "") or _PCI_VENDOR_FALLBACK.get(vid, "N/D")
        offloads = {}
        if item.get("RssEnabled") is not None:
            offloads["RSS / Receive-Side Scaling"] = f"on ({item.get('RssQueues') or '?'} filas)" if item.get("RssEnabled") else "off"

        results.append({
            "interface": name,
            "friendly_name": desc,
            "category": category,
            "is_physical": not is_virtual,
            "is_default": bool(base_net.get("is_default")),
            "hardware": {
                "chipset_vendor": vendor_name,
                "chipset_model": desc,
                "board_vendor": vendor_name,
                "board_model": desc,
                "revision": "N/D",
                "vendor_device_id": f"{vid}:{did}" if vid and did else "N/D",
                "subsystem_id": sub_id or "N/D",
                "pci_class": str(item.get("PhysicalMediaType") or item.get("MediaType") or category),
                "serial_number": "N/D",
                "oui_vendor": oui,
            },
            "form_factor": {
                "bus_type": bus_type,
                "bus_address": bus_addr,
                "form_factor": form_factor,
                "physical_size": phys_size,
                "pcie_generation": str(item.get("PcieCurrentLinkSpeed") or "N/D"),
                "bus_speed_current": f"{item.get('PcieCurrentLinkSpeed') or ''} x{item.get('PcieCurrentLinkWidth') or ''}".strip(" x") or "N/D",
                "bus_speed_max": f"{item.get('PcieMaxLinkSpeed') or ''} x{item.get('PcieMaxLinkWidth') or ''}".strip(" x") or "N/D",
                "usb_version": "N/D",
                "usb_power": "N/D",
                "irq": "N/D",
                "iommu_group": "N/D",
                "numa_node": f"Nó NUMA {item['NumaNode']}" if item.get("NumaNode") is not None else "N/D",
                "slot_label": f"Slot #{item['SlotNumber']}" if item.get("SlotNumber") is not None else "N/D",
                "memory_regions": [],
                "bottleneck_warning": "",
            },
            "driver": {
                "name": str(item.get("DriverFileName") or "N/D"),
                "version": str(item.get("DriverVersionString") or "N/D"),
                "firmware_version": str(item.get("DriverDate") or "N/D"),
                "expansion_rom": "N/D",
                "kernel_modules": str(item.get("DriverFileName") or "N/D"),
                "link_file": pnp or "N/D",
                "naming_scheme": "Windows NDIS / PnP",
                "supports_statistics": "yes",
                "supports_selftest": "",
                "supports_eeprom": "",
                "supports_regdump": "",
                "supports_priv_flags": "",
            },
            "capabilities": {
                "link_up": link_up,
                "operstate": str(item.get("Status") or "UNKNOWN").upper(),
                "speed_mbps": speed_mbps,
                "speed_label": str(item.get("LinkSpeed") or (_format_speed_mbps(speed_mbps) if link_up else "Sem Link")),
                "max_speed_mbps": speed_mbps,
                "max_speed_label": str(item.get("LinkSpeed") or "N/D"),
                "duplex": "Full" if item.get("FullDuplex") else ("Half" if item.get("FullDuplex") is False else "N/D"),
                "auto_negotiation": "N/D",
                "port_type": str(item.get("PhysicalMediaType") or item.get("MediaType") or "N/D"),
                "supported_ports": [],
                "transceiver": "N/D",
                "phy_address": "N/D",
                "mdix": "N/D",
                "mtu": int(item.get("MtuSize") or 1500),
                "min_mtu": None,
                "max_mtu": None,
                "jumbo_frames": "N/D",
                "carrier_changes": None,
                "tx_queue_len": None,
                "qdisc": "Windows NDIS",
                "num_tx_queues": None,
                "num_rx_queues": item.get("RssQueues"),
                "gso_max_size": None,
                "tso_max_size": None,
                "gro_max_size": None,
                "supported_link_modes": [],
                "advertised_link_modes": [],
                "partner_link_modes": [],
                "pause_support": "N/D",
                "fec_modes": "N/D",
                "wol_supported": "N/D",
                "wol_active": "N/D",
                "eee_status": "N/D",
                "ring_buffers": {},
                "channels": {},
                "ptp_clock": "N/D",
                "timestamping_caps": [],
                "offloads": offloads,
                "wifi": {"is_wifi": True} if is_wifi else {},
            },
            "network": {
                "mac_address": mac or "N/D",
                "permanent_mac": perm_mac or mac or "N/D",
                "ipv4_addresses": ipv4_list,
                "ipv6_addresses": ipv6_list,
                "cidr": base_net.get("cidr"),
                "subnet_range": (
                    f"{base_net['start_ip']} – {base_net['end_ip']}"
                    if base_net.get("start_ip") and base_net.get("end_ip")
                    else "N/D"
                ),
                "gateway": base_net.get("gateway") or "N/D",
                "dns_servers": list(item.get("DnsServers") or []),
                "flags": [],
            },
            "stats": get_nic_live_stats(name),
        })

    return results


def get_all_nic_hardware_info(include_loopback: bool = False) -> List[Dict[str, Any]]:
    """
    Enumerates all network interfaces on the machine and returns their full hardware,
    form-factor, driver, capability, network and telemetry dossiers.
    Physical and active interfaces are sorted first.
    """
    base_list = get_all_network_interfaces()
    base_map = {item["name"]: item for item in base_list if item.get("name")}

    if IS_WINDOWS:
        nics = _collect_windows_all_nics(base_map)
    else:
        iface_names: List[str] = []
        if os.path.isdir("/sys/class/net"):
            for name in sorted(os.listdir("/sys/class/net")):
                if not include_loopback and name == "lo":
                    continue
                iface_names.append(name)
        elif psutil is not None:
            for name in sorted(psutil.net_if_addrs().keys()):
                if not include_loopback and name == "lo":
                    continue
                iface_names.append(name)
        nics = [_collect_linux_nic_info(name, base_map.get(name)) for name in iface_names]

    # Sort: Default active first -> Physical UP -> Physical DOWN -> Virtual
    nics.sort(
        key=lambda x: (
            0 if x.get("is_default") else 1,
            0 if x.get("is_physical") else 1,
            0 if x.get("capabilities", {}).get("link_up") else 1,
            x.get("interface", ""),
        )
    )
    return nics


def format_nic_report_text(info: Dict[str, Any]) -> str:
    """Formats a complete human-readable technical report for clipboard / export."""
    hw = info.get("hardware", {})
    ff = info.get("form_factor", {})
    drv = info.get("driver", {})
    cap = info.get("capabilities", {})
    net = info.get("network", {})
    st = info.get("stats", {})

    lines = [
        "======================================================================",
        f"   IP SCAN IGT — DOSSIÊ COMPLETO DA PLACA DE REDE ({info.get('interface')})",
        "======================================================================",
        f"• Data/Hora:             {time.strftime('%d/%m/%Y %H:%M:%S')}",
        f"• Interface no SO:       {info.get('interface')} ({info.get('category')})",
        f"• Nome Comercial:        {info.get('friendly_name')}",
        "----------------------------------------------------------------------",
        "   [ 1. IDENTIFICAÇÃO DE HARDWARE & CHIPSET ]",
        "----------------------------------------------------------------------",
        f"• Fabricante (Chipset):  {hw.get('chipset_vendor')}",
        f"• Modelo / Chipset:      {hw.get('chipset_model')}",
        f"• Placa / Subsistema:    {hw.get('board_model')} ({hw.get('board_vendor')})",
        f"• Revisão de Hardware:   {hw.get('revision')}",
        f"• IDs (VID:PID):         {hw.get('vendor_device_id')}  |  Subsistema: {hw.get('subsystem_id')}",
        f"• Classe:                {hw.get('pci_class')}",
        f"• Número de Série:       {hw.get('serial_number')}",
        f"• Fabricante MAC (OUI):  {hw.get('oui_vendor')}",
        "----------------------------------------------------------------------",
        "   [ 2. FORMATO, TAMANHO & BARRAMENTO FÍSICO ]",
        "----------------------------------------------------------------------",
        f"• Barramento:            {ff.get('bus_type')}",
        f"• Formato / Encapsulam.: {ff.get('form_factor')}",
        f"• Tamanho / Conector:    {ff.get('physical_size')}",
        f"• Endereço / Slot:       {ff.get('bus_address')}  |  {ff.get('slot_label')}",
        f"• Geração PCIe:          {ff.get('pcie_generation')}",
        f"• Velocidade Barramento: {ff.get('bus_speed_current')} (Máx: {ff.get('bus_speed_max')})",
        f"• Versão / Energia USB:  {ff.get('usb_version')}  |  Consumo: {ff.get('usb_power')}",
        f"• IRQ / IOMMU / NUMA:    IRQ {ff.get('irq')}  |  {ff.get('iommu_group')}  |  {ff.get('numa_node')}",
    ]
    if ff.get("bottleneck_warning"):
        lines.append(f"• Alerta de Barramento:  {ff.get('bottleneck_warning')}")
    if ff.get("memory_regions"):
        lines.append("• Regiões Memória/I-O:")
        for reg in ff["memory_regions"]:
            lines.append(f"    - {reg}")

    lines.extend([
        "----------------------------------------------------------------------",
        "   [ 3. DRIVER & FIRMWARE ]",
        "----------------------------------------------------------------------",
        f"• Driver Ativo:          {drv.get('name')} (versão {drv.get('version')})",
        f"• Firmware:              {drv.get('firmware_version')}",
        f"• Módulos Kernel:        {drv.get('kernel_modules')}",
        f"• Arquivo de Link/Udev:  {drv.get('link_file')}",
        "----------------------------------------------------------------------",
        "   [ 4. CAPACIDADES, LINK FÍSICO & OFFLOADS ]",
        "----------------------------------------------------------------------",
        f"• Status do Link:        {'CONECTADO (UP)' if cap.get('link_up') else 'SEM LINK (DOWN)'} ({cap.get('operstate')})",
        f"• Velocidade Atual:      {cap.get('speed_label')}  |  Duplex: {cap.get('duplex')}",
        f"• Capacidade Máxima:     {cap.get('max_speed_label')}",
        f"• Auto-Negociação:       {cap.get('auto_negotiation')}  |  MDI-X: {cap.get('mdix')}",
        f"• Porta / Transceiver:   {cap.get('port_type')}  |  Transceiver: {cap.get('transceiver')}  |  PHY: {cap.get('phy_address')}",
        f"• MTU / Jumbo Frames:    MTU {cap.get('mtu')} (Min: {cap.get('min_mtu') or 'N/D'} / Max: {cap.get('max_mtu') or 'N/D'}) — Jumbo: {cap.get('jumbo_frames')}",
        f"• Pause / Flow Control:  {cap.get('pause_support')}  |  EEE: {cap.get('eee_status')}",
        f"• Wake-on-LAN (WoL):     Suporta: {cap.get('wol_supported')}  |  Ativo: {cap.get('wol_active')}",
        f"• PTP / Timestamping:    Clock: {cap.get('ptp_clock')}  |  {', '.join(cap.get('timestamping_caps') or []) or 'N/D'}",
        f"• Modos Suportados:      {', '.join(cap.get('supported_link_modes') or []) or 'N/D'}",
        f"• Modos do Parceiro:     {', '.join(cap.get('partner_link_modes') or []) or 'N/D'}",
    ])

    offloads = cap.get("offloads") or {}
    if offloads:
        active_off = [k for k, v in offloads.items() if str(v).startswith("on")]
        lines.append(f"• Offloads Ativos ({len(active_off)}):   {', '.join(active_off) or 'Nenhum'}")

    ipv4_str = ", ".join(f"{a['ip']} ({a['netmask']})" for a in net.get("ipv4_addresses") or []) or "Sem IPv4"
    ipv6_str = ", ".join(net.get("ipv6_addresses") or []) or "Sem IPv6"
    dns_str = ", ".join(net.get("dns_servers") or []) or "N/D"
    lines.extend([
        "----------------------------------------------------------------------",
        "   [ 5. REDE & TELEMETRIA ]",
        "----------------------------------------------------------------------",
        f"• MAC Atual / Fábrica:   {net.get('mac_address')}  /  {net.get('permanent_mac')}",
        f"• IPv4:                  {ipv4_str}",
        f"• IPv6:                  {ipv6_str}",
        f"• Gateway / DNS:         {net.get('gateway')}  |  DNS: {dns_str}",
        f"• RX / TX Acumulado:     RX {format_bytes_human(st.get('rx_bytes', 0))} ({st.get('rx_packets', 0)} pcts) | TX {format_bytes_human(st.get('tx_bytes', 0))} ({st.get('tx_packets', 0)} pcts)",
        f"• Erros / Drops:         Erros RX/TX: {st.get('rx_errors', 0)}/{st.get('tx_errors', 0)} | Drops RX/TX: {st.get('rx_dropped', 0)}/{st.get('tx_dropped', 0)} | Colisões: {st.get('collisions', 0)}",
        "======================================================================",
    ])
    return "\n".join(lines)
