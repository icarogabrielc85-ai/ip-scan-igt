#!/usr/bin/env python3
"""
Motor de Diagnóstico e Medição de Wi-Fi (Rede Sem Fio) — IP Scan IGT
Executa auditoria completa de sinal, qualidade de enlace, canal, largura de banda,
geração Wi-Fi (Wi-Fi 4/5/6/6E/7), latência/jitter até o roteador/AP, relação sinal-ruído (SNR)
e varredura de redes vizinhas / congestionamento de canal.
Compatível com Linux (nmcli, iw, iwconfig, /proc/net/wireless) e Windows (netsh wlan).
"""

from dataclasses import dataclass, field
from datetime import datetime
import os
import platform
import re
import shutil
import statistics
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from PyQt5.QtCore import QThread, pyqtSignal


def _win_no_window_kwargs() -> dict:
    if platform.system() != "Windows":
        return {}
    kwargs = {}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    kwargs["startupinfo"] = startupinfo
    return kwargs


def _lookup_bssid_vendor(bssid: str) -> str:
    if not bssid or len(bssid) < 8:
        return ""
    try:
        from core.oui_db import OUI_DB
        return OUI_DB.lookup(bssid) or ""
    except Exception:
        return ""


@dataclass
class NearbyWifiNetwork:
    ssid: str
    bssid: str
    signal_pct: int
    signal_dbm: int
    channel: int
    frequency_mhz: int
    security: str
    in_use: bool = False
    wifi_standard: str = "Wi-Fi"
    channel_width_mhz: int = 20
    band: str = ""
    vendor: str = ""
    max_rate_mbps: float = 0.0

    def __post_init__(self):
        if not self.band:
            self.band = normalize_band(self.frequency_mhz, self.channel)
        if not self.channel and self.frequency_mhz > 0:
            _, self.channel = freq_to_band_and_channel(self.frequency_mhz, self.channel)
        if not self.frequency_mhz and self.channel > 0:
            self.frequency_mhz = channel_to_freq_mhz(self.band, self.channel)
        if not self.vendor and self.bssid:
            self.vendor = _lookup_bssid_vendor(self.bssid)


@dataclass
class WifiDiagResult:
    interface_name: str = ""
    has_hardware: bool = False
    adapter_model: str = "Adaptador Wi-Fi Não Detectado"
    driver: str = "--"
    mac_address: str = "--"
    is_connected: bool = False
    ssid: str = "--"
    bssid: str = "--"
    signal_percent: int = 0
    signal_dbm: int = -100
    signal_quality_desc: str = "Sem Sinal"
    wifi_standard: str = "--"
    frequency_band: str = "--"
    frequency_mhz: int = 0
    channel: int = 0
    channel_width_mhz: int = 20
    tx_bitrate_mbps: float = 0.0
    rx_bitrate_mbps: float = 0.0
    security: str = "--"
    noise_dbm: int = -95
    snr_db: int = 0
    gateway_ip: str = "--"
    ping_gateway_ms: float = 0.0
    jitter_ms: float = 0.0
    packet_loss_pct: float = 0.0
    flaps: int = 0
    overall_condition: str = "Desconectado"
    channel_congestion: str = "--"
    nearby_networks: List[NearbyWifiNetwork] = field(default_factory=list)
    test_timestamp: str = ""
    is_demo: bool = False
    ip_address: str = ""
    dns_servers: List[str] = field(default_factory=list)
    tx_power_dbm: Optional[float] = None
    regulatory_domain: str = ""
    supported_bands: List[str] = field(default_factory=list)
    tx_retries: int = 0
    tx_failed: int = 0
    rx_drop_misc: int = 0
    beacon_loss: int = 0
    health_score: int = 0
    qoe_ratings: Dict[str, str] = field(default_factory=dict)
    channel_recommendations: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    security_findings: List[Dict[str, str]] = field(default_factory=list)
    roaming_groups: List[Dict[str, Any]] = field(default_factory=list)


def dbm_to_percent(dbm: int) -> int:
    """Converte RSSI em dBm (-100 a -30) em porcentagem de qualidade (0 a 100%)."""
    if dbm >= -50:
        return 100
    if dbm <= -100:
        return 0
    return int(2 * (dbm + 100))


def percent_to_dbm(pct: int) -> int:
    """Converte porcentagem (0 a 100%) em dBm aproximado (-100 a -50)."""
    pct = max(0, min(100, pct))
    return int((pct / 2) - 100)


def classify_signal_quality(pct: int) -> Tuple[str, str]:
    """Retorna descrição de qualidade e cor recomendada."""
    if pct >= 80:
        return "Excelente (Ideal para VoIP, Streaming 4K e Baixa Latência)", "#10b981"
    elif pct >= 60:
        return "Bom (Navegação rápida e estável)", "#22c55e"
    elif pct >= 40:
        return "Regular (Sinal moderado, sujeito a quedas eventuais)", "#f59e0b"
    elif pct >= 20:
        return "Fraco (Longe do Access Point / interferência física)", "#f97316"
    else:
        return "Crítico / Muito Fraco (Alto risco de desconexão)", "#ef4444"


def normalize_band(freq_mhz: int, chan: int = 0) -> str:
    """Retorna a faixa normalizada ('2.4 GHz', '5 GHz' ou '6 GHz')."""
    if freq_mhz >= 5925:
        return "6 GHz"
    if 5000 <= freq_mhz <= 5900:
        return "5 GHz"
    if 2400 <= freq_mhz <= 2500:
        return "2.4 GHz"
    if chan > 14:
        return "5 GHz"
    if 1 <= chan <= 14:
        return "2.4 GHz"
    return "2.4 GHz"


def channel_to_freq_mhz(band: str, channel: int) -> int:
    """Converte faixa + número de canal em frequência central em MHz."""
    if channel <= 0:
        return 0
    if band.startswith("6"):
        if channel == 2:
            return 5935
        return 5950 + (channel * 5)
    if band.startswith("5"):
        return 5000 + (channel * 5)
    if channel == 14:
        return 2484
    return 2407 + (channel * 5)


def freq_to_band_and_channel(freq_mhz: int, chan: int = 0) -> Tuple[str, int]:
    """Determina a faixa (2.4 GHz, 5 GHz ou 6 GHz) e o canal baseado na frequência em MHz."""
    if 2400 <= freq_mhz <= 2500:
        if freq_mhz == 2484:
            return "2.4 GHz", chan or 14
        calc_chan = chan or int((freq_mhz - 2407) / 5)
        return "2.4 GHz", calc_chan
    elif 5000 <= freq_mhz <= 5900:
        calc_chan = chan or int((freq_mhz - 5000) / 5)
        return "5 GHz", calc_chan
    elif freq_mhz >= 5925:
        if freq_mhz == 5935:
            return "6 GHz", chan or 2
        calc_chan = chan or int((freq_mhz - 5950) / 5)
        return "6 GHz", calc_chan
    return "Desconhecida", chan


def deduce_wifi_standard(freq_mhz: int, tx_rate: float, security: str, raw_proto: str = "") -> str:
    """Deduce o padrão comercial do Wi-Fi (Wi-Fi 4 / 5 / 6 / 6E / 7)."""
    raw_lower = raw_proto.lower()
    # Wi-Fi 7 (802.11be / EHT) - exige correspondência de palavra inteira ou eht-mcs para evitar falso positivo com "beacon"
    if re.search(r"\b(802\.11be|eht|wifi\s*7)\b", raw_lower) or "eht-mcs" in raw_lower:
        return "Wi-Fi 7 (IEEE 802.11be Extreme Throughput)"
    # Wi-Fi 6 / 6E (802.11ax / HE)
    if re.search(r"\b(802\.11ax|he|wifi\s*6e?)\b", raw_lower) or "he-mcs" in raw_lower:
        if freq_mhz >= 5925 or "6e" in raw_lower:
            return "Wi-Fi 6E (IEEE 802.11ax 6 GHz Ultra-Band)"
        return "Wi-Fi 6 (IEEE 802.11ax High Efficiency)"
    # Wi-Fi 5 (802.11ac / VHT)
    if re.search(r"\b(802\.11ac)\b", raw_lower) or "vht" in raw_lower or "vht-mcs" in raw_lower or tx_rate > 450:
        return "Wi-Fi 5 (IEEE 802.11ac Gigabit Wave 2)"
    # Wi-Fi 4 (802.11n / HT)
    if (
        re.search(r"\b(802\.11n)\b", raw_lower)
        or "ht-mcs" in raw_lower
        or "40mhz" in raw_lower
        or "20mhz" in raw_lower
        or "mcs" in raw_lower
        or "ht" in raw_lower
        or (tx_rate > 54 and freq_mhz < 5000)
    ):
        return "Wi-Fi 4 (IEEE 802.11n MIMO)"
    # Legado 802.11g/b/a
    if re.search(r"\b(802\.11[abg])\b", raw_lower) or (tx_rate <= 54 and freq_mhz < 3000):
        return "Wi-Fi Legacy (IEEE 802.11g 54 Mbps)"
    if freq_mhz >= 5000:
        return "Wi-Fi 5 (IEEE 802.11ac)"
    return "Wi-Fi 4 (IEEE 802.11n)"


def get_wifi_interfaces() -> List[Dict[str, str]]:
    """
    Lista todos os adaptadores de rede sem fio (Wi-Fi) detectados no sistema operacional.
    Retorna lista de dicionários: [{'name': 'wlan0', 'ip': '192.168.1.50', 'mac': '...'}, ...]
    """
    interfaces = []
    is_windows = platform.system() == "Windows"

    if is_windows:
        try:
            out = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
                **_win_no_window_kwargs(),
            )
            curr_iface = {}
            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                if ":" in line:
                    k, v = [x.strip() for x in line.split(":", 1)]
                    if k.lower() == "name" or k.lower() == "nome":
                        if curr_iface.get("name"):
                            interfaces.append(curr_iface)
                        curr_iface = {"name": v, "type": "wifi", "ip": "", "mac": ""}
                    elif "physical" in k.lower() or "físico" in k.lower():
                        curr_iface["mac"] = v
            if curr_iface.get("name"):
                interfaces.append(curr_iface)
        except Exception:
            pass
        return interfaces

    # Linux: 1. Verifica /sys/class/net/*/wireless ou phy80211
    sys_net = "/sys/class/net"
    if os.path.exists(sys_net):
        for iface in os.listdir(sys_net):
            iface_path = os.path.join(sys_net, iface)
            is_wireless = (
                os.path.exists(os.path.join(iface_path, "wireless"))
                or os.path.exists(os.path.join(iface_path, "phy80211"))
            )
            if is_wireless:
                mac = ""
                try:
                    with open(os.path.join(iface_path, "address"), "r") as f:
                        mac = f.read().strip()
                except Exception:
                    pass
                interfaces.append({"name": iface, "type": "wifi", "ip": "", "mac": mac})

    # Linux: 2. Fallback via nmcli
    if not interfaces and shutil.which("nmcli"):
        try:
            out = subprocess.check_output(
                ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                parts = line.split(":")
                if len(parts) >= 2 and parts[1] == "wifi":
                    dev_name = parts[0]
                    if not any(i["name"] == dev_name for i in interfaces):
                        interfaces.append({"name": dev_name, "type": "wifi", "ip": "", "mac": ""})
        except Exception:
            pass

    # Linux: 3. Fallback via iw dev
    if not interfaces and shutil.which("iw"):
        try:
            out = subprocess.check_output(["iw", "dev"], text=True, stderr=subprocess.DEVNULL, timeout=3)
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("Interface "):
                    dev_name = line.split()[1]
                    if not any(i["name"] == dev_name for i in interfaces):
                        interfaces.append({"name": dev_name, "type": "wifi", "ip": "", "mac": ""})
        except Exception:
            pass

    return interfaces


def measure_gateway_wifi_ping(gateway_ip: str) -> Tuple[float, float, float]:
    """Mede a latência média, jitter e perda de pacotes até o gateway Wi-Fi de forma ultrarrápida."""
    if not gateway_ip or gateway_ip == "--":
        return 0.0, 0.0, 0.0

    is_windows = platform.system() == "Windows"
    cmd = ["ping", "-n", "2", "-w", "800", gateway_ip] if is_windows else ["ping", "-c", "2", "-W", "1", "-i", "0.2", gateway_ip]

    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=2.5)
        # Linux RTT: rtt min/avg/max/mdev = 1.123/2.345/3.456/0.567 ms
        rtt_match = re.search(r"= ([\d\.]+)/([\d\.]+)/([\d\.]+)/([\d\.]+) ms", out)
        if rtt_match:
            avg = float(rtt_match.group(2))
            jitter = float(rtt_match.group(4))
            loss_match = re.search(r"(\d+)% packet loss", out)
            loss = float(loss_match.group(1)) if loss_match else 0.0
            return avg, jitter, loss

        # Windows RTT: Mínimo = 1ms, Máximo = 3ms, Média = 2ms
        win_avg = re.search(r"(?:Média|Average) = (\d+)ms", out)
        win_loss = re.search(r"\((\d+)% (?:perda|loss)\)", out)
        avg = float(win_avg.group(1)) if win_avg else 2.0
        loss = float(win_loss.group(1)) if win_loss else 0.0
        return avg, 0.5, loss
    except Exception:
        return 0.0, 0.0, 0.0


def _scan_nearby_wifi_iw_dump(iface: str) -> List[NearbyWifiNetwork]:
    """Fallback para varredura em cache via `iw dev <iface> scan dump` (sem exigir root)."""
    networks: List[NearbyWifiNetwork] = []
    if not iface or not shutil.which("iw"):
        return networks
    try:
        out = subprocess.check_output(
            ["iw", "dev", iface, "scan", "dump"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2.5,
        )
    except Exception:
        return networks

    curr_bssid = ""
    curr_freq = 0
    curr_sig_dbm = -80
    curr_ssid = ""
    curr_sec_flags: List[str] = []
    curr_width = 20
    curr_proto_tokens: List[str] = []
    curr_in_use = False

    def _flush():
        if not curr_bssid:
            return
        band, chan = freq_to_band_and_channel(curr_freq, 0)
        sec_str = " / ".join(dict.fromkeys(curr_sec_flags)) if curr_sec_flags else "Aberta"
        proto_str = " ".join(curr_proto_tokens)
        pct = dbm_to_percent(curr_sig_dbm)
        std = deduce_wifi_standard(curr_freq, 300 if curr_width >= 40 else 150, sec_str, proto_str)
        networks.append(
            NearbyWifiNetwork(
                ssid=curr_ssid or "<Rede Oculta>",
                bssid=curr_bssid.upper(),
                signal_pct=pct,
                signal_dbm=curr_sig_dbm,
                channel=chan,
                frequency_mhz=curr_freq,
                security=sec_str,
                in_use=curr_in_use,
                wifi_standard=std,
                channel_width_mhz=curr_width,
                band=band if band != "Desconhecida" else normalize_band(curr_freq, chan),
            )
        )

    for raw_line in out.splitlines():
        line = raw_line.strip()
        m_bss = re.match(r"^BSS\s+([0-9a-fA-F:]{17})", line)
        if m_bss:
            _flush()
            curr_bssid = m_bss.group(1)
            curr_freq = 0
            curr_sig_dbm = -80
            curr_ssid = ""
            curr_sec_flags = []
            curr_width = 20
            curr_proto_tokens = []
            curr_in_use = "(associated)" in line.lower()
            continue
        if not curr_bssid:
            continue
        if line.startswith("freq:"):
            try:
                curr_freq = int(float(line.split(":", 1)[1].strip()))
            except ValueError:
                pass
        elif line.startswith("signal:"):
            m_sig = re.search(r"(-?\d+)", line)
            if m_sig:
                curr_sig_dbm = int(m_sig.group(1))
        elif line.startswith("SSID:"):
            curr_ssid = line.split(":", 1)[1].strip()
        elif line.startswith("RSN:"):
            curr_sec_flags.append("WPA2/WPA3")
        elif line.startswith("WPA:"):
            curr_sec_flags.append("WPA")
        elif "Authentication suites:" in line:
            if "SAE" in line:
                curr_sec_flags = [s for s in curr_sec_flags if s != "WPA2/WPA3"]
                curr_sec_flags.append("WPA3-SAE")
            elif "PSK" in line and "WPA2/WPA3" in curr_sec_flags:
                curr_sec_flags = [s if s != "WPA2/WPA3" else "WPA2-PSK" for s in curr_sec_flags]
        elif "EHT" in line or "802.11be" in line:
            curr_proto_tokens.append("802.11be")
        elif "HE capabilities" in line or "HE Operation" in line:
            curr_proto_tokens.append("802.11ax")
        elif "VHT capabilities" in line or "VHT Operation" in line:
            curr_proto_tokens.append("802.11ac")
        elif "HT capabilities" in line or "HT Operation" in line:
            curr_proto_tokens.append("802.11n")
        elif "channel width:" in line.lower():
            if "320" in line:
                curr_width = 320
            elif "160" in line:
                curr_width = 160
            elif "80" in line:
                curr_width = max(curr_width, 80)
            elif "40" in line:
                curr_width = max(curr_width, 40)
        elif "40 MHz" in line or "secondary channel offset: above" in line or "secondary channel offset: below" in line:
            curr_width = max(curr_width, 40)

    _flush()
    networks.sort(key=lambda x: (not x.in_use, -x.signal_pct))
    return networks


def _parse_nmcli_wifi_lines(out: str) -> List[NearbyWifiNetwork]:
    networks: List[NearbyWifiNetwork] = []
    for line in out.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) >= 9:
            in_use = parts[0].strip() == "*"
            ssid = parts[1].replace("\\:", ":").strip() or "<Rede Oculta>"
            bssid = parts[2].replace("\\:", ":").strip().upper()
            try:
                chan = int(parts[3].strip() or 0)
            except ValueError:
                chan = 0
            freq_raw = re.sub(r"[^\d]", "", parts[4].split(".")[0])
            try:
                freq_mhz = int(freq_raw) if freq_raw else 0
            except ValueError:
                freq_mhz = 0
            rate_m = re.search(r"([\d\.]+)", parts[5])
            max_rate = float(rate_m.group(1)) if rate_m else 300.0
            try:
                signal_pct = int(parts[6].strip() or 50)
            except ValueError:
                signal_pct = 50
            sec = parts[8].replace("\\:", ":").strip() or "Aberta"
            if not freq_mhz and chan > 0:
                freq_mhz = channel_to_freq_mhz("5 GHz" if chan > 14 else "2.4 GHz", chan)
            band, chan = freq_to_band_and_channel(freq_mhz, chan)
            if band == "Desconhecida":
                band = normalize_band(freq_mhz, chan)
            dbm = percent_to_dbm(signal_pct)
            std = deduce_wifi_standard(freq_mhz, max_rate, sec)
            if freq_mhz >= 5000:
                if max_rate >= 1200:
                    width_guess = 160
                elif max_rate >= 405:
                    width_guess = 80
                elif max_rate >= 200:
                    width_guess = 40
                else:
                    width_guess = 20
            else:
                width_guess = 40 if max_rate >= 270 else 20

            networks.append(
                NearbyWifiNetwork(
                    ssid=ssid,
                    bssid=bssid,
                    signal_pct=signal_pct,
                    signal_dbm=dbm,
                    channel=chan,
                    frequency_mhz=freq_mhz,
                    security=sec,
                    in_use=in_use,
                    wifi_standard=std,
                    channel_width_mhz=width_guess,
                    band=band,
                    max_rate_mbps=max_rate,
                )
            )
    networks.sort(key=lambda x: (not x.in_use, -x.signal_pct))
    return networks


def scan_nearby_wifi_linux(iface: str, force_rescan: bool = False) -> List[NearbyWifiNetwork]:
    """Realiza varredura de redes sem fio vizinhas via nmcli ou iw no Linux."""
    if shutil.which("nmcli"):
        base_cmd = [
            "nmcli", "-t", "-f",
            "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY",
            "dev", "wifi", "list",
        ]
        if force_rescan:
            try:
                out = subprocess.check_output(
                    base_cmd + ["--rescan", "yes"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                )
                nets = _parse_nmcli_wifi_lines(out)
                if nets:
                    return nets
            except Exception:
                pass

        try:
            out = subprocess.check_output(
                base_cmd,
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            nets = _parse_nmcli_wifi_lines(out)
            if nets:
                return nets
        except Exception:
            pass

    return _scan_nearby_wifi_iw_dump(iface)


def scan_nearby_wifi_windows() -> List[NearbyWifiNetwork]:
    """Varredura de redes vizinhas no Windows via netsh wlan."""
    networks: List[NearbyWifiNetwork] = []
    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=8,
            **_win_no_window_kwargs(),
        )
        curr_ssid = ""
        curr_auth = ""
        curr_bssid = ""
        curr_sig = 0
        curr_chan = 0
        curr_radio = ""

        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith("SSID "):
                if curr_bssid:
                    networks.append(
                        NearbyWifiNetwork(
                            ssid=curr_ssid or "<Rede Oculta>",
                            bssid=curr_bssid,
                            signal_pct=curr_sig,
                            signal_dbm=percent_to_dbm(curr_sig),
                            channel=curr_chan,
                            frequency_mhz=5180 if curr_chan > 14 else 2412,
                            security=curr_auth or "WPA2",
                            wifi_standard=deduce_wifi_standard(5180 if curr_chan > 14 else 2412, 300, curr_auth, curr_radio),
                        )
                    )
                parts = line.split(":", 1)
                curr_ssid = parts[1].strip() if len(parts) > 1 else ""
                curr_bssid = ""
            elif line.startswith("Autentica") or line.startswith("Authentication"):
                parts = line.split(":", 1)
                curr_auth = parts[1].strip() if len(parts) > 1 else ""
            elif line.startswith("BSSID "):
                if curr_bssid:
                    networks.append(
                        NearbyWifiNetwork(
                            ssid=curr_ssid or "<Rede Oculta>",
                            bssid=curr_bssid,
                            signal_pct=curr_sig,
                            signal_dbm=percent_to_dbm(curr_sig),
                            channel=curr_chan,
                            frequency_mhz=5180 if curr_chan > 14 else 2412,
                            security=curr_auth or "WPA2",
                            wifi_standard=deduce_wifi_standard(5180 if curr_chan > 14 else 2412, 300, curr_auth, curr_radio),
                        )
                    )
                parts = line.split(":", 1)
                curr_bssid = parts[1].strip() if len(parts) > 1 else ""
            elif "Sinal" in line or "Signal" in line:
                sig_match = re.search(r"(\d+)%", line)
                curr_sig = int(sig_match.group(1)) if sig_match else 50
            elif "Canal" in line or "Channel" in line:
                chan_match = re.search(r"(\d+)", line)
                curr_chan = int(chan_match.group(1)) if chan_match else 1
            elif "Tipo de r" in line or "Radio type" in line:
                parts = line.split(":", 1)
                curr_radio = parts[1].strip() if len(parts) > 1 else ""

        if curr_bssid:
            networks.append(
                NearbyWifiNetwork(
                    ssid=curr_ssid or "<Rede Oculta>",
                    bssid=curr_bssid,
                    signal_pct=curr_sig,
                    signal_dbm=percent_to_dbm(curr_sig),
                    channel=curr_chan,
                    frequency_mhz=5180 if curr_chan > 14 else 2412,
                    security=curr_auth or "WPA2",
                    wifi_standard=deduce_wifi_standard(5180 if curr_chan > 14 else 2412, 300, curr_auth, curr_radio),
                )
            )
        networks.sort(key=lambda x: -x.signal_pct)
    except Exception:
        pass
    return networks


_CHAN_5G_CANDIDATES = [
    36, 40, 44, 48,
    52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
]
_CHAN_5G_DFS = set(range(52, 145))
_CHAN_6G_PSC = [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229]


def _channel_half_span_channels(band: str, width_mhz: int) -> int:
    """Retorna o semi-alcance em unidades de canal para cálculo de sobreposição RF."""
    w = max(20, int(width_mhz or 20))
    if band == "2.4 GHz":
        return 4 if w >= 40 else 2
    if w >= 320:
        return 30
    if w >= 160:
        return 14
    if w >= 80:
        return 6
    if w >= 40:
        return 2
    return 0


def analyze_channel_recommendations(networks: List[NearbyWifiNetwork]) -> Dict[str, List[Dict[str, Any]]]:
    """
    Analisa congestionamento co-canal e sobreposição espectral nas faixas 2.4 GHz, 5 GHz e 6 GHz,
    retornando canais ordenados por melhor nota (0 a 100) em cada faixa.
    """
    bands_cfg = {
        "2.4 GHz": list(range(1, 14)),
        "5 GHz": list(_CHAN_5G_CANDIDATES),
        "6 GHz": list(_CHAN_6G_PSC),
    }

    by_band: Dict[str, List[NearbyWifiNetwork]] = {"2.4 GHz": [], "5 GHz": [], "6 GHz": []}
    for net in networks:
        b = net.band or normalize_band(net.frequency_mhz, net.channel)
        if b in by_band:
            by_band[b].append(net)

    recommendations: Dict[str, List[Dict[str, Any]]] = {}

    for band, candidates in bands_cfg.items():
        band_nets = by_band[band]
        rows: List[Dict[str, Any]] = []
        for ch in candidates:
            co_aps = 0
            adj_aps = 0
            penalty = 0.0
            for net in band_nets:
                if net.in_use:
                    # Não penaliza o próprio AP conectado como interferência externa pesada
                    if net.channel == ch:
                        continue
                if net.channel <= 0:
                    continue
                strength = max(0.25, min(1.0, (net.signal_dbm + 100) / 55.0))
                diff = abs(net.channel - ch)
                span = _channel_half_span_channels(band, net.channel_width_mhz)
                if diff == 0:
                    co_aps += 1
                    penalty += 28.0 * strength
                elif diff <= span or (band == "2.4 GHz" and diff <= 2):
                    adj_aps += 1
                    overlap_ratio = max(0.2, 1.0 - (diff / max(1.0, float(span + 1))))
                    penalty += 18.0 * strength * overlap_ratio

            is_preferred = (band == "2.4 GHz" and ch in (1, 6, 11)) or (band == "6 GHz")
            is_dfs = (band == "5 GHz" and ch in _CHAN_5G_DFS)
            is_psc = (band == "6 GHz" and ch in _CHAN_6G_PSC)

            if band == "2.4 GHz" and ch not in (1, 6, 11):
                penalty += 12.0
            if is_dfs:
                penalty += 4.0

            score = int(round(max(0.0, min(100.0, 100.0 - penalty))))
            stars = 5 if score >= 85 else (4 if score >= 70 else (3 if score >= 50 else (2 if score >= 30 else 1)))

            notes: List[str] = []
            if band == "2.4 GHz":
                if ch in (1, 6, 11):
                    notes.append("Não sobreposto (1/6/11)")
                else:
                    notes.append("Canal intermediário")
            elif band == "5 GHz":
                notes.append("DFS (Radar)" if is_dfs else "Não-DFS (Estável)")
            elif band == "6 GHz":
                notes.append("PSC (Descoberta Rápida)" if is_psc else "6 GHz")

            if co_aps == 0 and adj_aps == 0:
                notes.append("Canal livre")
            else:
                notes.append(f"{co_aps} co-canal, {adj_aps} adjacente(s)")

            rows.append({
                "channel": ch,
                "frequency_mhz": channel_to_freq_mhz(band, ch),
                "score": score,
                "stars": stars,
                "co_channel_aps": co_aps,
                "overlapping_aps": adj_aps,
                "is_dfs": is_dfs,
                "is_psc": is_psc,
                "is_preferred": is_preferred,
                "reason": " • ".join(notes),
            })

        rows.sort(
            key=lambda r: (
                -r["score"],
                r["co_channel_aps"],
                r["overlapping_aps"],
                not r["is_preferred"],
                r["is_dfs"],
                r["channel"],
            )
        )
        recommendations[band] = rows

    return recommendations


def audit_wifi_security(res: WifiDiagResult) -> Tuple[List[Dict[str, str]], List[Dict[str, Any]]]:
    """
    Executa auditoria de segurança Wi-Fi (WPA3/WPA2/WPA1/WEP/Aberta, Evil Twin / mismatch de segurança,
    SNR baixo, congestionamento e agrupamento de BSSIDs para Roaming Mesh).
    """
    findings: List[Dict[str, str]] = []
    ssid_groups: Dict[str, Dict[str, Any]] = {}

    for net in res.nearby_networks:
        ssid_key = net.ssid or "<Rede Oculta>"
        grp = ssid_groups.setdefault(
            ssid_key,
            {
                "ssid": ssid_key,
                "bssid_count": 0,
                "bands": set(),
                "channels": set(),
                "securities": set(),
                "best_dbm": -100,
                "has_security_mismatch": False,
            },
        )
        grp["bssid_count"] += 1
        grp["bands"].add(net.band or normalize_band(net.frequency_mhz, net.channel))
        if net.channel:
            grp["channels"].add(net.channel)
        sec_norm = (net.security or "Aberta").strip()
        grp["securities"].add(sec_norm)
        grp["best_dbm"] = max(grp["best_dbm"], net.signal_dbm)

        sec_up = sec_norm.upper()
        if "WEP" in sec_up:
            findings.append({
                "severity": "CRITICAL",
                "title": "Criptografia WEP Obsoleta Detectada",
                "target": f"{net.ssid} ({net.bssid})",
                "detail": "WEP pode ser quebrado em minutos. Atualize o Access Point para WPA2-AES ou WPA3.",
            })
        elif sec_up in ("ABERTA", "OPEN", "--", "NONE", "") or "OPEN" in sec_up:
            sev = "CRITICAL" if net.in_use else "HIGH"
            findings.append({
                "severity": sev,
                "title": "Rede Sem Criptografia (Aberta)" if net.in_use else "AP Aberto Próximo Detectado",
                "target": f"{net.ssid} ({net.bssid})",
                "detail": "Tráfego sem criptografia L2 sujeito a interceptação passiva. Evite dados sensíveis sem VPN.",
            })
        elif "TKIP" in sec_up or (re.search(r"\bWPA\b", sec_up) and "WPA2" not in sec_up and "WPA3" not in sec_up):
            findings.append({
                "severity": "MEDIUM",
                "title": "Protocolo Legado WPA1 / TKIP",
                "target": f"{net.ssid} ({net.bssid})",
                "detail": "TKIP reduz a velocidade para 54 Mbps em Wi-Fi 4/5/6 e possui vulnerabilidades conhecidas.",
            })

    # Verifica inconsistência de segurança por SSID (Evil Twin / má configuração)
    roaming_groups: List[Dict[str, Any]] = []
    for ssid_key, grp in ssid_groups.items():
        if ssid_key == "<Rede Oculta>":
            continue
        secs_upper = [s.upper() for s in grp["securities"]]
        has_open = any(s in ("ABERTA", "OPEN", "--", "NONE", "") or "OPEN" in s for s in secs_upper)
        has_encrypted = any("WPA" in s or "SAE" in s or "802.1X" in s for s in secs_upper)
        if has_open and has_encrypted:
            grp["has_security_mismatch"] = True
            findings.append({
                "severity": "CRITICAL",
                "title": "Possível Evil Twin / Mismatch de Segurança no SSID",
                "target": ssid_key,
                "detail": (
                    f"O mesmo SSID '{ssid_key}' anuncia simultaneamente rede Aberta e criptografada "
                    f"({', '.join(sorted(grp['securities']))}). Verifique pontos de acesso não autorizados."
                ),
            })

        if grp["bssid_count"] > 1:
            roaming_groups.append({
                "ssid": ssid_key,
                "bssid_count": grp["bssid_count"],
                "bands": sorted(grp["bands"]),
                "channels": sorted(grp["channels"]),
                "securities": sorted(grp["securities"]),
                "best_dbm": grp["best_dbm"],
                "has_security_mismatch": grp["has_security_mismatch"],
            })

    roaming_groups.sort(key=lambda g: (-g["bssid_count"], g["ssid"]))

    # Auditoria da conexão atual
    if res.is_connected:
        sec_cur = (res.security or "").upper()
        if "WPA3" in sec_cur or "SAE" in sec_cur:
            findings.append({
                "severity": "OK",
                "title": "Criptografia Moderna WPA3-SAE Ativa",
                "target": res.ssid,
                "detail": "Proteção avançada contra ataques offline de dicionário e Forward Secrecy.",
            })
        if res.snr_db > 0 and res.snr_db < 20:
            findings.append({
                "severity": "WARNING",
                "title": f"Relação Sinal-Ruído Baixa (SNR {res.snr_db} dB)",
                "target": res.ssid,
                "detail": "SNR abaixo de 20 dB provoca retransmissões e quedas de modulação. Aproxime-se do AP ou mude para canal mais limpo.",
            })
        if res.frequency_band == "2.4 GHz" and "5 GHz" in res.supported_bands:
            findings.append({
                "severity": "INFO",
                "title": "Placa suporta 5 GHz mas está conectada em 2.4 GHz",
                "target": f"{res.ssid} (Canal {res.channel})",
                "detail": "Considere usar SSID 5 GHz / Band Steering para obter menor interferência e maior largura de banda.",
            })
        if res.tx_retries > 200:
            findings.append({
                "severity": "WARNING",
                "title": f"Retransmissões TX Elevadas ({res.tx_retries})",
                "target": res.interface_name,
                "detail": "Alto número de retries indica interferência RF ou perda de quadros no enlace sem fio.",
            })

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "WARNING": 3, "INFO": 4, "OK": 5}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["title"]))
    return findings, roaming_groups


def compute_wifi_health_score(res: WifiDiagResult) -> Tuple[int, Dict[str, str]]:
    """Calcula Score Geral de Saúde Wi-Fi (0-100) e avaliação prática QoE (VoIP, 4K, Jogos, Trabalho)."""
    if not res.has_hardware:
        return 0, {
            "voip": "Indisponível",
            "streaming_4k": "Indisponível",
            "gaming": "Indisponível",
            "work": "Indisponível",
        }
    if not res.is_connected:
        return 10, {
            "voip": "Desconectado",
            "streaming_4k": "Desconectado",
            "gaming": "Desconectado",
            "work": "Desconectado",
        }

    score = 100.0
    # Penalidades por RSSI
    if res.signal_percent < 85:
        score -= (85 - res.signal_percent) * 0.55
    # Penalidades por SNR
    if res.snr_db < 25:
        score -= (25 - res.snr_db) * 1.1
    # Penalidades por latência / jitter / perda até o Gateway
    if res.ping_gateway_ms > 5.0:
        score -= min(20.0, (res.ping_gateway_ms - 5.0) * 0.6)
    if res.jitter_ms > 2.0:
        score -= min(15.0, (res.jitter_ms - 2.0) * 1.2)
    if res.packet_loss_pct > 0:
        score -= min(30.0, res.packet_loss_pct * 2.5)
    # Penalidade por congestionamento do canal atual
    same_chan = sum(1 for n in res.nearby_networks if n.channel == res.channel and not n.in_use)
    if same_chan > 0:
        score -= min(15.0, same_chan * 3.0)
    # Penalidade por segurança fraca
    sec_up = (res.security or "").upper()
    if "WEP" in sec_up or sec_up in ("ABERTA", "OPEN", "--", "NONE", ""):
        score -= 18.0

    final_score = int(round(max(0.0, min(100.0, score))))

    def _rate(min_score: int, max_loss: float, max_jit: float) -> str:
        if res.packet_loss_pct > max_loss or final_score < min_score - 25:
            return "Crítico"
        if final_score >= min_score and res.jitter_ms <= max_jit:
            return "Excelente"
        if final_score >= min_score - 12:
            return "Bom"
        return "Regular"

    qoe = {
        "voip": _rate(80, 1.0, 4.0),
        "streaming_4k": _rate(75, 2.0, 8.0),
        "gaming": _rate(85, 0.5, 3.0),
        "work": _rate(65, 3.0, 12.0),
    }
    return final_score, qoe


def _ping_burst(target: str, count: int = 8) -> Dict[str, Any]:
    """Executa rajada de ping multiplataforma e retorna estatísticas min/avg/max/jitter/loss."""
    res = {"target": target, "ok": False, "min_ms": 0.0, "avg_ms": 0.0, "max_ms": 0.0, "jitter_ms": 0.0, "loss_pct": 100.0}
    if not target or target == "--":
        return res

    is_windows = platform.system() == "Windows"
    cmd = (
        ["ping", "-n", str(count), "-w", "900", target]
        if is_windows
        else ["ping", "-c", str(count), "-W", "1", "-i", "0.15", target]
    )
    try:
        out = subprocess.check_output(
            cmd,
            text=True,
            stderr=subprocess.STDOUT,
            timeout=max(4.0, count * 0.6 + 2.0),
            **_win_no_window_kwargs(),
        )
        rtt_match = re.search(r"=\s*([\d\.]+)/([\d\.]+)/([\d\.]+)/([\d\.]+)\s*ms", out)
        loss_match = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*loss|perda)", out, re.I)
        if rtt_match:
            res["ok"] = True
            res["min_ms"] = float(rtt_match.group(1))
            res["avg_ms"] = float(rtt_match.group(2))
            res["max_ms"] = float(rtt_match.group(3))
            res["jitter_ms"] = float(rtt_match.group(4))
            res["loss_pct"] = float(loss_match.group(1)) if loss_match else 0.0
            return res

        # Windows fallback
        times = [float(m.group(1)) for m in re.finditer(r"(?:time|tempo)[=<]\s*([\d\.]+)\s*ms", out, re.I)]
        if times:
            res["ok"] = True
            res["min_ms"] = min(times)
            res["avg_ms"] = round(sum(times) / len(times), 2)
            res["max_ms"] = max(times)
            res["jitter_ms"] = round(statistics.pstdev(times), 2) if len(times) > 1 else 0.0
            res["loss_pct"] = float(loss_match.group(1)) if loss_match else 0.0
    except Exception:
        pass
    return res


def run_wifi_stability_test(gateway_ip: str, internet_target: str = "1.1.1.1", count: int = 8) -> Dict[str, Any]:
    """
    Executa teste comparativo de estabilidade RF (Gateway local) vs Internet (1.1.1.1),
    ajudando a isolar se lentidão/perda está no sinal Wi-Fi ou no link do provedor.
    """
    gw_stats = _ping_burst(gateway_ip, count=count)
    inet_stats = _ping_burst(internet_target, count=count)

    if not gw_stats["ok"] and not inet_stats["ok"]:
        verdict = "Sem conectividade com o Gateway Wi-Fi nem com a Internet."
    elif gw_stats["ok"] and (gw_stats["loss_pct"] > 5.0 or gw_stats["jitter_ms"] > 10.0 or gw_stats["avg_ms"] > 25.0):
        verdict = (
            f"Instabilidade no enlace Wi-Fi RF até o roteador (Avg {gw_stats['avg_ms']:.1f} ms, "
            f"Jitter {gw_stats['jitter_ms']:.1f} ms, Perda {gw_stats['loss_pct']:.0f}%)."
        )
    elif gw_stats["ok"] and (not inet_stats["ok"] or inet_stats["loss_pct"] > 5.0):
        verdict = "Enlace Wi-Fi local estável; falha ou perda detectada após o roteador (link ISP/WAN)."
    elif gw_stats["ok"] and inet_stats["ok"]:
        verdict = (
            f"Enlace Wi-Fi RF e Internet saudáveis (Gateway {gw_stats['avg_ms']:.1f} ms • "
            f"Internet {inet_stats['avg_ms']:.1f} ms • 0% perda)."
        )
    else:
        verdict = "Teste de estabilidade concluído."

    return {
        "gateway": gw_stats,
        "internet": inet_stats,
        "verdict": verdict,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    }


def _read_linux_noise_dbm(iface: str, is_connected: bool) -> int:
    """
    Lê o piso de ruído (noise floor) no Linux via nl80211 (`iw dev <iface> survey dump`)
    evitando leitura bloqueante de `/proc/net/wireless` (WEXT) em drivers modernos Wi-Fi 6E/7.
    """
    if not is_connected or not iface:
        return -95

    if shutil.which("iw"):
        try:
            survey_out = subprocess.check_output(
                ["iw", "dev", iface, "survey", "dump"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=1.5,
            )
            in_active_block = False
            fallback_noise: Optional[int] = None
            for raw_line in survey_out.splitlines():
                line = raw_line.strip()
                if line.startswith("frequency:"):
                    in_active_block = "[in use]" in line.lower()
                elif line.startswith("noise:"):
                    m_n = re.search(r"(-?\d+)\s*dBm", line)
                    if m_n:
                        val = int(m_n.group(1))
                        if in_active_block:
                            return val
                        if fallback_noise is None:
                            fallback_noise = val
            if fallback_noise is not None:
                return fallback_noise
        except Exception:
            pass
        return -95

    if os.path.exists("/proc/net/wireless"):
        try:
            with open("/proc/net/wireless", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if iface in line:
                        parts = line.split()
                        if len(parts) >= 5:
                            try:
                                return int(parts[4].rstrip("."))
                            except ValueError:
                                return -95
        except Exception:
            pass
    return -95


def sample_wifi_live_metrics(iface: str, gateway_ip: str = "") -> Dict[str, Any]:
    """Coleta leve em tempo real de RSSI, ruído, SNR, taxa PHY e ping ao gateway."""
    sample = {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "connected": False,
        "signal_dbm": -100,
        "signal_pct": 0,
        "noise_dbm": -95,
        "snr_db": 0,
        "tx_bitrate_mbps": 0.0,
        "ping_ms": 0.0,
    }
    if not iface:
        return sample

    if platform.system() != "Windows":
        oper_up = True
        try:
            with open(f"/sys/class/net/{iface}/operstate", "r", encoding="utf-8", errors="ignore") as f:
                oper_up = f.read().strip().lower() == "up"
        except Exception:
            pass
        if oper_up and shutil.which("iw"):
            try:
                out = subprocess.check_output(["iw", "dev", iface, "link"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
                if "Connected to" in out:
                    sample["connected"] = True
                    sig_m = re.search(r"signal:\s*(-?\d+)\s*dBm", out)
                    if sig_m:
                        sample["signal_dbm"] = int(sig_m.group(1))
                        sample["signal_pct"] = dbm_to_percent(sample["signal_dbm"])
                    tx_m = re.search(r"tx bitrate:\s*([\d\.]+)\s*MBit/s", out)
                    if tx_m:
                        sample["tx_bitrate_mbps"] = float(tx_m.group(1))
            except Exception:
                pass
        sample["noise_dbm"] = _read_linux_noise_dbm(iface, sample["connected"])
    else:
        res_win = diagnose_wifi_windows(iface)
        sample["connected"] = res_win.is_connected
        sample["signal_dbm"] = res_win.signal_dbm
        sample["signal_pct"] = res_win.signal_percent
        sample["noise_dbm"] = res_win.noise_dbm
        sample["tx_bitrate_mbps"] = res_win.tx_bitrate_mbps

    sample["snr_db"] = max(0, sample["signal_dbm"] - sample["noise_dbm"]) if sample["connected"] else 0
    if gateway_ip and gateway_ip != "--":
        avg, _, _ = measure_gateway_wifi_ping(gateway_ip)
        sample["ping_ms"] = avg
    return sample


_PHY_CAPS_CACHE: Dict[str, Tuple[List[str], str]] = {}


def _resolve_linux_wifi_adapter_info(iface: str) -> Tuple[str, str]:
    """Obtém driver e modelo do adaptador Wi-Fi (PCIe ou USB) no Linux sem bloqueios."""
    driver = "--"
    bus_info = ""
    model = "Adaptador Wi-Fi"

    dev_link = f"/sys/class/net/{iface}/device"
    drv_link = f"{dev_link}/driver"
    if os.path.exists(drv_link):
        try:
            driver = os.path.basename(os.path.realpath(drv_link)) or "--"
        except Exception:
            pass

    is_usb = False
    if os.path.exists(dev_link):
        try:
            dev_real = os.path.realpath(dev_link)
            is_usb = "/usb" in dev_real
            if not is_usb:
                bus_info = os.path.basename(dev_real)
        except Exception:
            pass

    if is_usb and os.path.exists(dev_link):
        try:
            usb_dir = os.path.dirname(os.path.realpath(dev_link))
            parts = []
            for attr in ("manufacturer", "product"):
                p = os.path.join(usb_dir, attr)
                if os.path.exists(p):
                    val = open(p, "r", encoding="utf-8", errors="ignore").read().strip()
                    if val and val not in parts:
                        parts.append(val)
            if parts:
                return driver, " ".join(parts)
        except Exception:
            pass

    if driver == "--" or not bus_info:
        try:
            ethtool_out = subprocess.check_output(["ethtool", "-i", iface], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
            for line in ethtool_out.splitlines():
                if line.startswith("driver:") and driver == "--":
                    driver = line.split(":", 1)[1].strip()
                elif line.startswith("bus-info:") and not bus_info:
                    bus_info = line.split(":", 1)[1].strip()
        except Exception:
            pass

    try:
        lspci_out = subprocess.check_output(["lspci"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
        short_slot = bus_info.split(":", 1)[1] if bus_info.count(":") >= 2 else bus_info
        fallback = ""
        for line in lspci_out.splitlines():
            if short_slot and (line.startswith(short_slot + " ") or line.startswith(bus_info + " ")):
                parts = line.split(": ")
                if len(parts) >= 2:
                    return driver, parts[-1].strip()
            if not fallback and ("Network controller" in line or "Wireless" in line or "Wi-Fi" in line):
                parts = line.split(": ")
                if len(parts) >= 2:
                    fallback = parts[-1].strip()
        if fallback:
            model = fallback
    except Exception:
        pass

    return driver, model


def diagnose_wifi_linux(iface: str, force_rescan: bool = False) -> WifiDiagResult:
    """Diagnóstico físico, RF e espectral Wi-Fi no Linux."""
    res = WifiDiagResult(
        interface_name=iface,
        test_timestamp=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
    )

    # 1. Hardware e Driver
    res.driver, res.adapter_model = _resolve_linux_wifi_adapter_info(iface)

    # Sysfs MAC & flaps
    try:
        with open(f"/sys/class/net/{iface}/address", "r") as f:
            res.mac_address = f.read().strip().upper()
    except Exception:
        pass
    try:
        with open(f"/sys/class/net/{iface}/carrier_changes", "r") as f:
            res.flaps = int(f.read().strip())
    except Exception:
        pass

    # IPv4 & DNS da interface
    try:
        ip_out = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "dev", iface], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
        m_ip = re.search(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})", ip_out)
        if m_ip:
            res.ip_address = m_ip.group(1)
    except Exception:
        pass

    nmcli_product = ""
    if shutil.which("nmcli"):
        try:
            nm_dev_out = subprocess.check_output(
                [
                    "nmcli", "-t", "-f",
                    "IP4.DNS,WIFI-PROPERTIES.2GHZ,WIFI-PROPERTIES.5GHZ,WIFI-PROPERTIES.6GHZ,GENERAL.PRODUCT",
                    "dev", "show", iface,
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            dns_list: List[str] = []
            bands_nm: List[str] = []
            for raw_ln in nm_dev_out.splitlines():
                if ":" not in raw_ln:
                    continue
                k, v = raw_ln.split(":", 1)
                k_up = k.strip().upper()
                v_clean = v.strip()
                v_low = v_clean.lower()
                is_yes = v_low in ("yes", "sim", "sí", "oui", "true", "1", "da", "tak")
                if k_up.startswith("IP4.DNS") and re.match(r"^\d+\.\d+\.\d+\.\d+$", v_clean):
                    if v_clean not in dns_list:
                        dns_list.append(v_clean)
                elif k_up == "WIFI-PROPERTIES.2GHZ" and is_yes:
                    bands_nm.append("2.4 GHz")
                elif k_up == "WIFI-PROPERTIES.5GHZ" and is_yes:
                    bands_nm.append("5 GHz")
                elif k_up == "WIFI-PROPERTIES.6GHZ" and is_yes:
                    bands_nm.append("6 GHz")
                elif k_up == "GENERAL.PRODUCT" and v_clean and v_clean != "--":
                    nmcli_product = v_clean
            if dns_list:
                res.dns_servers = dns_list
            if bands_nm:
                res.supported_bands = bands_nm
        except Exception:
            pass
    if not res.dns_servers and os.path.exists("/etc/resolv.conf"):
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as rf:
                res.dns_servers = [ln.split()[1] for ln in rf if ln.strip().startswith("nameserver ") and len(ln.split()) >= 2][:3]
        except Exception:
            pass

    # 2. Informações via 'iw' (somente consulta txpower/link quando operstate == up; usa nmcli para bandas evitando wiphy_lock em scan USB)
    oper_up = False
    try:
        with open(f"/sys/class/net/{iface}/operstate", "r", encoding="utf-8", errors="ignore") as f:
            oper_up = f.read().strip().lower() == "up"
    except Exception:
        pass

    iw_link_out = ""
    phy_max_gen = ""
    prod_hint = f"{res.adapter_model} {nmcli_product}".lower()
    if "802.11be" in prod_hint or "wi-fi 7" in prod_hint:
        phy_max_gen = "Wi-Fi 7"
    elif "802.11ax" in prod_hint or "wi-fi 6" in prod_hint:
        phy_max_gen = "Wi-Fi 6E" if "6 GHz" in res.supported_bands else "Wi-Fi 6"
    elif "802.11ac" in prod_hint or "wi-fi 5" in prod_hint:
        phy_max_gen = "Wi-Fi 5"

    if shutil.which("iw"):
        try:
            reg_out = subprocess.check_output(["iw", "reg", "get"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
            m_reg = re.search(r"country\s+([A-Z0-9]{2}):", reg_out)
            if m_reg:
                res.regulatory_domain = m_reg.group(1)
        except Exception:
            pass

        if not res.supported_bands or not phy_max_gen:
            try:
                phy_path = f"/sys/class/net/{iface}/phy80211/name"
                if os.path.exists(phy_path):
                    phy_name = open(phy_path, "r").read().strip()
                    if phy_name in _PHY_CAPS_CACHE:
                        cached_bands, cached_gen = _PHY_CAPS_CACHE[phy_name]
                        if not res.supported_bands:
                            res.supported_bands = list(cached_bands)
                        if not phy_max_gen:
                            phy_max_gen = cached_gen
                    else:
                        phy_info = subprocess.check_output(["iw", "phy", phy_name, "info"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
                        bands_found: List[str] = []
                        if re.search(r"24\d{2}(?:\.0)?\s*MHz", phy_info):
                            bands_found.append("2.4 GHz")
                        if re.search(r"5\d{3}(?:\.0)?\s*MHz", phy_info):
                            bands_found.append("5 GHz")
                        if re.search(r"(?:59\d{2}|6\d{3})(?:\.0)?\s*MHz", phy_info):
                            bands_found.append("6 GHz")
                        if not res.supported_bands:
                            res.supported_bands = bands_found
                        if "EHT" in phy_info:
                            phy_max_gen = "Wi-Fi 7"
                        elif "HE " in phy_info and "6 GHz" in bands_found:
                            phy_max_gen = "Wi-Fi 6E"
                        elif "HE " in phy_info:
                            phy_max_gen = "Wi-Fi 6"
                        elif "VHT" in phy_info:
                            phy_max_gen = "Wi-Fi 5"
                        elif "HT20" in phy_info or "HT40" in phy_info:
                            phy_max_gen = "Wi-Fi 4"
                        _PHY_CAPS_CACHE[phy_name] = (list(bands_found), phy_max_gen)
            except Exception:
                pass

        if oper_up:
            try:
                iw_link_out = subprocess.check_output(["iw", "dev", iface, "link"], text=True, stderr=subprocess.DEVNULL, timeout=2.0)
                if "Connected to" in iw_link_out:
                    res.is_connected = True
                    bssid_m = re.search(r"Connected to ([0-9a-fA-F:]{17})", iw_link_out)
                    if bssid_m:
                        res.bssid = bssid_m.group(1).upper()
                    ssid_m = re.search(r"SSID:\s*(.+)", iw_link_out)
                    if ssid_m:
                        res.ssid = ssid_m.group(1).strip()
                    freq_m = re.search(r"freq:\s*(\d+)", iw_link_out)
                    if freq_m:
                        res.frequency_mhz = int(freq_m.group(1))
                        res.frequency_band, res.channel = freq_to_band_and_channel(res.frequency_mhz)
                    sig_m = re.search(r"signal:\s*(-?\d+)\s*dBm", iw_link_out)
                    if sig_m:
                        res.signal_dbm = int(sig_m.group(1))
                        res.signal_percent = dbm_to_percent(res.signal_dbm)
                    tx_m = re.search(r"tx bitrate:\s*([\d\.]+)\s*MBit/s", iw_link_out)
                    if tx_m:
                        res.tx_bitrate_mbps = float(tx_m.group(1))
                    rx_m = re.search(r"rx bitrate:\s*([\d\.]+)\s*MBit/s", iw_link_out)
                    if rx_m:
                        res.rx_bitrate_mbps = float(rx_m.group(1))
                    if "320MHz" in iw_link_out:
                        res.channel_width_mhz = 320
                    elif "160MHz" in iw_link_out:
                        res.channel_width_mhz = 160
                    elif "80MHz" in iw_link_out:
                        res.channel_width_mhz = 80
                    elif "40MHz" in iw_link_out:
                        res.channel_width_mhz = 40
                    else:
                        res.channel_width_mhz = 20
            except Exception:
                pass

        if res.is_connected:
            try:
                iw_info = subprocess.check_output(["iw", "dev", iface, "info"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
                m_txp = re.search(r"txpower\s+([\d\.]+)\s*dBm", iw_info)
                if m_txp:
                    res.tx_power_dbm = float(m_txp.group(1))
            except Exception:
                pass
            try:
                sta_out = subprocess.check_output(["iw", "dev", iface, "station", "dump"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
                for pat, attr in (
                    (r"tx retries:\s*(\d+)", "tx_retries"),
                    (r"tx failed:\s*(\d+)", "tx_failed"),
                    (r"rx drop misc:\s*(\d+)", "rx_drop_misc"),
                    (r"beacon loss:\s*(\d+)", "beacon_loss"),
                ):
                    m_st = re.search(pat, sta_out)
                    if m_st:
                        setattr(res, attr, int(m_st.group(1)))
            except Exception:
                pass

    # 3. Informações via 'nmcli' (complementa SSID/segurança ou conexão)
    if shutil.which("nmcli"):
        try:
            nm_out = subprocess.check_output(
                ["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "dev", "wifi"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=4,
            )
            for line in nm_out.splitlines():
                parts = re.split(r"(?<!\\):", line)
                if len(parts) >= 8 and parts[0].strip() in ("yes", "sim", "*"):
                    if not res.is_connected:
                        res.is_connected = True
                        res.ssid = parts[1].replace("\\:", ":").strip()
                        res.bssid = parts[2].replace("\\:", ":").strip().upper()
                        try:
                            res.channel = int(parts[3].strip() or 0)
                        except ValueError:
                            pass
                        try:
                            res.frequency_mhz = int(re.sub(r"[^\d]", "", parts[4].split(".")[0]) or 2412)
                        except ValueError:
                            pass
                        res.frequency_band, res.channel = freq_to_band_and_channel(res.frequency_mhz, res.channel)
                        try:
                            res.signal_percent = int(parts[6].strip() or 50)
                            res.signal_dbm = percent_to_dbm(res.signal_percent)
                        except ValueError:
                            pass
                    if not res.security or res.security == "--":
                        res.security = parts[7].replace("\\:", ":").strip() or "Aberta"
                    break
        except Exception:
            pass

    # 4. Qualidade / Ruído via nl80211 (iw survey dump) sem acionar WEXT bloqueante
    res.noise_dbm = _read_linux_noise_dbm(iface, res.is_connected)

    # 5. Gateway Wi-Fi Ping & Jitter
    try:
        route_out = subprocess.check_output(["ip", "route", "show", "dev", iface], text=True, stderr=subprocess.DEVNULL, timeout=2)
        gw_match = re.search(r"default via ([\d\.]+)", route_out)
        if gw_match:
            res.gateway_ip = gw_match.group(1)
            avg, jit, loss = measure_gateway_wifi_ping(res.gateway_ip)
            res.ping_gateway_ms = avg
            res.jitter_ms = jit
            res.packet_loss_pct = loss
    except Exception:
        pass

    # Calcula SNR e padrão
    res.snr_db = max(0, res.signal_dbm - res.noise_dbm) if res.is_connected else 0
    res.signal_quality_desc, _ = classify_signal_quality(res.signal_percent)
    if res.is_connected and res.frequency_mhz > 0:
        res.wifi_standard = deduce_wifi_standard(res.frequency_mhz, res.tx_bitrate_mbps, res.security, iw_link_out)
    elif phy_max_gen:
        res.wifi_standard = f"{phy_max_gen} (Adaptador • Desconectado)"
    else:
        res.wifi_standard = "Desconectado"

    if res.is_connected:
        res.overall_condition = (
            f"Conectado • {res.ssid} • {res.signal_percent}% ({res.signal_dbm} dBm) • {res.wifi_standard}"
        )
    else:
        res.overall_condition = "Desconectado (Adaptador Ativo, aguardando conexão a uma rede)"

    # Varredura de redes vizinhas
    res.nearby_networks = scan_nearby_wifi_linux(iface, force_rescan=force_rescan)
    res.has_hardware = True

    # Congestionamento de Canal + Recomendações 2.4 / 5 / 6 GHz + Auditoria + Health Score
    if res.channel > 0 and res.nearby_networks:
        same_chan = sum(1 for n in res.nearby_networks if n.channel == res.channel and not n.in_use)
        if same_chan == 0:
            res.channel_congestion = f"Canal {res.channel} Exclusivo (0 redes concorrentes — Excelente)"
        elif same_chan <= 2:
            res.channel_congestion = f"Canal {res.channel} Moderado ({same_chan} redes no mesmo canal)"
        else:
            res.channel_congestion = f"Canal {res.channel} Congestionado ({same_chan} redes concorrentes — Recomendada troca)"
    else:
        res.channel_congestion = "Canal Livre ou sem sobreposição detectada"

    res.channel_recommendations = analyze_channel_recommendations(res.nearby_networks)
    res.security_findings, res.roaming_groups = audit_wifi_security(res)
    res.health_score, res.qoe_ratings = compute_wifi_health_score(res)
    return res


def diagnose_wifi_windows(iface: str) -> WifiDiagResult:
    """Diagnóstico físico e de sinal Wi-Fi no Windows via netsh wlan."""
    res = WifiDiagResult(
        interface_name=iface,
        test_timestamp=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
    )

    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "interfaces"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
            **_win_no_window_kwargs(),
        )
        in_curr_iface = False
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            if ":" in line:
                k, v = [x.strip() for x in line.split(":", 1)]
                kl = k.lower()
                if "nome" in kl or "name" in kl:
                    in_curr_iface = (v == iface or not iface)
                    if in_curr_iface and not res.interface_name:
                        res.interface_name = v
                if not in_curr_iface:
                    continue

                if "descri" in kl or "description" in kl:
                    res.adapter_model = v
                elif "estado" in kl or "state" in kl:
                    res.is_connected = ("conectado" in v.lower() or "connected" in v.lower())
                elif "ssid" == kl:
                    res.ssid = v
                elif "bssid" == kl:
                    res.bssid = v.upper()
                elif "canal" in kl or "channel" in kl:
                    try:
                        res.channel = int(v)
                    except ValueError:
                        pass
                elif "sinal" in kl or "signal" in kl:
                    sig_m = re.search(r"(\d+)%", v)
                    if sig_m:
                        res.signal_percent = int(sig_m.group(1))
                        res.signal_dbm = percent_to_dbm(res.signal_percent)
                elif "taxa de recep" in kl or "receive rate" in kl:
                    try:
                        res.rx_bitrate_mbps = float(v.replace("Mbps", "").strip())
                    except ValueError:
                        pass
                elif "taxa de trans" in kl or "transmit rate" in kl:
                    try:
                        res.tx_bitrate_mbps = float(v.replace("Mbps", "").strip())
                    except ValueError:
                        pass
                elif "autentica" in kl or "authentication" in kl:
                    res.security = v
                elif "tipo de r" in kl or "radio type" in kl:
                    res.wifi_standard = deduce_wifi_standard(5180 if res.channel > 14 else 2412, res.tx_bitrate_mbps, res.security, v)
    except Exception:
        pass

    # Faixa e Frequência
    if res.channel > 14:
        res.frequency_band = "5 GHz"
        res.frequency_mhz = 5000 + (res.channel * 5)
    else:
        res.frequency_band = "2.4 GHz"
        res.frequency_mhz = 2407 + (res.channel * 5)

    res.snr_db = max(0, res.signal_dbm - res.noise_dbm)
    res.signal_quality_desc, _ = classify_signal_quality(res.signal_percent)

    if res.is_connected:
        res.overall_condition = f"Conectado • {res.ssid} • {res.signal_percent}% • {res.wifi_standard}"
    else:
        res.overall_condition = "Desconectado"

    res.nearby_networks = scan_nearby_wifi_windows()
    res.has_hardware = True
    res.channel_recommendations = analyze_channel_recommendations(res.nearby_networks)
    res.security_findings, res.roaming_groups = audit_wifi_security(res)
    res.health_score, res.qoe_ratings = compute_wifi_health_score(res)
    return res


def get_demo_wifi_result() -> WifiDiagResult:
    """
    Retorna resultado realista de teste Wi-Fi 6/6E de nível corporativo para demonstração e homologação.
    """
    res = WifiDiagResult(
        interface_name="wlp3s0 (Wi-Fi 6 AX200 160MHz)",
        has_hardware=True,
        adapter_model="Intel Corporation Wi-Fi 6 AX200 160MHz (Gig+) PCIe Controller (rev 1a)",
        driver="iwlwifi",
        mac_address="3C:58:C2:8A:1E:74",
        is_connected=True,
        ssid="IGT-Enterprise-Wi-Fi6",
        bssid="24:A4:3C:99:4D:10",
        signal_percent=94,
        signal_dbm=-48,
        signal_quality_desc="Excelente (Ideal para VoIP, Streaming 4K e Baixa Latência)",
        wifi_standard="Wi-Fi 6 (IEEE 802.11ax High Efficiency)",
        frequency_band="5 GHz",
        frequency_mhz=5180,
        channel=36,
        channel_width_mhz=80,
        tx_bitrate_mbps=1201.0,
        rx_bitrate_mbps=1201.0,
        security="WPA3-Personal (SAE / AES-128 GCMP)",
        noise_dbm=-94,
        snr_db=46,
        gateway_ip="192.168.111.254",
        ping_gateway_ms=1.45,
        jitter_ms=0.32,
        packet_loss_pct=0.0,
        flaps=0,
        overall_condition="Excelente • Enlace Wi-Fi 6 Gigabit Estável • Sem Perda de Pacotes",
        channel_congestion="Canal 36 Exclusivo (0 redes concorrentes na mesma frequência)",
        test_timestamp=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        is_demo=True,
        ip_address="192.168.111.55/24",
        dns_servers=["192.168.111.254", "1.1.1.1"],
        tx_power_dbm=20.0,
        regulatory_domain="BR",
        supported_bands=["2.4 GHz", "5 GHz", "6 GHz"],
        nearby_networks=[
            NearbyWifiNetwork("IGT-Enterprise-Wi-Fi6", "24:A4:3C:99:4D:10", 94, -48, 36, 5180, "WPA3-Personal", in_use=True, wifi_standard="Wi-Fi 6", channel_width_mhz=80),
            NearbyWifiNetwork("IGT-Visitantes", "24:A4:3C:99:4D:11", 90, -52, 36, 5180, "WPA2-PSK", in_use=False, wifi_standard="Wi-Fi 5", channel_width_mhz=40),
            NearbyWifiNetwork("Lab-IoT-Rede", "68:D7:9A:12:00:8F", 78, -62, 44, 5220, "WPA2-PSK", in_use=False, wifi_standard="Wi-Fi 5", channel_width_mhz=40),
            NearbyWifiNetwork("Rede-Corporativa-Legacy", "00:1A:2B:3C:4D:5E", 65, -70, 6, 2437, "WPA2-PSK", in_use=False, wifi_standard="Wi-Fi 4", channel_width_mhz=20),
            NearbyWifiNetwork("Impressoras-Wi-Fi", "F4:F2:6D:77:88:99", 58, -74, 11, 2462, "WPA2-PSK", in_use=False, wifi_standard="Wi-Fi 4", channel_width_mhz=20),
            NearbyWifiNetwork("IGT-Ultra-6E", "24:A4:3C:99:4D:20", 86, -56, 37, 6135, "WPA3-SAE", in_use=False, wifi_standard="Wi-Fi 6E", channel_width_mhz=160),
        ],
    )
    res.channel_recommendations = analyze_channel_recommendations(res.nearby_networks)
    res.security_findings, res.roaming_groups = audit_wifi_security(res)
    res.health_score, res.qoe_ratings = compute_wifi_health_score(res)
    return res


def diagnose_wifi(iface: str = "", force_demo: bool = False, force_rescan: bool = False) -> WifiDiagResult:
    """
    Ponto de entrada unificado para diagnóstico de Wi-Fi.
    Detecta automaticamente o sistema operacional e a interface sem fio.
    """
    if force_demo:
        return get_demo_wifi_result()

    ifaces = get_wifi_interfaces()
    if not ifaces:
        res = WifiDiagResult(
            interface_name="Nenhum Adaptador Wi-Fi Detectado",
            has_hardware=False,
            adapter_model="Nenhum dispositivo sem fio (WLAN) ativo no sistema",
            driver="--",
            mac_address="--",
            is_connected=False,
            signal_percent=0,
            signal_dbm=-100,
            signal_quality_desc="Sem Sinal (Hardware Ausente)",
            overall_condition="Nenhum adaptador Wi-Fi físico encontrado neste computador.",
            test_timestamp=datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            is_demo=False,
        )
        res.channel_recommendations = analyze_channel_recommendations([])
        res.health_score, res.qoe_ratings = compute_wifi_health_score(res)
        return res

    target_iface = iface or ifaces[0]["name"]
    is_windows = platform.system() == "Windows"

    if is_windows:
        return diagnose_wifi_windows(target_iface)
    return diagnose_wifi_linux(target_iface, force_rescan=force_rescan)


class LocalWifiDiagWorker(QThread):
    """Worker assíncrono para diagnóstico completo e varredura de sinal Wi-Fi sem congelar a interface."""
    status_updated = pyqtSignal(str)
    diag_completed = pyqtSignal(object)
    error_occurred = pyqtSignal(str)

    def __init__(self, interface_name: str = "", force_demo: bool = False, force_rescan: bool = False, parent=None):
        super().__init__(parent)
        self.interface_name = interface_name
        self.force_demo = force_demo
        self.force_rescan = force_rescan
        self._is_running = True

    def stop(self):
        """Sinaliza parada cooperativa imediata do worker."""
        self._is_running = False

    def run(self):
        try:
            if not self._is_running:
                return
            self.status_updated.emit("Identificando placas e adaptadores sem fio Wi-Fi...")
            time.sleep(0.05)
            if not self._is_running:
                return

            if self.force_demo:
                self.status_updated.emit("Carregando ambiente de homologação e medição Wi-Fi 6...")
                time.sleep(0.1)
                if not self._is_running:
                    return
                res = get_demo_wifi_result()
                if self._is_running:
                    self.diag_completed.emit(res)
                return

            self.status_updated.emit(f"Medindo nível de sinal RSSI e potência em '{self.interface_name or 'Wi-Fi'}'...")
            time.sleep(0.05)
            if not self._is_running:
                return
            self.status_updated.emit("Auditando modulação, canais 2.4/5/6 GHz, SNR e segurança...")
            res = diagnose_wifi(self.interface_name, force_rescan=self.force_rescan)
            if not self._is_running:
                return
            self.status_updated.emit("Concluindo análise espectral e recomendações de canais...")
            if self._is_running:
                self.diag_completed.emit(res)
        except Exception as e:
            if self._is_running:
                self.error_occurred.emit(f"Falha no diagnóstico de Wi-Fi: {str(e)}")


class WifiStabilityWorker(QThread):
    """Worker assíncrono para teste comparativo de estabilidade RF (Gateway vs Internet)."""
    stability_completed = pyqtSignal(dict)
    error_occurred = pyqtSignal(str)

    def __init__(self, gateway_ip: str, internet_target: str = "1.1.1.1", count: int = 8, parent=None):
        super().__init__(parent)
        self.gateway_ip = gateway_ip
        self.internet_target = internet_target
        self.count = count
        self._is_running = True

    def stop(self):
        self._is_running = False

    def run(self):
        try:
            if not self._is_running:
                return
            data = run_wifi_stability_test(self.gateway_ip, self.internet_target, self.count)
            if self._is_running:
                self.stability_completed.emit(data)
        except Exception as ex:
            if self._is_running:
                self.error_occurred.emit(f"Erro no teste de estabilidade: {ex}")


class WifiLiveSampleWorker(QThread):
    """Worker leve para amostragem em segundo plano do gráfico de monitor ao vivo."""
    sample_ready = pyqtSignal(dict)

    def __init__(self, interface_name: str, gateway_ip: str = "", parent=None):
        super().__init__(parent)
        self.interface_name = interface_name
        self.gateway_ip = gateway_ip
        self._is_running = True

    def stop(self):
        self._is_running = False

    def run(self):
        try:
            if not self._is_running:
                return
            sample = sample_wifi_live_metrics(self.interface_name, self.gateway_ip)
            if self._is_running:
                self.sample_ready.emit(sample)
        except Exception:
            pass
