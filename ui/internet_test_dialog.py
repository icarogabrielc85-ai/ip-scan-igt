#!/usr/bin/env python3
"""
Internet Health, Latency & DNS Benchmark Diagnostic Dialog for IP Scan IGT.
Measures gateway ping, network interface DNS servers, and benchmarks major public DNS providers
(Cloudflare, Google, GigaDNS, CleanBrowsing, Control D, OpenDNS, Quad9, AdGuard, Mullvad, Comodo, Yandex, Level3, SafeDNS, Neustar UltraDNS)
with packet loss, jitter, and DNS resolution latency.
Fully adaptive to both Dark Mode and Light Mode with high-contrast, modern UI/UX ergonomics.
"""

import concurrent.futures
import json
import math
import os
import re
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from typing import Dict, List, Optional, Tuple

from core.config_paths import get_config_file
from core.i18n import tr
from core.scanner_engine import robust_urlopen
from core.version import APP_VERSION

from PyQt5.QtCore import QPoint, QPointF, QRectF, Qt, QThread, pyqtSignal
from PyQt5.QtGui import QBrush, QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PyQt5.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.speed_test_engine import (
    SPEED_PROFILES,
    SpeedTestWorker,
    append_speed_history,
    calculate_qoe,
    clear_speed_history,
    evaluate_bufferbloat,
    load_speed_history,
)

IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"

DEFAULT_PUBLIC_DNS_TARGETS = [
    # Cloudflare
    {
        "provider": "Cloudflare DNS (Primário)",
        "ip": "1.1.1.1",
        "category": "Público Global",
        "feature": "Ultra Baixa Latência / Foco em Privacidade",
        "icon": "⚡",
    },
    {
        "provider": "Cloudflare DNS (Secundário)",
        "ip": "1.0.0.1",
        "category": "Público Global",
        "feature": "Ultra Baixa Latência / Backup Cloudflare",
        "icon": "⚡",
    },
    # Google Public DNS
    {
        "provider": "Google Public DNS (Primário)",
        "ip": "8.8.8.8",
        "category": "Público Global",
        "feature": "Alta Confiabilidade & Anycast Global",
        "icon": "🔍",
    },
    {
        "provider": "Google Public DNS (Secundário)",
        "ip": "8.8.4.4",
        "category": "Público Global",
        "feature": "Alta Confiabilidade / Backup Google",
        "icon": "🔍",
    },
    # GigaDNS (Latência otimizada para o Brasil)
    {
        "provider": "GigaDNS (Primário)",
        "ip": "189.38.95.95",
        "category": "Brasil / Latência Otimizada",
        "feature": "Latência otimizada para o Brasil",
        "icon": "🇧🇷",
    },
    {
        "provider": "GigaDNS (Secundário)",
        "ip": "189.38.95.96",
        "category": "Brasil / Latência Otimizada",
        "feature": "Latência otimizada para o Brasil",
        "icon": "🇧🇷",
    },
    # CleanBrowsing (Filtro de Segurança)
    {
        "provider": "CleanBrowsing (Primário)",
        "ip": "185.228.168.9",
        "category": "Filtro de Segurança",
        "feature": "Filtro de segurança e proteção para família",
        "icon": "🛡️",
    },
    {
        "provider": "CleanBrowsing (Secundário)",
        "ip": "185.228.169.9",
        "category": "Filtro de Segurança",
        "feature": "Filtro de segurança e proteção para família",
        "icon": "🛡️",
    },
    # Control D (Sem filtros/Alta velocidade)
    {
        "provider": "Control D (Primário)",
        "ip": "76.76.2.0",
        "category": "Velocidade & Neutro",
        "feature": "Sem filtros / Alta velocidade Anycast",
        "icon": "⚡",
    },
    {
        "provider": "Control D (Secundário)",
        "ip": "76.76.10.0",
        "category": "Velocidade & Neutro",
        "feature": "Sem filtros / Alta velocidade Anycast",
        "icon": "⚡",
    },
    # OpenDNS Cisco
    {
        "provider": "OpenDNS Cisco (Primário)",
        "ip": "208.67.222.222",
        "category": "Segurança & Filtro",
        "feature": "Proteção Antiphishing & Bloqueio de Malware",
        "icon": "🛡️",
    },
    {
        "provider": "OpenDNS Cisco (Secundário)",
        "ip": "208.67.220.220",
        "category": "Segurança & Filtro",
        "feature": "Proteção Antiphishing / Backup Cisco",
        "icon": "🛡️",
    },
    # Quad9 DNS
    {
        "provider": "Quad9 DNS (Primário)",
        "ip": "9.9.9.9",
        "category": "Segurança & Privacidade",
        "feature": "Filtro Ativo contra Ameaças e Botnets",
        "icon": "🔒",
    },
    {
        "provider": "Quad9 DNS (Secundário)",
        "ip": "149.112.112.112",
        "category": "Segurança & Privacidade",
        "feature": "Filtro Ativo contra Ameaças / Backup Quad9",
        "icon": "🔒",
    },
    # AdGuard DNS
    {
        "provider": "AdGuard DNS (Primário)",
        "ip": "94.140.14.14",
        "category": "Privacidade & Anti-Ad",
        "feature": "Bloqueio de Anúncios e Rastreadores",
        "icon": "🚫",
    },
    {
        "provider": "AdGuard DNS (Secundário)",
        "ip": "94.140.15.15",
        "category": "Privacidade & Anti-Ad",
        "feature": "Bloqueio de Anúncios / Backup AdGuard",
        "icon": "🚫",
    },
    # Alternate DNS (Bloqueio de anúncios)
    {
        "provider": "Alternate DNS (Primário)",
        "ip": "76.76.19.19",
        "category": "Bloqueio de Anúncios",
        "feature": "Bloqueio de anúncios e rastreadores",
        "icon": "🚫",
    },
    {
        "provider": "Alternate DNS (Secundário)",
        "ip": "76.223.122.150",
        "category": "Bloqueio de Anúncios",
        "feature": "Bloqueio de anúncios e rastreadores",
        "icon": "🚫",
    },
    # Mullvad DNS (Foco em privacidade e sem logs)
    {
        "provider": "Mullvad DNS (Primário)",
        "ip": "194.242.2.2",
        "category": "Privacidade Estrita",
        "feature": "Foco em privacidade e sem logs (No-Log)",
        "icon": "🕵️",
    },
    {
        "provider": "Mullvad DNS (Secundário)",
        "ip": "194.242.2.3",
        "category": "Privacidade Estrita",
        "feature": "Foco em privacidade e sem logs (No-Log)",
        "icon": "🕵️",
    },
    # Comodo Secure DNS (Foco em segurança)
    {
        "provider": "Comodo Secure DNS (Primário)",
        "ip": "8.26.56.26",
        "category": "Foco em Segurança",
        "feature": "Foco em segurança e proteção contra ameaças",
        "icon": "🛡️",
    },
    {
        "provider": "Comodo Secure DNS (Secundário)",
        "ip": "8.20.247.20",
        "category": "Foco em Segurança",
        "feature": "Foco em segurança e proteção contra ameaças",
        "icon": "🛡️",
    },
    # Yandex.DNS (Básico/Confiável)
    {
        "provider": "Yandex.DNS (Primário)",
        "ip": "77.88.8.8",
        "category": "Básico & Confiável",
        "feature": "Básico e confiável Anycast",
        "icon": "🌐",
    },
    {
        "provider": "Yandex.DNS (Secundário)",
        "ip": "77.88.8.1",
        "category": "Básico & Confiável",
        "feature": "Básico e confiável Anycast / Backup",
        "icon": "🌐",
    },
    # Level3 / CenturyLink (Infraestrutura de backbone)
    {
        "provider": "Level3 / CenturyLink (Primário)",
        "ip": "209.244.0.3",
        "category": "Infraestrutura Backbone",
        "feature": "Infraestrutura de backbone Tier-1",
        "icon": "🏢",
    },
    {
        "provider": "Level3 / CenturyLink (Secundário)",
        "ip": "209.244.0.4",
        "category": "Infraestrutura Backbone",
        "feature": "Infraestrutura de backbone Tier-1",
        "icon": "🏢",
    },
    # SafeDNS (Filtro de conteúdo e ameaças)
    {
        "provider": "SafeDNS (Primário)",
        "ip": "195.46.39.39",
        "category": "Filtro de Conteúdo",
        "feature": "Filtro de conteúdo e ameaças cibernéticas",
        "icon": "🔒",
    },
    {
        "provider": "SafeDNS (Secundário)",
        "ip": "195.46.39.40",
        "category": "Filtro de Conteúdo",
        "feature": "Filtro de conteúdo e ameaças cibernéticas",
        "icon": "🔒",
    },
    # Neustar UltraDNS (Proteção contra ameaças)
    {
        "provider": "Neustar UltraDNS (Primário)",
        "ip": "156.154.70.2",
        "category": "Proteção contra Ameaças",
        "feature": "Proteção corporativa contra ameaças",
        "icon": "🛡️",
    },
    {
        "provider": "Neustar UltraDNS (Secundário)",
        "ip": "156.154.71.2",
        "category": "Proteção contra Ameaças",
        "feature": "Proteção corporativa contra ameaças",
        "icon": "🛡️",
    },
]

PUBLIC_DNS_TARGETS = DEFAULT_PUBLIC_DNS_TARGETS
DNS_TARGETS_FILE = get_config_file("dns_targets.json")
_DNS_TARGETS_LOCK = threading.Lock()


def load_dns_targets() -> List[Dict[str, str]]:
    """Carrega lista de servidores DNS personalizados ou os 30 padrões de fábrica."""
    with _DNS_TARGETS_LOCK:
        if os.path.exists(DNS_TARGETS_FILE):
            try:
                with open(DNS_TARGETS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list) and len(data) > 0:
                        return data
            except Exception as e:
                print("Erro ao carregar dns_targets.json:", e)
    return [dict(x) for x in DEFAULT_PUBLIC_DNS_TARGETS]


def save_dns_targets(targets: List[Dict[str, str]]) -> bool:
    """Salva a lista de servidores DNS no disco de forma atômica e thread-safe."""
    with _DNS_TARGETS_LOCK:
        try:
            os.makedirs(os.path.dirname(DNS_TARGETS_FILE), exist_ok=True)
            tmp_path = f"{DNS_TARGETS_FILE}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(targets, f, indent=2, ensure_ascii=False)
            os.replace(tmp_path, DNS_TARGETS_FILE)
            return True
        except Exception as e:
            print("Erro ao salvar dns_targets.json:", e)
            return False


def reset_dns_targets() -> List[Dict[str, str]]:
    """Restaura a lista para os alvos padrão de fábrica e salva."""
    targets = [dict(x) for x in DEFAULT_PUBLIC_DNS_TARGETS]
    save_dns_targets(targets)
    return targets


class DnsEntryDialog(QDialog):
    """
    Diálogo modal moderno para adicionar ou editar servidores DNS na lista de benchmark.
    """
    def __init__(self, parent=None, entry: Optional[Dict[str, str]] = None, is_dark: bool = False):
        super().__init__(parent)
        self.entry = entry
        self.is_edit = entry is not None
        self.is_dark = is_dark
        self.result_entry: Optional[Dict[str, str]] = None

        title = tr("dns_dialog_edit_title") if self.is_edit else tr("dns_dialog_add_title")
        self.setWindowTitle(title)
        self.setFixedSize(480, 390)
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)

        c_bg = "#0f172a" if self.is_dark else "#dcdcdc"
        c_card = "#1e293b" if self.is_dark else "#ededed"
        c_text = "#f8fafc" if self.is_dark else "#1e242b"
        c_sub = "#94a3b8" if self.is_dark else "#3b424a"
        c_border = "#334155" if self.is_dark else "#a8a8a8"
        c_accent = "#38bdf8" if self.is_dark else "#2b6595"

        self.setStyleSheet(f"""
            QDialog {{ background-color: {c_bg}; color: {c_text}; }}
            QLabel {{ font-size: 12px; font-weight: bold; color: {c_text}; }}
            QLineEdit, QComboBox {{
                background-color: {c_card};
                color: {c_text};
                border: 1px solid {c_border};
                border-radius: 5px;
                padding: 6px 10px;
                font-size: 12px;
            }}
            QPushButton {{
                border-radius: 5px;
                padding: 7px 16px;
                font-size: 12px;
                font-weight: bold;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 18, 20, 18)

        # Name
        layout.addWidget(QLabel(tr("dns_field_name")))
        self.txt_name = QLineEdit()
        self.txt_name.setPlaceholderText("Ex: NextDNS (Primário) ou Cisco Umbrella")
        if self.is_edit:
            self.txt_name.setText(self.entry.get("provider", ""))
        layout.addWidget(self.txt_name)

        # IP
        layout.addWidget(QLabel(tr("dns_field_ip")))
        self.txt_ip = QLineEdit()
        self.txt_ip.setPlaceholderText("Ex: 45.90.28.0")
        if self.is_edit:
            self.txt_ip.setText(self.entry.get("ip", ""))
        layout.addWidget(self.txt_ip)

        # Category
        layout.addWidget(QLabel(tr("dns_field_category")))
        self.combo_cat = QComboBox()
        self.combo_cat.setEditable(True)
        common_cats = [
            "Público Global",
            "Segurança & Filtro",
            "Bloqueio de Anúncios",
            "Privacidade Estrita",
            "Brasil / Latência Otimizada",
            "Velocidade & Neutro",
            "Infraestrutura Backbone",
            "Filtro de Conteúdo",
            "Rede Local / Corporativo",
        ]
        for c in common_cats:
            self.combo_cat.addItem(c)
        if self.is_edit:
            self.combo_cat.setCurrentText(self.entry.get("category", "Público Global"))
        layout.addWidget(self.combo_cat)

        # Feature
        layout.addWidget(QLabel(tr("dns_field_feature")))
        self.txt_feat = QLineEdit()
        self.txt_feat.setPlaceholderText("Ex: Ultra Baixa Latência / Foco em Privacidade")
        if self.is_edit:
            self.txt_feat.setText(self.entry.get("feature", ""))
        layout.addWidget(self.txt_feat)

        # Icon
        layout.addWidget(QLabel(tr("dns_field_icon")))
        self.combo_icon = QComboBox()
        icons = ["⚡", "🔍", "🛡️", "🔒", "🚫", "🌐", "🇧🇷", "🏢", "🕵️", "🚀", "🏠"]
        for ic in icons:
            self.combo_icon.addItem(ic)
        if self.is_edit and self.entry.get("icon") in icons:
            self.combo_icon.setCurrentText(self.entry.get("icon"))
        layout.addWidget(self.combo_icon)

        layout.addSpacing(8)

        # Buttons
        btn_box = QHBoxLayout()
        btn_box.addStretch()

        self.btn_cancel = QPushButton(tr("btn_cancel"))
        self.btn_cancel.setCursor(Qt.PointingHandCursor)
        self.btn_cancel.setStyleSheet(f"background-color: {c_card}; border: 1px solid {c_border}; color: {c_text};")
        self.btn_cancel.clicked.connect(self.reject)
        btn_box.addWidget(self.btn_cancel)

        self.btn_save = QPushButton(tr("btn_save"))
        self.btn_save.setCursor(Qt.PointingHandCursor)
        self.btn_save.setStyleSheet(f"background-color: {c_accent}; color: #ffffff; border: none;")
        self.btn_save.clicked.connect(self.save_entry)
        btn_box.addWidget(self.btn_save)

        layout.addLayout(btn_box)

    def save_entry(self):
        name = self.txt_name.text().strip()
        ip = self.txt_ip.text().strip()
        cat = self.combo_cat.currentText().strip() or "Público Global"
        feat = self.txt_feat.text().strip() or name
        icon = self.combo_icon.currentText() or "🌐"

        if not name:
            QMessageBox.warning(self, "Aviso", "Por favor, informe o nome do provedor DNS.")
            self.txt_name.setFocus()
            return

        parts = ip.split(".")
        if len(parts) != 4:
            QMessageBox.warning(self, "IP Inválido", tr("dns_invalid_ip"))
            self.txt_ip.setFocus()
            return
        try:
            for p in parts:
                v = int(p)
                if v < 0 or v > 255:
                    raise ValueError()
        except Exception:
            QMessageBox.warning(self, "IP Inválido", tr("dns_invalid_ip"))
            self.txt_ip.setFocus()
            return

        self.result_entry = {
            "provider": name,
            "ip": ip,
            "category": cat,
            "feature": feat,
            "icon": icon,
        }
        self.accept()



def get_interface_configured_dns() -> List[str]:
    """Retrieves DNS server IPs configured on active local network interfaces."""
    dns_servers = []
    if not IS_WINDOWS:
        # 1. systemd-resolved (resolvectl)
        try:
            out = subprocess.check_output(["resolvectl", "dns"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
            for m in re.finditer(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out):
                ip = m.group(1)
                if ip not in dns_servers and not ip.startswith("127."):
                    dns_servers.append(ip)
        except Exception:
            pass

        # 2. NetworkManager fallback (nmcli) if resolvectl returned nothing
        if not dns_servers:
            try:
                out = subprocess.check_output(
                    ["nmcli", "-t", "-f", "IP4.DNS", "dev", "show"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=1.5,
                )
                for m in re.finditer(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out):
                    ip = m.group(1)
                    if ip not in dns_servers and not ip.startswith("127."):
                        dns_servers.append(ip)
            except Exception:
                pass

        # 3. /run/systemd/resolve/resolv.conf and /etc/resolv.conf
        for fpath in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"]:
            if os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        for line in f:
                            if line.strip().startswith("nameserver"):
                                parts = line.split()
                                if len(parts) >= 2:
                                    ip = parts[1].strip()
                                    if ip not in dns_servers and not ip.startswith("127."):
                                        dns_servers.append(ip)
                except Exception:
                    pass
    else:
        # Windows ipconfig /all
        try:
            kwargs = {
                "text": True,
                "stderr": subprocess.DEVNULL,
                "timeout": 2.0,
            }
            if IS_WINDOWS:
                if hasattr(subprocess, "CREATE_NO_WINDOW"):
                    kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = subprocess.SW_HIDE
                kwargs["startupinfo"] = startupinfo

            out = subprocess.check_output(["ipconfig", "/all"], **kwargs)
            capture = False
            for line in out.splitlines():
                if "DNS Servers" in line or "Servidores DNS" in line:
                    capture = True
                if capture:
                    m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line)
                    if m:
                        ip = m.group(1)
                        if ip not in dns_servers:
                            dns_servers.append(ip)
                    elif line.strip() and not line.startswith(" "):
                        capture = False
        except Exception:
            pass

    return dns_servers


def query_dns_latency(dns_ip: str, domain: str = "google.com", timeout: float = 1.8) -> Tuple[Optional[float], bool]:
    """
    Sends a standard RFC 1035 Type A DNS query to port 53 of dns_ip and measures exact RTT in ms.
    Zero external dependencies.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    # Build RFC 1035 DNS Query Header
    packet = bytearray()
    packet.extend(b"\x2a\x7e")  # Transaction ID
    packet.extend(b"\x01\x00")  # Flags: Standard query, Recursion Desired
    packet.extend(b"\x00\x01")  # QDCOUNT: 1 question
    packet.extend(b"\x00\x00\x00\x00\x00\x00")  # ANCOUNT, NSCOUNT, ARCOUNT: 0

    # Question domain labels
    for part in domain.split("."):
        packet.append(len(part))
        packet.extend(part.encode("ascii"))
    packet.append(0)            # End of name
    packet.extend(b"\x00\x01")  # QTYPE: A (Host address)
    packet.extend(b"\x00\x01")  # QCLASS: IN (Internet)

    t0 = time.perf_counter()
    try:
        sock.sendto(packet, (dns_ip, 53))
        data, _ = sock.recvfrom(1024)
        elapsed = (time.perf_counter() - t0) * 1000
        sock.close()
        return round(elapsed, 1), True
    except Exception:
        sock.close()
        return None, False


def ping_target_stats(ip: str, count: int = 3, timeout_sec: int = 1) -> Tuple[Optional[float], Optional[float], Optional[float], int]:
    """
    Executes count ICMP echo pings returning (min_ms, avg_ms, max_ms, packet_loss_pct).
    Executes 100% silently in the background with zero CMD window popups on Windows.
    """
    cmd = ["ping", "-n" if IS_WINDOWS else "-c", str(count), "-w" if IS_WINDOWS else "-W", str(timeout_sec * 1000 if IS_WINDOWS else timeout_sec), ip]
    kwargs = {
        "text": True,
        "stderr": subprocess.DEVNULL,
        "timeout": count * timeout_sec + 2.0,
    }
    if IS_WINDOWS:
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE
        kwargs["startupinfo"] = startupinfo

    try:
        out = subprocess.check_output(cmd, **kwargs)
        # Packet loss
        loss_m = re.search(r"([0-9]+)%\s*(?:packet\s*loss|perdidos)", out, re.IGNORECASE)
        loss = int(loss_m.group(1)) if loss_m else 0

        # RTT stats
        if not IS_WINDOWS:
            # Linux: min/avg/max/mdev = 7.123/8.456/9.789/0.890 ms
            m = re.search(r"min/avg/max[^=]*=\s*([0-9\.]+)/([0-9\.]+)/([0-9\.]+)", out)
            if m:
                return float(m.group(1)), float(m.group(2)), float(m.group(3)), loss
        else:
            # Windows: Minimum = 7ms, Maximum = 9ms, Average = 8ms
            m_min = re.search(r"(?:Minimum|M.nimo)\s*=\s*([0-9]+)ms", out, re.IGNORECASE)
            m_max = re.search(r"(?:Maximum|M.ximo)\s*=\s*([0-9]+)ms", out, re.IGNORECASE)
            m_avg = re.search(r"(?:Average|M.dia)\s*=\s*([0-9]+)ms", out, re.IGNORECASE)
            if m_avg:
                p_min = float(m_min.group(1)) if m_min else float(m_avg.group(1))
                p_max = float(m_max.group(1)) if m_max else float(m_avg.group(1))
                p_avg = float(m_avg.group(1))
                return p_min, p_avg, p_max, loss
        return None, None, None, loss
    except Exception:
        return None, None, None, 100


def get_public_ip_info(cancel_check=None) -> Dict[str, str]:
    """Fetches public WAN IP from external IP service."""
    services = [
        "https://api.ipify.org?format=json",
        "https://ifconfig.me/all.json",
        "https://icanhazip.com",
    ]
    for url in services:
        if cancel_check and cancel_check():
            break
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"IPScanIGT/{APP_VERSION}"})
            with robust_urlopen(req, timeout=1.8) as resp:
                content = resp.read().decode("utf-8").strip()
                if content.startswith("{"):
                    data = json.loads(content)
                    ip = data.get("ip") or data.get("ip_addr")
                    if ip:
                        return {"ip": ip, "status": "online"}
                elif re.match(r"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$", content):
                    return {"ip": content, "status": "online"}
        except Exception:
            continue
    return {"ip": "Indisponível (Sem rota externa)", "status": "offline"}


class NumericTableWidgetItem(QTableWidgetItem):
    """
    Table widget item supporting accurate numeric and hierarchical sorting
    rather than purely alphabetical string comparison.
    """
    def __init__(self, text: str, sort_key=None, raw_data=None):
        super().__init__(text)
        self.sort_key = sort_key
        self.raw_data = raw_data

    def __lt__(self, other):
        if isinstance(other, NumericTableWidgetItem):
            v1 = self.sort_key
            v2 = other.sort_key
            if v1 is not None and v2 is not None:
                try:
                    return v1 < v2
                except TypeError:
                    return str(v1) < str(v2)
            if v1 is None:
                return False
            if v2 is None:
                return True
        return super().__lt__(other)


class InternetTestWorker(QThread):
    """Background worker executing parallel latency, loss, and DNS resolution tests."""
    progress = pyqtSignal(int, int, str)
    target_tested = pyqtSignal(dict)
    finished = pyqtSignal(dict)

    def __init__(self, gateway_ip: str = "", dns_targets: Optional[List[Dict]] = None):
        super().__init__()
        self.gateway_ip = gateway_ip.strip()
        self.dns_targets = dns_targets
        self._is_cancelled = False

    def cancel(self):
        self._is_cancelled = True

    def run(self):
        # 1. Fetch public IP info
        pub_info = get_public_ip_info(cancel_check=lambda: self._is_cancelled)
        if self._is_cancelled:
            return

        # 2. Detect active machine DNS servers and include them in the benchmark list
        local_dns_ips = get_interface_configured_dns()
        local_dns_meta = {}
        for idx, d_ip in enumerate(local_dns_ips):
            if len(local_dns_ips) == 1:
                role = "Atual"
            elif idx == 0:
                role = "Primário"
            elif idx == 1:
                role = "Secundário"
            else:
                role = f"#{idx + 1}"
            local_dns_meta[d_ip] = {"role": role, "index": idx}

        active_targets = self.dns_targets if self.dns_targets is not None else load_dns_targets()
        configured_ips = {p.get("ip", "").strip() for p in active_targets if p.get("ip")}

        targets = []
        # Inject machine DNS servers that are not already in the public/custom benchmark list
        for d_ip in local_dns_ips:
            if d_ip not in configured_ips:
                meta = local_dns_meta[d_ip]
                role = meta["role"]
                prov_name = (
                    "DNS da Máquina"
                    if role == "Atual"
                    else f"DNS da Máquina ({role})"
                )
                targets.append({
                    "provider": prov_name,
                    "ip": d_ip,
                    "category": "DNS da Máquina",
                    "feature": "★ DNS em uso nesta máquina",
                    "icon": "🖥️",
                    "is_dns": True,
                    "is_local_dns": True,
                    "is_local_only": True,
                    "local_dns_role": role,
                    "local_dns_index": meta["index"],
                })

        for p in active_targets:
            p_copy = dict(p)
            p_copy["is_dns"] = True
            p_ip = p_copy.get("ip", "").strip()
            if p_ip in local_dns_meta:
                meta = local_dns_meta[p_ip]
                p_copy["is_local_dns"] = True
                p_copy["is_local_only"] = False
                p_copy["local_dns_role"] = meta["role"]
                p_copy["local_dns_index"] = meta["index"]
            else:
                p_copy["is_local_dns"] = False
                p_copy["is_local_only"] = False
            targets.append(p_copy)

        total_targets = len(targets)
        results = []

        # Local Gateway test (for KPI summary)
        def _test_gateway():
            if self._is_cancelled or not self.gateway_ip or self.gateway_ip == "N/D":
                return None
            p_min, p_avg, p_max, loss = ping_target_stats(self.gateway_ip, count=3, timeout_sec=1)
            return {
                "provider": "Gateway da Rede Local",
                "ip": self.gateway_ip,
                "ping_avg": p_avg,
                "packet_loss": loss,
                "is_dns": False,
            }

        # 3. Test targets in parallel using thread pool
        def _test_single_target(item):
            if self._is_cancelled:
                return None
            ip = item["ip"]
            is_dns = item.get("is_dns", True)

            # DNS Query RTT
            dns_rtt = None
            dns_ok = False
            if is_dns:
                dns_rtt, dns_ok = query_dns_latency(ip)

            # ICMP Ping stats
            p_min, p_avg, p_max, loss = ping_target_stats(ip, count=3, timeout_sec=1)

            # Rating logic
            ref_latency = dns_rtt if (is_dns and dns_rtt is not None) else p_avg
            if loss == 100 or (ref_latency is None and not dns_ok):
                rating_key = "rating_unreachable"
                rating = tr(rating_key, "Inacessível")
                badge_type = "danger"
            elif ref_latency is not None and ref_latency < 20.0:
                rating_key = "rating_excellent"
                rating = tr(rating_key, "Excelente")
                badge_type = "success"
            elif ref_latency is not None and ref_latency < 50.0:
                rating_key = "rating_good"
                rating = tr(rating_key, "Bom")
                badge_type = "info"
            elif ref_latency is not None and ref_latency < 100.0:
                rating_key = "rating_fair"
                rating = tr(rating_key, "Aceitável")
                badge_type = "warning"
            else:
                rating_key = "rating_slow"
                rating = tr(rating_key, "Lento")
                badge_type = "orange"

            res = {
                **item,
                "dns_rtt": dns_rtt,
                "dns_ok": dns_ok,
                "ping_min": p_min,
                "ping_avg": p_avg,
                "ping_max": p_max,
                "packet_loss": loss,
                "rating": rating,
                "rating_key": rating_key,
                "badge_type": badge_type,
                "score_latency": ref_latency if ref_latency is not None else 9999.0,
            }
            return res

        tested_count = 0
        gw_future = None

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            if self.gateway_ip and self.gateway_ip != "N/D":
                gw_future = executor.submit(_test_gateway)

            future_to_item = {executor.submit(_test_single_target, item): item for item in targets}
            for future in concurrent.futures.as_completed(future_to_item):
                if self._is_cancelled:
                    break
                tested_count += 1
                try:
                    res = future.result()
                    if res:
                        results.append(res)
                        self.progress.emit(tested_count, total_targets, res["provider"])
                        self.target_tested.emit(res)
                except Exception:
                    pass

        # 4. Determine fastest DNS server
        dns_results = [r for r in results if r.get("is_dns") and r.get("score_latency", 9999) < 9999 and r["packet_loss"] < 50]
        fastest_dns = min(dns_results, key=lambda x: x["score_latency"]) if dns_results else None

        gw_res = gw_future.result() if gw_future else None
        local_dns_res = sorted(
            [r for r in results if r.get("is_local_dns")],
            key=lambda x: x.get("local_dns_index", 99),
        )

        summary = {
            "public_ip": pub_info.get("ip", "N/D"),
            "public_status": pub_info.get("status", "offline"),
            "gateway_ip": self.gateway_ip,
            "gateway_result": gw_res,
            "local_dns_results": local_dns_res,
            "fastest_dns": fastest_dns,
            "total_tested": len(results),
            "results": results,
        }
        self.finished.emit(summary)




# ==============================================================================
# SPEEDOMETER, REAL-TIME THROUGHPUT CHART & HISTORY DIALOG
# ==============================================================================


class SpeedometerWidget(QWidget):
    """
    Modern high-contrast gauge widget rendering real-time internet speed
    with radial ticks, smooth gradient arc, glowing pointer indicator, and clean typography.
    """

    def __init__(self, parent=None, is_dark: bool = True):
        super().__init__(parent)
        self.is_dark = is_dark
        self._value = 0.0
        self._max_value = 100.0
        self._phase = "PRONTO"
        self._unit = "Mbps"
        self._sub_text = "Pronto para iniciar"
        self.setMinimumSize(230, 210)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

    def set_value(self, val: float, max_val: Optional[float] = None, sub_text: str = ""):
        self._value = max(0.0, float(val))
        if max_val is not None and max_val > 0:
            self._max_value = max(10.0, float(max_val))
        else:
            if self._value > self._max_value * 0.85:
                for step in (100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0):
                    if self._max_value < step and self._value <= step * 0.90:
                        self._max_value = step
                        break
                else:
                    self._max_value = max(self._max_value, self._value * 1.25)
        if sub_text:
            self._sub_text = sub_text
        self.update()

    def set_phase(self, phase: str, unit: str = "Mbps", sub_text: str = ""):
        self._phase = phase
        self._unit = unit
        if sub_text:
            self._sub_text = sub_text
        self.update()

    def reset(self):
        self._value = 0.0
        self._max_value = 100.0
        self._phase = "PRONTO"
        self._unit = "Mbps"
        self._sub_text = "Pronto para iniciar"
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.TextAntialiasing)

        w, h = self.width(), self.height()
        cx, cy = w / 2.0, h / 2.0 + 4.0
        r = min(w, h) * 0.40
        if r < 40:
            painter.end()
            return

        rect = QRectF(cx - r, cy - r, r * 2.0, r * 2.0)

        # Background track arc
        track_color = QColor("#273549" if self.is_dark else "#cbd5e1")
        pen_track = QPen(track_color, 13, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen_track)
        painter.drawArc(rect, int(225 * 16), int(-270 * 16))

        # Subtle inner radial tick marks
        tick_color = QColor("#475569" if self.is_dark else "#94a3b8")
        for i in range(11):
            deg = 225.0 - (i / 10.0) * 270.0
            rad = math.radians(deg)
            r_out = r - 12.0
            r_in = r - (18.0 if i % 2 == 0 else 15.0)
            painter.setPen(QPen(tick_color, 1.4 if i % 2 == 0 else 1.0, Qt.SolidLine, Qt.RoundCap))
            painter.drawLine(
                QPointF(cx + r_in * math.cos(rad), cy - r_in * math.sin(rad)),
                QPointF(cx + r_out * math.cos(rad), cy - r_out * math.sin(rad)),
            )

        # Progress arc & glowing pointer
        frac = max(0.0, min(1.0, self._value / max(1.0, self._max_value)))
        if "UPLOAD" in self._phase:
            phase_fg = QColor("#10b981" if self.is_dark else "#15803d")
        elif "PING" in self._phase or "LATÊNCIA" in self._phase:
            phase_fg = QColor("#a855f7" if self.is_dark else "#7e22ce")
        elif "CONCLUÍDO" in self._phase:
            phase_fg = QColor("#38bdf8" if self.is_dark else "#0284c7")
        else:
            phase_fg = QColor("#38bdf8" if self.is_dark else "#0284c7")

        if frac > 0.005:
            grad = QLinearGradient(rect.left(), rect.top(), rect.right(), rect.bottom())
            if "UPLOAD" in self._phase:
                grad.setColorAt(0.0, QColor("#10b981"))
                grad.setColorAt(1.0, QColor("#06b6d4"))
                dot_color = QColor("#34d399")
            elif "PING" in self._phase or "LATÊNCIA" in self._phase:
                grad.setColorAt(0.0, QColor("#a855f7"))
                grad.setColorAt(1.0, QColor("#6366f1"))
                dot_color = QColor("#c084fc")
            else:
                grad.setColorAt(0.0, QColor("#0284c7"))
                grad.setColorAt(1.0, QColor("#38bdf8"))
                dot_color = QColor("#7dd3fc")

            pen_prog = QPen(grad, 13, Qt.SolidLine, Qt.RoundCap)
            painter.setPen(pen_prog)
            painter.drawArc(rect, int(225 * 16), int(-frac * 270 * 16))

            deg = 225.0 - (frac * 270.0)
            rad = math.radians(deg)
            dot_x = cx + r * math.cos(rad)
            dot_y = cy - r * math.sin(rad)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(dot_color.red(), dot_color.green(), dot_color.blue(), 80))
            painter.drawEllipse(QPointF(dot_x, dot_y), 10, 10)
            painter.setBrush(dot_color)
            painter.drawEllipse(QPointF(dot_x, dot_y), 5, 5)

        # Scale end labels (0 .. max)
        scale_fg = QColor("#64748b" if self.is_dark else "#475569")
        painter.setFont(QFont("Segoe UI", 8, QFont.DemiBold))
        painter.setPen(scale_fg)
        max_lbl = f"{int(self._max_value)}"
        painter.drawText(QRectF(cx - r - 8, cy + r * 0.72, 34, 16), Qt.AlignCenter, "0")
        painter.drawText(QRectF(cx + r - 28, cy + r * 0.72, 46, 16), Qt.AlignCenter, max_lbl)

        # Center Phase Badge
        badge_rect = QRectF(cx - 56, cy - r + 26, 112, 20)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(phase_fg.red(), phase_fg.green(), phase_fg.blue(), 32))
        painter.drawRoundedRect(badge_rect, 10, 10)
        painter.setFont(QFont("Segoe UI", 8, QFont.Bold))
        painter.setPen(phase_fg)
        painter.drawText(badge_rect, Qt.AlignCenter, self._phase)

        # Main numeric speed
        painter.setFont(QFont("Segoe UI", 30, QFont.Bold))
        main_fg = QColor("#f8fafc" if self.is_dark else "#111827")
        painter.setPen(main_fg)
        val_str = f"{self._value:.1f}" if self._value > 0 else "---"
        painter.drawText(QRectF(cx - 110, cy - 26, 220, 44), Qt.AlignCenter, val_str)

        # Unit
        painter.setFont(QFont("Segoe UI", 11, QFont.Bold))
        unit_fg = QColor("#94a3b8" if self.is_dark else "#475569")
        painter.setPen(unit_fg)
        painter.drawText(QRectF(cx - 100, cy + 19, 200, 18), Qt.AlignCenter, self._unit)

        # Sub-text
        painter.setFont(QFont("Segoe UI", 9, QFont.Normal))
        painter.setPen(unit_fg)
        painter.drawText(QRectF(cx - 130, cy + 40, 260, 18), Qt.AlignCenter, self._sub_text)
        painter.end()


class SpeedChartWidget(QWidget):
    """
    Real-time dual-series throughput curve widget rendering Download and Upload
    samples in Mbps with clean axis ticks, gradient area fills, and summary legend.
    """

    def __init__(self, parent=None, is_dark: bool = True):
        super().__init__(parent)
        self.is_dark = is_dark
        self._dl_samples: List[float] = []
        self._ul_samples: List[float] = []
        self._streams_info: str = ""
        self.setMinimumHeight(130)
        self.setMaximumHeight(165)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

    def reset(self):
        self._dl_samples = []
        self._ul_samples = []
        self._streams_info = ""
        self.update()

    def add_sample(self, phase: str, mbps: float, streams: int = 1, bytes_mb: float = 0.0):
        val = max(0.0, float(mbps))
        if phase == "download":
            self._dl_samples.append(val)
            self._streams_info = f"Down {streams}x ({bytes_mb:.1f} MB)"
        elif phase == "upload":
            self._ul_samples.append(val)
            self._streams_info = f"Up {streams}x ({bytes_mb:.1f} MB)"
        self.update()

    def set_summary_info(self, text: str):
        self._streams_info = text
        self.update()

    @staticmethod
    def _clean_y_max(raw_max: float) -> float:
        target = max(12.0, raw_max * 1.15)
        for step in (20.0, 50.0, 100.0, 200.0, 400.0, 600.0, 800.0, 1000.0, 1200.0, 1600.0, 2000.0, 3000.0, 5000.0, 10000.0):
            if target <= step:
                return step
        return math.ceil(target / 1000.0) * 1000.0

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.TextAntialiasing)

        w, h = self.width(), self.height()
        bg = QColor("#0b1120" if self.is_dark else "#f8fafc")
        border = QColor("#293548" if self.is_dark else "#cbd5e1")
        grid_col = QColor("#1e293b" if self.is_dark else "#e2e8f0")
        txt_col = QColor("#94a3b8" if self.is_dark else "#475569")

        painter.setBrush(bg)
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(QRectF(0.5, 0.5, w - 1.0, h - 1.0), 8.0, 8.0)

        # Header / Legend
        painter.setFont(QFont("Segoe UI", 8, QFont.Bold))
        painter.setPen(QColor("#38bdf8" if self.is_dark else "#0284c7"))
        painter.drawText(QRectF(12, 6, 95, 18), Qt.AlignLeft | Qt.AlignVCenter, "● Download")
        painter.setPen(QColor("#10b981" if self.is_dark else "#16a34a"))
        painter.drawText(QRectF(102, 6, 80, 18), Qt.AlignLeft | Qt.AlignVCenter, "● Upload")
        painter.setPen(txt_col)
        painter.setFont(QFont("Segoe UI", 8, QFont.Normal))
        info = self._streams_info or "Curva em tempo real (Mbps)"
        painter.drawText(QRectF(185, 6, max(40, w - 197), 18), Qt.AlignRight | Qt.AlignVCenter, info)

        left, top, right, bottom = 44.0, 32.0, w - 14.0, h - 12.0
        cw = max(10.0, right - left)
        ch = max(10.0, bottom - top)

        all_vals = self._dl_samples + self._ul_samples
        y_max = self._clean_y_max(max(all_vals) if all_vals else 100.0)

        # Grid lines with clean integer labels
        painter.setFont(QFont("Segoe UI", 7, QFont.Normal))
        for i in range(5):
            frac = i / 4.0
            y = bottom - frac * ch
            painter.setPen(QPen(grid_col, 1, Qt.DashLine))
            painter.drawLine(QPointF(left, y), QPointF(right, y))
            lbl_v = int(round(y_max * frac))
            painter.setPen(txt_col)
            painter.drawText(QRectF(4, y - 7, 36, 14), Qt.AlignRight | Qt.AlignVCenter, f"{lbl_v}")

        def _draw_series(samples: List[float], line_hex: str):
            if len(samples) < 2:
                return
            pts: List[QPointF] = []
            n = len(samples)
            for idx, val in enumerate(samples):
                x = left + (idx / max(1, n - 1)) * cw
                y = bottom - max(0.0, min(1.0, val / y_max)) * ch
                pts.append(QPointF(x, y))

            path = QPainterPath()
            path.moveTo(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)

            fill_path = QPainterPath(path)
            fill_path.lineTo(QPointF(pts[-1].x(), bottom))
            fill_path.lineTo(QPointF(pts[0].x(), bottom))
            fill_path.closeSubpath()

            col = QColor(line_hex)
            grad = QLinearGradient(0, top, 0, bottom)
            grad.setColorAt(0.0, QColor(col.red(), col.green(), col.blue(), 80))
            grad.setColorAt(1.0, QColor(col.red(), col.green(), col.blue(), 6))
            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(grad))
            painter.drawPath(fill_path)

            painter.setBrush(Qt.NoBrush)
            painter.setPen(QPen(col, 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            painter.drawPath(path)

        _draw_series(self._dl_samples, "#38bdf8" if self.is_dark else "#0284c7")
        _draw_series(self._ul_samples, "#10b981" if self.is_dark else "#16a34a")
        painter.end()


class SpeedHistoryDialog(QDialog):
    """Modal dialog displaying saved Speed Test measurements with CSV export and clear controls."""

    def __init__(self, parent=None, is_dark: bool = False):
        super().__init__(parent)
        self.is_dark = is_dark
        self.setWindowTitle("📊 Histórico de Medições — Speed Test")
        self.resize(860, 460)
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)

        c_bg = "#0f172a" if is_dark else "#dcdcdc"
        c_card = "#1e293b" if is_dark else "#ededed"
        c_text = "#f8fafc" if is_dark else "#1e242b"
        c_border = "#334155" if is_dark else "#a8a8a8"
        c_accent = "#38bdf8" if is_dark else "#164e78"

        self.setStyleSheet(f"QDialog {{ background-color: {c_bg}; color: {c_text}; }}")

        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(16, 14, 16, 14)
        vbox.setSpacing(10)

        lbl_title = QLabel("📊 Histórico Recente de Testes de Velocidade")
        lbl_title.setStyleSheet(f"font-size: 14px; font-weight: bold; color: {c_accent};")
        vbox.addWidget(lbl_title)

        self.table = QTableWidget()
        self.table.setColumnCount(8)
        self.table.setHorizontalHeaderLabels([
            "Data / Hora",
            "Modo / Perfil",
            "Provedor (ISP)",
            "Ping / Jitter",
            "Bufferbloat",
            "Download (Mbps)",
            "Upload (Mbps)",
            "Dados (MB)",
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setStyleSheet(f"""
            QTableWidget {{
                background-color: {c_card};
                color: {c_text};
                border: 1px solid {c_border};
                border-radius: 6px;
                gridline-color: {c_border};
                font-size: 12px;
            }}
            QHeaderView::section {{
                background-color: {c_bg};
                color: {c_text};
                padding: 6px;
                border: none;
                border-bottom: 1px solid {c_border};
                font-weight: bold;
                font-size: 11px;
            }}
        """)
        vbox.addWidget(self.table, 1)

        btn_row = QHBoxLayout()
        self.btn_copy_csv = QPushButton("📋 Copiar CSV")
        self.btn_copy_csv.clicked.connect(self._copy_csv)
        btn_row.addWidget(self.btn_copy_csv)

        self.btn_clear = QPushButton("🗑️ Limpar Histórico")
        self.btn_clear.clicked.connect(self._clear_history)
        btn_row.addWidget(self.btn_clear)

        btn_row.addStretch()
        btn_close = QPushButton("✕ Fechar")
        btn_close.clicked.connect(self.accept)
        btn_row.addWidget(btn_close)
        vbox.addLayout(btn_row)

        self._populate()

    def _populate(self):
        items = load_speed_history()
        self.table.setRowCount(0)
        for entry in items:
            row = self.table.rowCount()
            self.table.insertRow(row)
            mode = "Multi" if entry.get("connection_mode", "multi") == "multi" else "Única"
            prof = entry.get("profile", "standard")
            vals = [
                entry.get("timestamp", ""),
                f"{mode} / {prof}",
                entry.get("isp", "N/D"),
                f"{entry.get('ping', 0):.1f} ms / {entry.get('jitter', 0):.1f} ms",
                entry.get("bufferbloat_grade", "—"),
                f"{entry.get('download', 0):.1f} (pico {entry.get('download_peak', 0):.1f})",
                f"{entry.get('upload', 0):.1f} (pico {entry.get('upload_peak', 0):.1f})",
                f"{entry.get('download_bytes_mb', 0):.0f}↓ / {entry.get('upload_bytes_mb', 0):.0f}↑",
            ]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col not in (0, 2):
                    item.setTextAlignment(Qt.AlignCenter)
                self.table.setItem(row, col, item)

    def _copy_csv(self):
        items = load_speed_history()
        if not items:
            return
        lines = ["DataHora,Modo,Perfil,IP,ISP,Servidor,Ping_ms,Jitter_ms,Bufferbloat,Download_Mbps,Upload_Mbps,Down_MB,Up_MB"]
        for e in items:
            isp = str(e.get("isp", "")).replace(",", " ")
            srv = str(e.get("server", "")).replace(",", " ")
            lines.append(
                f"{e.get('timestamp','')},{e.get('connection_mode','')},{e.get('profile','')},"
                f"{e.get('ip','')},{isp},{srv},{e.get('ping',0)},{e.get('jitter',0)},"
                f"{e.get('bufferbloat_grade','-')},{e.get('download',0)},{e.get('upload',0)},"
                f"{e.get('download_bytes_mb',0)},{e.get('upload_bytes_mb',0)}"
            )
        QApplication.clipboard().setText("\n".join(lines))
        QMessageBox.information(self, "Histórico", "Histórico exportado em CSV para a área de transferência!")

    def _clear_history(self):
        clear_speed_history()
        self._populate()


class InternetQualityDialog(QDialog):
    """
    Modern modal dialog featuring:
    - Tab 0: High-performance Internet Speed Test with animated speedometer gauge,
             Ping, Jitter, Download/Upload bandwidth and QoE matrix.
    - Tab 1: Comprehensive DNS Benchmark evaluating local router/DHCP and 30+ public DNS
             resolvers with ICMP and UDP 53 latency and custom server manager.
    Dynamically styled for both Dark Mode and Light Mode with high-contrast UI/UX.
    """
    def __init__(self, parent=None, gateway_ip: str = "", is_dark: Optional[bool] = None):
        super().__init__(parent)
        self.gateway_ip = gateway_ip.strip()
        self.worker = None
        self.speed_worker = None
        self.results_list = []
        self.dns_targets = load_dns_targets()
        self.speed_summary = {}
        self.speed_meta = {}

        if is_dark is None:
            self.is_dark = getattr(parent, "is_dark_mode", False)
        else:
            self.is_dark = is_dark

        self.setWindowTitle(tr("net_test_title"))
        self.setWindowFlags(self.windowFlags() | Qt.WindowMinMaxButtonsHint | Qt.WindowCloseButtonHint)

        screen = QApplication.primaryScreen()
        if screen:
            geo = screen.availableGeometry()
            w = max(920, min(1400, int(geo.width() * 0.90)))
            h = max(680, min(900, int(geo.height() * 0.88)))
            x = geo.x() + (geo.width() - w) // 2
            y = geo.y() + (geo.height() - h) // 2
            self.setGeometry(x, y, w, h)
        else:
            self.resize(1000, 720)

        self.init_palette_and_styles()
        self.init_ui()
        self.showMaximized()
        self.start_speed_test()

    def init_palette_and_styles(self):
        """Sets up high-contrast design tokens matching the active theme."""
        if self.is_dark:
            self.c_bg = "#0f172a"          # Slate 900
            self.c_card_bg = "#1e293b"     # Slate 800
            self.c_card_hover = "#243248"
            self.c_border = "#334155"       # Slate 700
            self.c_text_main = "#f8fafc"    # Slate 50 (sharp white)
            self.c_text_sub = "#94a3b8"     # Slate 400
            self.c_table_bg = "#0b1120"     # Slate 950
            self.c_table_alt = "#131d31"
            self.c_header_bg = "#1e293b"
            self.c_header_text = "#cbd5e1"
            self.c_accent = "#38bdf8"       # Sky Blue
            self.c_accent_dark = "#0284c7"
            self.c_rec_bg = "#162032"
            self.c_rec_border = "#38bdf8"
            self.c_rec_text = "#f1f5f9"
        else:
            self.c_bg = "#dcdcdc"
            self.c_card_bg = "#e2e2e2"
            self.c_card_hover = "#d2dce6"
            self.c_border = "#a8a8a8"
            self.c_text_main = "#1e242b"
            self.c_text_sub = "#3b424a"
            self.c_table_bg = "#e8e8e8"
            self.c_table_alt = "#dedede"
            self.c_header_bg = "#d2d2d2"
            self.c_header_text = "#1e242b"
            self.c_accent = "#164e78"
            self.c_accent_dark = "#0d3553"
            self.c_rec_bg = "#d0dfed"
            self.c_rec_border = "#2b6595"
            self.c_rec_text = "#164e78"

    def init_ui(self):
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(14, 10, 14, 10)
        vbox.setSpacing(8)

        self.setStyleSheet(f"""
            QDialog {{
                background-color: {self.c_bg};
                color: {self.c_text_main};
            }}
            QLabel {{
                border: none;
                background: transparent;
            }}
        """)

        # 1. Dialog Header Card (compact single-line NOC header)
        self.hdr = QFrame()
        self.hdr.setObjectName("netTestHdr")
        self.hdr.setStyleSheet(f"""
            QFrame#netTestHdr {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 8px;
            }}
        """)
        h_layout = QHBoxLayout(self.hdr)
        h_layout.setContentsMargins(12, 7, 12, 7)
        h_layout.setSpacing(10)

        lbl_icon = QLabel("⚡")
        lbl_icon.setStyleSheet(f"font-size: 20px; color: {self.c_accent};")
        h_layout.addWidget(lbl_icon)

        lbl_title = QLabel(tr("net_test_title"))
        lbl_title.setStyleSheet(f"font-weight: bold; font-size: 14px; color: {self.c_accent};")
        lbl_sub = QLabel("Cloudflare Edge Multi-Stream  •  Latência sob Carga (Bufferbloat)  •  Benchmark DNS")
        lbl_sub.setStyleSheet(f"font-size: 11px; color: {self.c_text_sub};")
        h_layout.addWidget(lbl_title)
        h_layout.addWidget(lbl_sub, 1)

        vbox.addWidget(self.hdr)

        # 2. Main Tab Widget
        self.tabs = QTabWidget()
        tab_bar_style = f"""
            QTabWidget::pane {{
                border: 1px solid {self.c_border};
                border-radius: 8px;
                background-color: {self.c_bg};
                padding: 2px;
            }}
            QTabBar::tab {{
                background-color: {self.c_card_bg};
                color: {self.c_text_sub};
                border: 1px solid {self.c_border};
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                padding: 6px 16px;
                font-size: 12px;
                font-weight: bold;
                margin-right: 4px;
            }}
            QTabBar::tab:selected {{
                background-color: {self.c_accent if self.is_dark else self.c_card_hover};
                color: {"#ffffff" if self.is_dark else self.c_accent};
                border-color: {self.c_accent};
                border-bottom: 2px solid {self.c_accent};
            }}
            QTabBar::tab:hover:!selected {{
                background-color: {self.c_card_hover};
                color: {self.c_text_main};
            }}
        """
        self.tabs.setStyleSheet(tab_bar_style)

        # Tab 0: Speed Test
        self.tab_speed = self._create_speed_test_tab()
        self.tabs.addTab(self.tab_speed, "⚡ Teste de Velocidade (Speed Test)")

        # Tab 1: DNS Benchmark
        self.tab_dns = self._create_dns_benchmark_tab()
        self.tabs.addTab(self.tab_dns, "◆ Benchmark de Servidores DNS")

        self.tabs.currentChanged.connect(self.on_tab_changed)
        vbox.addWidget(self.tabs, 1)

        # 3. Dialog Bottom Bar
        btn_box = QHBoxLayout()
        btn_box.setSpacing(10)

        self.btn_copy = QPushButton("≡ Copiar Relatório")
        self.btn_copy.setFixedHeight(32)
        self.btn_copy.setCursor(Qt.PointingHandCursor)
        self.btn_copy.setStyleSheet(f"""
            QPushButton {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 6px;
                padding: 4px 14px;
                font-size: 12px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: {self.c_card_hover};
                border-color: {self.c_accent};
            }}
        """)
        self.btn_copy.clicked.connect(self.copy_report)
        btn_box.addWidget(self.btn_copy)

        btn_box.addStretch()

        btn_close = QPushButton(tr("btn_close"))
        btn_close.setFixedHeight(32)
        btn_close.setFixedWidth(96)
        btn_close.setCursor(Qt.PointingHandCursor)
        btn_close.setStyleSheet(f"""
            QPushButton {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 6px;
                padding: 4px 14px;
                font-size: 12px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: {self.c_card_hover};
            }}
        """)
        btn_close.clicked.connect(self.accept)
        btn_box.addWidget(btn_close)

        vbox.addLayout(btn_box)

    def _create_speed_test_tab(self) -> QWidget:
        widget = QWidget()
        vbox = QVBoxLayout(widget)
        vbox.setContentsMargins(10, 8, 10, 8)
        vbox.setSpacing(8)

        # 1. Top Metadata & Controls Bar (scoped QFrame#speedMetaBar so QLabels stay clean)
        self.card_speed_meta = QFrame()
        self.card_speed_meta.setObjectName("speedMetaBar")
        self.card_speed_meta.setStyleSheet(f"""
            QFrame#speedMetaBar {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 6px;
            }}
        """)
        meta_layout = QHBoxLayout(self.card_speed_meta)
        meta_layout.setContentsMargins(12, 6, 12, 6)
        meta_layout.setSpacing(14)

        self.lbl_speed_wan = QLabel("● IP: Identificando...")
        self.lbl_speed_wan.setStyleSheet(f"font-size: 12px; font-weight: bold; color: {self.c_text_main};")
        self.lbl_speed_isp = QLabel("Provedor: Identificando...")
        self.lbl_speed_isp.setStyleSheet(f"font-size: 12px; font-weight: bold; color: {self.c_accent};")
        self.lbl_speed_server = QLabel("Servidor: Cloudflare Edge")
        self.lbl_speed_server.setStyleSheet(f"font-size: 11px; font-weight: 500; color: {self.c_text_sub};")

        combo_style = f"""
            QComboBox {{
                background-color: {self.c_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 5px;
                padding: 2px 8px;
                font-size: 11px;
                font-weight: bold;
            }}
            QComboBox QAbstractItemView {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                selection-background-color: {self.c_accent};
                selection-color: #ffffff;
            }}
        """

        self.combo_speed_mode = QComboBox()
        self.combo_speed_mode.setFixedHeight(26)
        self.combo_speed_mode.setStyleSheet(combo_style)
        self.combo_speed_mode.addItem("⚡ Multi-Stream", "multi")
        self.combo_speed_mode.addItem("• Conexão Única", "single")
        self.combo_speed_mode.setToolTip("Multi-Stream mede a largura de banda máxima real da linha; Conexão Única testa limite por fluxo/VPN.")

        self.combo_speed_profile = QComboBox()
        self.combo_speed_profile.setFixedHeight(26)
        self.combo_speed_profile.setStyleSheet(combo_style)
        for key in ("standard", "fast", "precision"):
            self.combo_speed_profile.addItem(SPEED_PROFILES[key]["label"], key)
        self.combo_speed_profile.setToolTip("Duração e precisão da amostragem de ping, download e upload.")

        self.btn_speed_history = QPushButton("≡ Histórico")
        self.btn_speed_history.setFixedHeight(26)
        self.btn_speed_history.setCursor(Qt.PointingHandCursor)
        self.btn_speed_history.setStyleSheet(f"""
            QPushButton {{
                background-color: {self.c_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 5px;
                padding: 2px 10px;
                font-size: 11px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                border-color: {self.c_accent};
            }}
        """)
        self.btn_speed_history.clicked.connect(self.open_speed_history)

        meta_layout.addWidget(self.lbl_speed_wan)
        meta_layout.addWidget(self.lbl_speed_isp, 1)
        meta_layout.addWidget(self.lbl_speed_server)
        meta_layout.addWidget(self.combo_speed_mode)
        meta_layout.addWidget(self.combo_speed_profile)
        meta_layout.addWidget(self.btn_speed_history)
        vbox.addWidget(self.card_speed_meta)

        # 2. Balanced 2-Column Main Area
        mid_layout = QHBoxLayout()
        mid_layout.setSpacing(10)

        # Left Column (~33%): Speedometer + Bufferbloat Grade Card + Stability/Data Card
        left_col = QVBoxLayout()
        left_col.setSpacing(8)

        gauge_card = QFrame()
        gauge_card.setObjectName("speedGaugeCard")
        gauge_card.setStyleSheet(f"""
            QFrame#speedGaugeCard {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 8px;
            }}
        """)
        gauge_lay = QVBoxLayout(gauge_card)
        gauge_lay.setContentsMargins(8, 6, 8, 6)
        self.speedometer = SpeedometerWidget(self, is_dark=self.is_dark)
        gauge_lay.addWidget(self.speedometer, 1)
        left_col.addWidget(gauge_card, 1)

        # Bufferbloat Grade Card
        self.card_speed_bufferbloat = QFrame()
        self.card_speed_bufferbloat.setObjectName("bufferbloatCard")
        self.card_speed_bufferbloat.setStyleSheet(f"""
            QFrame#bufferbloatCard {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 8px;
            }}
        """)
        bloat_lay = QHBoxLayout(self.card_speed_bufferbloat)
        bloat_lay.setContentsMargins(10, 8, 10, 8)
        bloat_lay.setSpacing(10)

        self.lbl_bloat_badge = QLabel("—")
        self.lbl_bloat_badge.setObjectName("bloatBadge")
        self.lbl_bloat_badge.setFixedSize(46, 46)
        self.lbl_bloat_badge.setAlignment(Qt.AlignCenter)
        self.lbl_bloat_badge.setStyleSheet(f"""
            QLabel#bloatBadge {{
                background-color: {self.c_bg};
                border: 2px solid {self.c_border};
                border-radius: 8px;
                font-size: 18px;
                font-weight: bold;
                color: {self.c_text_sub};
            }}
        """)
        bloat_lay.addWidget(self.lbl_bloat_badge)

        bloat_txt = QVBoxLayout()
        bloat_txt.setSpacing(2)
        bloat_hdr = QLabel("Bufferbloat (Latência sob Carga)")
        bloat_hdr.setStyleSheet(f"font-size: 11px; font-weight: bold; color: {self.c_text_sub};")
        bloat_val = QLabel("Aguardando...")
        bloat_val.setObjectName("val")
        bloat_val.setStyleSheet(f"font-size: 13px; font-weight: bold; color: {self.c_text_main};")
        bloat_sub = QLabel("Sob Down: ---  •  Sob Up: ---")
        bloat_sub.setObjectName("sub")
        bloat_sub.setStyleSheet(f"font-size: 10px; color: {self.c_text_sub};")
        bloat_txt.addWidget(bloat_hdr)
        bloat_txt.addWidget(bloat_val)
        bloat_txt.addWidget(bloat_sub)
        bloat_lay.addLayout(bloat_txt, 1)
        left_col.addWidget(self.card_speed_bufferbloat)

        # Stability & Data Card
        self.card_speed_stability = self._create_kpi_card(
            "Estabilidade & Volume",
            "--- %",
            "#ec4899" if self.is_dark else "#be185d",
            sub_val="Dados transferidos: --- MB",
            large_val=False,
        )
        left_col.addWidget(self.card_speed_stability)
        mid_layout.addLayout(left_col, 1)

        # Right Column (~67%): 3 Hero KPIs (1x3) + Real-time Chart + QoE 1x4
        right_col = QVBoxLayout()
        right_col.setSpacing(8)

        hero_row = QHBoxLayout()
        hero_row.setSpacing(8)

        self.card_speed_down = self._create_kpi_card(
            "▼ DOWNLOAD",
            "--- Mbps",
            "#38bdf8" if self.is_dark else "#0284c7",
            sub_val="Pico: ---  •  Estab: ---",
            badge_text="Multi",
            large_val=True,
        )
        self.card_speed_up = self._create_kpi_card(
            "▲ UPLOAD",
            "--- Mbps",
            "#10b981" if self.is_dark else "#16a34a",
            sub_val="Pico: ---  •  Estab: ---",
            badge_text="Multi",
            large_val=True,
        )
        self.card_speed_ping = self._create_kpi_card(
            "● LATÊNCIA (PING)",
            "--- ms",
            "#a855f7" if self.is_dark else "#7e22ce",
            sub_val="Mín: ---  •  Máx: ---  •  Jitter: ---",
            badge_text="Idle",
            large_val=True,
        )

        hero_row.addWidget(self.card_speed_down, 1)
        hero_row.addWidget(self.card_speed_up, 1)
        hero_row.addWidget(self.card_speed_ping, 1)
        right_col.addLayout(hero_row)

        # Real-time Dual-Series Chart
        self.speed_chart = SpeedChartWidget(self, is_dark=self.is_dark)
        right_col.addWidget(self.speed_chart, 1)

        # QoE Matrix Card (1x4 clean horizontal cards, zero duplication)
        self.card_speed_qoe = QFrame()
        self.card_speed_qoe.setObjectName("qoeContainer")
        self.card_speed_qoe.setStyleSheet(f"""
            QFrame#qoeContainer {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 8px;
            }}
        """)
        qoe_box = QVBoxLayout(self.card_speed_qoe)
        qoe_box.setContentsMargins(10, 7, 10, 8)
        qoe_box.setSpacing(6)

        lbl_qoe_title = QLabel(f"★ {tr('speed_qoe_title')}")
        lbl_qoe_title.setStyleSheet(f"font-size: 11px; font-weight: bold; color: {self.c_accent};")
        qoe_box.addWidget(lbl_qoe_title)

        qoe_grid = QHBoxLayout()
        qoe_grid.setSpacing(8)

        def _build_qoe_panel(obj_name: str, symbol: str, title: str, accent: str):
            p = QFrame()
            p.setObjectName(obj_name)
            p.setStyleSheet(f"""
                QFrame#{obj_name} {{
                    background-color: {self.c_bg};
                    border: 1px solid {self.c_border};
                    border-top: 2px solid {accent};
                    border-radius: 6px;
                }}
            """)
            b = QVBoxLayout(p)
            b.setContentsMargins(8, 6, 8, 6)
            b.setSpacing(3)
            lt = QLabel(f"{symbol} {title}")
            lt.setStyleSheet(f"font-size: 10px; font-weight: bold; color: {self.c_text_sub};")
            ls = QLabel("Aguardando...")
            ls.setStyleSheet(f"font-size: 12px; font-weight: bold; color: {self.c_text_main};")
            ls.setObjectName("qoe_score")
            ld = QLabel("Será avaliado ao final.")
            ld.setStyleSheet(f"font-size: 10px; color: {self.c_text_sub};")
            ld.setWordWrap(True)
            ld.setObjectName("qoe_desc")
            b.addWidget(lt)
            b.addWidget(ls)
            b.addWidget(ld)
            b.addStretch()
            return p

        self.panel_qoe_stream = _build_qoe_panel("qoeStream", "▶", "Streaming 4K/8K", "#38bdf8" if self.is_dark else "#0284c7")
        self.panel_qoe_game = _build_qoe_panel("qoeGame", "◆", "Jogos Online", "#a855f7" if self.is_dark else "#7e22ce")
        self.panel_qoe_calls = _build_qoe_panel("qoeCalls", "●", "Videochamadas HD", "#10b981" if self.is_dark else "#16a34a")

        # 4th card in QoE row is Transfer Rate (keeps self.card_speed_transfer & self.panel_qoe_trans unified!)
        self.panel_qoe_trans = self._create_kpi_card(
            "▼▲ Transferência Real",
            "--- MB/s",
            "#f59e0b" if self.is_dark else "#d97706",
            sub_val="1 GB ↓ ---  •  ↑ ---",
            large_val=False,
            bg_override=self.c_bg,
            obj_name="qoeTransferCard",
        )
        self.card_speed_transfer = self.panel_qoe_trans

        qoe_grid.addWidget(self.panel_qoe_stream, 1)
        qoe_grid.addWidget(self.panel_qoe_game, 1)
        qoe_grid.addWidget(self.panel_qoe_calls, 1)
        qoe_grid.addWidget(self.panel_qoe_trans, 1)

        qoe_box.addLayout(qoe_grid)
        right_col.addWidget(self.card_speed_qoe)

        mid_layout.addLayout(right_col, 2)
        vbox.addLayout(mid_layout, 1)

        # 3. Progress and Action Controls
        ctrl_box = QHBoxLayout()
        ctrl_box.setSpacing(12)

        prog_layout = QVBoxLayout()
        prog_layout.setSpacing(3)
        self.lbl_speed_status = QLabel("Pronto para iniciar o teste de velocidade.")
        self.lbl_speed_status.setStyleSheet(f"font-size: 11px; font-weight: 500; color: {self.c_text_sub};")
        prog_layout.addWidget(self.lbl_speed_status)

        self.speed_prog_bar = QProgressBar()
        self.speed_prog_bar.setFixedHeight(7)
        self.speed_prog_bar.setTextVisible(False)
        self.speed_prog_bar.setRange(0, 100)
        self.speed_prog_bar.setValue(0)
        self.speed_prog_bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 3px;
            }}
            QProgressBar::chunk {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0284c7, stop:1 #38bdf8);
                border-radius: 3px;
            }}
        """)
        prog_layout.addWidget(self.speed_prog_bar)
        ctrl_box.addLayout(prog_layout, 1)

        self.btn_speed_toggle = QPushButton(tr("btn_cancel_speed"))
        self.btn_speed_toggle.setFixedHeight(34)
        self.btn_speed_toggle.setFixedWidth(180)
        self.btn_speed_toggle.setCursor(Qt.PointingHandCursor)
        self._update_speed_btn_style(is_running=True)
        self.btn_speed_toggle.clicked.connect(self.toggle_speed_test)
        ctrl_box.addWidget(self.btn_speed_toggle)

        vbox.addLayout(ctrl_box)
        return widget

    def _update_speed_btn_style(self, is_running: bool):
        if is_running:
            self.btn_speed_toggle.setText(tr("btn_cancel_speed"))
            self.btn_speed_toggle.setStyleSheet("""
                QPushButton {
                    background: #dc2626;
                    color: #ffffff;
                    border: none;
                    border-radius: 6px;
                    font-size: 12px;
                    font-weight: bold;
                    padding: 6px 14px;
                }
                QPushButton:hover {
                    background: #ef4444;
                }
            """)
        else:
            self.btn_speed_toggle.setText(tr("btn_start_speed"))
            btn_bg = (
                "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0284c7, stop:1 #38bdf8)"
                if self.is_dark else
                "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #164e78, stop:1 #2b6595)"
            )
            self.btn_speed_toggle.setStyleSheet(f"""
                QPushButton {{
                    background: {btn_bg};
                    color: #ffffff;
                    border: none;
                    border-radius: 6px;
                    font-size: 12px;
                    font-weight: bold;
                    padding: 6px 14px;
                }}
                QPushButton:hover {{
                    opacity: 0.9;
                }}
            """)

    def _create_dns_benchmark_tab(self) -> QWidget:
        widget = QWidget()
        vbox = QVBoxLayout(widget)
        vbox.setContentsMargins(12, 10, 12, 10)
        vbox.setSpacing(10)

        # 1. KPI Badges Summary Row (4 spacious cards)
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)

        self.card_wan = self._create_kpi_card(
            tr("card_wan"), "Identificando...", "#0284c7" if not self.is_dark else "#38bdf8"
        )
        self.card_gw = self._create_kpi_card(tr("card_gw"), self.gateway_ip or "Testando...", "#10b981")
        self.card_dns = self._create_kpi_card(
            tr("card_dns"), "Testando...", "#9333ea" if not self.is_dark else "#c084fc"
        )
        self.card_fastest = self._create_kpi_card(
            tr("card_fastest"), "Aguardando...", "#d97706" if not self.is_dark else "#facc15"
        )

        kpi_row.addWidget(self.card_wan)
        kpi_row.addWidget(self.card_gw)
        kpi_row.addWidget(self.card_dns)
        kpi_row.addWidget(self.card_fastest)
        vbox.addLayout(kpi_row)

        # 2. Progress bar with status label
        prog_box = QVBoxLayout()
        prog_box.setSpacing(3)

        self.lbl_status = QLabel("Aguardando benchmark de servidores DNS...")
        self.lbl_status.setStyleSheet(f"font-size: 12px; font-weight: 500; color: {self.c_text_sub}; margin-left: 2px;")
        prog_box.addWidget(self.lbl_status)

        self.prog_bar = QProgressBar()
        self.prog_bar.setFixedHeight(8)
        self.prog_bar.setTextVisible(False)
        self.prog_bar.setRange(0, 100)
        self.prog_bar.setValue(0)
        self.prog_bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: {self.c_card_bg};
                border: 1px solid {self.c_border};
                border-radius: 4px;
            }}
            QProgressBar::chunk {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0284c7, stop:1 #38bdf8);
                border-radius: 3px;
            }}
        """)
        prog_box.addWidget(self.prog_bar)
        vbox.addLayout(prog_box)

        # 3. Sorting and Controls Bar
        sort_bar = QHBoxLayout()
        sort_bar.setContentsMargins(2, 2, 2, 2)
        sort_bar.setSpacing(8)

        lbl_sort = QLabel(tr("sort_label"))
        lbl_sort.setStyleSheet(f"font-size: 12px; font-weight: bold; color: {self.c_text_main};")
        sort_bar.addWidget(lbl_sort)

        self.combo_sort_col = QComboBox()
        self.combo_sort_col.setFixedHeight(28)
        self.combo_sort_col.addItem("⚡ Latência DNS UDP 53", 3)
        self.combo_sort_col.addItem("📶 Ping ICMP (Médio)", 2)
        self.combo_sort_col.addItem("🔤 Provedor / Alvo", 0)
        self.combo_sort_col.addItem("🌐 Endereço IP", 1)
        self.combo_sort_col.addItem("📉 Perda de Pacotes", 4)
        self.combo_sort_col.addItem("⭐ Classificação de Qualidade", 5)
        self.combo_sort_col.setStyleSheet(f"""
            QComboBox {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 4px;
                padding: 2px 10px;
                font-size: 12px;
                font-weight: 500;
            }}
            QComboBox::drop-down {{
                border: none;
                width: 20px;
            }}
            QComboBox QAbstractItemView {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                selection-background-color: {self.c_accent};
                selection-color: #ffffff;
                border: 1px solid {self.c_border};
            }}
        """)
        self.combo_sort_col.currentIndexChanged.connect(self.on_sort_changed)
        sort_bar.addWidget(self.combo_sort_col)

        self.btn_sort_asc = QPushButton(tr("sort_asc"))
        self.btn_sort_asc.setFixedHeight(28)
        self.btn_sort_asc.setCheckable(True)
        self.btn_sort_asc.setChecked(True)
        self.btn_sort_asc.setCursor(Qt.PointingHandCursor)
        self.btn_sort_asc.setToolTip("Classificação crescente (menor latência / mais veloz primeiro)")

        self.btn_sort_desc = QPushButton(tr("sort_desc"))
        self.btn_sort_desc.setFixedHeight(28)
        self.btn_sort_desc.setCheckable(True)
        self.btn_sort_desc.setChecked(False)
        self.btn_sort_desc.setCursor(Qt.PointingHandCursor)
        self.btn_sort_desc.setToolTip("Classificação decrescente (maior latência primeiro)")

        self.btn_sort_asc.clicked.connect(lambda: self.set_sort_order(Qt.AscendingOrder))
        self.btn_sort_desc.clicked.connect(lambda: self.set_sort_order(Qt.DescendingOrder))

        sort_bar.addWidget(self.btn_sort_asc)
        sort_bar.addWidget(self.btn_sort_desc)

        sort_bar.addSpacing(10)
        sep_dns_bar = QFrame()
        sep_dns_bar.setFrameShape(QFrame.VLine)
        sep_dns_bar.setFrameShadow(QFrame.Sunken)
        sep_dns_bar.setStyleSheet(f"color: {self.c_border};")
        sort_bar.addWidget(sep_dns_bar)

        dns_btn_style = f"""
            QPushButton {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 4px;
                padding: 3px 10px;
                font-size: 11px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: {self.c_card_hover};
                border-color: {self.c_accent};
            }}
        """

        self.btn_add_dns = QPushButton(tr("btn_add_dns"))
        self.btn_add_dns.setFixedHeight(28)
        self.btn_add_dns.setCursor(Qt.PointingHandCursor)
        self.btn_add_dns.setStyleSheet(dns_btn_style)
        self.btn_add_dns.setToolTip("Adicionar um novo servidor DNS personalizado na lista de testes")
        self.btn_add_dns.clicked.connect(self.on_add_dns)
        sort_bar.addWidget(self.btn_add_dns)

        self.btn_edit_dns = QPushButton(tr("btn_edit_dns"))
        self.btn_edit_dns.setFixedHeight(28)
        self.btn_edit_dns.setCursor(Qt.PointingHandCursor)
        self.btn_edit_dns.setStyleSheet(dns_btn_style)
        self.btn_edit_dns.setToolTip("Editar o servidor DNS selecionado na tabela")
        self.btn_edit_dns.clicked.connect(self.on_edit_dns)
        sort_bar.addWidget(self.btn_edit_dns)

        self.btn_delete_dns = QPushButton(tr("btn_delete_dns"))
        self.btn_delete_dns.setFixedHeight(28)
        self.btn_delete_dns.setCursor(Qt.PointingHandCursor)
        self.btn_delete_dns.setStyleSheet(dns_btn_style)
        self.btn_delete_dns.setToolTip("Excluir o servidor DNS selecionado da lista de testes")
        self.btn_delete_dns.clicked.connect(self.on_delete_dns)
        sort_bar.addWidget(self.btn_delete_dns)

        self.btn_reset_dns = QPushButton(tr("btn_reset_dns"))
        self.btn_reset_dns.setFixedHeight(28)
        self.btn_reset_dns.setCursor(Qt.PointingHandCursor)
        self.btn_reset_dns.setStyleSheet(dns_btn_style)
        self.btn_reset_dns.setToolTip("Restaurar a lista para os 30 servidores DNS oficiais padrão")
        self.btn_reset_dns.clicked.connect(self.on_reset_dns)
        sort_bar.addWidget(self.btn_reset_dns)

        sort_bar.addStretch()

        self.btn_restart = QPushButton(tr("btn_restart_test"))
        self.btn_restart.setFixedHeight(28)
        self.btn_restart.setCursor(Qt.PointingHandCursor)
        self.btn_restart.setStyleSheet(f"""
            QPushButton {{
                background-color: {self.c_accent if self.is_dark else self.c_accent_dark};
                color: #ffffff;
                border: none;
                border-radius: 4px;
                padding: 3px 14px;
                font-size: 11px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                opacity: 0.9;
            }}
        """)
        self.btn_restart.clicked.connect(self.start_test)
        sort_bar.addWidget(self.btn_restart)

        vbox.addLayout(sort_bar)

        # 4. Table Widget
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            tr("col_dns_provider"),
            tr("col_dns_ip"),
            tr("col_dns_icmp"),
            tr("col_dns_udp"),
            tr("col_dns_loss"),
            tr("col_dns_quality"),
            tr("col_dns_feature"),
        ])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        self.table.horizontalHeader().sortIndicatorChanged.connect(self.on_header_sort_changed)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(True)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.on_table_context_menu)
        self._update_sort_btn_styles()

        self.table.setStyleSheet(f"""
            QTableWidget {{
                background-color: {self.c_table_bg};
                alternate-background-color: {self.c_table_alt};
                border: 1px solid {self.c_border};
                border-radius: 6px;
                gridline-color: {self.c_border};
                color: {self.c_text_main};
                font-size: 12px;
                selection-background-color: #0284c7;
                selection-color: #ffffff;
            }}
            QHeaderView::section {{
                background-color: {self.c_header_bg};
                color: {self.c_header_text};
                padding: 7px 6px;
                border: none;
                border-bottom: 2px solid {self.c_border};
                border-right: 1px solid {self.c_border};
                font-weight: bold;
                font-size: 11px;
            }}
            QTableWidget::item {{
                padding: 6px 8px;
            }}
        """)
        vbox.addWidget(self.table, 1)

        # 5. Recommendation banner card
        self.rec_card = QFrame()
        self.rec_card.setObjectName("dnsRecCard")
        self.rec_card.setStyleSheet(f"""
            QFrame#dnsRecCard {{
                background-color: {self.c_rec_bg};
                border: 1px solid {self.c_border};
                border-left: 4px solid {self.c_rec_border};
                border-radius: 6px;
            }}
        """)
        rec_box = QHBoxLayout(self.rec_card)
        rec_box.setContentsMargins(10, 6, 10, 6)
        rec_box.setSpacing(10)

        self.lbl_rec_icon = QLabel("★")
        self.lbl_rec_icon.setStyleSheet(f"font-size: 18px; color: {self.c_accent};")
        rec_box.addWidget(self.lbl_rec_icon)

        self.lbl_recommendation = QLabel("Aguardando conclusão do teste para formular recomendação de desempenho...")
        self.lbl_recommendation.setStyleSheet(f"font-size: 12px; font-weight: 500; color: {self.c_rec_text};")
        self.lbl_recommendation.setWordWrap(True)
        rec_box.addWidget(self.lbl_recommendation, 1)
        vbox.addWidget(self.rec_card)

        return widget

    def _create_kpi_card(
        self,
        title: str,
        default_val: str,
        accent_color: str,
        sub_val: str = "",
        badge_text: str = "",
        large_val: bool = False,
        bg_override: str = "",
        obj_name: str = "",
    ) -> QFrame:
        card = QFrame()
        card_id = obj_name or f"kpiCard_{abs(hash((title, large_val))) % 100000}"
        card.setObjectName(card_id)
        bg = bg_override or self.c_card_bg
        card.setStyleSheet(f"""
            QFrame#{card_id} {{
                background-color: {bg};
                border: 1px solid {self.c_border};
                border-top: 3px solid {accent_color};
                border-radius: 8px;
            }}
        """)
        box = QVBoxLayout(card)
        box.setContentsMargins(10, 8, 10, 8)
        box.setSpacing(3)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(6)

        lbl_t = QLabel(title)
        lbl_t.setStyleSheet(f"font-size: 10px; color: {self.c_text_sub}; font-weight: bold;")
        top_row.addWidget(lbl_t, 1)

        if badge_text:
            lbl_b = QLabel(badge_text)
            lbl_b.setObjectName("badge")
            lbl_b.setStyleSheet(f"""
                QLabel#badge {{
                    background-color: {self.c_bg};
                    color: {accent_color};
                    border: 1px solid {self.c_border};
                    border-radius: 4px;
                    padding: 1px 6px;
                    font-size: 10px;
                    font-weight: bold;
                }}
            """)
            top_row.addWidget(lbl_b)
        box.addLayout(top_row)

        val_px = 21 if large_val else 14
        lbl_v = QLabel(default_val)
        lbl_v.setStyleSheet(f"font-size: {val_px}px; font-weight: bold; color: {self.c_text_main};")
        lbl_v.setObjectName("val")
        lbl_v.setProperty("val_px", val_px)
        box.addWidget(lbl_v)

        if sub_val:
            lbl_s = QLabel(sub_val)
            lbl_s.setStyleSheet(f"font-size: 10px; color: {self.c_text_sub};")
            lbl_s.setObjectName("sub")
            box.addWidget(lbl_s)

        return card

    def _set_kpi_val(self, card: QFrame, text: str, custom_color: str = "", sub_text: str = "", badge_text: str = ""):
        lbl = card.findChild(QLabel, "val")
        if lbl:
            lbl.setText(text)
            if custom_color:
                val_px = lbl.property("val_px") or 14
                lbl.setStyleSheet(f"font-size: {val_px}px; font-weight: bold; color: {custom_color};")
        if sub_text:
            lbl_sub = card.findChild(QLabel, "sub")
            if lbl_sub:
                lbl_sub.setText(sub_text)
        if badge_text:
            lbl_badge = card.findChild(QLabel, "badge")
            if lbl_badge:
                lbl_badge.setText(badge_text)

    # --------------------------------------------------------------------------
    # SPEED TEST ENGINE SLOTS & METHODS
    # --------------------------------------------------------------------------
    def open_speed_history(self):
        dlg = SpeedHistoryDialog(self, is_dark=self.is_dark)
        dlg.exec_()

    def start_speed_test(self):
        if self.speed_worker and self.speed_worker.isRunning():
            self.speed_worker.cancel()
            self.speed_worker.wait(1000)

        self._update_speed_btn_style(is_running=True)
        self.speedometer.reset()
        self.speed_chart.reset()
        self.speed_prog_bar.setValue(0)
        self._set_kpi_val(self.card_speed_ping, "--- ms", custom_color=self.c_text_main, sub_text="Mín: ---  •  Máx: ---  •  Jitter: ---", badge_text="Idle")
        self._set_kpi_val(self.card_speed_down, "--- Mbps", custom_color=self.c_text_main, sub_text="Pico: ---  •  Estab: ---", badge_text="Multi")
        self._set_kpi_val(self.card_speed_up, "--- Mbps", custom_color=self.c_text_main, sub_text="Pico: ---  •  Estab: ---", badge_text="Multi")
        self._set_kpi_val(self.card_speed_bufferbloat, "Aguardando...", custom_color=self.c_text_main, sub_text="Sob Down: ---  •  Sob Up: ---")
        self.lbl_bloat_badge.setText("—")
        self.lbl_bloat_badge.setStyleSheet(f"""
            QLabel#bloatBadge {{
                background-color: {self.c_bg};
                border: 2px solid {self.c_border};
                border-radius: 8px;
                font-size: 18px;
                font-weight: bold;
                color: {self.c_text_sub};
            }}
        """)
        self._set_kpi_val(self.card_speed_transfer, "--- MB/s", custom_color=self.c_text_main, sub_text="1 GB ↓ ---  •  ↑ ---")
        self._set_kpi_val(self.card_speed_stability, "--- %", custom_color=self.c_text_main, sub_text="Dados transferidos: --- MB")
        self.lbl_speed_status.setText("Iniciando Speed Test completo...")

        profile = self.combo_speed_profile.currentData() or "standard"
        conn_mode = self.combo_speed_mode.currentData() or "multi"
        self.combo_speed_mode.setEnabled(False)
        self.combo_speed_profile.setEnabled(False)

        self.speed_worker = SpeedTestWorker(self, profile=profile, connection_mode=conn_mode)
        self.speed_worker.phase_changed.connect(self.on_speed_phase_changed)
        self.speed_worker.meta_received.connect(self.on_speed_meta)
        self.speed_worker.ping_sample.connect(self.on_speed_ping_sample)
        self.speed_worker.ping_finished.connect(self.on_speed_ping_finished)
        self.speed_worker.sample.connect(self.on_speed_sample)
        self.speed_worker.live_metrics.connect(self.on_speed_live_metrics)
        self.speed_worker.download_finished.connect(self.on_speed_download_finished)
        self.speed_worker.upload_finished.connect(self.on_speed_upload_finished)
        self.speed_worker.finished.connect(self.on_speed_finished)
        self.speed_worker.error_occurred.connect(self.on_speed_error)
        self.speed_worker.start()

    def cancel_speed_test(self):
        if self.speed_worker and self.speed_worker.isRunning():
            self.speed_worker.cancel()
        self._update_speed_btn_style(is_running=False)
        self.combo_speed_mode.setEnabled(True)
        self.combo_speed_profile.setEnabled(True)
        self.lbl_speed_status.setText("Speed Test cancelado pelo usuário.")
        self.speedometer.set_phase("CANCELADO", unit="", sub_text="Teste interrompido")

    def toggle_speed_test(self):
        if self.speed_worker and self.speed_worker.isRunning():
            self.cancel_speed_test()
        else:
            self.start_speed_test()

    def on_speed_phase_changed(self, phase: str):
        if phase == "meta":
            self.speedometer.set_phase("METADADOS", unit="", sub_text="Identificando provedor...")
            self.lbl_speed_status.setText("Identificando provedor e PoP Cloudflare mais próximo...")
            self.speed_prog_bar.setValue(4)
        elif phase == "ping":
            self.speedometer.set_phase("LATÊNCIA", unit="ms", sub_text="Medindo ping Keep-Alive...")
            self.lbl_speed_status.setText("Medindo latência em repouso (Keep-Alive), jitter e perda de pacotes...")
            self.speed_prog_bar.setValue(12)
        elif phase == "download":
            mode_lbl = "multi-conexão" if (self.combo_speed_mode.currentData() == "multi") else "conexão única"
            self.speedometer.set_phase("DOWNLOAD", unit="Mbps", sub_text=f"Calibrando ({mode_lbl})...")
            self.lbl_speed_status.setText(f"Testando Download ({mode_lbl}) e latência sob carga...")
            self.speed_prog_bar.setValue(22)
        elif phase == "upload":
            mode_lbl = "multi-conexão" if (self.combo_speed_mode.currentData() == "multi") else "conexão única"
            self.speedometer.set_phase("UPLOAD", unit="Mbps", sub_text=f"Calibrando ({mode_lbl})...")
            self.lbl_speed_status.setText(f"Testando Upload ({mode_lbl}) e bufferbloat sob carga...")
            self.speed_prog_bar.setValue(62)
        elif phase == "finished":
            self.speedometer.set_phase("CONCLUÍDO", unit="Mbps", sub_text="Speed test finalizado")
            self.speed_prog_bar.setValue(100)

    def on_speed_meta(self, meta: dict):
        self.speed_meta = meta
        ip_txt = meta.get("ip", "N/D")
        isp_txt = meta.get("isp", "N/D")
        srv_txt = meta.get("server", "Cloudflare Edge")
        self.lbl_speed_wan.setText(f"● IP: {ip_txt}")
        isp_short = (isp_txt[:34] + "…") if len(isp_txt) > 35 else isp_txt
        self.lbl_speed_isp.setText(f"Provedor: {isp_short}")
        self.lbl_speed_isp.setToolTip(isp_txt)
        self.lbl_speed_server.setText(f"Servidor: {srv_txt}")
        self._set_kpi_val(self.card_wan, ip_txt, self.c_accent)

    def on_speed_ping_sample(self, ping: float, jitter: float):
        self.speedometer.set_value(ping, max_val=150.0, sub_text=f"Jitter: {jitter:.1f} ms")
        self._set_kpi_val(self.card_speed_ping, f"{ping:.1f} ms", sub_text=f"Jitter: {jitter:.1f} ms")

    def on_speed_ping_finished(self, stats: dict):
        med = stats.get("median", 0.0)
        pmin = stats.get("min", 0.0)
        pmax = stats.get("max", 0.0)
        jit = stats.get("jitter", 0.0)
        loss = stats.get("loss_pct", 0.0)
        color = "#a855f7" if self.is_dark else "#7e22ce"
        self._set_kpi_val(
            self.card_speed_ping,
            f"{med:.1f} ms",
            custom_color=color,
            sub_text=f"Mín {pmin:.1f}  •  Máx {pmax:.1f}  •  Jitter {jit:.1f} ms",
            badge_text=f"{loss:.0f}% perda",
        )

    def on_speed_sample(self, phase: str, cur_mbps: float, peak_mbps: float, progress_pct: int):
        self.speedometer.set_value(cur_mbps, sub_text=f"Pico: {peak_mbps:.1f} Mbps")
        if phase == "download":
            pct = 22 + int(progress_pct * 0.40)
            self.speed_prog_bar.setValue(min(62, pct))
            self._set_kpi_val(
                self.card_speed_down, f"{cur_mbps:.1f} Mbps", sub_text=f"Pico: {peak_mbps:.1f} Mbps"
            )
            real_mbs = cur_mbps / 8.0
            self._set_kpi_val(self.card_speed_transfer, f"~{real_mbs:.1f} MB/s", sub_text="Medindo download...")
        else:
            pct = 62 + int(progress_pct * 0.36)
            self.speed_prog_bar.setValue(min(98, pct))
            self._set_kpi_val(
                self.card_speed_up, f"{cur_mbps:.1f} Mbps", sub_text=f"Pico: {peak_mbps:.1f} Mbps"
            )

    def on_speed_live_metrics(self, data: dict):
        phase = data.get("phase", "download")
        cur_mbps = data.get("cur_mbps", 0.0)
        streams = data.get("streams", 1)
        bytes_mb = data.get("bytes_mb", 0.0)
        loaded_ping = data.get("loaded_ping")
        stab = data.get("stability_pct", 0.0)

        self.speed_chart.add_sample(phase, cur_mbps, streams=streams, bytes_mb=bytes_mb)

        target_card = self.card_speed_down if phase == "download" else self.card_speed_up
        self._set_kpi_val(target_card, f"{cur_mbps:.1f} Mbps", badge_text=f"{streams}x")

        if loaded_ping is not None:
            tag = "Sob Down" if phase == "download" else "Sob Up"
            self._set_kpi_val(self.card_speed_bufferbloat, f"{loaded_ping:.0f} ms", sub_text=f"{tag} ({streams}x)")
        if stab > 0:
            self._set_kpi_val(self.card_speed_stability, f"{stab:.0f}%", sub_text=f"Dados: {bytes_mb:.1f} MB ({streams}x)")

    def on_speed_download_finished(self, avg_mbps: float, peak_mbps: float):
        color = "#38bdf8" if self.is_dark else "#0284c7"
        self._set_kpi_val(
            self.card_speed_down, f"{avg_mbps:.1f} Mbps", custom_color=color, sub_text=f"Pico: {peak_mbps:.1f} Mbps"
        )
        real_mbs = avg_mbps / 8.0
        sec_1gb = int(1024 / max(0.05, real_mbs))
        self._set_kpi_val(self.card_speed_transfer, f"~{real_mbs:.1f} MB/s", sub_text=f"1 GB ↓ ~{sec_1gb}s")

    def on_speed_upload_finished(self, avg_mbps: float, peak_mbps: float):
        color = "#10b981" if self.is_dark else "#16a34a"
        self._set_kpi_val(
            self.card_speed_up, f"{avg_mbps:.1f} Mbps", custom_color=color, sub_text=f"Pico: {peak_mbps:.1f} Mbps"
        )

    def on_speed_finished(self, summary: dict):
        self.speed_summary = summary
        self._update_speed_btn_style(is_running=False)
        self.combo_speed_mode.setEnabled(True)
        self.combo_speed_profile.setEnabled(True)
        self.speed_prog_bar.setValue(100)

        dl = summary.get("download", 0.0)
        ul = summary.get("upload", 0.0)
        ping = summary.get("ping", 0.0)
        dl_stab = summary.get("download_stability", 0.0)
        ul_stab = summary.get("upload_stability", 0.0)
        dl_mb = summary.get("download_bytes_mb", 0.0)
        ul_mb = summary.get("upload_bytes_mb", 0.0)
        dl_streams = summary.get("download_streams", 1)
        ul_streams = summary.get("upload_streams", 1)
        bloat = summary.get("bufferbloat", {})

        self.lbl_speed_status.setText(
            f"Concluído: ▼ {dl:.1f} Mbps ({dl_streams}x)  |  ▲ {ul:.1f} Mbps ({ul_streams}x)  |  "
            f"Ping {ping:.1f} ms  |  Bufferbloat {bloat.get('grade', '—')}  |  {dl_mb + ul_mb:.0f} MB transferidos"
        )

        self.speedometer.set_phase("CONCLUÍDO", unit="Mbps", sub_text=f"▼ {dl:.1f}  |  ▲ {ul:.1f} Mbps")
        self.speedometer.set_value(dl)
        self.speed_chart.set_summary_info(f"Down {dl_streams}x ({dl_mb:.0f} MB)  |  Up {ul_streams}x ({ul_mb:.0f} MB)")

        # Update Hero KPI cards
        dl_col = "#38bdf8" if self.is_dark else "#0284c7"
        ul_col = "#10b981" if self.is_dark else "#16a34a"
        self._set_kpi_val(
            self.card_speed_down,
            f"{dl:.1f} Mbps",
            custom_color=dl_col,
            sub_text=f"Pico {summary.get('download_peak', dl):.1f}  •  Estab {dl_stab:.0f}%  •  {dl_mb:.0f} MB",
            badge_text=f"{dl_streams}x",
        )
        self._set_kpi_val(
            self.card_speed_up,
            f"{ul:.1f} Mbps",
            custom_color=ul_col,
            sub_text=f"Pico {summary.get('upload_peak', ul):.1f}  •  Estab {ul_stab:.0f}%  •  {ul_mb:.0f} MB",
            badge_text=f"{ul_streams}x",
        )

        # Update Bufferbloat Badge & Card
        bloat_grade = bloat.get("grade", "—")
        bloat_col = bloat.get("color_dark" if self.is_dark else "color_light", self.c_accent)
        lp_d = summary.get("loaded_ping_down")
        lp_u = summary.get("loaded_ping_up")
        lp_d_str = f"{lp_d:.0f} ms" if lp_d is not None else "—"
        lp_u_str = f"{lp_u:.0f} ms" if lp_u is not None else "—"
        self.lbl_bloat_badge.setText(bloat_grade)
        self.lbl_bloat_badge.setStyleSheet(f"""
            QLabel#bloatBadge {{
                background-color: {self.c_bg};
                border: 2px solid {bloat_col};
                border-radius: 8px;
                font-size: 18px;
                font-weight: bold;
                color: {bloat_col};
            }}
        """)
        self._set_kpi_val(
            self.card_speed_bufferbloat,
            bloat.get("status", "—"),
            custom_color=bloat_col,
            sub_text=f"Sob Down: {lp_d_str}  •  Sob Up: {lp_u_str}",
        )

        avg_stab = (dl_stab + ul_stab) / 2.0 if (dl_stab > 0 and ul_stab > 0) else max(dl_stab, ul_stab)
        total_mb = dl_mb + ul_mb
        vol_txt = f"{total_mb / 1024.0:.2f} GB" if total_mb >= 1024.0 else f"{total_mb:.1f} MB"
        self._set_kpi_val(
            self.card_speed_stability,
            f"{avg_stab:.1f}%",
            sub_text=f"Volume total: {vol_txt} ({dl_mb:.0f}↓ / {ul_mb:.0f}↑ MB)",
        )

        qoe = summary.get("qoe", {})
        trans_data = qoe.get("transfer", {})
        self._set_kpi_val(
            self.card_speed_transfer,
            trans_data.get("rate", f"~{dl/8.0:.1f} MB/s"),
            custom_color="#f59e0b" if self.is_dark else "#d97706",
            sub_text=f"1 GB ↓ {trans_data.get('dl_1gb', '—')}  •  ↑ {trans_data.get('ul_1gb', '—')}",
        )

        # Update QoE Panels with crisp Unicode stars (★ / ☆)
        stream_data = qoe.get("streaming", {})
        game_data = qoe.get("gaming", {})
        calls_data = qoe.get("calls", {})

        def _fmt_stars(raw_score: str) -> str:
            n = raw_score.count("⭐")
            return ("★" * n) + ("☆" * max(0, 5 - n)) if n else raw_score

        def _update_qoe_panel(panel: QFrame, score: str, status: str, desc: str):
            lbl_s = panel.findChild(QLabel, "qoe_score")
            lbl_d = panel.findChild(QLabel, "qoe_desc")
            if lbl_s:
                stars = _fmt_stars(score)
                star_col = "#facc15" if self.is_dark else "#b45309"
                lbl_s.setText(f"<span style='color:{star_col};'>{stars}</span> {status}")
            if lbl_d:
                lbl_d.setText(desc)

        _update_qoe_panel(self.panel_qoe_stream, stream_data.get("score", "⭐⭐⭐⭐"), stream_data.get("status", ""), stream_data.get("desc", ""))
        _update_qoe_panel(self.panel_qoe_game, game_data.get("score", "⭐⭐⭐⭐"), game_data.get("status", ""), game_data.get("desc", ""))
        _update_qoe_panel(self.panel_qoe_calls, calls_data.get("score", "⭐⭐⭐⭐"), calls_data.get("status", ""), calls_data.get("desc", ""))

        try:
            append_speed_history(summary)
        except Exception:
            pass

    def on_speed_error(self, err_msg: str):
        self._update_speed_btn_style(is_running=False)
        self.combo_speed_mode.setEnabled(True)
        self.combo_speed_profile.setEnabled(True)
        self.lbl_speed_status.setText(f"Erro durante medição de velocidade: {err_msg}")
        self.speedometer.set_phase("ERRO", unit="", sub_text=err_msg[:30])

    def on_tab_changed(self, index: int):
        if index == 1:
            # If switching to DNS tab and it hasn't run yet, auto-trigger DNS test
            if not self.results_list and (self.worker is None or not self.worker.isRunning()):
                self.start_test()

    # --------------------------------------------------------------------------
    # DNS BENCHMARK METHODS
    # --------------------------------------------------------------------------
    def _update_sort_btn_styles(self):
        active_bg = "#0284c7" if not self.is_dark else "#0369a1"
        inactive_bg = self.c_card_bg
        border = self.c_border
        base_style = f"""
            QPushButton {{
                border: 1px solid {border};
                border-radius: 4px;
                padding: 3px 12px;
                font-size: 11px;
                font-weight: bold;
            }}
        """
        self.btn_sort_asc.setStyleSheet(base_style + f"""
            QPushButton {{
                background-color: {active_bg if self.btn_sort_asc.isChecked() else inactive_bg};
                color: {"#ffffff" if self.btn_sort_asc.isChecked() else self.c_text_main};
            }}
        """)
        self.btn_sort_desc.setStyleSheet(base_style + f"""
            QPushButton {{
                background-color: {active_bg if self.btn_sort_desc.isChecked() else inactive_bg};
                color: {"#ffffff" if self.btn_sort_desc.isChecked() else self.c_text_main};
            }}
        """)

    def set_sort_order(self, order: Qt.SortOrder):
        self.btn_sort_asc.setChecked(order == Qt.AscendingOrder)
        self.btn_sort_desc.setChecked(order == Qt.DescendingOrder)
        self._update_sort_btn_styles()
        self.apply_sorting(order=order)

    def on_sort_changed(self):
        col = self.combo_sort_col.currentData()
        self.apply_sorting(col=col)

    def on_header_sort_changed(self, col: int, order: Qt.SortOrder):
        idx = self.combo_sort_col.findData(col)
        if idx >= 0:
            self.combo_sort_col.blockSignals(True)
            self.combo_sort_col.setCurrentIndex(idx)
            self.combo_sort_col.blockSignals(False)

        self.btn_sort_asc.setChecked(order == Qt.AscendingOrder)
        self.btn_sort_desc.setChecked(order == Qt.DescendingOrder)
        self._update_sort_btn_styles()

    def apply_sorting(self, col: Optional[int] = None, order: Optional[Qt.SortOrder] = None):
        if col is None:
            col = self.combo_sort_col.currentData()
        if order is None:
            order = Qt.AscendingOrder if self.btn_sort_asc.isChecked() else Qt.DescendingOrder

        self.table.setSortingEnabled(True)
        self.table.sortByColumn(col, order)

    def on_table_context_menu(self, pos: QPoint):
        item = self.table.itemAt(pos)
        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{
                background-color: {self.c_card_bg};
                color: {self.c_text_main};
                border: 1px solid {self.c_border};
                border-radius: 4px;
                padding: 4px;
            }}
            QMenu::item {{
                padding: 6px 16px;
                border-radius: 3px;
            }}
            QMenu::item:selected {{
                background-color: {self.c_accent};
                color: #ffffff;
            }}
        """)
        act_add = menu.addAction(tr("btn_add_dns"))
        act_add.triggered.connect(self.on_add_dns)

        if item:
            row = item.row()
            self.table.selectRow(row)
            act_edit = menu.addAction(tr("btn_edit_dns"))
            act_edit.triggered.connect(self.on_edit_dns)
            act_del = menu.addAction(tr("btn_delete_dns"))
            act_del.triggered.connect(self.on_delete_dns)

        menu.addSeparator()
        act_reset = menu.addAction(tr("btn_reset_dns"))
        act_reset.triggered.connect(self.on_reset_dns)

        menu.exec_(self.table.viewport().mapToGlobal(pos))

    def on_add_dns(self):
        dlg = DnsEntryDialog(self, is_dark=self.is_dark)
        if dlg.exec_() == QDialog.Accepted and dlg.result_entry:
            new_item = dlg.result_entry
            existing_idx = next((i for i, x in enumerate(self.dns_targets) if x["ip"] == new_item["ip"]), None)
            if existing_idx is not None:
                self.dns_targets[existing_idx] = new_item
            else:
                self.dns_targets.append(new_item)
            save_dns_targets(self.dns_targets)
            msg = f"Servidor '{new_item['provider']}' ({new_item['ip']}) salvo com sucesso!\n\nDeseja iniciar um novo benchmark de DNS agora?"
            ret = QMessageBox.question(
                self,
                "DNS Adicionado",
                msg,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes
            )
            if ret == QMessageBox.Yes:
                self.start_test()

    def on_edit_dns(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(
                self, tr("btn_edit_dns", "Editar"), tr("dns_select_edit", "Selecione um servidor DNS na tabela para editar.")
            )
            return
        item_ip = self.table.item(row, 1)
        if not item_ip:
            return
        ip_str = item_ip.text().strip()
        entry = next((x for x in self.dns_targets if x["ip"] == ip_str), None)
        if not entry:
            item_name = self.table.item(row, 0)
            name_str = item_name.text().strip() if item_name else ip_str
            entry = {"provider": name_str, "ip": ip_str, "category": "Público Global", "feature": name_str, "icon": "🌐"}

        dlg = DnsEntryDialog(self, entry=entry, is_dark=self.is_dark)
        if dlg.exec_() == QDialog.Accepted and dlg.result_entry:
            new_item = dlg.result_entry
            for i, x in enumerate(self.dns_targets):
                if x["ip"] == entry["ip"] or x["ip"] == new_item["ip"]:
                    self.dns_targets[i] = new_item
                    break
            else:
                self.dns_targets.append(new_item)
            save_dns_targets(self.dns_targets)
            msg = f"Servidor '{new_item['provider']}' ({new_item['ip']}) atualizado!\n\nDeseja reiniciar o benchmark agora?"
            ret = QMessageBox.question(
                self,
                "DNS",
                msg,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.Yes
            )
            if ret == QMessageBox.Yes:
                self.start_test()

    def on_delete_dns(self):
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(
                self, tr("btn_delete_dns", "Remover"), tr("dns_select_del", "Selecione um servidor DNS na tabela para remover.")
            )
            return
        item_name = self.table.item(row, 0)
        item_ip = self.table.item(row, 1)
        if not item_ip:
            return
        raw = getattr(item_ip, "raw_data", None) or {}
        if raw.get("is_local_only"):
            QMessageBox.information(
                self,
                "DNS da Máquina",
                "Este servidor DNS é detectado automaticamente na interface de rede desta máquina e não faz parte da lista editável.",
            )
            return
        name_str = item_name.text().strip() if item_name else ""
        ip_str = item_ip.text().strip()

        ret = QMessageBox.question(
            self,
            "Confirmar Remoção",
            f"Deseja realmente remover o servidor DNS '{name_str}' ({ip_str}) da lista?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if ret == QMessageBox.Yes:
            self.dns_targets = [x for x in self.dns_targets if x["ip"] != ip_str]
            save_dns_targets(self.dns_targets)
            self.table.removeRow(row)

    def on_reset_dns(self):
        ret = QMessageBox.question(
            self,
            "Restaurar Padrões",
            "Deseja realmente restaurar a lista para os 30 servidores DNS oficiais padrão de fábrica?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if ret == QMessageBox.Yes:
            self.dns_targets = reset_dns_targets()
            self.start_test()

    def start_test(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(1000)

        self.table.setSortingEnabled(False)
        self.results_list.clear()
        self.table.setRowCount(0)
        self.prog_bar.setValue(0)
        self.btn_restart.setEnabled(False)
        self.btn_restart.setText("Testando...")
        self.lbl_status.setText("Disparando testes simultâneos de latência ICMP e queries DNS UDP 53...")
        self.lbl_recommendation.setText("Aguardando finalização das medições para formular a recomendação...")

        self.worker = InternetTestWorker(gateway_ip=self.gateway_ip, dns_targets=self.dns_targets)
        self.worker.progress.connect(self.on_progress)
        self.worker.target_tested.connect(self.on_target_tested)
        self.worker.finished.connect(self.on_finished)
        self.worker.start()

    def on_progress(self, current: int, total: int, target_name: str):
        pct = int((current / total) * 100) if total > 0 else 0
        self.prog_bar.setValue(pct)
        self.lbl_status.setText(f"Avaliando alvo [{current}/{total}]: {target_name}...")

    def on_target_tested(self, res: dict):
        self.results_list.append(res)
        row = self.table.rowCount()
        self.table.insertRow(row)

        is_local = bool(res.get("is_local_dns"))
        is_local_only = bool(res.get("is_local_only"))
        local_role = res.get("local_dns_role", "")
        local_bg = QColor(147, 51, 234, 48) if self.is_dark else QColor(243, 232, 255)
        local_fg = "#e9d5ff" if self.is_dark else "#6b21a8"
        local_accent = "#c084fc" if self.is_dark else "#7e22ce"
        local_tooltip = (
            f"Servidor DNS configurado atualmente na interface de rede desta máquina ({res['ip']})"
            if is_local else ""
        )

        # 0. Provider name with icon
        icon = res.get("icon", "🌐")
        if is_local:
            if is_local_only:
                prov_label = f"🖥️  {res['provider']}  [EM USO]"
            else:
                role_tag = f"DNS DA MÁQUINA • {local_role}" if local_role and local_role != "Atual" else "DNS DA MÁQUINA"
                prov_label = f"🖥️  {res['provider']}  [{role_tag}]"
        else:
            prov_label = f"{icon}  {res['provider']}"

        item_prov = NumericTableWidgetItem(prov_label, sort_key=res['provider'], raw_data=res)
        item_prov.setFont(QFont("", -1, QFont.Bold))
        item_prov.setForeground(QColor(local_fg if is_local else self.c_text_main))
        if is_local:
            item_prov.setBackground(local_bg)
            item_prov.setToolTip(local_tooltip)
        self.table.setItem(row, 0, item_prov)

        # 1. IP (Monospace)
        def _ip_tuple(ip: str):
            try:
                return tuple(int(x) for x in ip.split("."))
            except Exception:
                return (999, 999, 999, 999)

        item_ip = NumericTableWidgetItem(res["ip"], sort_key=_ip_tuple(res["ip"]), raw_data=res)
        item_ip.setTextAlignment(Qt.AlignCenter)
        font_mono = QFont("JetBrains Mono", -1)
        font_mono.setStyleHint(QFont.Monospace)
        if is_local:
            font_mono.setBold(True)
        item_ip.setFont(font_mono)
        item_ip.setForeground(QColor(local_accent if is_local else self.c_accent))
        if is_local:
            item_ip.setBackground(local_bg)
            item_ip.setToolTip(local_tooltip)
        self.table.setItem(row, 1, item_ip)

        # 2. Ping ICMP Avg
        p_val = res.get("ping_avg")
        if p_val is not None:
            ping_str = f"{p_val:.1f} ms"
            if p_val < 20.0:
                p_color = "#10b981" if self.is_dark else "#16a34a"
            elif p_val < 50.0:
                p_color = "#38bdf8" if self.is_dark else "#0284c7"
            elif p_val < 100.0:
                p_color = "#f59e0b" if self.is_dark else "#d97706"
            else:
                p_color = "#ef4444" if self.is_dark else "#dc2626"
            sort_ping = p_val
        else:
            ping_str = tr("no_response", "Sem resposta") if res["packet_loss"] == 100 else tr("not_available", "N/D")
            p_color = "#ef4444" if self.is_dark else "#dc2626"
            sort_ping = 999999.0

        item_ping = NumericTableWidgetItem(ping_str, sort_key=sort_ping, raw_data=res)
        item_ping.setTextAlignment(Qt.AlignCenter)
        item_ping.setFont(QFont("", -1, QFont.Bold))
        item_ping.setForeground(QColor(p_color))
        if is_local:
            item_ping.setBackground(local_bg)
            item_ping.setToolTip(local_tooltip)
        self.table.setItem(row, 2, item_ping)

        # 3. DNS Query RTT
        d_val = res.get("dns_rtt")
        if d_val is not None:
            dns_str = f"{d_val:.1f} ms"
            if d_val < 20.0:
                d_color = "#10b981" if self.is_dark else "#16a34a"
            elif d_val < 50.0:
                d_color = "#38bdf8" if self.is_dark else "#0284c7"
            else:
                d_color = "#f59e0b" if self.is_dark else "#d97706"
            sort_dns = d_val
        elif not res.get("is_dns"):
            dns_str = "—"
            d_color = self.c_text_sub
            sort_dns = 999998.0
        else:
            dns_str = tr("failed", "Falhou")
            d_color = "#ef4444" if self.is_dark else "#dc2626"
            sort_dns = 999999.0

        item_dns = NumericTableWidgetItem(dns_str, sort_key=sort_dns, raw_data=res)
        item_dns.setTextAlignment(Qt.AlignCenter)
        item_dns.setFont(QFont("", -1, QFont.Bold))
        item_dns.setForeground(QColor(d_color))
        if is_local:
            item_dns.setBackground(local_bg)
            item_dns.setToolTip(local_tooltip)
        self.table.setItem(row, 3, item_dns)

        # 4. Packet Loss
        loss = res.get("packet_loss", 0)
        item_loss = NumericTableWidgetItem(f"{loss}%", sort_key=loss, raw_data=res)
        item_loss.setTextAlignment(Qt.AlignCenter)
        item_loss.setFont(QFont("", -1, QFont.Bold))
        if loss > 0:
            item_loss.setForeground(QColor("#ef4444" if self.is_dark else "#dc2626"))
            item_loss.setBackground(QColor(239, 68, 68, 30 if self.is_dark else 25))
        else:
            item_loss.setForeground(QColor("#10b981" if self.is_dark else "#16a34a"))
            if is_local:
                item_loss.setBackground(local_bg)
        if is_local:
            item_loss.setToolTip(local_tooltip)
        self.table.setItem(row, 4, item_loss)

        # 5. Rating badge
        b_type = res.get("badge_type", "info")
        if b_type == "success":
            badge_fg = "#34d399" if self.is_dark else "#15803d"
            badge_bg = QColor(16, 185, 129, 35) if self.is_dark else QColor(220, 252, 231)
            bullet = "🟢"
        elif b_type == "info":
            badge_fg = "#38bdf8" if self.is_dark else "#0369a1"
            badge_bg = QColor(56, 189, 248, 35) if self.is_dark else QColor(224, 242, 254)
            bullet = "🔵"
        elif b_type == "warning":
            badge_fg = "#fbbf24" if self.is_dark else "#b45309"
            badge_bg = QColor(245, 158, 11, 35) if self.is_dark else QColor(254, 243, 199)
            bullet = "🟡"
        elif b_type == "orange":
            badge_fg = "#fb923c" if self.is_dark else "#c2410c"
            badge_bg = QColor(249, 115, 22, 35) if self.is_dark else QColor(255, 237, 213)
            bullet = "🟠"
        else:
            badge_fg = "#f87171" if self.is_dark else "#b91c1c"
            badge_bg = QColor(239, 68, 68, 35) if self.is_dark else QColor(254, 226, 226)
            bullet = "🔴"

        rank_val = {
            tr("rating_excellent", "Excelente"): 1,
            tr("rating_good", "Bom"): 2,
            tr("rating_fair", "Aceitável"): 3,
            tr("rating_slow", "Lento"): 4,
            tr("rating_unreachable", "Inacessível"): 5,
        }.get(res["rating"], 99)
        item_rating = NumericTableWidgetItem(f"{bullet} {res['rating']}", sort_key=rank_val, raw_data=res)
        item_rating.setTextAlignment(Qt.AlignCenter)
        item_rating.setFont(QFont("", -1, QFont.Bold))
        item_rating.setForeground(QColor(badge_fg))
        item_rating.setBackground(badge_bg)
        if is_local:
            item_rating.setToolTip(local_tooltip)
        self.table.setItem(row, 5, item_rating)

        # 6. Feature/Highlight
        base_feat = res.get("feature", "")
        if is_local:
            if is_local_only or not base_feat:
                feat_text = "★ DNS em uso nesta máquina"
            else:
                feat_text = f"★ DNS da Máquina • {base_feat}"
            feat_sort = f" 1_local_{base_feat}"
        else:
            feat_text = base_feat
            feat_sort = base_feat

        item_feat = NumericTableWidgetItem(feat_text, sort_key=feat_sort, raw_data=res)
        item_feat.setTextAlignment(Qt.AlignCenter)
        if is_local:
            item_feat.setFont(QFont("", -1, QFont.Bold))
            item_feat.setForeground(QColor(local_accent))
            item_feat.setBackground(local_bg)
            item_feat.setToolTip(local_tooltip)
        else:
            item_feat.setForeground(QColor(self.c_text_sub))
        self.table.setItem(row, 6, item_feat)

    def on_finished(self, summary: dict):
        self.prog_bar.setValue(100)
        self.btn_restart.setEnabled(True)
        self.btn_restart.setText("▶  Novo Teste")
        self.lbl_status.setText(f"Diagnóstico concluído: {summary['total_tested']} servidores DNS testados com sucesso.")

        # Update WAN KPI
        wan_ip = summary.get("public_ip", "Indisponível")
        self._set_kpi_val(self.card_wan, wan_ip, self.c_accent)

        # Update Local DNS KPI
        local_dns = summary.get("local_dns_results", [])
        if local_dns:
            d_best = min(local_dns, key=lambda x: x["score_latency"])
            d_ms = f"{d_best['score_latency']:.1f} ms" if d_best['score_latency'] < 9999 else "Offline"
            self._set_kpi_val(self.card_dns, f"{d_best['ip']} ({d_ms})")
        else:
            self._set_kpi_val(self.card_dns, "Router / DHCP")

        # Update Gateway KPI
        gw_res = summary.get("gateway_result")
        if gw_res and gw_res.get("ping_avg") is not None:
            self._set_kpi_val(self.card_gw, f"{gw_res['ip']} ({gw_res['ping_avg']:.1f} ms)", "#10b981")
        elif self.gateway_ip:
            self._set_kpi_val(self.card_gw, self.gateway_ip)

        # Update Fastest DNS KPI & Table highlight
        fastest = summary.get("fastest_dns")
        if fastest:
            prov_short = fastest["provider"].split()[0]
            self._set_kpi_val(
                self.card_fastest,
                f"{prov_short} ({fastest['score_latency']:.1f} ms)",
                "#eab308" if self.is_dark else "#ca8a04"
            )

            for r in range(self.table.rowCount()):
                item_ip = self.table.item(r, 1)
                if item_ip and item_ip.text() == fastest["ip"]:
                    item_dest = self.table.item(r, 6)
                    if item_dest:
                        is_local_fastest = bool((getattr(item_ip, "raw_data", None) or {}).get("is_local_dns"))
                        item_dest.setText("🏆 Mais Rápido • DNS da Máquina!" if is_local_fastest else "🏆 Mais Rápido!")
                        item_dest.setFont(QFont("", -1, QFont.Bold))
                        if isinstance(item_dest, NumericTableWidgetItem):
                            item_dest.sort_key = "  0_champion"
                        gold_fg = "#facc15" if self.is_dark else "#854d0e"
                        gold_bg = QColor(234, 179, 8, 45) if self.is_dark else QColor(254, 249, 195)
                        item_dest.setForeground(QColor(gold_fg))
                        item_dest.setBackground(gold_bg)

            # Formulate recommendation
            local_dns_item = next((r for r in local_dns if r.get("score_latency", 9999) < 9999), None)
            if local_dns_item and local_dns_item["ip"] == fastest["ip"]:
                self.lbl_recommendation.setText(
                    f"✔ Excelente configuração! O DNS configurado na sua placa de rede ({fastest['ip']}) é o mais rápido ({fastest['score_latency']:.1f} ms) para sua rota de internet."
                )
            elif local_dns_item and local_dns_item["score_latency"] > (fastest["score_latency"] + 15):
                diff = local_dns_item["score_latency"] - fastest["score_latency"]
                self.lbl_recommendation.setText(
                    f"💡 Dica de Otimização: O servidor {fastest['provider']} ({fastest['ip']}) respondeu em {fastest['score_latency']:.1f} ms ({diff:.1f} ms mais veloz que o DNS da sua placa). Considere configurá-lo para acelerar o carregamento de sites!"
                )
            else:
                self.lbl_recommendation.setText(
                    f"✔ Conexão com a Internet estável e funcional. O servidor com menor tempo de resposta no benchmark foi {fastest['provider']} ({fastest['ip']}) com {fastest['score_latency']:.1f} ms."
                )
        else:
            self._set_kpi_val(self.card_fastest, "Sem resposta DNS", "#ef4444")
            self.lbl_recommendation.setText(
                "⚠️ Não foi possível resolver consultas DNS externas. Verifique sua conexão com o roteador ou firewall de rede."
            )

        self.apply_sorting(col=3, order=Qt.AscendingOrder)

    # --------------------------------------------------------------------------
    # UNIFIED EXECUTIVE REPORT COPY
    # --------------------------------------------------------------------------
    def copy_report(self):
        lines = [
            "==================================================================",
            "   IP SCAN IGT — RELATÓRIO DE QUALIDADE DA INTERNET & SPEED TEST",
            "==================================================================",
            f"• Data/Hora:             {time.strftime('%d/%m/%Y %H:%M:%S')}",
        ]

        # 1. Metadata
        ip_val = self.speed_meta.get("ip") or self.card_wan.findChild(QLabel, "val").text()
        isp_val = self.speed_meta.get("isp", "N/D")
        server_val = self.speed_meta.get("server", "Cloudflare Edge")
        lines.append(f"• IP Público (WAN):      {ip_val}")
        lines.append(f"• Provedor / ISP:        {isp_val}")
        lines.append(f"• Servidor / Local:      {server_val}")

        # 2. Speed Test Section (if tested)
        if self.speed_summary:
            s = self.speed_summary
            bloat = s.get("bufferbloat", {})
            lp_d = s.get("loaded_ping_down")
            lp_u = s.get("loaded_ping_up")
            lp_d_str = f"{lp_d:.1f} ms" if lp_d is not None else "N/D"
            lp_u_str = f"{lp_u:.1f} ms" if lp_u is not None else "N/D"
            lines.extend([
                "------------------------------------------------------------------",
                "   [ MEDIÇÕES DE VELOCIDADE (SPEED TEST) ]",
                "------------------------------------------------------------------",
                f"• Modo / Perfil:         {s.get('connection_mode', 'multi')} / {s.get('profile', 'standard')}",
                f"• Latência (Idle):       {s.get('ping', 0):.1f} ms (Mín {s.get('ping_min', 0):.1f} | Máx {s.get('ping_max', 0):.1f} | Jitter {s.get('jitter', 0):.1f} ms | Perda {s.get('packet_loss', 0):.1f}%)",
                f"• Latência Sob Carga:    Down {lp_d_str} | Up {lp_u_str} | Bufferbloat: {bloat.get('grade', '—')} ({bloat.get('status', '')})",
                f"• Velocidade Download:   {s.get('download', 0):.1f} Mbps (Pico: {s.get('download_peak', 0):.1f} Mbps | Estab: {s.get('download_stability', 0):.0f}% | {s.get('download_streams', 1)}x | {s.get('download_bytes_mb', 0):.1f} MB)",
                f"• Velocidade Upload:     {s.get('upload', 0):.1f} Mbps (Pico: {s.get('upload_peak', 0):.1f} Mbps | Estab: {s.get('upload_stability', 0):.0f}% | {s.get('upload_streams', 1)}x | {s.get('upload_bytes_mb', 0):.1f} MB)",
                f"• Taxa Real de Arquivo:  ~{s.get('download_mb_s', 0):.1f} MB/s Down | ~{s.get('upload_mb_s', 0):.1f} MB/s Up",
            ])
            qoe = s.get("qoe", {})
            lines.extend([
                "------------------------------------------------------------------",
                "   [ EXPERIÊNCIA REAL DE CONEXÃO (QoE) ]",
                "------------------------------------------------------------------",
                f"• Streaming (4K UHD):    {qoe.get('streaming', {}).get('score', '')} {qoe.get('streaming', {}).get('status', '')}",
                f"                         {qoe.get('streaming', {}).get('desc', '')}",
                f"• Jogos Online (Gaming): {qoe.get('gaming', {}).get('score', '')} {qoe.get('gaming', {}).get('status', '')}",
                f"                         {qoe.get('gaming', {}).get('desc', '')}",
                f"• Videochamadas (HD):    {qoe.get('calls', {}).get('score', '')} {qoe.get('calls', {}).get('status', '')}",
                f"                         {qoe.get('calls', {}).get('desc', '')}",
                f"• Taxa de Transferência: {qoe.get('transfer', {}).get('desc', '')}",
            ])

        # 3. DNS Benchmark Section
        lines.extend([
            "------------------------------------------------------------------",
            "   [ BENCHMARK DE SERVIDORES DNS ]",
            "------------------------------------------------------------------",
            f"• Gateway Local:         {self.card_gw.findChild(QLabel, 'val').text()}",
            f"• DNS da Placa de Rede:  {self.card_dns.findChild(QLabel, 'val').text()}",
            f"• DNS Mais Rápido:       {self.card_fastest.findChild(QLabel, 'val').text()}",
            "------------------------------------------------------------------",
            f"{'Alvo':<34} | {'IP':<15} | {'Ping Méd':<10} | {'DNS RTT':<10} | {'Perda':<6} | {'Classificação'}",
            "------------------------------------------------------------------",
        ])

        if self.table.rowCount() > 0:
            for r in range(self.table.rowCount()):
                item_prov = self.table.item(r, 0)
                item_ip = self.table.item(r, 1)
                item_ping = self.table.item(r, 2)
                item_dns = self.table.item(r, 3)
                item_loss = self.table.item(r, 4)
                item_rating = self.table.item(r, 5)

                prov_text = item_prov.text() if item_prov else ""
                ip_text = item_ip.text() if item_ip else ""
                ping_text = item_ping.text() if item_ping else tr("not_available", "N/D")
                dns_text = item_dns.text() if item_dns else tr("not_available", "N/D")
                loss_text = item_loss.text() if item_loss else "0%"
                rating_text = item_rating.text() if item_rating else tr("not_available", "N/D")

                lines.append(f"{prov_text:<34} | {ip_text:<15} | {ping_text:<10} | {dns_text:<10} | {loss_text:>6} | {rating_text}")

            lines.append("------------------------------------------------------------------")
            lines.append(f"Recomendação DNS: {self.lbl_recommendation.text()}")

        lines.append("==================================================================")

        report = "\n".join(lines)
        QApplication.clipboard().setText(report)
        QMessageBox.information(
            self,
            tr("dns_report_copied_title", "Relatório Copiado"),
            tr("dns_report_copied_msg", "O relatório completo de velocidade e DNS foi copiado para a Área de Transferência!")
        )

    def _cleanup_workers(self):
        for attr in ("speed_worker", "worker"):
            w = getattr(self, attr, None)
            if w is not None:
                try:
                    w.disconnect()
                except Exception:
                    pass
                if w.isRunning():
                    if hasattr(w, "cancel"):
                        w.cancel()
                    w.wait(3000)
                if w.isRunning():
                    w.terminate()
                    w.wait(1000)
                setattr(self, attr, None)

    def accept(self):
        self._cleanup_workers()
        super().accept()

    def reject(self):
        self._cleanup_workers()
        super().reject()

    def closeEvent(self, event):
        self._cleanup_workers()
        super().closeEvent(event)
