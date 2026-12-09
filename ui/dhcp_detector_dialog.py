#!/usr/bin/env python3
"""
Janela do Detector de DHCP Intruso (Rogue DHCP Detector) — IP Scan IGT.

Envia sondas DHCPDISCOVER na rede selecionada, exibe todos os servidores DHCP
respondendo com opções RFC 2132 completas (Gateway, DNS, Máscara, Lease, T1/T2,
Domínio, PXE/TFTP), destaca invasores fora da Whitelist ou em sub-rede conflitante
e permite gerenciar a Whitelist e histórico de auditorias.
"""

import csv
import json
from typing import Any, Dict, List, Optional

from PyQt5.QtCore import Qt, QUrl
from PyQt5.QtGui import QColor, QDesktopServices, QFont
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.dhcp_detector_engine import (
    DhcpDetectorStore,
    DhcpScanResult,
    DhcpScanWorker,
    DhcpServerOffer,
    classify_dhcp_servers,
    format_lease_time,
    get_demo_dhcp_scan,
    read_local_dhcp_lease,
)
from core.scanner_engine import get_all_network_interfaces


class _AddAuthorizedDhcpDialog(QDialog):
    """Modal dialog to manually authorize an official DHCP server in the whitelist."""

    def __init__(self, parent=None, ip: str = "", mac: str = "", label: str = "", is_dark: bool = False):
        super().__init__(parent)
        self.setWindowTitle("Autorizar Servidor DHCP Oficial")
        self.setMinimumWidth(400)
        bg = "#0f172a" if is_dark else "#f5f5f5"
        fg = "#e2e8f0" if is_dark else "#1e293b"
        inp_bg = "#1e293b" if is_dark else "#ffffff"
        brd = "#334155" if is_dark else "#cbd5e1"
        self.setStyleSheet(
            f"QDialog {{ background: {bg}; color: {fg}; }}"
            f"QLabel {{ color: {fg}; border: none; background: transparent; }}"
            f"QLineEdit {{ background: {inp_bg}; color: {fg}; border: 1px solid {brd}; border-radius: 4px; padding: 5px 8px; }}"
        )

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        form = QFormLayout()
        form.setSpacing(8)
        self.txt_ip = QLineEdit(ip)
        self.txt_ip.setPlaceholderText("Ex: 192.168.111.254")
        self.txt_mac = QLineEdit(mac)
        self.txt_mac.setPlaceholderText("Ex: DC:9F:DB:12:4A:01 (opcional)")
        self.txt_label = QLineEdit(label or "DHCP Principal")
        self.txt_label.setPlaceholderText("Ex: Roteador MikroTik / Windows Server DHCP")
        form.addRow("IP do Servidor DHCP:", self.txt_ip)
        form.addRow("Endereço MAC:", self.txt_mac)
        form.addRow("Rótulo / Descrição:", self.txt_label)
        lay.addLayout(form)

        btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        lay.addWidget(btns)

    def get_values(self):
        return (
            self.txt_ip.text().strip(),
            self.txt_mac.text().strip().upper(),
            self.txt_label.text().strip(),
        )


class DhcpDetectorDialog(QDialog):
    """Interactive Rogue DHCP Detector window."""

    def __init__(
        self,
        parent=None,
        initial_iface: str = "",
        local_info: Optional[Dict[str, Any]] = None,
        is_dark: bool = False,
        store: Optional[DhcpDetectorStore] = None,
    ):
        super().__init__(parent)
        self.is_dark = is_dark
        self.initial_iface = initial_iface or (local_info or {}).get("name", "")
        self.local_info = dict(local_info or {})
        self.store = store or DhcpDetectorStore()
        self.worker: Optional[DhcpScanWorker] = None
        self.current_result: Optional[DhcpScanResult] = None
        self._ifaces: List[Dict[str, Any]] = []
        self._local_lease: Dict[str, Any] = {}

        self.setWindowTitle("Detector de DHCP Intruso (Rogue DHCP) — IP Scan IGT")
        self.setMinimumSize(900, 580)
        self.resize(1060, 660)

        self._apply_styling()
        self._init_ui()
        self._load_interfaces()
        self._refresh_local_lease()
        self._refresh_whitelist_table()
        self._refresh_history_table()
        self._set_idle_banner()

    def _apply_styling(self) -> None:
        if self.is_dark:
            bg = "#0b0f17"
            fg = "#e2e8f0"
            card_bg = "#111827"
            card_alt = "#162032"
            border = "#1f2937"
            btn_bg = "#1e293b"
            btn_hover = "#2563eb"
            tbl_bg = "#0f172a"
            tbl_alt = "#141d2e"
            hdr_bg = "#1e293b"
        else:
            bg = "#f1f5f9"
            fg = "#0f172a"
            card_bg = "#ffffff"
            card_alt = "#f8fafc"
            border = "#cbd5e1"
            btn_bg = "#e2e8f0"
            btn_hover = "#0284c7"
            tbl_bg = "#ffffff"
            tbl_alt = "#f8fafc"
            hdr_bg = "#e2e8f0"

        self.setStyleSheet(f"""
            QDialog {{
                background-color: {bg};
                color: {fg};
            }}
            QLabel {{
                color: {fg};
                border: none;
                background: transparent;
            }}
            QFrame#dhcpToolbar, QFrame#dhcpKpiCard {{
                background-color: {card_bg};
                border: 1px solid {border};
                border-radius: 7px;
            }}
            QFrame#verdictBanner {{
                background-color: {card_alt};
                border: 1px solid {border};
                border-radius: 8px;
            }}
            QPushButton {{
                background-color: {btn_bg};
                color: {fg};
                border: 1px solid {border};
                border-radius: 5px;
                padding: 5px 11px;
                font-weight: 600;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background-color: {btn_hover};
                color: #ffffff;
                border-color: {btn_hover};
            }}
            QPushButton:disabled {{
                opacity: 0.45;
            }}
            QPushButton#btnStartDhcp {{
                background-color: #0284c7;
                color: #ffffff;
                border: none;
            }}
            QPushButton#btnStartDhcp:hover {{
                background-color: #0369a1;
            }}
            QPushButton#btnStopDhcp {{
                background-color: #dc2626;
                color: #ffffff;
                border: none;
            }}
            QPushButton#btnStopDhcp:hover {{
                background-color: #b91c1c;
            }}
            QComboBox, QTextEdit {{
                background-color: {tbl_bg};
                color: {fg};
                border: 1px solid {border};
                border-radius: 5px;
                padding: 4px 8px;
            }}
            QTableWidget {{
                background-color: {tbl_bg};
                alternate-background-color: {tbl_alt};
                color: {fg};
                border: 1px solid {border};
                border-radius: 6px;
                gridline-color: {border};
                selection-background-color: #0284c7;
                selection-color: #ffffff;
            }}
            QHeaderView::section {{
                background-color: {hdr_bg};
                color: {fg};
                border: none;
                border-bottom: 1px solid {border};
                border-right: 1px solid {border};
                padding: 5px 7px;
                font-weight: 700;
                font-size: 11px;
            }}
            QTabWidget::pane {{
                border: 1px solid {border};
                border-radius: 6px;
                background-color: {card_bg};
            }}
            QTabBar::tab {{
                background-color: {btn_bg};
                color: {fg};
                padding: 6px 14px;
                margin-right: 4px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-weight: 600;
            }}
            QTabBar::tab:selected {{
                background-color: #0284c7;
                color: #ffffff;
            }}
        """)

    def _init_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        # 1. Top Toolbar
        toolbar = QFrame()
        toolbar.setObjectName("dhcpToolbar")
        tb = QHBoxLayout(toolbar)
        tb.setContentsMargins(10, 7, 10, 7)
        tb.setSpacing(8)

        lbl_if = QLabel("Interface:")
        lbl_if.setStyleSheet("font-weight: 700; font-size: 11px;")
        tb.addWidget(lbl_if)

        self.combo_iface = QComboBox()
        self.combo_iface.setMinimumWidth(230)
        self.combo_iface.setFixedHeight(28)
        self.combo_iface.currentIndexChanged.connect(self._on_iface_changed)
        tb.addWidget(self.combo_iface)

        lbl_to = QLabel("Espera:")
        lbl_to.setStyleSheet("font-weight: 700; font-size: 11px;")
        tb.addWidget(lbl_to)

        self.combo_timeout = QComboBox()
        self.combo_timeout.setFixedHeight(28)
        for sec, txt in [(3.0, "3s"), (5.0, "5s"), (8.0, "8s"), (12.0, "12s")]:
            self.combo_timeout.addItem(txt, sec)
        self.combo_timeout.setCurrentIndex(1)
        tb.addWidget(self.combo_timeout)

        self.btn_scan = QPushButton("▶ Detectar DHCP")
        self.btn_scan.setObjectName("btnStartDhcp")
        self.btn_scan.setFixedHeight(28)
        self.btn_scan.clicked.connect(self.start_scan)
        tb.addWidget(self.btn_scan)

        self.btn_stop = QPushButton("■ Parar")
        self.btn_stop.setObjectName("btnStopDhcp")
        self.btn_stop.setFixedHeight(28)
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_scan)
        tb.addWidget(self.btn_stop)

        self.btn_auth = QPushButton("✔ Autorizar")
        self.btn_auth.setFixedHeight(28)
        self.btn_auth.setToolTip("Adicionar o servidor DHCP selecionado (ou o lease atual) à Whitelist oficial")
        self.btn_auth.clicked.connect(self.authorize_selected_server)
        tb.addWidget(self.btn_auth)

        self.btn_demo = QPushButton("⚡ Simular Intruso")
        self.btn_demo.setFixedHeight(28)
        self.btn_demo.setToolTip("Exibir uma simulação real de rede com DHCP legítimo + roteador invasor")
        self.btn_demo.clicked.connect(self.run_demo_simulation)
        tb.addWidget(self.btn_demo)

        self.btn_export = QPushButton("📄 Exportar")
        self.btn_export.setFixedHeight(28)
        self.btn_export.clicked.connect(self.export_report)
        tb.addWidget(self.btn_export)

        tb.addStretch()
        root.addWidget(toolbar)

        # 2. Verdict Banner
        self.verdict_banner = QFrame()
        self.verdict_banner.setObjectName("verdictBanner")
        vb = QHBoxLayout(self.verdict_banner)
        vb.setContentsMargins(12, 8, 12, 8)
        vb.setSpacing(10)

        self.lbl_verdict_icon = QLabel("●")
        self.lbl_verdict_icon.setStyleSheet("font-size: 20px; font-weight: bold;")
        vb.addWidget(self.lbl_verdict_icon)

        vtext = QVBoxLayout()
        vtext.setSpacing(1)
        self.lbl_verdict_title = QLabel("Pronto para auditar servidores DHCP na rede local")
        self.lbl_verdict_title.setStyleSheet("font-size: 13px; font-weight: 700;")
        self.lbl_verdict_sub = QLabel(
            "Envia DHCPDISCOVER com MAC de sonda isolado (não altera o IP atual) para localizar roteadores intrusos."
        )
        self.lbl_verdict_sub.setStyleSheet("font-size: 11px;")
        vtext.addWidget(self.lbl_verdict_title)
        vtext.addWidget(self.lbl_verdict_sub)
        vb.addLayout(vtext, 1)

        self.lbl_capture_method = QLabel("Modo: Aguardando")
        self.lbl_capture_method.setStyleSheet("font-size: 11px; font-weight: 600;")
        vb.addWidget(self.lbl_capture_method)
        root.addWidget(self.verdict_banner)

        # 3. 4 KPI Cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.kpi_total_val = self._add_kpi_card(kpi_row, "SERVIDORES DETECTADOS", "0")
        self.kpi_rogue_val = self._add_kpi_card(kpi_row, "INTRUSOS / ALERTAS", "0")
        self.kpi_auth_val = self._add_kpi_card(kpi_row, "AUTORIZADOS (WHITELIST)", "0")
        self.kpi_lease_val = self._add_kpi_card(kpi_row, "LEASE ATUAL DA PLACA", "N/D")
        root.addLayout(kpi_row)

        # 4. Tabs
        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)

        # Tab 1: Detected Servers + RFC 2132 details
        tab_srv = QWidget()
        ts_lay = QVBoxLayout(tab_srv)
        ts_lay.setContentsMargins(8, 8, 8, 8)
        ts_lay.setSpacing(6)

        self.servers_table = QTableWidget(0, 11)
        self.servers_table.setHorizontalHeaderLabels([
            "Status",
            "IP Servidor",
            "MAC",
            "Fabricante",
            "IP Oferecido",
            "Máscara",
            "Gateway (Opt 3)",
            "DNS (Opt 6)",
            "Lease",
            "Tempo",
            "Diagnóstico",
        ])
        self.servers_table.setAlternatingRowColors(True)
        self.servers_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.servers_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.servers_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.servers_table.verticalHeader().setVisible(False)
        self.servers_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.servers_table.customContextMenuRequested.connect(self._show_server_context_menu)
        self.servers_table.itemSelectionChanged.connect(self._update_selected_offer_details)

        hdr = self.servers_table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setStretchLastSection(True)
        widths = [110, 108, 128, 130, 105, 102, 108, 120, 62, 66]
        for idx, w in enumerate(widths):
            self.servers_table.setColumnWidth(idx, w)
        ts_lay.addWidget(self.servers_table, 3)

        lbl_det = QLabel("Opções RFC 2132 & Diagnóstico do Servidor Selecionado:")
        lbl_det.setStyleSheet("font-weight: 700; font-size: 11px;")
        ts_lay.addWidget(lbl_det)

        self.txt_offer_details = QTextEdit()
        self.txt_offer_details.setReadOnly(True)
        self.txt_offer_details.setMaximumHeight(110)
        self.txt_offer_details.setFont(QFont("Monospace", 9))
        self.txt_offer_details.setPlaceholderText("Execute a detecção ou selecione um servidor na tabela acima...")
        ts_lay.addWidget(self.txt_offer_details, 1)

        self.tabs.addTab(tab_srv, "Servidores Detectados")

        # Tab 2: Whitelist & Scan History
        tab_wl = QWidget()
        tw_lay = QVBoxLayout(tab_wl)
        tw_lay.setContentsMargins(8, 8, 8, 8)
        tw_lay.setSpacing(6)

        wl_top = QHBoxLayout()
        lbl_wl = QLabel("Servidores DHCP Autorizados (Whitelist):")
        lbl_wl.setStyleSheet("font-weight: 700; font-size: 11px;")
        wl_top.addWidget(lbl_wl)
        wl_top.addStretch()

        self.btn_wl_add = QPushButton("+ Adicionar Manualmente")
        self.btn_wl_add.clicked.connect(self._add_manual_whitelist)
        wl_top.addWidget(self.btn_wl_add)

        self.btn_wl_lease = QPushButton("✔ Autorizar Lease Atual")
        self.btn_wl_lease.clicked.connect(self._authorize_current_lease)
        wl_top.addWidget(self.btn_wl_lease)

        self.btn_wl_del = QPushButton("✕ Remover")
        self.btn_wl_del.clicked.connect(self._remove_whitelist_entry)
        wl_top.addWidget(self.btn_wl_del)
        tw_lay.addLayout(wl_top)

        self.whitelist_table = QTableWidget(0, 5)
        self.whitelist_table.setHorizontalHeaderLabels(["IP do Servidor", "MAC Esperado", "Rótulo", "Sub-rede", "Adicionado em"])
        self.whitelist_table.setAlternatingRowColors(True)
        self.whitelist_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.whitelist_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.whitelist_table.verticalHeader().setVisible(False)
        self.whitelist_table.horizontalHeader().setStretchLastSection(True)
        tw_lay.addWidget(self.whitelist_table, 1)

        hist_top = QHBoxLayout()
        lbl_hist = QLabel("Histórico Recente de Auditorias DHCP:")
        lbl_hist.setStyleSheet("font-weight: 700; font-size: 11px;")
        hist_top.addWidget(lbl_hist)
        hist_top.addStretch()

        self.btn_hist_clear = QPushButton("Limpar Histórico")
        self.btn_hist_clear.clicked.connect(self._clear_history)
        hist_top.addWidget(self.btn_hist_clear)
        tw_lay.addLayout(hist_top)

        self.history_table = QTableWidget(0, 5)
        self.history_table.setHorizontalHeaderLabels(["Data/Hora", "Interface", "Veredito", "Qtd", "Resumo"])
        self.history_table.setAlternatingRowColors(True)
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.history_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.horizontalHeader().setStretchLastSection(True)
        tw_lay.addWidget(self.history_table, 1)

        self.tabs.addTab(tab_wl, "Whitelist & Histórico")

    def _add_kpi_card(self, parent_layout: QHBoxLayout, title: str, initial_val: str) -> QLabel:
        card = QFrame()
        card.setObjectName("dhcpKpiCard")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(10, 6, 10, 6)
        cl.setSpacing(2)
        lbl_t = QLabel(title)
        muted = "#94a3b8" if self.is_dark else "#475569"
        lbl_t.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {muted};")
        lbl_v = QLabel(initial_val)
        lbl_v.setStyleSheet("font-size: 14px; font-weight: 800;")
        cl.addWidget(lbl_t)
        cl.addWidget(lbl_v)
        parent_layout.addWidget(card, 1)
        return lbl_v

    def _load_interfaces(self) -> None:
        self.combo_iface.blockSignals(True)
        self.combo_iface.clear()
        try:
            self._ifaces = get_all_network_interfaces()
        except Exception:
            self._ifaces = []

        selected_idx = 0
        for i, info in enumerate(self._ifaces):
            name = info.get("name") or info.get("interface") or f"eth{i}"
            ip = info.get("ip") or "sem IP"
            cidr = info.get("cidr") or ""
            cidr_txt = f"/{cidr}" if info.get("ip") and cidr else ""
            link_tag = "UP" if info.get("link_up", True) else "DOWN"
            label = f"{name} — {ip}{cidr_txt} [{link_tag}]"
            self.combo_iface.addItem(label, info)
            if self.initial_iface and name == self.initial_iface:
                selected_idx = i
            elif not self.initial_iface and info.get("is_default"):
                selected_idx = i

        if self.combo_iface.count() == 0:
            fallback = {
                "name": self.initial_iface or "eth0",
                "ip": self.local_info.get("ip", ""),
                "cidr": self.local_info.get("cidr", "24"),
                "gateway": self.local_info.get("gateway", ""),
                "broadcast": "",
            }
            self.combo_iface.addItem(f"{fallback['name']} — {fallback['ip'] or 'sem IP'}", fallback)
        self.combo_iface.setCurrentIndex(selected_idx)
        self.combo_iface.blockSignals(False)

    def _current_iface_info(self) -> Dict[str, Any]:
        data = self.combo_iface.currentData()
        return dict(data) if isinstance(data, dict) else {}

    def _on_iface_changed(self) -> None:
        self._refresh_local_lease()

    def _refresh_local_lease(self) -> None:
        info = self._current_iface_info()
        iface_name = info.get("name", "")
        self._local_lease = read_local_dhcp_lease(iface_name)
        srv = self._local_lease.get("server_ip", "")
        self.kpi_lease_val.setText(srv if srv else "Estático / N/D")
        self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))

    def _set_banner(self, bg_hex: str, border_hex: str, icon: str, icon_col: str, title: str, sub: str) -> None:
        self.verdict_banner.setStyleSheet(
            f"QFrame#verdictBanner {{ background-color: {bg_hex}; border: 1px solid {border_hex}; border-radius: 8px; }}"
        )
        self.lbl_verdict_icon.setText(icon)
        self.lbl_verdict_icon.setStyleSheet(f"font-size: 20px; font-weight: bold; color: {icon_col}; border: none; background: transparent;")
        self.lbl_verdict_title.setText(title)
        self.lbl_verdict_sub.setText(sub)

    def _set_idle_banner(self) -> None:
        bg = "#162032" if self.is_dark else "#e2e8f0"
        brd = "#273549" if self.is_dark else "#cbd5e1"
        self._set_banner(
            bg,
            brd,
            "●",
            "#38bdf8" if self.is_dark else "#0284c7",
            "Pronto para detectar servidores DHCP na rede local",
            "Envia DHCPDISCOVER com MAC sintético isolado (não altera seu IP atual) para flagrar roteadores intrusos.",
        )

    def start_scan(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        info = self._current_iface_info()
        iface_name = info.get("name") or self.initial_iface or "eth0"
        local_ip = info.get("ip") or self.local_info.get("ip", "")
        local_cidr = str(info.get("cidr") or self.local_info.get("cidr") or "")
        local_gw = info.get("gateway") or self.local_info.get("gateway", "")
        bcast = info.get("broadcast", "")
        timeout_sec = float(self.combo_timeout.currentData() or 5.0)

        self.btn_scan.setEnabled(False)
        self.btn_stop.setEnabled(True)
        bg = "#172554" if self.is_dark else "#dbeafe"
        brd = "#1d4ed8" if self.is_dark else "#93c5fd"
        self._set_banner(
            bg,
            brd,
            "◎",
            "#38bdf8" if self.is_dark else "#0284c7",
            f"Sondando servidores DHCP na interface {iface_name}...",
            f"Enviando DHCPDISCOVER em broadcast (janela de {timeout_sec:.0f}s)...",
        )
        self.lbl_capture_method.setText("Modo: Sondando...")

        self.worker = DhcpScanWorker(
            interface=iface_name,
            timeout_sec=timeout_sec,
            local_ip=local_ip,
            local_cidr=local_cidr,
            local_gateway=local_gw,
            broadcast_ip=bcast,
            store=self.store,
        )
        self.worker.progress.connect(self._on_scan_progress)
        self.worker.scan_finished.connect(self._on_scan_finished)
        self.worker.start()

    def stop_scan(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.lbl_verdict_sub.setText("Interrompendo sonda DHCP...")

    def _on_scan_progress(self, msg: str) -> None:
        self.lbl_verdict_sub.setText(msg)

    def _on_scan_finished(self, result: DhcpScanResult) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.apply_scan_result(result)

    def run_demo_simulation(self) -> None:
        info = self._current_iface_info()
        local_ip = info.get("ip") or self.local_info.get("ip") or "192.168.111.46"
        local_cidr = str(info.get("cidr") or self.local_info.get("cidr") or "24")
        local_gw = info.get("gateway") or (self.local_info.get("gateway", "") if not info.get("ip") else "")
        res = get_demo_dhcp_scan(
            iface=info.get("name") or "eth0",
            local_ip=local_ip,
            local_cidr=local_cidr,
            local_gateway=local_gw,
        )
        self.apply_scan_result(res)

    def apply_scan_result(self, result: DhcpScanResult) -> None:
        self.current_result = result
        self._local_lease = result.local_lease or self._local_lease
        self.lbl_capture_method.setText(f"Captura: {result.capture_method or '-'} ({result.elapsed_sec:.1f}s)")

        rogue_count = sum(1 for s in result.servers if s.status in ("ROGUE", "SUSPICIOUS"))
        self.kpi_total_val.setText(str(len(result.servers)))
        self.kpi_rogue_val.setText(str(rogue_count))
        self.kpi_rogue_val.setStyleSheet(
            f"font-size: 14px; font-weight: 800; color: {'#ef4444' if rogue_count else ('#10b981' if result.servers else '#94a3b8')};"
        )
        self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))
        lease_srv = (result.local_lease or {}).get("server_ip", "")
        if lease_srv:
            self.kpi_lease_val.setText(lease_srv)

        if result.verdict == "ROGUE_DETECTED":
            self._set_banner(
                "#3b0d14" if self.is_dark else "#fee2e2",
                "#ef4444",
                "▲",
                "#ef4444",
                "ALERTA CRÍTICO: Servidor DHCP Intruso Detectado!",
                result.summary,
            )
        elif result.verdict in ("MULTIPLE_SERVERS", "PERMISSION_REQUIRED"):
            self._set_banner(
                "#3b2806" if self.is_dark else "#fef3c7",
                "#f59e0b",
                "▲",
                "#f59e0b",
                "Atenção na Auditoria DHCP" if result.verdict == "MULTIPLE_SERVERS" else "Permissão Elevada Necessária",
                result.summary,
            )
        elif result.verdict == "HEALTHY":
            self._set_banner(
                "#063022" if self.is_dark else "#dcfce7",
                "#10b981",
                "✔",
                "#10b981",
                "Rede Saudável — DHCP Consistente",
                result.summary,
            )
        else:
            self._set_banner(
                "#162032" if self.is_dark else "#e2e8f0",
                "#64748b",
                "●",
                "#94a3b8",
                "Nenhum Servidor DHCP Respondeu",
                result.summary,
            )

        self._populate_servers_table(result.servers)
        self._refresh_whitelist_table()
        self._refresh_history_table()
        self.tabs.setCurrentIndex(0)

    def _populate_servers_table(self, servers: List[DhcpServerOffer]) -> None:
        self.servers_table.setRowCount(0)
        for row_idx, offer in enumerate(servers):
            self.servers_table.insertRow(row_idx)
            status_map = {
                "ROGUE": ("▲ INTRUSO", "#ef4444"),
                "SUSPICIOUS": ("● SUSPEITO", "#f59e0b"),
                "AUTHORIZED": ("✔ AUTORIZADO", "#10b981"),
                "UNVERIFIED": ("● ÚNICO", "#38bdf8" if self.is_dark else "#0284c7"),
            }
            st_txt, st_col = status_map.get(offer.status, (offer.status, "#94a3b8"))
            diag = offer.reasons[0] if offer.reasons else "-"
            vals = [
                st_txt,
                offer.server_ip,
                offer.src_mac or "N/D",
                offer.vendor or "Desconhecido",
                offer.offered_ip or "-",
                offer.subnet_mask or "-",
                ", ".join(offer.routers) if offer.routers else "-",
                ", ".join(offer.dns_servers) if offer.dns_servers else "-",
                format_lease_time(offer.lease_time_sec),
                f"{offer.response_ms:.1f} ms" if offer.response_ms else "-",
                diag,
            ]
            for col_idx, txt in enumerate(vals):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, offer)
                if col_idx == 0:
                    item.setForeground(QColor(st_col))
                    f = item.font()
                    f.setBold(True)
                    item.setFont(f)
                self.servers_table.setItem(row_idx, col_idx, item)

        if servers:
            self.servers_table.selectRow(0)
            self._update_selected_offer_details()
        else:
            self.txt_offer_details.clear()

    def _selected_offer(self) -> Optional[DhcpServerOffer]:
        row = self.servers_table.currentRow()
        if row < 0:
            return None
        item = self.servers_table.item(row, 0)
        if not item:
            return None
        val = item.data(Qt.UserRole)
        return val if isinstance(val, DhcpServerOffer) else None

    def _update_selected_offer_details(self) -> None:
        offer = self._selected_offer()
        if not offer:
            return
        lines = [
            f"Servidor DHCP (Opt 54): {offer.server_ip}   |   Origem IP: {offer.src_ip}   |   MAC: {offer.src_mac or 'N/D'} ({offer.vendor})",
            f"IP Oferecido (yiaddr): {offer.offered_ip or '-'}   |   Máscara (Opt 1): {offer.subnet_mask or '-'}   |   Broadcast (Opt 28): {offer.broadcast_addr or '-'}",
            f"Gateway (Opt 3): {', '.join(offer.routers) or '-'}   |   DNS (Opt 6): {', '.join(offer.dns_servers) or '-'}   |   Domínio (Opt 15): {offer.domain_name or '-'}",
            f"Lease (Opt 51): {format_lease_time(offer.lease_time_sec)} ({offer.lease_time_sec}s)   |   T1: {format_lease_time(offer.renewal_t1_sec)}   |   T2: {format_lease_time(offer.rebinding_t2_sec)}",
            f"NTP (Opt 42): {', '.join(offer.ntp_servers) or '-'}   |   TFTP/PXE (Opt 66/67): {offer.tftp_server or '-'} / {offer.bootfile_name or '-'}   |   Captura: {offer.capture_method} ({offer.offer_count}x)",
            "Diagnóstico:",
        ]
        for r in offer.reasons:
            lines.append(f"  • {r}")
        self.txt_offer_details.setPlainText("\n".join(lines))

    def _reclassify_current(self) -> None:
        if not self.current_result:
            return
        verdict, summary = classify_dhcp_servers(
            self.current_result.servers,
            store=self.store,
            local_ip=self.current_result.local_ip,
            local_cidr=self.current_result.local_cidr,
            local_gateway=self.current_result.local_gateway,
            local_lease=self.current_result.local_lease,
        )
        self.current_result.verdict = verdict
        self.current_result.summary = summary
        self.apply_scan_result(self.current_result)

    def authorize_selected_server(self) -> None:
        offer = self._selected_offer()
        if offer:
            subnet = f"{self.current_result.local_ip}/{self.current_result.local_cidr}" if (self.current_result and self.current_result.local_ip) else ""
            label = f"{offer.vendor} ({offer.server_ip})" if offer.vendor and offer.vendor != "Desconhecido" else "DHCP Oficial"
            self.store.add_authorized(offer.server_ip, offer.src_mac, label=label, subnet=subnet)
            self._reclassify_current()
            self._refresh_whitelist_table()
            self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))
            return
        self._authorize_current_lease()

    def _authorize_current_lease(self) -> None:
        srv = (self._local_lease or {}).get("server_ip", "")
        if not srv:
            QMessageBox.information(
                self,
                "Autorizar DHCP",
                "Selecione um servidor na tabela ou conecte uma interface via DHCP primeiro.",
            )
            return
        self.store.add_authorized(srv, mac="", label=f"Lease Ativo ({self._local_lease.get('source', 'DHCP')})")
        self._reclassify_current()
        self._refresh_whitelist_table()
        self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))

    def _add_manual_whitelist(self) -> None:
        dlg = _AddAuthorizedDhcpDialog(self, is_dark=self.is_dark)
        try:
            if dlg.exec_() == QDialog.Accepted:
                ip, mac, label = dlg.get_values()
                if ip:
                    self.store.add_authorized(ip, mac=mac, label=label)
                    self._reclassify_current()
                    self._refresh_whitelist_table()
                    self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))
        finally:
            dlg.deleteLater()

    def _remove_whitelist_entry(self) -> None:
        row = self.whitelist_table.currentRow()
        if row < 0:
            return
        ip = self.whitelist_table.item(row, 0).text() if self.whitelist_table.item(row, 0) else ""
        mac = self.whitelist_table.item(row, 1).text() if self.whitelist_table.item(row, 1) else ""
        if self.store.remove_authorized(ip=ip, mac="" if mac == "Qualquer" else mac):
            self._reclassify_current()
            self._refresh_whitelist_table()
            self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))

    def _clear_history(self) -> None:
        self.store.clear_history()
        self._refresh_history_table()

    def _refresh_whitelist_table(self) -> None:
        self.whitelist_table.setRowCount(0)
        for r, entry in enumerate(self.store.authorized_servers):
            self.whitelist_table.insertRow(r)
            vals = [
                entry.get("ip", ""),
                entry.get("mac") or "Qualquer",
                entry.get("label", "DHCP Oficial"),
                entry.get("subnet") or "-",
                entry.get("added_at", ""),
            ]
            for c, txt in enumerate(vals):
                self.whitelist_table.setItem(r, c, QTableWidgetItem(txt))

    def _refresh_history_table(self) -> None:
        self.history_table.setRowCount(0)
        for r, entry in enumerate(self.store.history):
            self.history_table.insertRow(r)
            vals = [
                entry.get("timestamp", ""),
                entry.get("interface", ""),
                entry.get("verdict", ""),
                str(entry.get("server_count", 0)),
                entry.get("summary", ""),
            ]
            for c, txt in enumerate(vals):
                self.history_table.setItem(r, c, QTableWidgetItem(txt))

    def _show_server_context_menu(self, pos) -> None:
        offer = self._selected_offer()
        if not offer:
            return
        menu = QMenu(self)
        try:
            act_auth = menu.addAction("✔ Autorizar servidor na Whitelist")
            act_auth.triggered.connect(self.authorize_selected_server)

            act_unauth = menu.addAction("✕ Remover servidor da Whitelist")
            act_unauth.triggered.connect(lambda: self._unauthorize_offer(offer))

            act_web = menu.addAction(f"🌐 Abrir painel web (http://{offer.server_ip})")
            act_web.triggered.connect(lambda: QDesktopServices.openUrl(QUrl(f"http://{offer.server_ip}")))

            act_copy = menu.addAction("📋 Copiar detalhes completos")
            act_copy.triggered.connect(lambda: self._copy_offer_details(offer))

            menu.exec_(self.servers_table.viewport().mapToGlobal(pos))
        finally:
            menu.deleteLater()

    def _unauthorize_offer(self, offer: DhcpServerOffer) -> None:
        self.store.remove_authorized(ip=offer.server_ip, mac=offer.src_mac)
        self._reclassify_current()
        self._refresh_whitelist_table()
        self.kpi_auth_val.setText(str(len(self.store.authorized_servers)))

    def _copy_offer_details(self, offer: DhcpServerOffer) -> None:
        self._update_selected_offer_details()
        QApplication.clipboard().setText(self.txt_offer_details.toPlainText())

    def export_report(self) -> None:
        if not self.current_result:
            QMessageBox.information(self, "Exportar Relatório DHCP", "Execute uma varredura DHCP antes de exportar.")
            return
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Exportar Auditoria DHCP",
            "auditoria_dhcp.txt",
            "Texto (*.txt);;JSON (*.json);;CSV (*.csv)",
        )
        if not path:
            return
        res = self.current_result
        try:
            if path.lower().endswith(".json") or "JSON" in selected_filter:
                payload = {
                    "timestamp": res.timestamp,
                    "interface": res.interface,
                    "local_ip": f"{res.local_ip}/{res.local_cidr}",
                    "verdict": res.verdict,
                    "summary": res.summary,
                    "capture_method": res.capture_method,
                    "servers": [s.to_dict() for s in res.servers],
                }
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2, ensure_ascii=False)
            elif path.lower().endswith(".csv") or "CSV" in selected_filter:
                with open(path, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["Status", "IP Servidor", "MAC", "Fabricante", "IP Oferecido", "Máscara", "Gateway", "DNS", "Lease(s)", "Tempo(ms)", "Motivos"])
                    for s in res.servers:
                        w.writerow([
                            s.status, s.server_ip, s.src_mac, s.vendor, s.offered_ip, s.subnet_mask,
                            " ".join(s.routers), " ".join(s.dns_servers), s.lease_time_sec,
                            f"{s.response_ms:.1f}", " | ".join(s.reasons),
                        ])
            else:
                lines = [
                    "=== RELATÓRIO DE AUDITORIA DHCP (IP SCAN IGT) ===",
                    f"Data/Hora: {res.timestamp}",
                    f"Interface: {res.interface} ({res.local_ip}/{res.local_cidr})",
                    f"Método: {res.capture_method}",
                    f"Veredito: {res.verdict}",
                    f"Resumo: {res.summary}",
                    "",
                ]
                for s in res.servers:
                    lines.append(
                        f"[{s.status}] IP={s.server_ip} | MAC={s.src_mac or 'N/D'} ({s.vendor}) | "
                        f"Oferece={s.offered_ip}/{s.subnet_mask} | GW={','.join(s.routers)} | "
                        f"DNS={','.join(s.dns_servers)} | Lease={format_lease_time(s.lease_time_sec)} | "
                        f"Motivos: {'; '.join(s.reasons)}"
                    )
                with open(path, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
            QMessageBox.information(self, "Exportar Relatório DHCP", f"Relatório salvo com sucesso em:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Erro ao Exportar", str(e))

    def _cleanup_worker(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.worker.requestInterruption()
            self.worker.wait(1500)

    def done(self, result: int) -> None:
        self._cleanup_worker()
        super().done(result)

    def closeEvent(self, event) -> None:
        self._cleanup_worker()
        super().closeEvent(event)
