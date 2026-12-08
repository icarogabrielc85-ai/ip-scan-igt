"""
SADP / Dahua / ONVIF Layer-2 CCTV Discovery, Maintenance & Recovery Dialog — IP Scan IGT.

Recursos integrados em 5 abas:
1. Descoberta (SADP / ONVIF / Dahua / L2 Raw) — mesmo fora da faixa IP
2. Alteração de IP via Multicast (SADP por MAC)
3. Reset via ISAPI (Completo / Básico) e Reset via ONVIF (Soft / Hard)
4. Recuperação Oficial de Senha via Protocolo (EncryptString, Exportação XML/Dossiê, Aplicação de Código)
5. Reset ou Regravação via Hardware (Guias por fabricante + Temporizador físico)
"""

from __future__ import annotations

import csv
import io
import platform
from typing import Dict, List, Optional

from PyQt5.QtCore import QPoint, Qt, QTimer, QUrl, pyqtSignal
from PyQt5.QtGui import QColor, QDesktopServices, QFont
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QAction,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.cctv_discovery_engine import (
    CctvDevice,
    CctvDiscoveryWorker,
    cctv_device_to_host_record,
)
from core.cctv_maintenance_engine import (
    HARDWARE_RECOVERY_GUIDES,
    CameraOpResult,
    CctvMaintenanceWorker,
    export_recovery_bundle,
)
from core.lldp_engine import find_l2_sniffer_binary
from core.scanner_engine import get_all_network_interfaces
from ui.cable_diagnostic_dialog import get_diagnostic_stylesheet, get_theme_palette


CCTV_COLUMN_HEADERS: List[str] = [
    "Status IP",
    "Protocolo",
    "IP da Câmera",
    "Máscara",
    "Gateway",
    "MAC Address",
    "Modelo / Descrição",
    "Serial (SN)",
    "Firmware",
    "Portas / Estado",
]

CCTV_DEFAULT_COL_WIDTHS: List[int] = [120, 115, 120, 115, 115, 138, 170, 145, 120, 160]


def _ip_sort_tuple(ip_str: str) -> tuple:
    try:
        parts = [int(p) for p in str(ip_str or "").strip().split(".")]
        if len(parts) == 4:
            return tuple(parts)
    except Exception:
        pass
    return (999, 999, 999, 999)


class CctvDiscoveryDialog(QDialog):
    """Janela completa de Descoberta, Manutenção e Recuperação CFTV (SADP / ONVIF / ISAPI / Hardware)."""

    devices_added_to_main = pyqtSignal(list)

    def __init__(
        self,
        parent=None,
        initial_iface: str = "",
        is_dark: bool = True,
        auto_scan: bool = True,
    ):
        super().__init__(parent)
        self.setWindowTitle("Descoberta, Manutenção & Recuperação CFTV (SADP / ONVIF / ISAPI / Hardware)")
        self.setMinimumSize(1120, 700)
        self.resize(1240, 760)

        self.is_dark = is_dark
        self.initial_iface = initial_iface
        self._devices: List[CctvDevice] = []
        self._filtered_devices: List[CctvDevice] = []
        self._selected_device: Optional[CctvDevice] = None
        self._sort_col: int = 2  # IP da Câmera (padrão igual à tela principal)
        self._sort_order: Qt.SortOrder = Qt.AscendingOrder
        self._iface_map: Dict[str, dict] = {}
        self._worker: Optional[CctvDiscoveryWorker] = None
        self._maint_worker: Optional[CctvMaintenanceWorker] = None

        self._hw_timer = QTimer(self)
        self._hw_timer.setInterval(1000)
        self._hw_timer.timeout.connect(self._on_hw_timer_tick)
        self._hw_total_sec = 15
        self._hw_remaining_sec = 0

        self._auto_start_timer = QTimer(self)
        self._auto_start_timer.setSingleShot(True)
        self._auto_start_timer.timeout.connect(self.start_discovery)

        p = get_theme_palette(is_dark)
        self.setStyleSheet(get_diagnostic_stylesheet(p))
        self._palette = p

        self._init_ui()
        self.refresh_interfaces(initial_iface)
        self._on_hw_brand_changed(self.cmb_hw_brand.currentText())

        if auto_scan:
            self._auto_start_timer.start(150)

    def _init_ui(self) -> None:
        p = self._palette
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Cabeçalho
        header = QFrame()
        header.setObjectName("card")
        h_lay = QVBoxLayout(header)
        h_lay.setContentsMargins(12, 10, 12, 10)
        h_lay.setSpacing(4)

        lbl_title = QLabel("🎥 Suíte CFTV Avançada — Descoberta L2/Multicast, Reset ISAPI/ONVIF & Recuperação")
        lbl_title.setStyleSheet(f"font-size: 14px; font-weight: bold; color: {p['accent']}; border: none;")
        h_lay.addWidget(lbl_title)

        lbl_sub = QLabel(
            "Localize câmeras via SADP, ONVIF e Dahua mesmo fora da faixa IP; altere IP via multicast pelo MAC; "
            "execute Reset Básico/Completo (ISAPI) ou ONVIF; gere arquivos oficiais de recuperação de senha e consulte guias de hardware."
        )
        lbl_sub.setWordWrap(True)
        lbl_sub.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; border: none;")
        h_lay.addWidget(lbl_sub)
        root.addWidget(header)

        # Barra de seleção de interface (compartilhada entre descoberta e comandos multicast)
        iface_bar = QHBoxLayout()
        iface_bar.setSpacing(8)
        lbl_iface = QLabel("Placa de Rede:")
        lbl_iface.setStyleSheet("font-weight: bold;")
        iface_bar.addWidget(lbl_iface)

        self.combo_iface = QComboBox()
        self.combo_iface.setMinimumWidth(310)
        iface_bar.addWidget(self.combo_iface)

        self.btn_refresh_ifaces = QPushButton("🔄")
        self.btn_refresh_ifaces.setFixedWidth(34)
        self.btn_refresh_ifaces.setToolTip("Atualizar lista de interfaces de rede")
        self.btn_refresh_ifaces.clicked.connect(lambda: self.refresh_interfaces(self._current_iface_name()))
        iface_bar.addWidget(self.btn_refresh_ifaces)

        self.lbl_target_banner = QLabel("Equipamento alvo: nenhum selecionado (selecione uma linha na aba Descoberta)")
        self.lbl_target_banner.setStyleSheet(f"font-size: 11.5px; font-weight: 600; color: {p['text_sub']};")
        iface_bar.addWidget(self.lbl_target_banner, 1)

        root.addLayout(iface_bar)

        # QTabWidget com 5 abas
        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)

        self._build_tab_discovery()
        self._build_tab_multicast_ip()
        self._build_tab_reset_isapi_onvif()
        self._build_tab_password_recovery()
        self._build_tab_hardware_recovery()

        # Rodapé global com Fechar
        footer = QHBoxLayout()
        footer.addStretch()
        self.btn_close = QPushButton("Fechar")
        self.btn_close.clicked.connect(self.close)
        footer.addWidget(self.btn_close)
        root.addLayout(footer)

    # ==========================================================================
    # ABA 1: Descoberta SADP / ONVIF / Dahua / L2
    # ==========================================================================
    def _build_tab_discovery(self) -> None:
        p = self._palette
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)

        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)

        self.btn_scan = QPushButton("▶ Descobrir Câmeras (SADP / ONVIF / L2)")
        self.btn_scan.setObjectName("primaryBtn")
        self.btn_scan.clicked.connect(self.start_discovery)
        ctrl_row.addWidget(self.btn_scan)

        self.btn_stop = QPushButton("⏹ Parar")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_discovery)
        ctrl_row.addWidget(self.btn_stop)

        self.chk_proto_sadp = QCheckBox("SADP (37020)")
        self.chk_proto_sadp.setChecked(True)
        ctrl_row.addWidget(self.chk_proto_sadp)

        self.chk_proto_onvif = QCheckBox("ONVIF (3702)")
        self.chk_proto_onvif.setChecked(True)
        ctrl_row.addWidget(self.chk_proto_onvif)

        self.chk_proto_dahua = QCheckBox("Dahua/Intelbras (37810)")
        self.chk_proto_dahua.setChecked(True)
        ctrl_row.addWidget(self.chk_proto_dahua)

        ctrl_row.addStretch()

        self.chk_out_of_subnet = QCheckBox("Somente Fora da Faixa IP")
        self.chk_out_of_subnet.stateChanged.connect(self._apply_filters)
        ctrl_row.addWidget(self.chk_out_of_subnet)

        self.edit_filter = QLineEdit()
        self.edit_filter.setPlaceholderText("Filtrar IP, MAC, modelo, serial...")
        self.edit_filter.setMinimumWidth(200)
        self.edit_filter.textChanged.connect(self._apply_filters)
        ctrl_row.addWidget(self.edit_filter)

        lay.addLayout(ctrl_row)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.lbl_kpi_total = self._make_kpi("Total: 0", p["card_bg"], p["text_main"])
        self.lbl_kpi_oos = self._make_kpi("Fora da Faixa IP: 0", p["card_bg"], p["warning"])
        self.lbl_kpi_sadp = self._make_kpi("SADP: 0", p["card_bg"], p["accent"])
        self.lbl_kpi_other = self._make_kpi("Dahua / ONVIF: 0", p["card_bg"], "#A78BFA")
        self.lbl_kpi_l2 = self._make_kpi(
            "L2 Raw: Disponível" if (platform.system() == "Linux" and find_l2_sniffer_binary()) else "Modo: UDP Multicast",
            p["card_bg"],
            p["success"] if (platform.system() == "Linux" and find_l2_sniffer_binary()) else p["text_sub"],
        )
        for lbl in (self.lbl_kpi_total, self.lbl_kpi_oos, self.lbl_kpi_sadp, self.lbl_kpi_other, self.lbl_kpi_l2):
            kpi_row.addWidget(lbl)
        kpi_row.addStretch()

        lbl_sort = QLabel("Classificar:")
        lbl_sort.setStyleSheet(f"font-size: 11px; font-weight: bold; color: {p['text_sub']};")
        kpi_row.addWidget(lbl_sort)

        self.cmb_sort_col = QComboBox()
        self.cmb_sort_col.addItems(CCTV_COLUMN_HEADERS)
        self.cmb_sort_col.setCurrentIndex(self._sort_col)
        self.cmb_sort_col.setToolTip("Escolha a coluna para classificar os dispositivos descobertos")
        self.cmb_sort_col.currentIndexChanged.connect(
            lambda col: self.sort_devices(col, self._sort_order)
        )
        kpi_row.addWidget(self.cmb_sort_col)

        self.btn_sort_order = QPushButton("▲ Crescente")
        self.btn_sort_order.setToolTip("Alternar entre ordem Crescente e Decrescente")
        self.btn_sort_order.clicked.connect(self._toggle_sort_order)
        kpi_row.addWidget(self.btn_sort_order)

        self.btn_reset_cols = QPushButton("↺ Colunas")
        self.btn_reset_cols.setToolTip("Restaurar ordem, visibilidade, larguras padrão das colunas e classificação por IP")
        self.btn_reset_cols.clicked.connect(self.reset_columns_layout)
        kpi_row.addWidget(self.btn_reset_cols)

        lay.addLayout(kpi_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedHeight(10)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        lay.addWidget(self.progress_bar)

        self.lbl_status = QLabel("Pronto para iniciar a varredura SADP / Dahua / ONVIF / L2.")
        self.lbl_status.setStyleSheet(f"font-size: 11px; color: {p['text_sub']};")
        lay.addWidget(self.lbl_status)

        self.table = QTableWidget(0, len(CCTV_COLUMN_HEADERS))
        self.table.setHorizontalHeaderLabels(CCTV_COLUMN_HEADERS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(False)
        self.table.itemSelectionChanged.connect(self._on_table_selection_changed)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_table_context_menu)

        hdr = self.table.horizontalHeader()
        hdr.setStretchLastSection(True)
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setSectionsClickable(True)
        hdr.setSortIndicatorShown(True)
        hdr.setSectionsMovable(True)
        hdr.setSortIndicator(self._sort_col, self._sort_order)
        hdr.sectionClicked.connect(self._on_table_header_clicked)
        hdr.setContextMenuPolicy(Qt.CustomContextMenu)
        hdr.customContextMenuRequested.connect(self._show_header_context_menu)
        for idx, w in enumerate(CCTV_DEFAULT_COL_WIDTHS):
            self.table.setColumnWidth(idx, w)
        lay.addWidget(self.table, stretch=1)

        act_row = QHBoxLayout()
        act_row.setSpacing(8)

        self.btn_send_main = QPushButton("➕ Enviar p/ Tabela Principal")
        self.btn_send_main.setObjectName("primaryBtn")
        self.btn_send_main.clicked.connect(self.send_to_main_table)
        act_row.addWidget(self.btn_send_main)

        self.btn_watch_rtsp = QPushButton("🎬 Assistir RTSP")
        self.btn_watch_rtsp.clicked.connect(self.watch_selected_rtsp)
        act_row.addWidget(self.btn_watch_rtsp)

        self.btn_open_web = QPushButton("🌐 Abrir Web (HTTP)")
        self.btn_open_web.clicked.connect(self.open_selected_web)
        act_row.addWidget(self.btn_open_web)

        self.btn_copy_rtsp = QPushButton("📋 Copiar RTSP")
        self.btn_copy_rtsp.clicked.connect(self.copy_selected_rtsp)
        act_row.addWidget(self.btn_copy_rtsp)

        self.btn_rtsp_db = QPushButton("🔑 Senhas / Multi-View")
        self.btn_rtsp_db.clicked.connect(self.open_rtsp_wall_dialog)
        act_row.addWidget(self.btn_rtsp_db)

        self.btn_copy_csv = QPushButton("📄 Copiar CSV")
        self.btn_copy_csv.clicked.connect(self.copy_all_csv)
        act_row.addWidget(self.btn_copy_csv)

        self.btn_goto_ip = QPushButton("🔧 Alterar IP (Multicast)")
        self.btn_goto_ip.clicked.connect(lambda: self.tabs.setCurrentIndex(1))
        act_row.addWidget(self.btn_goto_ip)

        self.btn_goto_reset = QPushButton("♻️ Reset ISAPI/ONVIF")
        self.btn_goto_reset.clicked.connect(lambda: self.tabs.setCurrentIndex(2))
        act_row.addWidget(self.btn_goto_reset)

        act_row.addStretch()
        lay.addLayout(act_row)
        self.tabs.addTab(tab, "📡 Descoberta (SADP / ONVIF)")

    # ==========================================================================
    # ABA 2: Alteração de IP via Multicast (SADP por MAC)
    # ==========================================================================
    def _build_tab_multicast_ip(self) -> None:
        p = self._palette
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        card = QFrame()
        card.setObjectName("card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(14, 12, 14, 12)
        c_lay.setSpacing(10)

        lbl = QLabel("Alteração de IP via Multicast (SADP por Endereço MAC — funciona em outra sub-rede)")
        lbl.setStyleSheet(f"font-size: 13px; font-weight: bold; color: {p['accent']}; border: none;")
        c_lay.addWidget(lbl)

        form = QFormLayout()
        form.setSpacing(8)

        self.txt_mcast_mac = QLineEdit()
        self.txt_mcast_mac.setPlaceholderText("AA:BB:CC:DD:EE:FF")
        form.addRow("MAC da Câmera:", self.txt_mcast_mac)

        self.txt_mcast_ip = QLineEdit()
        self.txt_mcast_ip.setPlaceholderText("Ex: 192.168.1.64")
        form.addRow("Novo Endereço IP:", self.txt_mcast_ip)

        self.txt_mcast_mask = QLineEdit("255.255.255.0")
        form.addRow("Máscara de Sub-rede:", self.txt_mcast_mask)

        self.txt_mcast_gw = QLineEdit()
        self.txt_mcast_gw.setPlaceholderText("Ex: 192.168.1.1")
        form.addRow("Gateway:", self.txt_mcast_gw)

        ports_row = QHBoxLayout()
        self.spin_mcast_http = QSpinBox()
        self.spin_mcast_http.setRange(1, 65535)
        self.spin_mcast_http.setValue(80)
        self.spin_mcast_cmd = QSpinBox()
        self.spin_mcast_cmd.setRange(1, 65535)
        self.spin_mcast_cmd.setValue(8000)
        self.chk_mcast_dhcp = QCheckBox("Ativar DHCP")
        ports_row.addWidget(QLabel("HTTP:"))
        ports_row.addWidget(self.spin_mcast_http)
        ports_row.addWidget(QLabel("Porta Comando:"))
        ports_row.addWidget(self.spin_mcast_cmd)
        ports_row.addWidget(self.chk_mcast_dhcp)
        ports_row.addStretch()
        form.addRow("Portas / DHCP:", ports_row)

        self.txt_mcast_pass = QLineEdit()
        self.txt_mcast_pass.setEchoMode(QLineEdit.Password)
        self.txt_mcast_pass.setPlaceholderText("Senha do administrador do dispositivo")
        form.addRow("Senha Admin:", self.txt_mcast_pass)

        c_lay.addLayout(form)

        btn_row = QHBoxLayout()
        self.btn_apply_mcast_ip = QPushButton("🚀 Aplicar Novo IP via Multicast (SADP)")
        self.btn_apply_mcast_ip.setObjectName("primaryBtn")
        self.btn_apply_mcast_ip.clicked.connect(self._on_apply_multicast_ip)
        btn_row.addWidget(self.btn_apply_mcast_ip)
        btn_row.addStretch()
        c_lay.addLayout(btn_row)

        lay.addWidget(card)

        self.prog_mcast = QProgressBar()
        self.prog_mcast.setFixedHeight(14)
        self.prog_mcast.setRange(0, 100)
        self.prog_mcast.setValue(0)
        lay.addWidget(self.prog_mcast)

        self.txt_mcast_output = QTextEdit()
        self.txt_mcast_output.setReadOnly(True)
        self.txt_mcast_output.setPlaceholderText("O resultado do comando SADP multicast aparecerá aqui...")
        lay.addWidget(self.txt_mcast_output, 1)

        self.tabs.addTab(tab, "🔧 Alterar IP (Multicast)")

    # ==========================================================================
    # ABA 3: Reset via ISAPI (Completo & Básico) e ONVIF
    # ==========================================================================
    def _build_tab_reset_isapi_onvif(self) -> None:
        p = self._palette
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        cred_card = QFrame()
        cred_card.setObjectName("card")
        cred_lay = QFormLayout(cred_card)
        cred_lay.setContentsMargins(14, 12, 14, 12)
        cred_lay.setSpacing(8)

        target_row = QHBoxLayout()
        self.txt_reset_ip = QLineEdit()
        self.txt_reset_ip.setPlaceholderText("IP da câmera (ex: 192.168.1.64)")
        self.spin_reset_port = QSpinBox()
        self.spin_reset_port.setRange(1, 65535)
        self.spin_reset_port.setValue(80)
        self.chk_reset_https = QCheckBox("HTTPS")
        target_row.addWidget(self.txt_reset_ip, 1)
        target_row.addWidget(QLabel("Porta:"))
        target_row.addWidget(self.spin_reset_port)
        target_row.addWidget(self.chk_reset_https)
        cred_lay.addRow("Alvo (IP / Porta):", target_row)

        auth_row = QHBoxLayout()
        self.txt_reset_user = QLineEdit("admin")
        self.txt_reset_pass = QLineEdit()
        self.txt_reset_pass.setEchoMode(QLineEdit.Password)
        self.txt_reset_pass.setPlaceholderText("Senha atual da câmera")
        auth_row.addWidget(self.txt_reset_user)
        auth_row.addWidget(QLabel("Senha:"))
        auth_row.addWidget(self.txt_reset_pass, 1)
        cred_lay.addRow("Usuário:", auth_row)

        self.txt_reset_xaddrs = QLineEdit()
        self.txt_reset_xaddrs.setPlaceholderText("Opcional (preenchido pelo ONVIF): http://192.168.1.64:80/onvif/device_service")
        cred_lay.addRow("ONVIF XAddrs:", self.txt_reset_xaddrs)

        lay.addWidget(cred_card)

        # 3 Cards de Reset lado a lado
        actions_row = QHBoxLayout()
        actions_row.setSpacing(10)

        # ISAPI Básico
        card_basic = QFrame()
        card_basic.setObjectName("card")
        cb_lay = QVBoxLayout(card_basic)
        cb_lay.setContentsMargins(12, 10, 12, 10)
        lbl_b = QLabel("Reset Básico via ISAPI")
        lbl_b.setStyleSheet(f"font-weight: bold; font-size: 13px; color: {p['accent']}; border: none;")
        cb_lay.addWidget(lbl_b)
        lbl_b_desc = QLabel(
            "PUT /ISAPI/System/factoryReset?mode=basic\n"
            "Restaura configurações gerais mantendo endereço IP, rede e usuários."
        )
        lbl_b_desc.setWordWrap(True)
        lbl_b_desc.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; border: none;")
        cb_lay.addWidget(lbl_b_desc)
        self.btn_isapi_basic = QPushButton("♻️ Reset Básico via ISAPI")
        self.btn_isapi_basic.setObjectName("primaryBtn")
        self.btn_isapi_basic.clicked.connect(lambda: self._on_isapi_reset("basic"))
        cb_lay.addWidget(self.btn_isapi_basic)
        actions_row.addWidget(card_basic, 1)

        # ISAPI Completo
        card_full = QFrame()
        card_full.setObjectName("card")
        cf_lay = QVBoxLayout(card_full)
        cf_lay.setContentsMargins(12, 10, 12, 10)
        lbl_f = QLabel("Reset Completo via ISAPI")
        lbl_f.setStyleSheet(f"font-weight: bold; font-size: 13px; color: {p['danger']}; border: none;")
        cf_lay.addWidget(lbl_f)
        lbl_f_desc = QLabel(
            "PUT /ISAPI/System/factoryReset?mode=full\n"
            "Restaura ao padrão de fábrica total, apagando configurações, senha e endereço IP."
        )
        lbl_f_desc.setWordWrap(True)
        lbl_f_desc.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; border: none;")
        cf_lay.addWidget(lbl_f_desc)
        self.btn_isapi_full = QPushButton("⚠️ Reset Completo via ISAPI")
        self.btn_isapi_full.clicked.connect(lambda: self._on_isapi_reset("full"))
        cf_lay.addWidget(self.btn_isapi_full)
        actions_row.addWidget(card_full, 1)

        # ONVIF Reset
        card_onvif = QFrame()
        card_onvif.setObjectName("card")
        co_lay = QVBoxLayout(card_onvif)
        co_lay.setContentsMargins(12, 10, 12, 10)
        lbl_o = QLabel("Reset via ONVIF")
        lbl_o.setStyleSheet(f"font-weight: bold; font-size: 13px; color: {p['warning']}; border: none;")
        co_lay.addWidget(lbl_o)
        lbl_o_desc = QLabel(
            "SOAP tds:SetSystemFactoryDefault\n"
            "Envia comando padrão ONVIF (Soft = mantém rede; Hard = zera tudo)."
        )
        lbl_o_desc.setWordWrap(True)
        lbl_o_desc.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; border: none;")
        co_lay.addWidget(lbl_o_desc)

        onvif_ctrl = QHBoxLayout()
        self.cmb_onvif_mode = QComboBox()
        self.cmb_onvif_mode.addItems(["Soft", "Hard"])
        self.btn_onvif_reset = QPushButton("📡 Reset via ONVIF")
        self.btn_onvif_reset.clicked.connect(self._on_onvif_reset)
        onvif_ctrl.addWidget(self.cmb_onvif_mode)
        onvif_ctrl.addWidget(self.btn_onvif_reset, 1)
        co_lay.addLayout(onvif_ctrl)
        actions_row.addWidget(card_onvif, 1)

        lay.addLayout(actions_row)

        self.prog_reset = QProgressBar()
        self.prog_reset.setFixedHeight(14)
        self.prog_reset.setRange(0, 100)
        self.prog_reset.setValue(0)
        lay.addWidget(self.prog_reset)

        self.txt_reset_output = QTextEdit()
        self.txt_reset_output.setReadOnly(True)
        self.txt_reset_output.setPlaceholderText("A resposta detalhada ISAPI / ONVIF aparecerá aqui...")
        lay.addWidget(self.txt_reset_output, 1)

        self.tabs.addTab(tab, "♻️ Reset (ISAPI & ONVIF)")

    # ==========================================================================
    # ABA 4: Recuperação de Senha via Protocolo
    # ==========================================================================
    def _build_tab_password_recovery(self) -> None:
        p = self._palette
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        info_card = QFrame()
        info_card.setObjectName("card")
        form = QFormLayout(info_card)
        form.setContentsMargins(14, 12, 14, 12)
        form.setSpacing(8)

        lbl_info = QLabel("Recuperação Oficial de Senha via Protocolo (Processo do Fabricante)")
        lbl_info.setStyleSheet(f"font-size: 13px; font-weight: bold; color: {p['accent']}; border: none;")
        form.addRow(lbl_info)

        self.txt_rec_mac = QLineEdit()
        self.txt_rec_mac.setPlaceholderText("MAC do equipamento (AA:BB:CC:DD:EE:FF)")
        form.addRow("MAC:", self.txt_rec_mac)

        self.txt_rec_serial = QLineEdit()
        self.txt_rec_serial.setPlaceholderText("Número de Série (SN)")
        form.addRow("Serial (SN):", self.txt_rec_serial)

        self.txt_rec_encrypt = QLineEdit()
        self.txt_rec_encrypt.setPlaceholderText("EncryptString retornado via SADP (ou clique em Consultar)")
        form.addRow("EncryptString / Desafio:", self.txt_rec_encrypt)

        step_btns = QHBoxLayout()
        self.btn_rec_query = QPushButton("1. 📡 Consultar EncryptString (SADP)")
        self.btn_rec_query.setObjectName("primaryBtn")
        self.btn_rec_query.clicked.connect(self._on_query_encrypt_string)
        step_btns.addWidget(self.btn_rec_query)

        self.btn_rec_export_xml = QPushButton("2. 💾 Exportar XML Oficial")
        self.btn_rec_export_xml.clicked.connect(lambda: self._on_export_recovery("xml"))
        step_btns.addWidget(self.btn_rec_export_xml)

        self.btn_rec_export_txt = QPushButton("📄 Exportar Dossiê (.txt)")
        self.btn_rec_export_txt.clicked.connect(lambda: self._on_export_recovery("txt"))
        step_btns.addWidget(self.btn_rec_export_txt)
        step_btns.addStretch()
        form.addRow("Coleta & Exportação:", step_btns)

        self.txt_rec_code = QLineEdit()
        self.txt_rec_code.setPlaceholderText("Cole aqui o código/chave oficial recebido do fabricante")
        form.addRow("3. Código Oficial:", self.txt_rec_code)

        apply_row = QHBoxLayout()
        self.txt_rec_newpass = QLineEdit()
        self.txt_rec_newpass.setEchoMode(QLineEdit.Password)
        self.txt_rec_newpass.setPlaceholderText("Nova senha (mín. 8 caracteres)")
        self.btn_rec_apply = QPushButton("✅ Aplicar Código Oficial (SADP)")
        self.btn_rec_apply.clicked.connect(self._on_apply_recovery_code)
        apply_row.addWidget(self.txt_rec_newpass, 1)
        apply_row.addWidget(self.btn_rec_apply)
        form.addRow("Nova Senha:", apply_row)

        lay.addWidget(info_card)

        self.txt_rec_output = QTextEdit()
        self.txt_rec_output.setReadOnly(True)
        self.txt_rec_output.setPlaceholderText("Dados de recuperação e retorno do dispositivo...")
        lay.addWidget(self.txt_rec_output, 1)

        self.tabs.addTab(tab, "🔑 Recuperação de Senha")

    # ==========================================================================
    # ABA 5: Reset ou Regravação via Hardware
    # ==========================================================================
    def _build_tab_hardware_recovery(self) -> None:
        p = self._palette
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        top_card = QFrame()
        top_card.setObjectName("card")
        top_lay = QHBoxLayout(top_card)
        top_lay.setContentsMargins(12, 10, 12, 10)
        top_lay.setSpacing(10)

        lbl_brand = QLabel("Fabricante / Arquitetura:")
        lbl_brand.setStyleSheet("font-weight: bold;")
        top_lay.addWidget(lbl_brand)

        self.cmb_hw_brand = QComboBox()
        self.cmb_hw_brand.addItems(list(HARDWARE_RECOVERY_GUIDES.keys()))
        self.cmb_hw_brand.currentTextChanged.connect(self._on_hw_brand_changed)
        top_lay.addWidget(self.cmb_hw_brand)

        top_lay.addSpacing(12)
        top_lay.addWidget(QLabel("Temporizador Reset Físico:"))
        self.cmb_hw_seconds = QComboBox()
        self.cmb_hw_seconds.addItems(["10s", "15s", "20s", "30s"])
        self.cmb_hw_seconds.setCurrentText("15s")
        top_lay.addWidget(self.cmb_hw_seconds)

        self.btn_hw_timer = QPushButton("⏱️ Iniciar Contagem")
        self.btn_hw_timer.setObjectName("primaryBtn")
        self.btn_hw_timer.clicked.connect(self._on_toggle_hw_timer)
        top_lay.addWidget(self.btn_hw_timer)

        self.lbl_hw_countdown = QLabel("Pronto")
        self.lbl_hw_countdown.setStyleSheet(f"font-weight: bold; color: {p['accent']}; min-width: 90px;")
        top_lay.addWidget(self.lbl_hw_countdown)

        self.prog_hw = QProgressBar()
        self.prog_hw.setFixedHeight(12)
        self.prog_hw.setFixedWidth(140)
        self.prog_hw.setRange(0, 100)
        self.prog_hw.setValue(0)
        self.prog_hw.setTextVisible(False)
        top_lay.addWidget(self.prog_hw)
        top_lay.addStretch()

        lay.addWidget(top_card)

        self.txt_hw_guide = QTextEdit()
        self.txt_hw_guide.setReadOnly(True)
        lay.addWidget(self.txt_hw_guide, 1)

        self.tabs.addTab(tab, "🛠️ Hardware / Regravação")

    # ==========================================================================
    # Lógica de Descoberta & Auto-Preenchimento entre Abas
    # ==========================================================================
    def _make_kpi(self, text: str, bg: str, fg: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setStyleSheet(
            f"background: {bg}; color: {fg}; border: 1px solid {self._palette['border']}; "
            "border-radius: 6px; padding: 4px 10px; font-weight: bold; font-size: 11px;"
        )
        return lbl

    def refresh_interfaces(self, preferred_name: str = "") -> None:
        self.combo_iface.clear()
        self._iface_map.clear()
        try:
            ifaces = get_all_network_interfaces(include_unconfigured=True)
        except Exception:
            ifaces = []

        selected_idx = 0
        for idx, info in enumerate(ifaces):
            name = info.get("name", "")
            ip = info.get("ip", "") or "Sem IPv4"
            prefix = info.get("prefix", "")
            cidr = f"{ip}/{prefix}" if info.get("ip") and prefix else ip
            state = "UP" if info.get("is_up") else "DOWN"
            label = f"{name} — {cidr} ({state})"
            self.combo_iface.addItem(label, name)
            self._iface_map[name] = info
            if preferred_name and name == preferred_name:
                selected_idx = idx
            elif not preferred_name and info.get("is_up") and info.get("ip") and selected_idx == 0:
                selected_idx = idx

        if self.combo_iface.count() > 0:
            self.combo_iface.setCurrentIndex(selected_idx)

    def _current_iface_name(self) -> str:
        if self.combo_iface.count() == 0:
            return ""
        return str(self.combo_iface.currentData() or "")

    def _current_local_ip_prefix(self) -> tuple[str, str]:
        iface_name = self._current_iface_name()
        info = self._iface_map.get(iface_name, {})
        return (info.get("ip", "") or "", info.get("prefix", "24") or "24")

    def start_discovery(self) -> None:
        if self._worker and self._worker.isRunning():
            return

        iface_name = self._current_iface_name()
        local_ip, prefix = self._current_local_ip_prefix()

        self.btn_scan.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.progress_bar.setRange(0, 0)
        self.lbl_status.setText(
            f"Varrendo {iface_name or 'rede local'} (IP local: {local_ip or 'Sem IPv4'} / {prefix})..."
        )

        self._worker = CctvDiscoveryWorker(
            iface_name=iface_name,
            local_ip=local_ip,
            prefix=prefix,
            timeout=2.6,
            enable_sadp=self.chk_proto_sadp.isChecked(),
            enable_onvif=self.chk_proto_onvif.isChecked(),
            enable_dahua=self.chk_proto_dahua.isChecked(),
            parent=self,
        )
        self._worker.progress_updated.connect(self._on_progress)
        self._worker.scan_finished.connect(self._on_scan_finished)
        self._worker.error_occurred.connect(self._on_scan_error)
        self._worker.start()

    def stop_discovery(self) -> None:
        if self._worker and self._worker.isRunning():
            self.lbl_status.setText("Interrompendo varredura...")
            self._worker.stop()
            self._worker.wait(1500)
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress_bar.setRange(0, 100)

    def _on_progress(self, pct: int, msg: str) -> None:
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(max(0, min(100, pct)))
        self.lbl_status.setText(msg)

    def _on_scan_finished(self, devices: List[CctvDevice], warning: str) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)

        self._devices = list(devices or [])
        self._apply_filters()
        self._update_kpis()

        oos_count = sum(1 for d in self._devices if not d.in_subnet)
        base_msg = (
            f"Descoberta concluída: {len(self._devices)} equipamento(s) CFTV encontrado(s)"
            f" ({oos_count} fora da faixa IP local)."
        )
        self.lbl_status.setText(f"{base_msg} | Aviso L2: {warning}" if warning else base_msg)

    def _on_scan_error(self, err: str) -> None:
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.lbl_status.setText(f"Erro na descoberta CFTV: {err}")

    def _update_kpis(self) -> None:
        total = len(self._devices)
        oos = sum(1 for d in self._devices if not d.in_subnet)
        sadp = sum(1 for d in self._devices if "SADP" in d.protocol)
        other = sum(1 for d in self._devices if ("DHDiscover" in d.protocol or "ONVIF" in d.protocol))
        l2_cnt = sum(1 for d in self._devices if d.via_l2_raw)
        self.lbl_kpi_total.setText(f"Total: {total}")
        self.lbl_kpi_oos.setText(f"Fora da Faixa IP: {oos}")
        self.lbl_kpi_sadp.setText(f"SADP: {sadp}")
        self.lbl_kpi_other.setText(f"Dahua / ONVIF: {other}")
        if l2_cnt > 0:
            self.lbl_kpi_l2.setText(f"Capturados em L2 Raw: {l2_cnt}")

    def _apply_filters(self) -> None:
        only_oos = self.chk_out_of_subnet.isChecked()
        q = (self.edit_filter.text() or "").strip().lower()

        filtered: List[CctvDevice] = []
        for dev in self._devices:
            if only_oos and dev.in_subnet:
                continue
            if q:
                blob = " ".join([
                    dev.ip,
                    dev.mask,
                    dev.gateway,
                    dev.mac,
                    dev.vendor,
                    dev.model,
                    dev.serial,
                    dev.firmware,
                    dev.protocol,
                ]).lower()
                if q not in blob:
                    continue
            filtered.append(dev)

        self._filtered_devices = filtered
        self._sort_filtered_in_place()
        self._populate_table()

    def _device_sort_key(self, dev: CctvDevice, col: int):
        if col == 0:
            return (0 if not dev.in_subnet else 1, _ip_sort_tuple(dev.ip))
        if col == 1:
            return (dev.protocol or "").lower()
        if col == 2:
            return _ip_sort_tuple(dev.ip)
        if col == 3:
            return _ip_sort_tuple(dev.mask)
        if col == 4:
            return _ip_sort_tuple(dev.gateway)
        if col == 5:
            return (dev.mac or "").lower()
        if col == 6:
            return (dev.model or dev.vendor or "").lower()
        if col == 7:
            return (dev.serial or "").lower()
        if col == 8:
            return (dev.firmware or "").lower()
        if col == 9:
            return (
                dev.http_port or 0,
                dev.cmd_port or 0,
                1 if dev.dhcp else 0,
                1 if dev.activated else 0,
            )
        return _ip_sort_tuple(dev.ip)

    def _sort_filtered_in_place(self) -> None:
        reverse = self._sort_order == Qt.DescendingOrder
        self._filtered_devices.sort(
            key=lambda d: self._device_sort_key(d, self._sort_col),
            reverse=reverse,
        )

    def sort_devices(self, col: int, order: Optional[Qt.SortOrder] = None) -> None:
        if not (0 <= col < len(CCTV_COLUMN_HEADERS)):
            col = 2
        if order is None:
            order = self._sort_order
        self._sort_col = col
        self._sort_order = order

        hdr = self.table.horizontalHeader()
        hdr.setSortIndicator(self._sort_col, self._sort_order)

        if self.cmb_sort_col.currentIndex() != self._sort_col:
            self.cmb_sort_col.blockSignals(True)
            self.cmb_sort_col.setCurrentIndex(self._sort_col)
            self.cmb_sort_col.blockSignals(False)

        order_lbl = "▲ Crescente" if self._sort_order == Qt.AscendingOrder else "▼ Decrescente"
        self.btn_sort_order.setText(order_lbl)

        self._sort_filtered_in_place()
        self._populate_table()

        order_txt = "Crescente ▲" if self._sort_order == Qt.AscendingOrder else "Decrescente ▼"
        col_name = CCTV_COLUMN_HEADERS[self._sort_col]
        self.lbl_status.setText(f"Classificando por: {col_name} ({order_txt})")

    def _on_table_header_clicked(self, col: int) -> None:
        if col == self._sort_col:
            new_order = Qt.DescendingOrder if self._sort_order == Qt.AscendingOrder else Qt.AscendingOrder
        else:
            new_order = Qt.AscendingOrder
        self.sort_devices(col, new_order)

    def _toggle_sort_order(self) -> None:
        new_order = Qt.DescendingOrder if self._sort_order == Qt.AscendingOrder else Qt.AscendingOrder
        self.sort_devices(self._sort_col, new_order)

    def reset_columns_layout(self) -> None:
        hdr = self.table.horizontalHeader()
        for logical_idx in range(len(CCTV_COLUMN_HEADERS)):
            self.table.setColumnHidden(logical_idx, False)
            cur_visual = hdr.visualIndex(logical_idx)
            if cur_visual != logical_idx:
                hdr.moveSection(cur_visual, logical_idx)
            self.table.setColumnWidth(logical_idx, CCTV_DEFAULT_COL_WIDTHS[logical_idx])
        self.sort_devices(2, Qt.AscendingOrder)

    def _show_header_context_menu(self, pos) -> None:
        hdr = self.table.horizontalHeader()
        menu = QMenu(self)
        try:
            for col_idx, col_name in enumerate(CCTV_COLUMN_HEADERS):
                act = QAction(col_name, menu)
                act.setCheckable(True)
                act.setChecked(not self.table.isColumnHidden(col_idx))
                act.triggered.connect(lambda checked, c=col_idx: self.table.setColumnHidden(c, not checked))
                menu.addAction(act)
            menu.addSeparator()
            act_reset = menu.addAction("↺ Restaurar Colunas Padrão")
            act_reset.triggered.connect(self.reset_columns_layout)
            menu.exec_(hdr.mapToGlobal(pos))
        finally:
            menu.deleteLater()

    def _populate_table(self) -> None:
        self.table.setRowCount(len(self._filtered_devices))
        bold_font = QFont()
        bold_font.setBold(True)

        for row, dev in enumerate(self._filtered_devices):
            if dev.in_subnet:
                status_item = QTableWidgetItem("✅ Na Faixa")
                status_item.setForeground(QColor("#22C55E"))
            else:
                status_item = QTableWidgetItem("⚠️ Fora da Faixa")
                status_item.setForeground(QColor("#F59E0B"))
                status_item.setFont(bold_font)
            status_item.setData(Qt.UserRole, dev)

            proto_txt = f"{dev.protocol} [L2]" if dev.via_l2_raw else dev.protocol
            proto_item = QTableWidgetItem(proto_txt)
            ip_item = QTableWidgetItem(dev.ip or "-")
            ip_item.setFont(bold_font)
            mask_item = QTableWidgetItem(dev.mask or "-")
            gw_item = QTableWidgetItem(dev.gateway or "-")
            mac_item = QTableWidgetItem(dev.mac or "-")
            model_item = QTableWidgetItem(dev.model or dev.vendor or "-")
            sn_item = QTableWidgetItem(dev.serial or "-")
            fw_item = QTableWidgetItem(dev.firmware or "-")

            info_parts = [f"HTTP:{dev.http_port}"]
            if dev.cmd_port:
                info_parts.append(f"CMD:{dev.cmd_port}")
            if dev.dhcp is not None:
                info_parts.append("DHCP" if dev.dhcp else "Static")
            if dev.activated is not None:
                info_parts.append("Ativa" if dev.activated else "Inativa")
            info_item = QTableWidgetItem(" | ".join(info_parts))

            items = [
                status_item,
                proto_item,
                ip_item,
                mask_item,
                gw_item,
                mac_item,
                model_item,
                sn_item,
                fw_item,
                info_item,
            ]
            for col, item in enumerate(items):
                self.table.setItem(row, col, item)

    def _on_table_selection_changed(self) -> None:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if not rows:
            return
        idx = rows[0]
        if not (0 <= idx < len(self._filtered_devices)):
            return
        dev = self._filtered_devices[idx]
        self._selected_device = dev
        self._populate_maintenance_fields(dev)

    def _populate_maintenance_fields(self, dev: CctvDevice) -> None:
        self.lbl_target_banner.setText(
            f"Alvo: {dev.model or dev.vendor or 'Câmera'} | IP: {dev.ip or '-'} | MAC: {dev.mac or '-'} | SN: {dev.serial or '-'}"
        )
        self.txt_mcast_mac.setText(dev.mac or "")
        self.txt_mcast_ip.setText(dev.ip or "")
        if dev.mask:
            self.txt_mcast_mask.setText(dev.mask)
        if dev.gateway:
            self.txt_mcast_gw.setText(dev.gateway)
        if dev.http_port:
            self.spin_mcast_http.setValue(int(dev.http_port))
            self.spin_reset_port.setValue(int(dev.http_port))
        if dev.cmd_port:
            self.spin_mcast_cmd.setValue(int(dev.cmd_port))
        if dev.dhcp is not None:
            self.chk_mcast_dhcp.setChecked(bool(dev.dhcp))

        self.txt_reset_ip.setText(dev.ip or "")
        self.txt_reset_xaddrs.setText(dev.xaddrs.split()[0] if dev.xaddrs else "")

        self.txt_rec_mac.setText(dev.mac or "")
        self.txt_rec_serial.setText(dev.serial or "")
        if dev.encrypt_string:
            self.txt_rec_encrypt.setText(dev.encrypt_string)

    def _selected_devices(self) -> List[CctvDevice]:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if rows:
            return [self._filtered_devices[r] for r in rows if 0 <= r < len(self._filtered_devices)]
        return list(self._filtered_devices)

    def send_to_main_table(self) -> None:
        devs = self._selected_devices()
        if not devs:
            QMessageBox.information(self, "SADP / L2", "Nenhuma câmera listada para enviar à tabela principal.")
            return
        records = [cctv_device_to_host_record(d) for d in devs]
        self.devices_added_to_main.emit(records)
        self.lbl_status.setText(f"{len(records)} dispositivo(s) enviado(s) para a tabela principal.")

    def open_selected_web(self) -> None:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if not rows:
            QMessageBox.information(self, "Abrir Web", "Selecione uma câmera na tabela.")
            return
        dev = self._filtered_devices[rows[0]]
        if not dev.ip:
            return
        if not dev.in_subnet:
            ans = QMessageBox.question(
                self,
                "Câmera Fora da Faixa IP",
                f"A câmera {dev.ip} (máscara {dev.mask or '255.255.255.0'}) está fora da sua sub-rede atual.\n"
                "Use a aba 'Alterar IP (Multicast)' para colocá-la na sua faixa IP ou tente abrir mesmo assim.\n\n"
                "Deseja tentar abrir mesmo assim?",
            )
            if ans != QMessageBox.Yes:
                return
        port = dev.http_port or 80
        scheme = "https" if port == 443 else "http"
        QDesktopServices.openUrl(QUrl(f"{scheme}://{dev.ip}:{port}"))

    def open_rtsp_wall_dialog(self) -> None:
        from ui.rtsp_credentials_dialog import RtspCredentialsDialog
        cams = [
            {
                "ip": d.ip,
                "mac": d.mac,
                "vendor": d.model or d.protocol or "Câmera IP",
                "rtsp_url": f"rtsp://{d.ip}:{d.rtsp_port or 554}/Streaming/Channels/101",
            }
            for d in self._filtered_devices
            if d.ip
        ]
        dlg = RtspCredentialsDialog(self, cameras=cams, is_dark=self.is_dark, initial_tab=2 if cams else 0)
        try:
            dlg.exec_()
        finally:
            dlg.deleteLater()

    def watch_selected_rtsp(self) -> None:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if not rows:
            QMessageBox.information(self, "Assistir RTSP", "Selecione uma ou mais câmeras na tabela.")
            return

        from core.rtsp_credentials_db import resolve_authenticated_rtsp
        from core.onvif_engine import get_onvif_stream_uri, launch_multi_rtsp_wall, launch_video_player

        if len(rows) > 1:
            entries = []
            for r in rows:
                dev = self._filtered_devices[r]
                if not dev.ip:
                    continue
                base = f"rtsp://{dev.ip}:{dev.rtsp_port or 554}/Streaming/Channels/101"
                auth_res = resolve_authenticated_rtsp(
                    ip=dev.ip,
                    base_url=base,
                    mac=dev.mac,
                    vendor=dev.model or dev.protocol,
                    auto_probe=True,
                    substream=True,
                    timeout=0.9,
                )
                entries.append((f"{dev.ip} — {dev.model or 'Câmera'}", auth_res.get("url") or base))
            if not entries:
                return
            screen = QApplication.primaryScreen()
            geo = screen.availableGeometry() if screen else None
            rect = (geo.x(), geo.y(), geo.width(), geo.height()) if geo else (0, 0, 1920, 1080)
            cnt, _ = launch_multi_rtsp_wall(entries, screen_rect=rect, mode="grid", mute=True)
            if cnt == 0:
                from ui.vlc_install_dialog import show_vlc_install_dialog
                show_vlc_install_dialog(self, rtsp_url=entries[0][1], is_dark=self.is_dark)
            return

        dev = self._filtered_devices[rows[0]]
        if not dev.ip:
            return
        url = f"rtsp://{dev.ip}:{dev.rtsp_port or 554}/Streaming/Channels/101"
        try:
            resolved = get_onvif_stream_uri(dev.ip)
            if resolved:
                url = resolved
        except Exception:
            pass
        auth_res = resolve_authenticated_rtsp(
            ip=dev.ip,
            base_url=url,
            mac=dev.mac,
            vendor=dev.model or dev.protocol,
            auto_probe=True,
            timeout=0.9,
        )
        if auth_res.get("url"):
            url = auth_res["url"]
        if auth_res.get("status_code") == 401 and not auth_res.get("authenticated"):
            from ui.rtsp_credentials_dialog import QuickCameraCredDialog
            cred_dlg = QuickCameraCredDialog(
                self, ip=dev.ip, mac=dev.mac, vendor=dev.model or dev.protocol, rtsp_url=url, is_dark=self.is_dark
            )
            try:
                if cred_dlg.exec_() == QDialog.Accepted and cred_dlg.result_url:
                    url = cred_dlg.result_url
            finally:
                cred_dlg.deleteLater()

        title = f"Câmera IP {dev.ip} — IP Scan IGT"
        launched = launch_video_player(url, title=title)
        if not launched:
            from ui.vlc_install_dialog import show_vlc_install_dialog
            show_vlc_install_dialog(self, rtsp_url=url, is_dark=self.is_dark)

    def _show_table_context_menu(self, pos: QPoint) -> None:
        row = self.table.rowAt(pos.y())
        if row < 0 or row >= len(self._filtered_devices):
            return
        selected_rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if row not in selected_rows:
            self.table.selectRow(row)
        dev = self._filtered_devices[row]

        menu = QMenu(self)
        a_copy_rtsp = menu.addAction("📋 Copiar Endereço RTSP")
        a_watch = menu.addAction("🎬 Assistir RTSP (VLC / Grade)" if len(selected_rows) > 1 else "🎬 Assistir RTSP (VLC)")
        a_cred = menu.addAction("🔑 Definir Senha RTSP desta Câmera...")
        a_wall = menu.addAction("📺 Mosaico Multi-Câmeras / Banco de Senhas...")
        menu.addSeparator()
        a_web = menu.addAction("🌐 Abrir Web (HTTP)")
        a_send = menu.addAction("➕ Enviar p/ Tabela Principal")
        menu.addSeparator()
        a_copy_ip = menu.addAction("📋 Copiar IP")
        a_copy_mac = menu.addAction("📋 Copiar MAC")
        a_copy_csv = menu.addAction("📄 Copiar CSV")

        try:
            act = menu.exec_(self.table.viewport().mapToGlobal(pos))
        finally:
            menu.deleteLater()

        if act == a_copy_rtsp:
            self.copy_selected_rtsp()
        elif act == a_watch:
            self.watch_selected_rtsp()
        elif act == a_cred:
            from ui.rtsp_credentials_dialog import QuickCameraCredDialog
            dlg = QuickCameraCredDialog(
                self, ip=dev.ip, mac=dev.mac, vendor=dev.model or dev.protocol,
                rtsp_url=f"rtsp://{dev.ip}:{dev.rtsp_port or 554}/Streaming/Channels/101", is_dark=self.is_dark
            )
            try:
                dlg.exec_()
            finally:
                dlg.deleteLater()
        elif act == a_wall:
            self.open_rtsp_wall_dialog()
        elif act == a_web:
            self.open_selected_web()
        elif act == a_send:
            self.send_to_main_table()
        elif act == a_copy_ip:
            QApplication.clipboard().setText(dev.ip)
            self.lbl_status.setText(f"IP copiado: {dev.ip}")
        elif act == a_copy_mac:
            QApplication.clipboard().setText(dev.mac)
            self.lbl_status.setText(f"MAC copiado: {dev.mac}")
        elif act == a_copy_csv:
            self.copy_all_csv()

    def copy_selected_rtsp(self) -> None:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if not rows:
            QMessageBox.information(self, "Copiar RTSP", "Selecione uma câmera na tabela.")
            return
        dev = self._filtered_devices[rows[0]]
        if not dev.ip:
            return
        url = f"rtsp://{dev.ip}:{dev.rtsp_port or 554}/Streaming/Channels/101"
        masked = url
        try:
            from core.rtsp_credentials_db import resolve_authenticated_rtsp, strip_rtsp_credentials
            auth_res = resolve_authenticated_rtsp(
                ip=dev.ip, base_url=url, mac=dev.mac, vendor=dev.model or dev.protocol, auto_probe=False
            )
            if auth_res.get("url"):
                url = auth_res["url"]
                masked = auth_res.get("masked_url") or strip_rtsp_credentials(url, mask=True)
        except Exception:
            pass
        QApplication.clipboard().setText(url)
        self.lbl_status.setText(f"RTSP copiado: {masked}")

    def copy_all_csv(self) -> None:
        if not self._filtered_devices:
            QMessageBox.information(self, "Copiar CSV", "Não há dispositivos para exportar.")
            return
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Status", "Protocolo", "IP", "Mascara", "Gateway", "MAC", "Modelo", "Serial", "Firmware", "HTTP", "CMD", "DHCP", "Ativada"])
        for d in self._filtered_devices:
            writer.writerow([
                "Na Faixa" if d.in_subnet else "Fora da Faixa",
                d.protocol,
                d.ip,
                d.mask,
                d.gateway,
                d.mac,
                d.model,
                d.serial,
                d.firmware,
                d.http_port,
                d.cmd_port,
                d.dhcp,
                d.activated,
            ])
        QApplication.clipboard().setText(buf.getvalue())
        self.lbl_status.setText(f"CSV com {len(self._filtered_devices)} dispositivo(s) copiado para a área de transferência.")

    # ==========================================================================
    # Execução de Operações de Manutenção
    # ==========================================================================
    def _run_maintenance_worker(
        self,
        action: str,
        kwargs: dict,
        prog_bar: QProgressBar,
        out_box: QTextEdit,
    ) -> None:
        if self._maint_worker and self._maint_worker.isRunning():
            QMessageBox.warning(self, "Operação em Andamento", "Aguarde a conclusão da operação atual.")
            return

        prog_bar.setValue(10)
        out_box.append(f"▶ Iniciando operação '{action}'...")
        self._maint_worker = CctvMaintenanceWorker(action=action, kwargs=kwargs, parent=self)
        self._maint_worker.progress_changed.connect(lambda pct, _msg: prog_bar.setValue(pct))
        self._maint_worker.finished_result.connect(
            lambda res: self._on_maintenance_finished(res, prog_bar, out_box)
        )
        self._maint_worker.start()

    def _on_maintenance_finished(
        self,
        res: CameraOpResult,
        prog_bar: QProgressBar,
        out_box: QTextEdit,
    ) -> None:
        prog_bar.setValue(100)
        tag = "✅ OK" if res.ok else "❌ FALHA"
        out_box.append(f"[{tag}] [{res.protocol}] {res.message}")
        if res.raw_response:
            out_box.append(f"--- Resposta ---\n{res.raw_response[:1200]}\n")

        if res.operation == "getencryptstring" and res.ok:
            enc = res.extra.get("EncryptString") or res.extra.get("Encrypt") or ""
            if enc:
                self.txt_rec_encrypt.setText(enc)
            if res.extra.get("DeviceSN") and not self.txt_rec_serial.text().strip():
                self.txt_rec_serial.setText(res.extra["DeviceSN"])

        if res.ok:
            QMessageBox.information(self, f"{res.protocol} — Sucesso", res.message)
        else:
            QMessageBox.warning(self, f"{res.protocol} — Atenção", res.message)

    def _on_apply_multicast_ip(self) -> None:
        iface_name = self._current_iface_name()
        local_ip, _ = self._current_local_ip_prefix()
        kwargs = {
            "mac": self.txt_mcast_mac.text().strip(),
            "new_ip": self.txt_mcast_ip.text().strip(),
            "new_mask": self.txt_mcast_mask.text().strip(),
            "new_gateway": self.txt_mcast_gw.text().strip(),
            "password": self.txt_mcast_pass.text(),
            "http_port": self.spin_mcast_http.value(),
            "cmd_port": self.spin_mcast_cmd.value(),
            "dhcp": self.chk_mcast_dhcp.isChecked(),
            "local_ip": local_ip,
            "iface_name": iface_name,
        }
        self._run_maintenance_worker("sadp_ip", kwargs, self.prog_mcast, self.txt_mcast_output)

    def _on_isapi_reset(self, mode: str) -> None:
        ip = self.txt_reset_ip.text().strip()
        if not ip:
            QMessageBox.warning(self, "ISAPI Reset", "Informe o endereço IP da câmera.")
            return

        if mode == "full":
            ans = QMessageBox.question(
                self,
                "Confirmar Reset Completo (ISAPI)",
                f"ATENÇÃO: O Reset Completo em {ip} restaurará o padrão de fábrica TOTAL "
                "(apagando senha, usuários, configurações e endereço IP).\n\nDeseja continuar?",
                QMessageBox.Yes | QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                return

        kwargs = {
            "ip": ip,
            "port": self.spin_reset_port.value(),
            "username": self.txt_reset_user.text().strip() or "admin",
            "password": self.txt_reset_pass.text(),
            "use_https": self.chk_reset_https.isChecked(),
        }
        action = "isapi_full" if mode == "full" else "isapi_basic"
        self._run_maintenance_worker(action, kwargs, self.prog_reset, self.txt_reset_output)

    def _on_onvif_reset(self) -> None:
        ip = self.txt_reset_ip.text().strip()
        xaddrs = self.txt_reset_xaddrs.text().strip()
        if not ip and not xaddrs:
            QMessageBox.warning(self, "ONVIF Reset", "Informe o IP ou a URL XAddrs ONVIF da câmera.")
            return

        fd_mode = self.cmb_onvif_mode.currentText()
        if fd_mode == "Hard":
            ans = QMessageBox.question(
                self,
                "Confirmar Reset Hard via ONVIF",
                f"O comando ONVIF SetSystemFactoryDefault (Hard) em {ip or xaddrs} "
                "restaurará TODOS os parâmetros de fábrica (inclusive rede).\n\nDeseja continuar?",
                QMessageBox.Yes | QMessageBox.No,
            )
            if ans != QMessageBox.Yes:
                return

        kwargs = {
            "ip": ip,
            "factory_default": fd_mode,
            "port": self.spin_reset_port.value(),
            "xaddrs": xaddrs,
            "username": self.txt_reset_user.text().strip() or "admin",
            "password": self.txt_reset_pass.text(),
        }
        self._run_maintenance_worker("onvif_reset", kwargs, self.prog_reset, self.txt_reset_output)

    def _on_query_encrypt_string(self) -> None:
        mac = self.txt_rec_mac.text().strip()
        if not mac:
            QMessageBox.warning(self, "Recuperação de Senha", "Informe o endereço MAC do equipamento.")
            return
        iface_name = self._current_iface_name()
        local_ip, _ = self._current_local_ip_prefix()
        dummy_prog = QProgressBar()
        self._run_maintenance_worker(
            "sadp_get_encrypt",
            {"mac": mac, "local_ip": local_ip, "iface_name": iface_name},
            dummy_prog,
            self.txt_rec_output,
        )

    def _build_device_for_recovery(self) -> CctvDevice:
        base = self._selected_device
        if base is not None:
            dev = CctvDevice(
                mac=self.txt_rec_mac.text().strip() or base.mac,
                ip=base.ip,
                mask=base.mask,
                gateway=base.gateway,
                vendor=base.vendor,
                model=base.model,
                serial=self.txt_rec_serial.text().strip() or base.serial,
                firmware=base.firmware,
                protocol=base.protocol,
                boot_time=base.boot_time,
                encrypt_string=self.txt_rec_encrypt.text().strip() or base.encrypt_string,
                reset_ability=base.reset_ability,
                sadp_fields=dict(base.sadp_fields),
            )
            return dev
        return CctvDevice(
            mac=self.txt_rec_mac.text().strip(),
            serial=self.txt_rec_serial.text().strip(),
            encrypt_string=self.txt_rec_encrypt.text().strip(),
        )

    def _on_export_recovery(self, fmt: str) -> None:
        dev = self._build_device_for_recovery()
        ext = "xml" if fmt == "xml" else "txt"
        default_name = f"recuperacao_{dev.serial or dev.mac.replace(':', '') or 'camera'}.{ext}"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Salvar Arquivo de Recuperação",
            default_name,
            f"Arquivos {ext.upper()} (*.{ext});;Todos (*.*)",
        )
        if not path:
            return
        res = export_recovery_bundle(dev, path, encrypt_string=self.txt_rec_encrypt.text().strip(), fmt=fmt)
        self.txt_rec_output.append(f"[{'✅ OK' if res.ok else '❌ ERRO'}] {res.message}")
        if res.ok:
            QMessageBox.information(self, "Exportação Concluída", res.message)
        else:
            QMessageBox.warning(self, "Erro", res.message)

    def _on_apply_recovery_code(self) -> None:
        iface_name = self._current_iface_name()
        local_ip, _ = self._current_local_ip_prefix()
        dummy_prog = QProgressBar()
        self._run_maintenance_worker(
            "sadp_apply_reset",
            {
                "mac": self.txt_rec_mac.text().strip(),
                "reset_key": self.txt_rec_code.text().strip(),
                "new_password": self.txt_rec_newpass.text(),
                "local_ip": local_ip,
                "iface_name": iface_name,
            },
            dummy_prog,
            self.txt_rec_output,
        )

    # ==========================================================================
    # Aba 5: Guia de Hardware & Temporizador Físico
    # ==========================================================================
    def _on_hw_brand_changed(self, brand_name: str) -> None:
        guide = HARDWARE_RECOVERY_GUIDES.get(brand_name)
        if not guide:
            return
        self.cmb_hw_seconds.setCurrentText(f"{guide.get('default_hold_seconds', 15)}s")
        sections = [
            ("1. Reset pelo Botão Físico", guide["physical_button_steps"]),
            ("2. Reset via Jumpers / Pads na Placa (PCB)", guide["board_jumper_steps"]),
            (f"3. Regravação via TFTP (IP sugerido no PC: {guide['tftp_pc_ip']})", guide["tftp_recovery_steps"]),
            ("4. Console UART / Regravação Direta de Memória SPI Flash", guide["spi_uart_steps"]),
        ]
        html = [f"<h3>{brand_name}</h3>"]
        for title, items in sections:
            html.append(f"<p><b>{title}</b></p><ol>")
            for step in items:
                html.append(f"<li>{step}</li>")
            html.append("</ol>")
        self.txt_hw_guide.setHtml("".join(html))

    def _on_toggle_hw_timer(self) -> None:
        if self._hw_timer.isActive():
            self._hw_timer.stop()
            self.btn_hw_timer.setText("⏱️ Iniciar Contagem")
            self.lbl_hw_countdown.setText("Cancelado")
            self.prog_hw.setValue(0)
            return

        secs = int(self.cmb_hw_seconds.currentText().rstrip("s"))
        self._hw_total_sec = secs
        self._hw_remaining_sec = secs
        self.btn_hw_timer.setText("⏹️ Parar Contagem")
        self.lbl_hw_countdown.setText(f"Segure: {secs}s")
        self.prog_hw.setValue(0)
        self._hw_timer.start()

    def _on_hw_timer_tick(self) -> None:
        self._hw_remaining_sec -= 1
        elapsed = self._hw_total_sec - max(0, self._hw_remaining_sec)
        pct = int((elapsed / max(1, self._hw_total_sec)) * 100)
        self.prog_hw.setValue(pct)
        if self._hw_remaining_sec <= 0:
            self._hw_timer.stop()
            self.btn_hw_timer.setText("⏱️ Iniciar Contagem")
            self.lbl_hw_countdown.setText("✅ Solte o botão!")
            self.prog_hw.setValue(100)
        else:
            self.lbl_hw_countdown.setText(f"Segure: {self._hw_remaining_sec}s")

    # ==========================================================================
    # Cleanup
    # ==========================================================================
    def _cleanup_workers(self) -> None:
        if hasattr(self, "_auto_start_timer") and self._auto_start_timer is not None:
            self._auto_start_timer.stop()
        if hasattr(self, "_hw_timer") and self._hw_timer is not None:
            self._hw_timer.stop()
        if self._worker and self._worker.isRunning():
            self._worker.stop()
            self._worker.wait(2000)
        if self._maint_worker and self._maint_worker.isRunning():
            self._maint_worker.wait(2000)

    def closeEvent(self, event) -> None:
        self._cleanup_workers()
        super().closeEvent(event)

    def reject(self) -> None:
        self._cleanup_workers()
        super().reject()
