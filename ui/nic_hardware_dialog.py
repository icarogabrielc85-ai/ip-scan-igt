#!/usr/bin/env python3
"""
Painel e Diálogo de Inspeção Completa de Hardware da Placa de Rede (NIC Hardware Inspector) — IP Scan IGT.

Exibe todas as informações de hardware, chipset, marca, modelo OEM, formato físico,
tamanho de conector/slot, barramento PCIe/USB, driver, firmware, capacidades,
modos de link, offloads de hardware, ring buffers, configuração de rede e telemetria ao vivo.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple

from PyQt5.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.nic_hardware_engine import (
    format_bytes_human,
    format_nic_report_text,
    format_rate_human,
    get_all_nic_hardware_info,
    get_nic_live_stats,
)


class _NicScanWorker(QThread):
    """Coleta informações detalhadas de todas as NICs em background para manter a UI fluida."""
    finished_data = pyqtSignal(list)

    def __init__(self, include_loopback: bool = False):
        super().__init__()
        self.include_loopback = include_loopback

    def run(self):
        try:
            data = get_all_nic_hardware_info(include_loopback=self.include_loopback)
        except Exception:
            data = []
        self.finished_data.emit(data)


class NicHardwareWidget(QWidget):
    """
    Widget reutilizável do Dossiê Completo de Placas de Rede.
    Pode ser embutido diretamente na aba 'Placa de Rede' da tela principal
    ou exibido em janela dedicada (NicHardwareDialog).
    """
    popout_requested = pyqtSignal(str)

    def __init__(
        self,
        parent=None,
        is_dark: bool = False,
        preferred_iface: str = "",
        embedded: bool = False,
        auto_load: bool = True,
    ):
        super().__init__(parent)
        self.is_dark = is_dark
        self.preferred_iface = preferred_iface
        self.embedded = embedded
        self._nics: List[Dict[str, Any]] = []
        self._selected_iface: str = preferred_iface
        self._worker: Optional[_NicScanWorker] = None
        self._loaded_once = False
        self._prev_stats: Dict[str, Tuple[float, Dict[str, int]]] = {}

        # Live telemetry timer (only active while widget is visible)
        self._live_timer = QTimer(self)
        self._live_timer.setInterval(2000)
        self._live_timer.timeout.connect(self._poll_live_stats)

        self._init_palette()
        self._init_ui()
        self._apply_styles()

        if auto_load:
            self.refresh_nics(preferred_iface=preferred_iface)

    def _init_palette(self):
        if self.is_dark:
            self.c_bg = "#0b1120"
            self.c_panel = "#111827"
            self.c_card = "#162032"
            self.c_card_alt = "#0f172a"
            self.c_border = "#1e293b"
            self.c_border_hi = "#334155"
            self.c_text = "#f8fafc"
            self.c_sub = "#94a3b8"
            self.c_muted = "#64748b"
            self.c_accent = "#38bdf8"
            self.c_accent_bg = "rgba(56, 189, 248, 0.14)"
            self.c_green = "#34d399"
            self.c_green_bg = "rgba(16, 185, 129, 0.16)"
            self.c_purple = "#c084fc"
            self.c_purple_bg = "rgba(192, 132, 252, 0.14)"
            self.c_amber = "#fbbf24"
            self.c_amber_bg = "rgba(245, 158, 11, 0.16)"
            self.c_red = "#f87171"
            self.c_red_bg = "rgba(239, 68, 68, 0.16)"
        else:
            self.c_bg = "#e8e8e8"
            self.c_panel = "#efefef"
            self.c_card = "#f8fafc"
            self.c_card_alt = "#f1f5f9"
            self.c_border = "#cbd5e1"
            self.c_border_hi = "#94a3b8"
            self.c_text = "#0f172a"
            self.c_sub = "#475569"
            self.c_muted = "#64748b"
            self.c_accent = "#0284c7"
            self.c_accent_bg = "#e0f2fe"
            self.c_green = "#15803d"
            self.c_green_bg = "#dcfce7"
            self.c_purple = "#7e22ce"
            self.c_purple_bg = "#f3e8ff"
            self.c_amber = "#b45309"
            self.c_amber_bg = "#fef3c7"
            self.c_red = "#b91c1c"
            self.c_red_bg = "#fee2e2"

    def _init_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        self.splitter = QSplitter(Qt.Horizontal)
        self.splitter.setHandleWidth(5)

        # --- LEFT SIDEBAR: Interface list ---
        self.sidebar = QFrame()
        self.sidebar.setObjectName("nicSidebar")
        self.sidebar.setMinimumWidth(240)
        self.sidebar.setMaximumWidth(330)
        side_lay = QVBoxLayout(self.sidebar)
        side_lay.setContentsMargins(8, 8, 8, 8)
        side_lay.setSpacing(6)

        side_hdr = QHBoxLayout()
        side_hdr.setSpacing(6)
        self.lbl_side_title = QLabel("🖧 Placas de Rede")
        self.lbl_side_title.setStyleSheet("font-weight: bold; font-size: 13px; border: none; background: transparent;")
        side_hdr.addWidget(self.lbl_side_title)

        self.lbl_nic_count = QLabel("0")
        self.lbl_nic_count.setObjectName("nicCountBadge")
        side_hdr.addWidget(self.lbl_nic_count)
        side_hdr.addStretch()

        self.btn_side_refresh = QPushButton("🔄")
        self.btn_side_refresh.setObjectName("nicSmallBtn")
        self.btn_side_refresh.setFixedSize(26, 24)
        self.btn_side_refresh.setCursor(Qt.PointingHandCursor)
        self.btn_side_refresh.setToolTip("Recarregar hardware de todas as placas de rede")
        self.btn_side_refresh.clicked.connect(lambda: self.refresh_nics(preferred_iface=self._selected_iface))
        side_hdr.addWidget(self.btn_side_refresh)
        side_lay.addLayout(side_hdr)

        self.nic_list = QListWidget()
        self.nic_list.setObjectName("nicList")
        self.nic_list.setSpacing(3)
        self.nic_list.currentRowChanged.connect(self._on_nic_row_changed)
        side_lay.addWidget(self.nic_list, 1)

        self.lbl_side_hint = QLabel("Selecione uma placa para ver chipset, formato, barramento, driver e capacidades.")
        self.lbl_side_hint.setWordWrap(True)
        self.lbl_side_hint.setStyleSheet("font-size: 10px; border: none; background: transparent;")
        side_lay.addWidget(self.lbl_side_hint)

        self.splitter.addWidget(self.sidebar)

        # --- RIGHT AREA: Hero + KPIs + Sub-tabs ---
        right_panel = QWidget()
        right_lay = QVBoxLayout(right_panel)
        right_lay.setContentsMargins(2, 0, 0, 0)
        right_lay.setSpacing(8)

        # Hero Card
        self.hero_card = QFrame()
        self.hero_card.setObjectName("nicHeroCard")
        hero_lay = QHBoxLayout(self.hero_card)
        hero_lay.setContentsMargins(12, 10, 12, 10)
        hero_lay.setSpacing(10)

        self.lbl_hero_icon = QLabel("🖧")
        self.lbl_hero_icon.setStyleSheet("font-size: 28px; border: none; background: transparent;")
        hero_lay.addWidget(self.lbl_hero_icon)

        hero_text = QVBoxLayout()
        hero_text.setSpacing(2)

        hero_top = QHBoxLayout()
        hero_top.setSpacing(8)
        self.lbl_hero_name = QLabel("Carregando placas de rede...")
        self.lbl_hero_name.setObjectName("nicHeroTitle")
        self.lbl_hero_name.setWordWrap(True)
        hero_top.addWidget(self.lbl_hero_name, 1)

        self.lbl_hero_iface = QLabel("—")
        self.lbl_hero_iface.setObjectName("nicIfacePill")
        hero_top.addWidget(self.lbl_hero_iface)

        self.lbl_hero_status = QLabel("—")
        self.lbl_hero_status.setObjectName("nicStatusPill")
        hero_top.addWidget(self.lbl_hero_status)
        hero_text.addLayout(hero_top)

        self.lbl_hero_sub = QLabel("Coletando chipset, barramento, formato físico e capacidades...")
        self.lbl_hero_sub.setObjectName("nicHeroSub")
        self.lbl_hero_sub.setWordWrap(True)
        hero_text.addWidget(self.lbl_hero_sub)

        hero_lay.addLayout(hero_text, 1)

        # Quick Actions on right of Hero
        act_col = QHBoxLayout()
        act_col.setSpacing(5)

        self.btn_copy = QPushButton("📋 Copiar")
        self.btn_copy.setObjectName("nicActionBtn")
        self.btn_copy.setFixedHeight(28)
        self.btn_copy.setCursor(Qt.PointingHandCursor)
        self.btn_copy.setToolTip("Copiar dossiê completo da placa para a área de transferência")
        self.btn_copy.clicked.connect(self.copy_report)
        act_col.addWidget(self.btn_copy)

        self.btn_export_json = QPushButton("💾 JSON")
        self.btn_export_json.setObjectName("nicActionBtn")
        self.btn_export_json.setFixedHeight(28)
        self.btn_export_json.setCursor(Qt.PointingHandCursor)
        self.btn_export_json.setToolTip("Exportar todas as informações desta placa em JSON")
        self.btn_export_json.clicked.connect(self.export_json)
        act_col.addWidget(self.btn_export_json)

        self.btn_popout = QPushButton("↗ Janela")
        self.btn_popout.setObjectName("nicActionBtn")
        self.btn_popout.setFixedHeight(28)
        self.btn_popout.setCursor(Qt.PointingHandCursor)
        self.btn_popout.setToolTip("Abrir o Dossiê da Placa de Rede em janela dedicada maximizável")
        self.btn_popout.clicked.connect(lambda: self.popout_requested.emit(self._selected_iface))
        self.btn_popout.setVisible(self.embedded)
        act_col.addWidget(self.btn_popout)

        hero_lay.addLayout(act_col)
        right_lay.addWidget(self.hero_card)

        # Bottleneck / Warning Banner (hidden unless warning exists)
        self.warn_card = QFrame()
        self.warn_card.setObjectName("nicWarnCard")
        warn_lay = QHBoxLayout(self.warn_card)
        warn_lay.setContentsMargins(10, 6, 10, 6)
        self.lbl_warn = QLabel("")
        self.lbl_warn.setWordWrap(True)
        self.lbl_warn.setStyleSheet("font-size: 11px; font-weight: 600; border: none; background: transparent;")
        warn_lay.addWidget(self.lbl_warn)
        self.warn_card.setVisible(False)
        right_lay.addWidget(self.warn_card)

        # 4 KPI Summary Cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.kpi_chipset = self._make_kpi_card("CHIPSET & MARCA")
        self.kpi_bus = self._make_kpi_card("FORMATO & BARRAMENTO")
        self.kpi_speed = self._make_kpi_card("LINK & CAPACIDADE")
        self.kpi_net = self._make_kpi_card("REDE & MAC")
        kpi_row.addWidget(self.kpi_chipset)
        kpi_row.addWidget(self.kpi_bus)
        kpi_row.addWidget(self.kpi_speed)
        kpi_row.addWidget(self.kpi_net)
        right_lay.addLayout(kpi_row)

        # 3 Detail Sub-tabs
        self.detail_tabs = QTabWidget()
        self.detail_tabs.setObjectName("nicDetailTabs")

        self.tab_hw_container, self.tab_hw_layout = self._make_scroll_tab()
        self.tab_cap_container, self.tab_cap_layout = self._make_scroll_tab()
        self.tab_net_container, self.tab_net_layout = self._make_scroll_tab()

        self.detail_tabs.addTab(self.tab_hw_container, "🖥️ Hardware, Chipset & Formato")
        self.detail_tabs.addTab(self.tab_cap_container, "⚡ Capacidades, Link & Offloads")
        self.detail_tabs.addTab(self.tab_net_container, "🌐 Rede & Telemetria ao Vivo")
        right_lay.addWidget(self.detail_tabs, 1)

        self.splitter.addWidget(right_panel)
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setSizes([265, 860])

        root.addWidget(self.splitter, 1)

        # Live telemetry label refs (populated when rendering tab 3)
        self._live_labels: Dict[str, QLabel] = {}

    def _make_scroll_tab(self) -> Tuple[QScrollArea, QVBoxLayout]:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(6, 8, 6, 10)
        lay.setSpacing(10)
        scroll.setWidget(inner)
        return scroll, lay

    def _make_kpi_card(self, title: str) -> QFrame:
        card = QFrame()
        card.setObjectName("nicKpiCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(10, 7, 10, 7)
        lay.setSpacing(2)

        lbl_t = QLabel(title)
        lbl_t.setObjectName("kpiTitle")
        lbl_v = QLabel("—")
        lbl_v.setObjectName("kpiVal")
        lbl_v.setWordWrap(True)
        lbl_s = QLabel("")
        lbl_s.setObjectName("kpiSub")
        lbl_s.setWordWrap(True)

        lay.addWidget(lbl_t)
        lay.addWidget(lbl_v)
        lay.addWidget(lbl_s)
        return card

    def _set_kpi(self, card: QFrame, val: str, sub: str = "", accent: Optional[str] = None):
        lbl_v = card.findChild(QLabel, "kpiVal")
        lbl_s = card.findChild(QLabel, "kpiSub")
        if lbl_v:
            lbl_v.setText(val or "—")
            if accent:
                lbl_v.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {accent}; border: none; background: transparent;")
            else:
                lbl_v.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {self.c_text}; border: none; background: transparent;")
        if lbl_s:
            lbl_s.setText(sub or "")
            lbl_s.setVisible(bool(sub))

    def _apply_styles(self):
        self.setStyleSheet(f"""
            QWidget {{
                color: {self.c_text};
            }}
            QFrame#nicSidebar {{
                background-color: {self.c_panel};
                border: 1px solid {self.c_border};
                border-radius: 8px;
            }}
            QLabel#nicCountBadge {{
                background-color: {self.c_accent_bg};
                color: {self.c_accent};
                border-radius: 9px;
                padding: 1px 8px;
                font-size: 11px;
                font-weight: bold;
            }}
            QListWidget#nicList {{
                background-color: {self.c_card_alt};
                border: 1px solid {self.c_border};
                border-radius: 6px;
                padding: 4px;
                outline: none;
            }}
            QListWidget#nicList::item {{
                background-color: {self.c_card};
                border: 1px solid {self.c_border};
                border-radius: 6px;
                padding: 7px 8px;
                margin-bottom: 3px;
                color: {self.c_text};
            }}
            QListWidget#nicList::item:hover {{
                border-color: {self.c_accent};
            }}
            QListWidget#nicList::item:selected {{
                background-color: {self.c_accent_bg};
                border: 1px solid {self.c_accent};
                color: {self.c_text};
            }}
            QFrame#nicHeroCard {{
                background-color: {self.c_card};
                border: 1px solid {self.c_border};
                border-left: 4px solid {self.c_accent};
                border-radius: 8px;
            }}
            QLabel#nicHeroTitle {{
                font-size: 15px;
                font-weight: 700;
                color: {self.c_text};
                border: none;
                background: transparent;
            }}
            QLabel#nicHeroSub {{
                font-size: 11px;
                color: {self.c_sub};
                border: none;
                background: transparent;
            }}
            QLabel#nicIfacePill {{
                background-color: {self.c_accent_bg};
                color: {self.c_accent};
                border: 1px solid {self.c_accent};
                border-radius: 10px;
                padding: 2px 9px;
                font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
                font-size: 11px;
                font-weight: bold;
            }}
            QFrame#nicWarnCard {{
                background-color: {self.c_amber_bg};
                border: 1px solid {self.c_amber};
                border-left: 4px solid {self.c_amber};
                border-radius: 6px;
            }}
            QFrame#nicKpiCard {{
                background-color: {self.c_card};
                border: 1px solid {self.c_border};
                border-radius: 7px;
            }}
            QLabel#kpiTitle {{
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.4px;
                color: {self.c_muted};
                border: none;
                background: transparent;
            }}
            QLabel#kpiVal {{
                font-size: 13px;
                font-weight: 700;
                color: {self.c_text};
                border: none;
                background: transparent;
            }}
            QLabel#kpiSub {{
                font-size: 10px;
                color: {self.c_sub};
                border: none;
                background: transparent;
            }}
            QFrame#nicSectionCard {{
                background-color: {self.c_card};
                border: 1px solid {self.c_border};
                border-radius: 7px;
            }}
            QLabel#nicSectionTitle {{
                font-size: 12px;
                font-weight: 700;
                color: {self.c_accent};
                border: none;
                background: transparent;
            }}
            QPushButton#nicActionBtn, QPushButton#nicSmallBtn {{
                background-color: {self.c_panel};
                color: {self.c_text};
                border: 1px solid {self.c_border_hi};
                border-radius: 5px;
                padding: 3px 10px;
                font-size: 11px;
                font-weight: 600;
            }}
            QPushButton#nicActionBtn:hover, QPushButton#nicSmallBtn:hover {{
                border-color: {self.c_accent};
                background-color: {self.c_accent_bg};
            }}
            QTabWidget#nicDetailTabs::pane {{
                border: 1px solid {self.c_border};
                border-radius: 6px;
                background-color: {self.c_panel};
            }}
            QTabWidget#nicDetailTabs QTabBar::tab {{
                background-color: {self.c_card_alt};
                color: {self.c_sub};
                border: 1px solid {self.c_border};
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                padding: 6px 14px;
                margin-right: 3px;
                font-size: 11px;
                font-weight: 600;
            }}
            QTabWidget#nicDetailTabs QTabBar::tab:selected {{
                background-color: {self.c_card};
                color: {self.c_accent};
                border-color: {self.c_accent};
            }}
        """)
        self.lbl_side_hint.setStyleSheet(f"font-size: 10px; color: {self.c_muted}; border: none; background: transparent;")
        self.lbl_warn.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {self.c_amber}; border: none; background: transparent;")

    def apply_theme(self, is_dark: bool):
        self.is_dark = is_dark
        self._init_palette()
        self._apply_styles()
        current = self.get_selected_nic()
        if current:
            self._render_nic(current)

    def ensure_loaded(self, preferred_iface: str = ""):
        if not self._loaded_once:
            self.refresh_nics(preferred_iface=preferred_iface or self._selected_iface)
        elif preferred_iface:
            self.select_interface(preferred_iface)
        if self.isVisible() and not self._live_timer.isActive():
            self._live_timer.start()

    def pause_live_updates(self):
        if self._live_timer.isActive():
            self._live_timer.stop()

    def showEvent(self, event):
        super().showEvent(event)
        if self._loaded_once and not self._live_timer.isActive():
            self._live_timer.start()

    def hideEvent(self, event):
        self.pause_live_updates()
        super().hideEvent(event)

    def cleanup(self):
        self.pause_live_updates()
        if self._worker is not None:
            try:
                self._worker.disconnect()
            except Exception:
                pass
            if self._worker.isRunning():
                self._worker.wait(2500)
            self._worker = None

    def refresh_nics(self, preferred_iface: str = ""):
        if preferred_iface:
            self.preferred_iface = preferred_iface
        if self._worker is not None and self._worker.isRunning():
            return
        self.btn_side_refresh.setEnabled(False)
        self.lbl_hero_sub.setText("Consultando barramento PCIe/USB, chipset, driver, firmware e capacidades...")
        self._worker = _NicScanWorker(include_loopback=False)
        self._worker.finished_data.connect(self._on_nics_loaded)
        self._worker.start()

    def _on_nics_loaded(self, nics: List[Dict[str, Any]]):
        self._loaded_once = True
        self.btn_side_refresh.setEnabled(True)
        self._nics = nics
        self.lbl_nic_count.setText(str(len(nics)))

        self.nic_list.blockSignals(True)
        self.nic_list.clear()

        target_row = 0
        want = self.preferred_iface or self._selected_iface
        for idx, nic in enumerate(nics):
            iface = nic.get("interface", "")
            cat = nic.get("category", "")
            cap = nic.get("capabilities", {})
            net = nic.get("network", {})
            link_up = cap.get("link_up", False)
            icon = self._icon_for_category(cat)
            dot = "🟢" if link_up else "⚪"
            def_tag = " ★" if nic.get("is_default") else ""
            ip_str = (net.get("ipv4_addresses") or [{}])[0].get("ip", "Sem IPv4") if net.get("ipv4_addresses") else "Sem IPv4"
            sp_str = cap.get("speed_label", "Sem Link") if link_up else f"Cap. {cap.get('max_speed_label', 'N/D')}"
            short_model = nic.get("hardware", {}).get("chipset_model") or nic.get("friendly_name", "")
            if len(short_model) > 34:
                short_model = short_model[:33] + "…"

            text = f"{dot} {icon} {iface}{def_tag}\n{short_model}\n{cat} • {sp_str} • {ip_str}"
            item = QListWidgetItem(text)
            item.setData(Qt.UserRole, iface)
            self.nic_list.addItem(item)
            if want and iface == want:
                target_row = idx

        self.nic_list.blockSignals(False)

        if nics:
            self.nic_list.setCurrentRow(target_row)
            self._on_nic_row_changed(target_row)
            if self.isVisible():
                self._live_timer.start()
        else:
            self.lbl_hero_name.setText("Nenhuma placa de rede detectada")
            self.lbl_hero_sub.setText("Clique em Atualizar para tentar novamente.")

    def select_interface(self, iface_name: str):
        if not iface_name:
            return
        self.preferred_iface = iface_name
        for i in range(self.nic_list.count()):
            it = self.nic_list.item(i)
            if it and it.data(Qt.UserRole) == iface_name:
                self.nic_list.setCurrentRow(i)
                return

    def get_selected_nic(self) -> Optional[Dict[str, Any]]:
        row = self.nic_list.currentRow()
        if 0 <= row < len(self._nics):
            return self._nics[row]
        return None

    def _on_nic_row_changed(self, row: int):
        if 0 <= row < len(self._nics):
            nic = self._nics[row]
            self._selected_iface = nic.get("interface", "")
            self._render_nic(nic)

    @staticmethod
    def _icon_for_category(category: str) -> str:
        c = (category or "").lower()
        if "wi-fi" in c or "wireless" in c:
            return "📶"
        if "usb" in c:
            return "🔌"
        if "vpn" in c or "túnel" in c:
            return "🔐"
        if "virtual" in c or "bridge" in c or "loopback" in c:
            return "☁️"
        return "🖧"

    @staticmethod
    def _clear_layout(layout: QVBoxLayout):
        while layout.count():
            child = layout.takeAt(0)
            w = child.widget()
            if w is not None:
                w.deleteLater()
            elif child.layout() is not None:
                NicHardwareWidget._clear_layout(child.layout())

    def _make_section_card(self, title: str) -> Tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("nicSectionCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(8)
        lbl = QLabel(title)
        lbl.setObjectName("nicSectionTitle")
        lay.addWidget(lbl)
        return card, lay

    def _add_kv_grid(self, parent_lay: QVBoxLayout, pairs: List[Tuple[str, str]], cols: int = 2):
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(6)
        mono_keys = ("IDs", "Subsistema", "Endereço", "MAC", "IPv4", "IPv6", "Gateway", "DNS", "Firmware", "IRQ")
        for idx, (k, v) in enumerate(pairs):
            r = idx // cols
            c = (idx % cols) * 2
            lbl_k = QLabel(f"{k}:")
            lbl_k.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {self.c_sub}; border: none; background: transparent;")
            lbl_k.setAlignment(Qt.AlignRight | Qt.AlignTop)

            val_str = str(v) if v not in (None, "") else "N/D"
            lbl_v = QLabel(val_str)
            lbl_v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lbl_v.setWordWrap(True)
            is_mono = any(mk in k for mk in mono_keys)
            font_css = 'font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;' if is_mono else ""
            val_color = self.c_muted if val_str == "N/D" else self.c_text
            lbl_v.setStyleSheet(f"font-size: 11px; font-weight: 500; color: {val_color}; {font_css} border: none; background: transparent;")

            grid.addWidget(lbl_k, r, c)
            grid.addWidget(lbl_v, r, c + 1)
        for c_idx in range(cols):
            grid.setColumnStretch(c_idx * 2, 0)
            grid.setColumnStretch(c_idx * 2 + 1, 1)
        parent_lay.addLayout(grid)

    def _add_badge_flow(self, parent_lay: QVBoxLayout, items: List[Tuple[str, str, str]], per_row: int = 4):
        """Renders a clean grid of colored pill badges: [(label, fg_color, bg_color), ...]."""
        grid = QGridLayout()
        grid.setHorizontalSpacing(6)
        grid.setVerticalSpacing(6)
        for idx, (text, fg, bg) in enumerate(items):
            r = idx // per_row
            c = idx % per_row
            lbl = QLabel(text)
            lbl.setAlignment(Qt.AlignCenter)
            lbl.setStyleSheet(
                f"background-color: {bg}; color: {fg}; border: 1px solid {fg}; "
                f"border-radius: 5px; padding: 3px 8px; font-size: 10px; font-weight: 600;"
            )
            grid.addWidget(lbl, r, c)
        parent_lay.addLayout(grid)

    def _render_nic(self, info: Dict[str, Any]):
        hw = info.get("hardware", {})
        ff = info.get("form_factor", {})
        drv = info.get("driver", {})
        cap = info.get("capabilities", {})
        net = info.get("network", {})
        st = info.get("stats", {})

        iface = info.get("interface", "—")
        cat = info.get("category", "")
        link_up = bool(cap.get("link_up"))

        # Hero
        self.lbl_hero_icon.setText(self._icon_for_category(cat))
        self.lbl_hero_name.setText(info.get("friendly_name") or iface)
        self.lbl_hero_iface.setText(iface)
        if link_up:
            sp_txt = cap.get("speed_label", "UP")
            dup_txt = f" {cap.get('duplex')}" if cap.get("duplex") and cap.get("duplex") != "N/D" else ""
            self.lbl_hero_status.setText(f"● CONECTADO • {sp_txt}{dup_txt}")
            self.lbl_hero_status.setStyleSheet(
                f"background-color: {self.c_green_bg}; color: {self.c_green}; border: 1px solid {self.c_green}; "
                f"border-radius: 10px; padding: 2px 10px; font-size: 11px; font-weight: bold;"
            )
        else:
            self.lbl_hero_status.setText("○ SEM LINK (DOWN)")
            self.lbl_hero_status.setStyleSheet(
                f"background-color: {self.c_card_alt}; color: {self.c_muted}; border: 1px solid {self.c_border_hi}; "
                f"border-radius: 10px; padding: 2px 10px; font-size: 11px; font-weight: bold;"
            )

        sub_parts = [cat]
        if hw.get("board_model") and hw["board_model"] != "N/D":
            sub_parts.append(f"Placa OEM: {hw['board_model']}")
        if drv.get("name") and drv["name"] != "N/D":
            sub_parts.append(f"Driver: {drv['name']}")
        if ff.get("bus_address") and ff["bus_address"] != "N/D":
            sub_parts.append(f"Barramento: {ff['bus_address']}")
        self.lbl_hero_sub.setText("  •  ".join(sub_parts))

        # Bottleneck warning
        warn = ff.get("bottleneck_warning", "")
        self.warn_card.setVisible(bool(warn))
        self.lbl_warn.setText(warn)

        # 4 KPI Cards
        self._set_kpi(
            self.kpi_chipset,
            hw.get("chipset_vendor", "N/D"),
            f"ID {hw.get('vendor_device_id', 'N/D')} • {hw.get('revision', 'N/D')}",
            accent=self.c_accent,
        )
        bus_kpi_val = ff.get("pcie_generation") if ff.get("pcie_generation") != "N/D" else (
            ff.get("usb_version") if ff.get("usb_version") != "N/D" else ff.get("bus_type", "N/D")
        )
        bus_kpi_sub = ff.get("bus_speed_current") if ff.get("bus_speed_current") != "N/D" else ff.get("form_factor", "")
        if ff.get("usb_power") and ff["usb_power"] != "N/D":
            bus_kpi_sub = f"{bus_kpi_sub} • {ff['usb_power']}"
        self._set_kpi(self.kpi_bus, bus_kpi_val, bus_kpi_sub, accent=self.c_purple)

        sp_kpi_val = cap.get("speed_label") if link_up else f"Máx: {cap.get('max_speed_label', 'N/D')}"
        sp_kpi_sub = f"Máx: {cap.get('max_speed_label', 'N/D')} • MTU {cap.get('mtu', 1500)} • Jumbo: {cap.get('jumbo_frames', 'N/D')}"
        self._set_kpi(self.kpi_speed, sp_kpi_val, sp_kpi_sub, accent=self.c_green if link_up else self.c_sub)

        ipv4_main = (net.get("ipv4_addresses") or [{}])[0].get("ip", "Sem IPv4") if net.get("ipv4_addresses") else "Sem IPv4"
        cidr_sfx = f"/{net['cidr']}" if net.get("cidr") and ipv4_main != "Sem IPv4" else ""
        self._set_kpi(
            self.kpi_net,
            f"{ipv4_main}{cidr_sfx}",
            f"MAC {net.get('mac_address', 'N/D')} ({hw.get('oui_vendor', 'N/D')})",
        )

        # --- TAB 1: Hardware, Chipset & Formato ---
        self._clear_layout(self.tab_hw_layout)

        c1, l1 = self._make_section_card("1. Identificação de Hardware, Marca & Chipset")
        self._add_kv_grid(l1, [
            ("Fabricante (Chipset)", hw.get("chipset_vendor", "N/D")),
            ("Modelo / Chipset", hw.get("chipset_model", "N/D")),
            ("Marca da Placa (OEM)", hw.get("board_vendor", "N/D")),
            ("Modelo da Placa / Subsistema", hw.get("board_model", "N/D")),
            ("IDs Hardware (VID:PID)", hw.get("vendor_device_id", "N/D")),
            ("ID Subsistema (SubVID:SubPID)", hw.get("subsystem_id", "N/D")),
            ("Revisão de Hardware", hw.get("revision", "N/D")),
            ("Classe / Tipo", hw.get("pci_class", "N/D")),
            ("Número de Série", hw.get("serial_number", "N/D")),
            ("Fabricante do MAC (OUI)", hw.get("oui_vendor", "N/D")),
        ], cols=2)
        self.tab_hw_layout.addWidget(c1)

        c2, l2 = self._make_section_card("2. Formato Físico, Tamanho, Slot & Barramento")
        ff_pairs = [
            ("Tipo de Barramento", ff.get("bus_type", "N/D")),
            ("Formato / Encapsulamento", ff.get("form_factor", "N/D")),
            ("Tamanho / Conector Físico", ff.get("physical_size", "N/D")),
            ("Endereço / Slot Físico", f"{ff.get('bus_address', 'N/D')}" + (f" ({ff['slot_label']})" if ff.get("slot_label") not in ("", "N/D") else "")),
            ("Velocidade Atual do Barramento", ff.get("bus_speed_current", "N/D")),
            ("Velocidade Máxima Suportada", ff.get("bus_speed_max", "N/D")),
        ]
        if ff.get("pcie_generation") not in ("", "N/D"):
            ff_pairs.append(("Geração PCI Express", ff["pcie_generation"]))
        if ff.get("usb_version") not in ("", "N/D"):
            ff_pairs.append(("Padrão USB", ff["usb_version"]))
        if ff.get("usb_power") not in ("", "N/D"):
            ff_pairs.append(("Consumo Máximo USB", ff["usb_power"]))
        ff_pairs.extend([
            ("Interrupção (IRQ)", ff.get("irq", "N/D")),
            ("Grupo IOMMU", ff.get("iommu_group", "N/D")),
            ("Afinidade NUMA", ff.get("numa_node", "N/D")),
        ])
        self._add_kv_grid(l2, ff_pairs, cols=2)

        mem_regs = ff.get("memory_regions") or []
        if mem_regs:
            lbl_bar = QLabel("Regiões de Memória / Portas I/O / Expansion ROM (BARs):")
            lbl_bar.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {self.c_sub}; margin-top: 4px; border: none; background: transparent;")
            l2.addWidget(lbl_bar)
            bar_box = QLabel("\n".join(f"• {r}" for r in mem_regs))
            bar_box.setTextInteractionFlags(Qt.TextSelectableByMouse)
            bar_box.setStyleSheet(
                f"background-color: {self.c_card_alt}; border: 1px solid {self.c_border}; border-radius: 5px; "
                f"padding: 6px 8px; font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace; font-size: 10px; color: {self.c_text};"
            )
            l2.addWidget(bar_box)
        self.tab_hw_layout.addWidget(c2)

        c3, l3 = self._make_section_card("3. Driver de Kernel, Firmware & Recursos do Driver")
        self._add_kv_grid(l3, [
            ("Driver Ativo", drv.get("name", "N/D")),
            ("Versão do Driver / Kernel", drv.get("version", "N/D")),
            ("Versão do Firmware", drv.get("firmware_version", "N/D")),
            ("Expansion ROM", drv.get("expansion_rom", "N/D")),
            ("Módulos de Kernel", drv.get("kernel_modules", "N/D")),
            ("Esquema de Nomeação", drv.get("naming_scheme", "N/D")),
            ("Arquivo .link / PnP ID", drv.get("link_file", "N/D")),
        ], cols=2)

        drv_badges = []
        for label, key in (
            ("Estatísticas HW", "supports_statistics"),
            ("Auto-Teste (Self-Test)", "supports_selftest"),
            ("Acesso EEPROM", "supports_eeprom"),
            ("Dump de Registradores", "supports_regdump"),
            ("Flags Privadas", "supports_priv_flags"),
        ):
            val = (drv.get(key) or "").lower()
            if val == "yes":
                drv_badges.append((f"✔ {label}", self.c_green, self.c_green_bg))
            elif val == "no":
                drv_badges.append((f"✕ {label}", self.c_muted, self.c_card_alt))
        if drv_badges:
            self._add_badge_flow(l3, drv_badges, per_row=5)
        self.tab_hw_layout.addWidget(c3)
        self.tab_hw_layout.addStretch()

        # --- TAB 2: Capacidades, Link & Offloads ---
        self._clear_layout(self.tab_cap_layout)

        c_link, l_link = self._make_section_card("1. Link Físico, Porta, PHY & Capacidades de Quadro")
        mtu_range = (
            f"{cap.get('mtu', 1500)} bytes (Mín: {cap.get('min_mtu')} / Máx: {cap.get('max_mtu')})"
            if cap.get("min_mtu") is not None and cap.get("max_mtu") is not None
            else f"{cap.get('mtu', 1500)} bytes"
        )
        queues_str = (
            f"TX: {cap.get('num_tx_queues')} / RX: {cap.get('num_rx_queues')}"
            if cap.get("num_tx_queues") is not None or cap.get("num_rx_queues") is not None
            else "N/D"
        )
        seg_parts = []
        if cap.get("tso_max_size"):
            seg_parts.append(f"TSO {cap['tso_max_size']}B")
        if cap.get("gso_max_size"):
            seg_parts.append(f"GSO {cap['gso_max_size']}B")
        if cap.get("gro_max_size"):
            seg_parts.append(f"GRO {cap['gro_max_size']}B")
        seg_str = " • ".join(seg_parts) or "N/D"

        self._add_kv_grid(l_link, [
            ("Status Operacional", f"{'CONECTADO (UP)' if link_up else 'SEM LINK (DOWN)'} ({cap.get('operstate', 'N/D')})"),
            ("Velocidade Atual", cap.get("speed_label", "N/D")),
            ("Capacidade Máxima", cap.get("max_speed_label", "N/D")),
            ("Duplex", cap.get("duplex", "N/D")),
            ("Auto-Negociação", cap.get("auto_negotiation", "N/D")),
            ("MDI / MDI-X (Crossover)", cap.get("mdix", "N/D")),
            ("Porta Física", cap.get("port_type", "N/D")),
            ("Portas Suportadas", ", ".join(cap.get("supported_ports") or []) or "N/D"),
            ("Transceiver / PHY", f"{cap.get('transceiver', 'N/D')} (PHYAD: {cap.get('phy_address', 'N/D')})"),
            ("MTU (Tamanho de Pacote)", mtu_range),
            ("Suporte a Jumbo Frames", cap.get("jumbo_frames", "N/D")),
            ("Flaps de Link (Quedas)", str(cap.get("carrier_changes")) if cap.get("carrier_changes") is not None else "N/D"),
            ("Qdisc / Fila TX", f"{cap.get('qdisc', 'N/D')} (txqueuelen: {cap.get('tx_queue_len') or 'N/D'})"),
            ("Filas de Hardware", queues_str),
            ("Segmentação Máx.", seg_str),
            ("Pause / Flow Control", cap.get("pause_support", "N/D")),
            ("EEE (Energy Efficient)", cap.get("eee_status", "N/D")),
            ("Wake-on-LAN (WoL)", f"Suporta: {cap.get('wol_supported', 'N/D')} | Ativo: {cap.get('wol_active', 'N/D')}"),
            ("PTP Hardware Clock", cap.get("ptp_clock", "N/D")),
            ("Timestamping", ", ".join(cap.get("timestamping_caps") or []) or "N/D"),
        ], cols=2)
        self.tab_cap_layout.addWidget(c_link)

        # Link modes card
        sup_modes = cap.get("supported_link_modes") or []
        part_modes = cap.get("partner_link_modes") or []
        if sup_modes or part_modes:
            c_modes, l_modes = self._make_section_card("2. Modos de Velocidade Suportados & Parceiro de Link")
            if sup_modes:
                lbl_sm = QLabel("Modos suportados pela placa de rede:")
                lbl_sm.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {self.c_sub}; border: none; background: transparent;")
                l_modes.addWidget(lbl_sm)
                self._add_badge_flow(
                    l_modes,
                    [(m, self.c_accent, self.c_accent_bg) for m in sup_modes],
                    per_row=5,
                )
            if part_modes:
                lbl_pm = QLabel("Modos anunciados pelo Switch / Roteador conectado (Link Partner):")
                lbl_pm.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {self.c_sub}; margin-top: 4px; border: none; background: transparent;")
                l_modes.addWidget(lbl_pm)
                self._add_badge_flow(
                    l_modes,
                    [(m, self.c_green, self.c_green_bg) for m in part_modes],
                    per_row=5,
                )
            self.tab_cap_layout.addWidget(c_modes)

        # Wi-Fi Card (only if Wi-Fi)
        wifi = cap.get("wifi") or {}
        if wifi.get("is_wifi"):
            c_wifi, l_wifi = self._make_section_card("📶 Capacidades Wireless (Wi-Fi / 802.11)")
            self._add_kv_grid(l_wifi, [
                ("Padrões Suportados", ", ".join(wifi.get("standards") or []) or "802.11"),
                ("Bandas de Frequência", ", ".join(wifi.get("bands") or []) or "N/D"),
                ("MIMO / Antenas", wifi.get("mimo", "N/D")),
                ("Largura Máx. de Canal", wifi.get("max_channel_width", "N/D")),
                ("Modulação Máxima", wifi.get("modulation", "N/D")),
                ("Velocidade Teórica PHY", f"{wifi['max_phy_mbps']} Mb/s" if wifi.get("max_phy_mbps") else "N/D"),
                ("Modos de Operação", ", ".join(wifi.get("supported_modes") or []) or "N/D"),
                ("Rede Conectada (SSID)", wifi.get("ssid", "Desconectado")),
                ("Frequência / Sinal", f"{wifi.get('frequency_mhz', 'N/D')} MHz • {wifi.get('signal', 'N/D')}"),
                ("Taxa TX Atual", wifi.get("tx_bitrate", "N/D")),
            ], cols=2)
            self.tab_cap_layout.addWidget(c_wifi)

        # Offloads & Ring Buffers
        offloads = cap.get("offloads") or {}
        rings = cap.get("ring_buffers") or {}
        channels = cap.get("channels") or {}
        if offloads or rings or channels:
            c_off, l_off = self._make_section_card("3. Acelerações de Hardware (Offloads) & Buffers")
            if offloads:
                badges = []
                for name, val in offloads.items():
                    is_on = str(val).lower().startswith("on")
                    if is_on:
                        badges.append((f"✔ {name}", self.c_green, self.c_green_bg))
                    else:
                        badges.append((f"○ {name}: off", self.c_muted, self.c_card_alt))
                self._add_badge_flow(l_off, badges, per_row=3)

            buf_pairs = []
            if rings:
                rx_str = f"Atual: {rings.get('cur_rx', 'N/D')} / Máx: {rings.get('max_rx', 'N/D')}"
                tx_str = f"Atual: {rings.get('cur_tx', 'N/D')} / Máx: {rings.get('max_tx', 'N/D')}"
                buf_pairs.append(("Ring Buffer RX", rx_str))
                buf_pairs.append(("Ring Buffer TX", tx_str))
            if channels:
                comb = f"Atual: {channels.get('cur_combined', 'N/D')} / Máx: {channels.get('max_combined', 'N/D')}"
                buf_pairs.append(("Canais RSS (Combined)", comb))
            if buf_pairs:
                self._add_kv_grid(l_off, buf_pairs, cols=2)
            self.tab_cap_layout.addWidget(c_off)

        self.tab_cap_layout.addStretch()

        # --- TAB 3: Rede & Telemetria ao Vivo ---
        self._clear_layout(self.tab_net_layout)
        self._live_labels = {}

        c_net, l_net = self._make_section_card("1. Configuração de Rede, Endereçamento & MAC")
        ipv4_str = "\n".join(
            f"{a['ip']}  (Máscara: {a['netmask']}" + (f" • Bcast: {a['broadcast']}" if a.get("broadcast") else "") + ")"
            for a in (net.get("ipv4_addresses") or [])
        ) or "Sem IPv4 configurado"
        ipv6_str = "\n".join(net.get("ipv6_addresses") or []) or "Sem IPv6 configurado"
        dns_str = ", ".join(net.get("dns_servers") or []) or "N/D"
        flags_str = ", ".join(net.get("flags") or []) or "N/D"
        mac_cur = net.get("mac_address", "N/D")
        mac_perm = net.get("permanent_mac", "N/D")
        mac_note = " (Igual ao de fábrica)" if mac_cur == mac_perm and mac_cur != "N/D" else (
            " (⚠️ MAC alterado/spoofed)" if mac_perm != "N/D" and mac_cur != mac_perm else ""
        )

        self._add_kv_grid(l_net, [
            ("Endereço IPv4", ipv4_str),
            ("Faixa da Sub-rede", net.get("subnet_range", "N/D")),
            ("Gateway Padrão", net.get("gateway", "N/D")),
            ("Servidores DNS da Placa", dns_str),
            ("Endereços IPv6", ipv6_str),
            ("MAC Atual", f"{mac_cur}{mac_note}"),
            ("MAC Permanente (Fábrica)", mac_perm),
            ("Flags da Interface", flags_str),
        ], cols=2)
        self.tab_net_layout.addWidget(c_net)

        # Live Telemetry Cards
        c_tel, l_tel = self._make_section_card("2. Telemetria & Contadores em Tempo Real (atualiza a cada 2s)")
        tel_row = QHBoxLayout()
        tel_row.setSpacing(8)
        for key, title, accent in (
            ("rx", "DOWNLOAD (RX)", self.c_green),
            ("tx", "UPLOAD (TX)", self.c_accent),
            ("pkts", "PACOTES (RX / TX)", self.c_purple),
            ("errs", "ERROS / DROPS / CRC", self.c_amber),
        ):
            mini = self._make_kpi_card(title)
            self._live_labels[f"{key}_val"] = mini.findChild(QLabel, "kpiVal")
            self._live_labels[f"{key}_sub"] = mini.findChild(QLabel, "kpiSub")
            self._live_labels[f"{key}_card"] = mini
            tel_row.addWidget(mini)
        l_tel.addLayout(tel_row)
        self.tab_net_layout.addWidget(c_tel)
        self.tab_net_layout.addStretch()

        self._prev_stats[iface] = (time.monotonic(), dict(st))
        self._update_live_stat_widgets(st, 0.0, 0.0)

    def _update_live_stat_widgets(self, st: Dict[str, int], rx_rate: float, tx_rate: float):
        if not self._live_labels or "rx_card" not in self._live_labels:
            return
        rx_b = st.get("rx_bytes", 0)
        tx_b = st.get("tx_bytes", 0)
        rx_p = st.get("rx_packets", 0)
        tx_p = st.get("tx_packets", 0)
        tot_err = st.get("rx_errors", 0) + st.get("tx_errors", 0) + st.get("rx_crc_errors", 0) + st.get("rx_frame_errors", 0)
        tot_drop = st.get("rx_dropped", 0) + st.get("tx_dropped", 0)
        colls = st.get("collisions", 0)

        self._set_kpi(
            self._live_labels["rx_card"],
            format_bytes_human(rx_b),
            f"Taxa atual: {format_rate_human(rx_rate)}",
            accent=self.c_green,
        )
        self._set_kpi(
            self._live_labels["tx_card"],
            format_bytes_human(tx_b),
            f"Taxa atual: {format_rate_human(tx_rate)}",
            accent=self.c_accent,
        )
        self._set_kpi(
            self._live_labels["pkts_card"],
            f"↓ {rx_p:,}  /  ↑ {tx_p:,}".replace(",", "."),
            "Pacotes recebidos / transmitidos",
            accent=self.c_purple,
        )
        err_accent = self.c_red if tot_err > 0 else (self.c_amber if tot_drop > 0 else self.c_green)
        self._set_kpi(
            self._live_labels["errs_card"],
            f"Erros: {tot_err}  •  Drops: {tot_drop}",
            f"CRC: {st.get('rx_crc_errors', 0)} • Frame: {st.get('rx_frame_errors', 0)} • Colisões: {colls}",
            accent=err_accent,
        )

    def _poll_live_stats(self):
        if not self._selected_iface or not self.isVisible():
            return
        now = time.monotonic()
        st = get_nic_live_stats(self._selected_iface)
        prev = self._prev_stats.get(self._selected_iface)
        rx_rate = tx_rate = 0.0
        if prev:
            prev_t, prev_st = prev
            dt = max(0.1, now - prev_t)
            rx_rate = max(0.0, (st.get("rx_bytes", 0) - prev_st.get("rx_bytes", 0)) / dt)
            tx_rate = max(0.0, (st.get("tx_bytes", 0) - prev_st.get("tx_bytes", 0)) / dt)
        self._prev_stats[self._selected_iface] = (now, st)
        nic = self.get_selected_nic()
        if nic and nic.get("interface") == self._selected_iface:
            nic["stats"] = st
        self._update_live_stat_widgets(st, rx_rate, tx_rate)

    def copy_report(self):
        nic = self.get_selected_nic()
        if not nic:
            return
        report = format_nic_report_text(nic)
        QApplication.clipboard().setText(report)
        QMessageBox.information(
            self,
            "Relatório Copiado",
            f"O dossiê técnico completo da placa '{nic.get('interface')}' foi copiado para a Área de Transferência!",
        )

    def export_json(self):
        nic = self.get_selected_nic()
        if not nic:
            return
        default_name = f"placa_rede_{nic.get('interface', 'nic')}.json"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Exportar Informações da Placa de Rede (JSON)",
            default_name,
            "Arquivos JSON (*.json);;Todos os Arquivos (*)",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(nic, f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, "Exportado", f"Informações salvas com sucesso em:\n{path}")
        except Exception as e:
            QMessageBox.warning(self, "Erro ao Salvar", f"Não foi possível salvar o arquivo:\n{e}")


class NicHardwareDialog(QDialog):
    """Janela dedicada e maximizável para o Dossiê Completo de Hardware de Placas de Rede."""

    def __init__(self, parent=None, current_interface: str = "", is_dark: Optional[bool] = None):
        super().__init__(parent)
        if is_dark is None:
            is_dark = getattr(parent, "is_dark_mode", False) if parent else False
        self.is_dark = bool(is_dark)

        self.setWindowTitle("🖧 Informações da Placa de Rede — Hardware, Chipset, Formato & Capacidades")
        self.setWindowFlags(self.windowFlags() | Qt.WindowMinMaxButtonsHint)
        self.resize(1180, 740)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 8)
        lay.setSpacing(6)

        self.widget = NicHardwareWidget(
            self,
            is_dark=self.is_dark,
            preferred_iface=current_interface,
            embedded=False,
            auto_load=True,
        )
        lay.addWidget(self.widget, 1)

        footer = QHBoxLayout()
        footer.setContentsMargins(8, 0, 8, 0)
        footer.setSpacing(8)
        footer.addStretch()

        self.btn_toggle_fullscreen = QPushButton("⛶ Tela Cheia")
        self.btn_toggle_fullscreen.setFixedHeight(30)
        self.btn_toggle_fullscreen.setCursor(Qt.PointingHandCursor)
        self.btn_toggle_fullscreen.clicked.connect(self._toggle_fullscreen)
        footer.addWidget(self.btn_toggle_fullscreen)

        btn_close = QPushButton("✕ Fechar")
        btn_close.setFixedHeight(30)
        btn_close.setCursor(Qt.PointingHandCursor)
        btn_close.clicked.connect(self.accept)
        footer.addWidget(btn_close)

        lay.addLayout(footer)

    def _toggle_fullscreen(self):
        if self.isMaximized():
            self.showNormal()
            self.btn_toggle_fullscreen.setText("⛶ Tela Cheia")
        else:
            self.showMaximized()
            self.btn_toggle_fullscreen.setText("❐ Restaurar")

    def accept(self):
        self.widget.cleanup()
        super().accept()

    def reject(self):
        self.widget.cleanup()
        super().reject()

    def closeEvent(self, event):
        self.widget.cleanup()
        super().closeEvent(event)
