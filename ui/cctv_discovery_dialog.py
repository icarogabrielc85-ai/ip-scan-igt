"""
SADP / Dahua / ONVIF Layer-2 CCTV Discovery Dialog
Permite encontrar câmeras IP, NVRs e DVRs na rede local mesmo quando
estão em sub-rede (faixa IP) diferente ou via interface USB sem IPv4.
"""

from __future__ import annotations

import csv
import io
import platform
from typing import Dict, List, Optional

from PyQt5.QtCore import Qt, QTimer, QUrl, pyqtSignal
from PyQt5.QtGui import QColor, QDesktopServices, QFont
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from core.cctv_discovery_engine import (
    CctvDevice,
    CctvDiscoveryWorker,
    cctv_device_to_host_record,
)
from core.lldp_engine import find_l2_sniffer_binary
from core.scanner_engine import get_all_network_interfaces
from ui.cable_diagnostic_dialog import get_diagnostic_stylesheet, get_theme_palette


class CctvDiscoveryDialog(QDialog):
    """Janela de descoberta L2 de câmeras IP (Hikvision SADP, Dahua/Intelbras e ONVIF)."""

    devices_added_to_main = pyqtSignal(list)

    def __init__(
        self,
        parent=None,
        initial_iface: str = "",
        is_dark: bool = True,
        auto_scan: bool = True,
    ):
        super().__init__(parent)
        self.setWindowTitle("Descoberta L2 / SADP de Câmeras IP (Mesmo Fora da Faixa IP)")
        self.setMinimumSize(1120, 680)
        self.resize(1220, 740)

        self.is_dark = is_dark
        self.initial_iface = initial_iface
        self._devices: List[CctvDevice] = []
        self._filtered_devices: List[CctvDevice] = []
        self._iface_map: Dict[str, dict] = {}
        self._worker: Optional[CctvDiscoveryWorker] = None
        self._auto_start_timer = QTimer(self)
        self._auto_start_timer.setSingleShot(True)
        self._auto_start_timer.timeout.connect(self.start_discovery)

        p = get_theme_palette(is_dark)
        self.setStyleSheet(get_diagnostic_stylesheet(p))
        self._palette = p

        self._init_ui()
        self.refresh_interfaces(initial_iface)

        if auto_scan:
            self._auto_start_timer.start(150)

    def _init_ui(self):
        p = self._palette
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # Cabeçalho explicativo
        header = QFrame()
        header.setObjectName("card")
        h_lay = QVBoxLayout(header)
        h_lay.setContentsMargins(12, 10, 12, 10)
        h_lay.setSpacing(4)

        lbl_title = QLabel("🎥 Descoberta CFTV em Camada 2 (SADP / Dahua-Intelbras / ONVIF)")
        lbl_title.setStyleSheet(f"font-size: 14px; font-weight: bold; color: {p['accent']}; border: none;")
        h_lay.addWidget(lbl_title)

        lbl_sub = QLabel(
            "Envia sondas multicast/broadcast e captura respostas em Camada 2 (AF_PACKET) para localizar câmeras e NVRs "
            "mesmo em outra faixa IP, com gateway errado ou conectados a uma placa de rede USB sem IP configurado."
        )
        lbl_sub.setWordWrap(True)
        lbl_sub.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; border: none;")
        h_lay.addWidget(lbl_sub)
        root.addWidget(header)

        # Barra de controles
        ctrl_row = QHBoxLayout()
        ctrl_row.setSpacing(8)

        lbl_iface = QLabel("Placa de Rede:")
        lbl_iface.setStyleSheet("font-weight: bold;")
        ctrl_row.addWidget(lbl_iface)

        self.combo_iface = QComboBox()
        self.combo_iface.setMinimumWidth(300)
        ctrl_row.addWidget(self.combo_iface)

        self.btn_refresh_ifaces = QPushButton("🔄")
        self.btn_refresh_ifaces.setFixedWidth(34)
        self.btn_refresh_ifaces.setToolTip("Atualizar lista de interfaces de rede")
        self.btn_refresh_ifaces.clicked.connect(lambda: self.refresh_interfaces(self._current_iface_name()))
        ctrl_row.addWidget(self.btn_refresh_ifaces)

        self.btn_scan = QPushButton("▶ Descobrir Câmeras (L2 / SADP)")
        self.btn_scan.setObjectName("primaryBtn")
        self.btn_scan.clicked.connect(self.start_discovery)
        ctrl_row.addWidget(self.btn_scan)

        self.btn_stop = QPushButton("⏹ Parar")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_discovery)
        ctrl_row.addWidget(self.btn_stop)

        ctrl_row.addStretch()

        self.chk_out_of_subnet = QCheckBox("Somente Fora da Faixa IP")
        self.chk_out_of_subnet.stateChanged.connect(self._apply_filters)
        ctrl_row.addWidget(self.chk_out_of_subnet)

        self.edit_filter = QLineEdit()
        self.edit_filter.setPlaceholderText("Filtrar IP, MAC, modelo, serial...")
        self.edit_filter.setMinimumWidth(210)
        self.edit_filter.textChanged.connect(self._apply_filters)
        ctrl_row.addWidget(self.edit_filter)

        root.addLayout(ctrl_row)

        # KPIs + Progresso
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
        root.addLayout(kpi_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedHeight(10)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        root.addWidget(self.progress_bar)

        self.lbl_status = QLabel("Pronto para iniciar a varredura SADP / Dahua / ONVIF / L2.")
        self.lbl_status.setStyleSheet(f"font-size: 11px; color: {p['text_sub']};")
        root.addWidget(self.lbl_status)

        # Tabela principal
        self.table = QTableWidget(0, 10)
        self.table.setHorizontalHeaderLabels([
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
        ])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(False)

        hdr = self.table.horizontalHeader()
        hdr.setStretchLastSection(True)
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        col_widths = [125, 115, 120, 115, 115, 138, 175, 145, 125, 165]
        for idx, w in enumerate(col_widths):
            self.table.setColumnWidth(idx, w)

        root.addWidget(self.table, stretch=1)

        # Barra de ações inferiores
        act_row = QHBoxLayout()
        act_row.setSpacing(8)

        self.btn_send_main = QPushButton("➕ Enviar p/ Tabela Principal")
        self.btn_send_main.setObjectName("primaryBtn")
        self.btn_send_main.clicked.connect(self.send_to_main_table)
        act_row.addWidget(self.btn_send_main)

        self.btn_open_web = QPushButton("🌐 Abrir Web (HTTP)")
        self.btn_open_web.clicked.connect(self.open_selected_web)
        act_row.addWidget(self.btn_open_web)

        self.btn_copy_rtsp = QPushButton("📋 Copiar RTSP")
        self.btn_copy_rtsp.clicked.connect(self.copy_selected_rtsp)
        act_row.addWidget(self.btn_copy_rtsp)

        self.btn_copy_csv = QPushButton("📄 Copiar CSV")
        self.btn_copy_csv.clicked.connect(self.copy_all_csv)
        act_row.addWidget(self.btn_copy_csv)

        act_row.addStretch()

        self.btn_close = QPushButton("Fechar")
        self.btn_close.clicked.connect(self.close)
        act_row.addWidget(self.btn_close)

        root.addLayout(act_row)

    def _make_kpi(self, text: str, bg: str, fg: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setStyleSheet(
            f"background: {bg}; color: {fg}; border: 1px solid {self._palette['border']}; "
            "border-radius: 6px; padding: 4px 10px; font-weight: bold; font-size: 11px;"
        )
        return lbl

    def refresh_interfaces(self, preferred_name: str = ""):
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

    def start_discovery(self):
        if self._worker and self._worker.isRunning():
            return

        iface_name = self._current_iface_name()
        info = self._iface_map.get(iface_name, {})
        local_ip = info.get("ip", "") or ""
        prefix = info.get("prefix", "24") or "24"

        self.btn_scan.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.progress_bar.setRange(0, 0)
        self.lbl_status.setText(
            f"Varrendo {iface_name or 'rede local'} (IP local: {local_ip or 'Sem IPv4'} / {prefix}) "
            "via SADP (37020), Dahua (37810), ONVIF (3702) e L2 Raw..."
        )

        self._worker = CctvDiscoveryWorker(
            iface_name=iface_name,
            local_ip=local_ip,
            prefix=prefix,
            timeout=2.6,
            parent=self,
        )
        self._worker.progress_updated.connect(self._on_progress)
        self._worker.scan_finished.connect(self._on_scan_finished)
        self._worker.error_occurred.connect(self._on_scan_error)
        self._worker.start()

    def stop_discovery(self):
        if self._worker and self._worker.isRunning():
            self.lbl_status.setText("Interrompendo varredura...")
            self._worker.stop()
            self._worker.wait(1500)
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress_bar.setRange(0, 100)

    def _on_progress(self, pct: int, msg: str):
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(max(0, min(100, pct)))
        self.lbl_status.setText(msg)

    def _on_scan_finished(self, devices: List[CctvDevice], warning: str):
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
        if warning:
            self.lbl_status.setText(f"{base_msg} | Aviso L2: {warning}")
        else:
            self.lbl_status.setText(base_msg)

    def _on_scan_error(self, err: str):
        self.btn_scan.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.lbl_status.setText(f"Erro na descoberta CFTV: {err}")

    def _update_kpis(self):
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

    def _apply_filters(self):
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
        self._populate_table()

    def _populate_table(self):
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

    def _selected_devices(self) -> List[CctvDevice]:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if rows:
            return [self._filtered_devices[r] for r in rows if 0 <= r < len(self._filtered_devices)]
        return list(self._filtered_devices)

    def send_to_main_table(self):
        devs = self._selected_devices()
        if not devs:
            QMessageBox.information(self, "SADP / L2", "Nenhuma câmera listada para enviar à tabela principal.")
            return
        records = [cctv_device_to_host_record(d) for d in devs]
        self.devices_added_to_main.emit(records)
        self.lbl_status.setText(f"{len(records)} dispositivo(s) enviado(s) para a tabela principal.")

    def open_selected_web(self):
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
                "Sem adicionar um IP compatível ou rota na sua placa de rede, o navegador não conseguirá abrir a página.\n\n"
                "Deseja tentar abrir mesmo assim?",
            )
            if ans != QMessageBox.Yes:
                return
        port = dev.http_port or 80
        scheme = "https" if port == 443 else "http"
        QDesktopServices.openUrl(QUrl(f"{scheme}://{dev.ip}:{port}"))

    def copy_selected_rtsp(self):
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if not rows:
            QMessageBox.information(self, "Copiar RTSP", "Selecione uma câmera na tabela.")
            return
        dev = self._filtered_devices[rows[0]]
        if not dev.ip:
            return
        url = f"rtsp://{dev.ip}:{dev.rtsp_port or 554}/Streaming/Channels/101"
        QApplication.clipboard().setText(url)
        self.lbl_status.setText(f"RTSP copiado: {url}")

    def copy_all_csv(self):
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

    def _cleanup_workers(self):
        if hasattr(self, "_auto_start_timer") and self._auto_start_timer is not None:
            self._auto_start_timer.stop()
        if self._worker and self._worker.isRunning():
            self._worker.stop()
            self._worker.wait(2000)

    def closeEvent(self, event):
        self._cleanup_workers()
        super().closeEvent(event)

    def reject(self):
        self._cleanup_workers()
        super().reject()
