#!/usr/bin/env python3
"""
Diálogo Visual Dedicado de Diagnóstico e Auditoria Wi-Fi (Wireless) — IP Scan IGT
"""

from typing import List, Optional

from PyQt5.QtCore import Qt, QTimer, pyqtSlot
from PyQt5.QtGui import QColor, QFont
from PyQt5.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.wifi_diagnostic_engine import (
    LocalWifiDiagWorker,
    NearbyWifiNetwork,
    WifiDiagResult,
    get_wifi_interfaces,
)
from ui.cable_diagnostic_dialog import get_diagnostic_stylesheet, get_theme_palette


class WifiDiagnosticDialog(QDialog):
    """
    Tela Cheia Dedicada de Diagnóstico e Auditoria de Rede Sem Fio (Wi-Fi).
    Inicia maximizada por padrão, adaptada à resolução da tela, acompanhando temas e cores padrão do sistema.
    """

    def __init__(self, parent=None, is_dark: Optional[bool] = None):
        super().__init__(parent)
        if is_dark is None:
            self.is_dark = getattr(parent, "is_dark_mode", False) if parent else True
        else:
            self.is_dark = is_dark

        self.wifi_worker: Optional[LocalWifiDiagWorker] = None
        self.current_wifi_result: Optional[WifiDiagResult] = None

        self.palette = get_theme_palette(self.is_dark)
        self.setWindowTitle("📶 Diagnóstico e Auditoria de Rede Sem Fio (Wi-Fi) — IP Scan IGT")
        self.setWindowFlags(self.windowFlags() | Qt.WindowMinMaxButtonsHint | Qt.WindowCloseButtonHint)

        screen = QApplication.primaryScreen()
        if screen:
            geo = screen.availableGeometry()
            w = max(960, min(1400, int(geo.width() * 0.90)))
            h = max(680, min(900, int(geo.height() * 0.88)))
            x = geo.x() + (geo.width() - w) // 2
            y = geo.y() + (geo.height() - h) // 2
            self.setGeometry(x, y, w, h)
        else:
            self.resize(1080, 760)

        self.setStyleSheet(get_diagnostic_stylesheet(self.palette))
        self._init_ui()
        self._load_interfaces()

        # Inicia maximizado em tela cheia por padrão
        self.showMaximized()
        QTimer.singleShot(250, self.run_wifi_measurement)

    def _init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # ---------------------------------------------------------------------
        # 1. BARRA SUPERIOR DE CABEÇALHO & CONTROLE WI-FI
        # ---------------------------------------------------------------------
        top_nav = QFrame(self)
        top_nav.setObjectName("topNavFrame")
        nav_layout = QHBoxLayout(top_nav)
        nav_layout.setContentsMargins(18, 10, 18, 10)
        nav_layout.setSpacing(10)

        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.lbl_title = QLabel("📶 DIAGNÓSTICO E AUDITORIA DE REDE SEM FIO (WI-FI)")
        self.lbl_title.setFont(QFont("Segoe UI", 12, QFont.Bold))
        self.lbl_title.setStyleSheet(f"color: {self.palette['accent']}; letter-spacing: 0.5px;")
        title_box.addWidget(self.lbl_title)

        self.lbl_sub = QLabel("Medição de Sinal RSSI, Padrão Wi-Fi 4/5/6/7, Latência RF e Análise de Espectro")
        self.lbl_sub.setFont(QFont("Segoe UI", 9))
        self.lbl_sub.setWordWrap(True)
        self.lbl_sub.setStyleSheet(f"color: {self.palette['text_sub']};")
        title_box.addWidget(self.lbl_sub)
        nav_layout.addLayout(title_box)

        nav_layout.addStretch(1)

        # Controles
        lbl_w = QLabel("<b>Placa:</b>")
        lbl_w.setFont(QFont("Segoe UI", 9))
        nav_layout.addWidget(lbl_w)

        self.combo_wifi_iface = QComboBox()
        self.combo_wifi_iface.setMinimumWidth(200)
        self.combo_wifi_iface.setToolTip("Selecione o adaptador Wi-Fi para auditoria")
        nav_layout.addWidget(self.combo_wifi_iface)

        self.btn_measure_wifi = QPushButton("▶ Medir Sinal")
        self.btn_measure_wifi.setObjectName("primaryBtn")
        self.btn_measure_wifi.setToolTip("Medir potência de sinal RSSI, latência de rádio e taxa PHY")
        self.btn_measure_wifi.clicked.connect(self.run_wifi_measurement)
        nav_layout.addWidget(self.btn_measure_wifi)

        self.btn_scan_nearby = QPushButton("📡 Redes Vizinhas")
        self.btn_scan_nearby.setToolTip("Escanear pontos de acesso e canais vizinhos no espectro")
        self.btn_scan_nearby.clicked.connect(self.scan_nearby_wifi_action)
        nav_layout.addWidget(self.btn_scan_nearby)

        self.lbl_wifi_badge = QLabel("Wi-Fi --")
        self.lbl_wifi_badge.setStyleSheet(
            f"background-color: {self.palette['accent_hover']}; color: #ffffff; padding: 5px 12px; border-radius: 6px; font-weight: bold; font-size: 11px;"
        )
        nav_layout.addWidget(self.lbl_wifi_badge)

        self.btn_copy = QPushButton("📋 Copiar Laudo")
        self.btn_copy.setToolTip("Copiar laudo técnico de auditoria Wi-Fi para a Área de Transferência")
        self.btn_copy.clicked.connect(self.copy_wifi_report)
        nav_layout.addWidget(self.btn_copy)

        self.btn_toggle_fullscreen = QPushButton("⛶ Tela Cheia")
        self.btn_toggle_fullscreen.setToolTip("Alternar entre modo maximizado e tela cheia completa (F11)")
        self.btn_toggle_fullscreen.clicked.connect(self.toggle_fullscreen)
        nav_layout.addWidget(self.btn_toggle_fullscreen)

        btn_close = QPushButton("✕ Fechar")
        btn_close.clicked.connect(self.close)
        nav_layout.addWidget(btn_close)

        root_layout.addWidget(top_nav)

        # ---------------------------------------------------------------------
        # 2. ÁREA CENTRAL EM SCROLL RESPONSIVO
        # ---------------------------------------------------------------------
        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.NoFrame)

        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(12)

        # Hero Cards Wi-Fi
        hero_layout = QHBoxLayout()
        hero_layout.setSpacing(12)

        # Card Sinal RSSI
        card_sig = QFrame(scroll_content)
        card_sig.setObjectName("cardFrame")
        cs_layout = QVBoxLayout(card_sig)
        cs_layout.setContentsMargins(16, 14, 16, 14)
        cs_layout.setSpacing(6)

        lbl_sig_t = QLabel("📶 POTÊNCIA DE SINAL (RSSI) & QUALIDADE DA CONEXÃO")
        lbl_sig_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_sig_t.setStyleSheet(f"color: {self.palette['text_sub']}; letter-spacing: 0.5px;")
        cs_layout.addWidget(lbl_sig_t)

        self.lbl_big_signal = QLabel("-- dBm (0%)")
        self.lbl_big_signal.setFont(QFont("Segoe UI", 26, QFont.Bold))
        self.lbl_big_signal.setStyleSheet(f"color: {self.palette['success']}; margin: 2px 0;")
        cs_layout.addWidget(self.lbl_big_signal)

        self.progress_signal = QProgressBar()
        self.progress_signal.setRange(0, 100)
        self.progress_signal.setValue(0)
        self.progress_signal.setFormat("Sinal: %v%")
        cs_layout.addWidget(self.progress_signal)

        lbl_sig_scale = QLabel("-90 dBm (Fraco)  •  -75 dBm (Regular)  •  -65 dBm (Bom)  •  -50 dBm (Excelente)")
        lbl_sig_scale.setFont(QFont("Segoe UI", 8))
        lbl_sig_scale.setStyleSheet(f"color: {self.palette['text_muted']};")
        cs_layout.addWidget(lbl_sig_scale)

        self.lbl_wifi_desc = QLabel("Qualidade: Aguardando auditoria...")
        self.lbl_wifi_desc.setFont(QFont("Segoe UI", 10, QFont.Bold))
        self.lbl_wifi_desc.setWordWrap(True)
        self.lbl_wifi_desc.setStyleSheet(f"color: {self.palette['accent']}; margin-top: 4px;")
        cs_layout.addWidget(self.lbl_wifi_desc)

        self.lbl_wifi_ssid_bssid = QLabel("Rede (SSID): -- • BSSID: --")
        self.lbl_wifi_ssid_bssid.setFont(QFont("Segoe UI", 9))
        self.lbl_wifi_ssid_bssid.setWordWrap(True)
        self.lbl_wifi_ssid_bssid.setStyleSheet(f"color: {self.palette['text_main']};")
        cs_layout.addWidget(self.lbl_wifi_ssid_bssid)

        cs_layout.addStretch(1)
        hero_layout.addWidget(card_sig, 1)

        # Card Protocolo e Frequência
        card_spec = QFrame(scroll_content)
        card_spec.setObjectName("cardFrame")
        cspec_layout = QVBoxLayout(card_spec)
        cspec_layout.setContentsMargins(16, 14, 16, 14)
        cspec_layout.setSpacing(6)

        lbl_spec_t = QLabel("📡 GERAÇÃO, FREQUÊNCIA & TAXA DE ENLACE WIRELESS")
        lbl_spec_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_spec_t.setStyleSheet(f"color: {self.palette['text_sub']}; letter-spacing: 0.5px;")
        cspec_layout.addWidget(lbl_spec_t)

        self.lbl_wifi_standard = QLabel("Padrão: --")
        self.lbl_wifi_standard.setFont(QFont("Segoe UI", 11, QFont.Bold))
        self.lbl_wifi_standard.setWordWrap(True)
        self.lbl_wifi_standard.setStyleSheet(f"color: {self.palette['text_main']}; margin-top: 2px;")
        cspec_layout.addWidget(self.lbl_wifi_standard)

        self.lbl_wifi_band_chan = QLabel("Faixa / Canal: --")
        self.lbl_wifi_band_chan.setFont(QFont("Segoe UI", 9))
        self.lbl_wifi_band_chan.setWordWrap(True)
        self.lbl_wifi_band_chan.setStyleSheet(f"color: {self.palette['text_sub']};")
        cspec_layout.addWidget(self.lbl_wifi_band_chan)

        self.lbl_wifi_bitrate = QLabel("Velocidade PHY: Tx -- Mbps • Rx -- Mbps")
        self.lbl_wifi_bitrate.setFont(QFont("Segoe UI", 9, QFont.Bold))
        self.lbl_wifi_bitrate.setWordWrap(True)
        self.lbl_wifi_bitrate.setStyleSheet(f"color: {self.palette['success']};")
        cspec_layout.addWidget(self.lbl_wifi_bitrate)

        self.lbl_wifi_sec = QLabel("Segurança & Cifra: --")
        self.lbl_wifi_sec.setFont(QFont("Segoe UI", 9))
        self.lbl_wifi_sec.setWordWrap(True)
        self.lbl_wifi_sec.setStyleSheet(f"color: {self.palette['text_sub']};")
        cspec_layout.addWidget(self.lbl_wifi_sec)

        cspec_layout.addStretch(1)
        hero_layout.addWidget(card_spec, 1)
        layout.addLayout(hero_layout)

        # 2. Latência de Rádio e Relação Sinal-Ruído (SNR)
        card_radio = QFrame(scroll_content)
        card_radio.setObjectName("cardFrame")
        cr_layout = QVBoxLayout(card_radio)
        cr_layout.setContentsMargins(16, 14, 16, 14)
        cr_layout.setSpacing(10)

        lbl_radio_t = QLabel("⚡ LATÊNCIA SEM FIO ATÉ O ROTEADOR, RUÍDO E CONGESTIONAMENTO RF")
        lbl_radio_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_radio_t.setStyleSheet(f"color: {self.palette['accent']};")
        cr_layout.addWidget(lbl_radio_t)

        grid_radio = QGridLayout()
        grid_radio.setContentsMargins(0, 4, 0, 4)
        grid_radio.setHorizontalSpacing(14)
        grid_radio.setVerticalSpacing(8)

        radio_items = [
            ("Latência / Jitter até Gateway Wi-Fi:", "lbl_wifi_ping", "Ping: -- ms • Jitter: -- ms • Perda: 0%"),
            ("Relação Sinal-Ruído (SNR):", "lbl_wifi_snr", "SNR: -- dB (Ruído de Fundo: -95 dBm)"),
            ("Congestionamento do Canal Atual:", "lbl_wifi_congestion", "Auditando canal de rádio..."),
            ("Adaptador Físico / Driver:", "lbl_wifi_hw", "Controlador: -- | Driver: --"),
        ]

        for row, (k, attr_n, def_v) in enumerate(radio_items):
            lbl_k = QLabel(k)
            lbl_k.setFont(QFont("Segoe UI", 9))
            lbl_k.setStyleSheet(f"color: {self.palette['text_main']};")

            lbl_v = QLabel(def_v)
            lbl_v.setFont(QFont("Segoe UI", 9, QFont.Bold))
            lbl_v.setWordWrap(True)
            lbl_v.setStyleSheet(f"color: {self.palette['success']};")
            setattr(self, attr_n, lbl_v)

            grid_radio.addWidget(lbl_k, row, 0)
            grid_radio.addWidget(lbl_v, row, 1)

        grid_radio.setColumnStretch(1, 1)
        cr_layout.addLayout(grid_radio)
        layout.addWidget(card_radio)

        # 3. Tabela de Redes Vizinhas e Varredura de Canais
        card_scan = QFrame(scroll_content)
        card_scan.setObjectName("cardFrame")
        cscan_layout = QVBoxLayout(card_scan)
        cscan_layout.setContentsMargins(16, 14, 16, 14)
        cscan_layout.setSpacing(8)

        lbl_scan_t = QLabel("📡 REDES WI-FI PRÓXIMAS DETECTADAS NO AMBIENTE (ANÁLISE DE ESPECTRO)")
        lbl_scan_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_scan_t.setStyleSheet(f"color: {self.palette['accent']};")
        cscan_layout.addWidget(lbl_scan_t)

        self.table_nearby = QTableWidget(0, 7)
        self.table_nearby.setHorizontalHeaderLabels([
            "Status", "Nome da Rede (SSID)", "Sinal", "dBm", "Canal", "Frequência", "Segurança"
        ])
        self.table_nearby.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_nearby.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_nearby.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_nearby.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_nearby.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table_nearby.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_nearby.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.table_nearby.verticalHeader().setVisible(False)
        self.table_nearby.setMinimumHeight(180)
        cscan_layout.addWidget(self.table_nearby)
        layout.addWidget(card_scan)

        self.scroll_area.setWidget(scroll_content)
        root_layout.addWidget(self.scroll_area, 1)

        # ---------------------------------------------------------------------
        # 3. BARRA DE STATUS INFERIOR
        # ---------------------------------------------------------------------
        status_bar = QFrame(self)
        status_bar.setObjectName("bottomStatusBar")
        status_layout = QHBoxLayout(status_bar)
        status_layout.setContentsMargins(18, 6, 18, 8)
        status_layout.setSpacing(10)

        self.lbl_global_status = QLabel("● Pronto para auditoria de sinal Wi-Fi.")
        self.lbl_global_status.setFont(QFont("Segoe UI", 9, QFont.Bold))
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['accent']};")
        status_layout.addWidget(self.lbl_global_status, 1)

        lbl_hint = QLabel("Dica: Pressione <b>F11</b> para alternar tela cheia • <b>Esc</b> para fechar")
        lbl_hint.setFont(QFont("Segoe UI", 8))
        lbl_hint.setStyleSheet(f"color: {self.palette['text_muted']};")
        status_layout.addWidget(lbl_hint)

        root_layout.addWidget(status_bar)

    def toggle_fullscreen(self):
        """Alterna entre janela maximizada e tela cheia completa."""
        if self.isFullScreen():
            self.showMaximized()
            self.btn_toggle_fullscreen.setText("⛶ Tela Cheia")
        else:
            self.showFullScreen()
            self.btn_toggle_fullscreen.setText("🗗 Restaurar")

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_F11:
            self.toggle_fullscreen()
            event.accept()
        elif event.key() == Qt.Key_Escape:
            if self.isFullScreen():
                self.showMaximized()
                self.btn_toggle_fullscreen.setText("⛶ Tela Cheia")
                event.accept()
            else:
                super().keyPressEvent(event)
        else:
            super().keyPressEvent(event)

    def _load_interfaces(self):
        self.combo_wifi_iface.clear()
        try:
            w_ifaces = get_wifi_interfaces()
            if w_ifaces:
                for w in w_ifaces:
                    self.combo_wifi_iface.addItem(f"{w['name']}", w)
            else:
                self.combo_wifi_iface.addItem("Nenhuma Placa Wi-Fi Detectada", None)
        except Exception:
            self.combo_wifi_iface.addItem("Nenhuma Placa Wi-Fi Detectada", None)

    def _get_current_wifi_iface_name(self) -> str:
        data = self.combo_wifi_iface.currentData()
        if isinstance(data, dict):
            return data.get("name", "")
        txt = self.combo_wifi_iface.currentText()
        if "Nenhuma" in txt:
            return ""
        return txt.split(" ")[0].strip()

    def run_wifi_measurement(self):
        if self.wifi_worker and self.wifi_worker.isRunning():
            return

        w_iface = self._get_current_wifi_iface_name()
        self.btn_measure_wifi.setEnabled(False)
        self.btn_scan_nearby.setEnabled(False)
        self.lbl_global_status.setText("● Executando diagnóstico e medição de sinal Wi-Fi...")
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['accent']};")

        self.wifi_worker = LocalWifiDiagWorker(interface_name=w_iface, force_demo=False)
        self.wifi_worker.status_updated.connect(lambda s: self.lbl_global_status.setText(f"● {s}"))
        self.wifi_worker.diag_completed.connect(self._on_wifi_diag_success)
        self.wifi_worker.error_occurred.connect(self._on_wifi_diag_error)
        self.wifi_worker.finished.connect(self._on_wifi_measurement_finished)
        self.wifi_worker.start()

    def _on_wifi_measurement_finished(self):
        self.btn_measure_wifi.setEnabled(True)
        self.btn_scan_nearby.setEnabled(True)

    def scan_nearby_wifi_action(self):
        self.run_wifi_measurement()

    def run_wifi_demo_measurement(self):
        """Redireciona para medição real."""
        self.run_wifi_measurement()

    def _cleanup_worker(self):
        """Encerra com segurança o worker assíncrono antes da destruição do diálogo."""
        if self.wifi_worker is not None:
            try:
                self.wifi_worker.disconnect()
            except Exception:
                pass
            if self.wifi_worker.isRunning():
                self.wifi_worker.stop()
                self.wifi_worker.wait(2000)
            self.wifi_worker = None

    def closeEvent(self, event):
        self._cleanup_worker()
        event.accept()

    def reject(self):
        self._cleanup_worker()
        super().reject()

    @pyqtSlot(object)
    def _on_wifi_diag_success(self, res: WifiDiagResult):
        self.current_wifi_result = res

        # 1. Sinal e Potência RSSI
        if res.has_hardware and res.is_connected:
            self.lbl_big_signal.setText(f"{res.signal_dbm} dBm  ({res.signal_percent}%)")
            self.progress_signal.setValue(res.signal_percent)
            if res.signal_percent >= 75:
                sig_color = self.palette["success"]
            elif res.signal_percent >= 50:
                sig_color = self.palette["warning"]
            else:
                sig_color = self.palette["danger"]
            self.lbl_big_signal.setStyleSheet(f"color: {sig_color}; margin: 2px 0;")
            self.lbl_wifi_desc.setText(f"Qualidade: {res.signal_quality_desc}")
            self.lbl_wifi_desc.setStyleSheet(f"color: {sig_color};")
            self.lbl_wifi_ssid_bssid.setText(f"Rede (SSID): <b>{res.ssid}</b> • BSSID: <code>{res.bssid}</code>")
        elif res.has_hardware:
            self.lbl_big_signal.setText("Desconectado (0%)")
            self.lbl_big_signal.setStyleSheet(f"color: {self.palette['danger']}; margin: 2px 0;")
            self.progress_signal.setValue(0)
            self.lbl_wifi_desc.setText("Qualidade: Placa Wi-Fi ativa, aguardando conexão a uma rede.")
            self.lbl_wifi_desc.setStyleSheet(f"color: {self.palette['warning']};")
            self.lbl_wifi_ssid_bssid.setText("Rede (SSID): -- • BSSID: --")
        else:
            self.lbl_big_signal.setText("Sem Hardware Wi-Fi")
            self.lbl_big_signal.setStyleSheet(f"color: {self.palette['text_sub']}; margin: 2px 0;")
            self.progress_signal.setValue(0)
            self.lbl_wifi_desc.setText("Qualidade: Nenhum adaptador sem fio ativo detectado neste computador.")
            self.lbl_wifi_desc.setStyleSheet(f"color: {self.palette['text_sub']};")
            self.lbl_wifi_ssid_bssid.setText("Conecte um adaptador Wi-Fi USB ou ative a placa de rede sem fio para auditoria.")

        # 2. Padrão e Frequência
        self.lbl_wifi_standard.setText(f"Padrão: {res.wifi_standard}")
        band_txt = f"Faixa / Canal: {res.frequency_band} • Canal {res.channel or '--'}"
        if res.channel_width_mhz:
            band_txt += f" ({res.channel_width_mhz} MHz de largura)"
        self.lbl_wifi_band_chan.setText(band_txt)

        self.lbl_wifi_bitrate.setText(
            f"Velocidade PHY: Tx {res.tx_bitrate_mbps:.1f} Mbps • Rx {res.rx_bitrate_mbps:.1f} Mbps"
            if res.tx_bitrate_mbps > 0
            else "Velocidade PHY: --"
        )
        self.lbl_wifi_sec.setText(f"Segurança & Cifra: {res.security}")

        badge_txt = res.wifi_standard.split(" ")[0] if res.wifi_standard != "--" else "Wi-Fi"
        self.lbl_wifi_badge.setText(badge_txt)

        # 3. Latência de Rádio e Ruído
        self.lbl_wifi_ping.setText(
            f"Ping: {res.ping_gateway_ms:.1f} ms • Jitter: {res.jitter_ms:.1f} ms • Perda: {res.packet_loss_pct:.0f}%"
            if res.ping_gateway_ms > 0
            else "Ping Gateway: Não testado (Sem IP de roteador sem fio)"
        )
        self.lbl_wifi_snr.setText(
            f"SNR: {res.snr_db} dB (Ruído de Fundo: {res.noise_dbm} dBm — {'Excelente' if res.snr_db >= 35 else 'Normal'})"
        )
        self.lbl_wifi_congestion.setText(f"{res.channel_congestion}")
        self.lbl_wifi_hw.setText(f"Controlador: {res.adapter_model} | Driver: {res.driver}")

        # 4. Tabela de Redes Vizinhas
        self._populate_nearby_table(res.nearby_networks)

        self.lbl_global_status.setText(
            f"✓ Auditoria Wi-Fi concluída! {res.overall_condition}"
        )
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['success']};")

    def _populate_nearby_table(self, networks: List[NearbyWifiNetwork]):
        self.table_nearby.setRowCount(0)
        for net in networks:
            row = self.table_nearby.rowCount()
            self.table_nearby.insertRow(row)

            # 0. Status
            status_item = QTableWidgetItem("🟢 Conectado" if net.in_use else "⚪ Próximo")
            if net.in_use:
                status_item.setForeground(QColor(self.palette["success"]))
            self.table_nearby.setItem(row, 0, status_item)

            # 1. SSID
            ssid_item = QTableWidgetItem(net.ssid)
            if net.in_use:
                ssid_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
            self.table_nearby.setItem(row, 1, ssid_item)

            # 2. Sinal %
            sig_item = QTableWidgetItem(f"{net.signal_pct}%")
            if net.signal_pct >= 75:
                sig_item.setForeground(QColor(self.palette["success"]))
            elif net.signal_pct >= 50:
                sig_item.setForeground(QColor(self.palette["warning"]))
            else:
                sig_item.setForeground(QColor(self.palette["danger"]))
            self.table_nearby.setItem(row, 2, sig_item)

            # 3. dBm
            dbm_item = QTableWidgetItem(f"{net.signal_dbm} dBm")
            self.table_nearby.setItem(row, 3, dbm_item)

            # 4. Canal
            chan_item = QTableWidgetItem(f"Ch {net.channel}" if net.channel else "--")
            self.table_nearby.setItem(row, 4, chan_item)

            # 5. Frequência
            freq_txt = f"{net.frequency_mhz} MHz ({'5 GHz' if net.frequency_mhz >= 5000 else '2.4 GHz'})"
            freq_item = QTableWidgetItem(freq_txt)
            self.table_nearby.setItem(row, 5, freq_item)

            # 6. Segurança
            sec_item = QTableWidgetItem(net.security)
            self.table_nearby.setItem(row, 6, sec_item)

    @pyqtSlot(str)
    def _on_wifi_diag_error(self, err: str):
        self.lbl_global_status.setText(f"⚠️ {err}")
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['danger']};")
        QMessageBox.warning(self, "Diagnóstico Wi-Fi", err)

    def copy_wifi_report(self):
        if not self.current_wifi_result:
            QMessageBox.information(self, "Aviso", "Execute a auditoria Wi-Fi antes de copiar o laudo.")
            return

        w = self.current_wifi_result
        report = f"""# LAUDO TÉCNICO DE AUDITORIA E MEDIÇÃO WI-FI (WIRELESS)
Gerado por: IP Scan IGT
Data/Hora: {w.test_timestamp}

--- DADOS DA CONEXÃO SEM FIO ---
• Rede Wi-Fi (SSID): {w.ssid}
• Ponto de Acesso (BSSID): {w.bssid}
• Potência de Sinal (RSSI): {w.signal_dbm} dBm ({w.signal_percent}%)
• Qualidade da Conexão: {w.signal_quality_desc}
• Padrão / Geração: {w.wifi_standard}
• Faixa de Frequência: {w.frequency_band} (Frequência Central: {w.frequency_mhz} MHz)
• Canal de Rádio: Canal {w.channel} ({w.channel_width_mhz} MHz de largura)
• Velocidade PHY Negociada: Tx {w.tx_bitrate_mbps:.1f} Mbps | Rx {w.rx_bitrate_mbps:.1f} Mbps
• Autenticação & Criptografia: {w.security}

--- LATÊNCIA DE RÁDIO & RUÍDO ---
• Latência até Gateway Wi-Fi: {w.ping_gateway_ms:.2f} ms
• Jitter de Transmissão: {w.jitter_ms:.2f} ms
• Perda de Pacotes: {w.packet_loss_pct:.1f}%
• Relação Sinal-Ruído (SNR): {w.snr_db} dB (Ruído de fundo: {w.noise_dbm} dBm)
• Avaliação de Congestionamento: {w.channel_congestion}

--- HARDWARE DA PLACA WIRELESS ---
• Dispositivo: {w.adapter_model}
• Driver: {w.driver}
• Endereço MAC: {w.mac_address}
"""
        QApplication.clipboard().setText(report)
        QMessageBox.information(self, "Copiado", "Laudo técnico de auditoria Wi-Fi copiado com sucesso!")
