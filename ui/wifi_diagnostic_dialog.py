#!/usr/bin/env python3
"""
Suíte Completa de Diagnóstico, Auditoria RF e Analisador de Espectro Wi-Fi (2.4 / 5 / 6 GHz) — IP Scan IGT
"""

from typing import Dict, List, Optional

from PyQt5.QtCore import Qt, QTimer, pyqtSlot
from PyQt5.QtGui import QColor, QFont
from PyQt5.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.wifi_diagnostic_engine import (
    LocalWifiDiagWorker,
    NearbyWifiNetwork,
    WifiDiagResult,
    WifiLiveSampleWorker,
    WifiStabilityWorker,
    get_wifi_interfaces,
    normalize_band,
)
from ui.cable_diagnostic_dialog import get_diagnostic_stylesheet, get_theme_palette
from ui.wifi_spectrum_widget import WifiSpectrumWidget, WifiTimeSeriesWidget


class _RefreshableWifiCombo(QComboBox):
    """ComboBox que atualiza a lista de adaptadores Wi-Fi ao abrir o dropdown."""

    def __init__(self, parent=None, on_before_popup=None):
        super().__init__(parent)
        self._on_before_popup = on_before_popup

    def showPopup(self):
        if callable(self._on_before_popup):
            try:
                self._on_before_popup()
            except Exception:
                pass
        super().showPopup()


class WifiDiagnosticDialog(QDialog):
    """
    Suíte Dedicada de Diagnóstico Wi-Fi e Analisador Gráfico de Canais (2.4 / 5 / 6 GHz).
    Inicia maximizada por padrão, acompanhando os temas e cores padrão do IP Scan IGT.
    """

    def __init__(self, parent=None, is_dark: Optional[bool] = None, initial_iface: str = ""):
        super().__init__(parent)
        if is_dark is None:
            self.is_dark = getattr(parent, "is_dark_mode", False) if parent else True
        else:
            self.is_dark = is_dark
        self.initial_iface = initial_iface or ""

        self.wifi_worker: Optional[LocalWifiDiagWorker] = None
        self.stability_worker: Optional[WifiStabilityWorker] = None
        self.live_worker: Optional[WifiLiveSampleWorker] = None
        self.current_wifi_result: Optional[WifiDiagResult] = None
        self._active_spectrum_band = "2.4 GHz"

        self.live_timer = QTimer(self)
        self.live_timer.setInterval(2000)
        self.live_timer.timeout.connect(self._poll_live_sample)

        self._auto_start_timer = QTimer(self)
        self._auto_start_timer.setSingleShot(True)
        self._auto_start_timer.timeout.connect(self.run_wifi_measurement)

        self.palette = get_theme_palette(self.is_dark)
        self.setWindowTitle("📶 Diagnóstico Wi-Fi & Analisador de Espectro (2.4 / 5 / 6 GHz) — IP Scan IGT")
        self.setWindowFlags(self.windowFlags() | Qt.WindowMinMaxButtonsHint | Qt.WindowCloseButtonHint)

        screen = QApplication.primaryScreen()
        if screen:
            geo = screen.availableGeometry()
            w = max(960, min(1440, int(geo.width() * 0.92)))
            h = max(680, min(920, int(geo.height() * 0.90)))
            x = geo.x() + (geo.width() - w) // 2
            y = geo.y() + (geo.height() - h) // 2
            self.setGeometry(x, y, w, h)
        else:
            self.resize(1120, 780)

        self.setStyleSheet(self._build_stylesheet())
        self._init_ui()
        self._load_interfaces()

        self.showMaximized()
        self._auto_start_timer.start(250)

    def _build_stylesheet(self) -> str:
        p = self.palette
        base = get_diagnostic_stylesheet(p)
        extra = f"""
        QTabWidget::pane {{
            border: 1px solid {p['border']};
            border-radius: 8px;
            background-color: {p['bg']};
            top: -1px;
        }}
        QTabBar::tab {{
            background-color: {p['card_bg']};
            color: {p['text_sub']};
            border: 1px solid {p['border']};
            border-bottom: none;
            border-top-left-radius: 7px;
            border-top-right-radius: 7px;
            padding: 8px 16px;
            margin-right: 4px;
            font-weight: 600;
            font-size: 12px;
        }}
        QTabBar::tab:selected {{
            background-color: {p['accent']};
            color: #ffffff;
            border-color: {p['accent']};
        }}
        QTabBar::tab:hover:!selected {{
            background-color: {p['btn_hover']};
            color: {p['text_main']};
        }}
        QLineEdit {{
            background-color: {p['card_bg']};
            color: {p['text_main']};
            border: 1px solid {p['border']};
            border-radius: 6px;
            padding: 5px 10px;
            min-height: 26px;
        }}
        QLineEdit:focus {{
            border: 1.5px solid {p['border_focus']};
        }}
        QPushButton:checked {{
            background-color: {p['accent']};
            color: #ffffff;
            border-color: {p['accent']};
        }}
        """
        return base + extra

    def _init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. BARRA SUPERIOR DE CABEÇALHO & CONTROLE WI-FI
        top_nav = QFrame(self)
        top_nav.setObjectName("topNavFrame")
        nav_layout = QHBoxLayout(top_nav)
        nav_layout.setContentsMargins(16, 10, 16, 10)
        nav_layout.setSpacing(8)

        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.lbl_title = QLabel("📶 DIAGNÓSTICO WI-FI & ANALISADOR DE ESPECTRO (2.4 / 5 / 6 GHz)")
        self.lbl_title.setFont(QFont("Segoe UI", 11, QFont.Bold))
        self.lbl_title.setStyleSheet(f"color: {self.palette['accent']}; letter-spacing: 0.4px;")
        title_box.addWidget(self.lbl_title)

        self.lbl_sub = QLabel("Sinal RSSI, Score QoE, Analisador Gráfico de Canais, Estabilidade RF e Auditoria de Segurança")
        self.lbl_sub.setFont(QFont("Segoe UI", 8))
        self.lbl_sub.setWordWrap(True)
        self.lbl_sub.setStyleSheet(f"color: {self.palette['text_sub']};")
        title_box.addWidget(self.lbl_sub)
        nav_layout.addLayout(title_box, 1)

        lbl_w = QLabel("<b>Placa:</b>")
        lbl_w.setFont(QFont("Segoe UI", 9))
        nav_layout.addWidget(lbl_w)

        self.combo_wifi_iface = _RefreshableWifiCombo(on_before_popup=self._load_interfaces)
        self.combo_wifi_iface.setMinimumWidth(165)
        self.combo_wifi_iface.setToolTip("Selecione o adaptador Wi-Fi (recarrega automaticamente ao abrir)")
        nav_layout.addWidget(self.combo_wifi_iface)

        self.btn_measure_wifi = QPushButton("▶ Medir Sinal")
        self.btn_measure_wifi.setObjectName("primaryBtn")
        self.btn_measure_wifi.setToolTip("Medir sinal RSSI, canais, SNR, latência RF e auditoria completa")
        self.btn_measure_wifi.clicked.connect(self.run_wifi_measurement)
        nav_layout.addWidget(self.btn_measure_wifi)

        self.btn_scan_nearby = QPushButton("📡 Varrer Canais")
        self.btn_scan_nearby.setToolTip("Forçar nova varredura ativa de redes e canais 2.4 / 5 / 6 GHz")
        self.btn_scan_nearby.clicked.connect(self.scan_nearby_wifi_action)
        nav_layout.addWidget(self.btn_scan_nearby)

        self.btn_live_monitor = QPushButton("📈 Monitor Ao Vivo")
        self.btn_live_monitor.setCheckable(True)
        self.btn_live_monitor.setToolTip("Acompanhar RSSI e Ping RF em tempo real a cada 2 segundos")
        self.btn_live_monitor.toggled.connect(self.toggle_live_monitor)
        nav_layout.addWidget(self.btn_live_monitor)

        self.btn_stability_test = QPushButton("⚡ Estabilidade RF")
        self.btn_stability_test.setToolTip("Comparar latência/perda do Wi-Fi (Gateway) vs Internet (1.1.1.1)")
        self.btn_stability_test.clicked.connect(self.run_stability_test_action)
        nav_layout.addWidget(self.btn_stability_test)

        self.lbl_wifi_badge = QLabel("Wi-Fi --")
        self.lbl_wifi_badge.setStyleSheet(
            f"background-color: {self.palette['accent_hover']}; color: #ffffff; padding: 5px 10px; border-radius: 6px; font-weight: bold; font-size: 11px;"
        )
        nav_layout.addWidget(self.lbl_wifi_badge)

        self.btn_copy = QPushButton("📋 Laudo")
        self.btn_copy.setToolTip("Copiar laudo técnico completo de auditoria Wi-Fi")
        self.btn_copy.clicked.connect(self.copy_wifi_report)
        nav_layout.addWidget(self.btn_copy)

        self.btn_toggle_fullscreen = QPushButton("⛶ Tela Cheia")
        self.btn_toggle_fullscreen.setToolTip("Alternar tela cheia (F11)")
        self.btn_toggle_fullscreen.clicked.connect(self.toggle_fullscreen)
        nav_layout.addWidget(self.btn_toggle_fullscreen)

        btn_close = QPushButton("✕ Fechar")
        btn_close.clicked.connect(self.close)
        nav_layout.addWidget(btn_close)

        root_layout.addWidget(top_nav)

        # 2. ABAS PRINCIPAIS DA SUÍTE WI-FI
        body_wrap = QWidget(self)
        body_layout = QVBoxLayout(body_wrap)
        body_layout.setContentsMargins(14, 10, 14, 10)
        body_layout.setSpacing(8)

        self.tabs = QTabWidget(body_wrap)
        self.tabs.addTab(self._create_overview_tab(), "📊 Visão Geral & Sinal")
        self.tabs.addTab(self._create_spectrum_tab(), "📈 Analisador de Canais (2.4 / 5 / 6 GHz)")
        self.tabs.addTab(self._create_nearby_tab(), "📡 Redes Detectadas")
        self.tabs.addTab(self._create_stability_audit_tab(), "⚡ Estabilidade Ao Vivo & 🛡️ Auditoria")
        body_layout.addWidget(self.tabs, 1)

        root_layout.addWidget(body_wrap, 1)

        # 3. BARRA DE STATUS INFERIOR
        status_bar = QFrame(self)
        status_bar.setObjectName("bottomStatusBar")
        status_layout = QHBoxLayout(status_bar)
        status_layout.setContentsMargins(18, 6, 18, 8)
        status_layout.setSpacing(10)

        self.lbl_global_status = QLabel("● Pronto para auditoria Wi-Fi e análise espectral.")
        self.lbl_global_status.setFont(QFont("Segoe UI", 9, QFont.Bold))
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['accent']};")
        status_layout.addWidget(self.lbl_global_status, 1)

        lbl_hint = QLabel("Dica: Passe o mouse nas curvas do espectro para detalhes • <b>F11</b> tela cheia • <b>Esc</b> fechar")
        lbl_hint.setFont(QFont("Segoe UI", 8))
        lbl_hint.setStyleSheet(f"color: {self.palette['text_muted']};")
        status_layout.addWidget(lbl_hint)

        root_layout.addWidget(status_bar)

    def _create_overview_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        # Hero Cards
        hero_layout = QHBoxLayout()
        hero_layout.setSpacing(12)

        # Card 1: RSSI + Health Score + QoE
        card_sig = QFrame(content)
        card_sig.setObjectName("cardFrame")
        cs_layout = QVBoxLayout(card_sig)
        cs_layout.setContentsMargins(16, 14, 16, 14)
        cs_layout.setSpacing(6)

        sig_hdr = QHBoxLayout()
        lbl_sig_t = QLabel("📶 POTÊNCIA DE SINAL (RSSI) & SAÚDE DO ENLACE")
        lbl_sig_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_sig_t.setStyleSheet(f"color: {self.palette['text_sub']};")
        sig_hdr.addWidget(lbl_sig_t)
        sig_hdr.addStretch(1)
        self.lbl_health_score = QLabel("Score: --/100")
        self.lbl_health_score.setStyleSheet(
            f"background-color: {self.palette['card_inner']}; color: {self.palette['accent']}; "
            f"border: 1px solid {self.palette['border']}; border-radius: 6px; padding: 3px 10px; font-weight: bold;"
        )
        sig_hdr.addWidget(self.lbl_health_score)
        cs_layout.addLayout(sig_hdr)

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
        cs_layout.addWidget(self.lbl_wifi_ssid_bssid)

        # QoE pills
        qoe_row = QHBoxLayout()
        qoe_row.setSpacing(6)
        self.lbl_qoe_voip = QLabel("🎙️ VoIP: --")
        self.lbl_qoe_4k = QLabel("🎬 4K: --")
        self.lbl_qoe_gaming = QLabel("🎮 Jogos: --")
        self.lbl_qoe_work = QLabel("💼 Trabalho: --")
        for ql in (self.lbl_qoe_voip, self.lbl_qoe_4k, self.lbl_qoe_gaming, self.lbl_qoe_work):
            ql.setFont(QFont("Segoe UI", 8, QFont.Bold))
            ql.setStyleSheet(
                f"background-color: {self.palette['card_inner']}; border: 1px solid {self.palette['border']}; "
                "border-radius: 5px; padding: 3px 8px;"
            )
            qoe_row.addWidget(ql)
        qoe_row.addStretch(1)
        cs_layout.addLayout(qoe_row)

        cs_layout.addStretch(1)
        hero_layout.addWidget(card_sig, 1)

        # Card 2: Protocolo, Frequência, Largura e Capacidades da Placa
        card_spec = QFrame(content)
        card_spec.setObjectName("cardFrame")
        cspec_layout = QVBoxLayout(card_spec)
        cspec_layout.setContentsMargins(16, 14, 16, 14)
        cspec_layout.setSpacing(6)

        lbl_spec_t = QLabel("📡 GERAÇÃO, FREQUÊNCIA, CANAL & CAPACIDADES DA PLACA")
        lbl_spec_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_spec_t.setStyleSheet(f"color: {self.palette['text_sub']};")
        cspec_layout.addWidget(lbl_spec_t)

        self.lbl_wifi_standard = QLabel("Padrão: --")
        self.lbl_wifi_standard.setFont(QFont("Segoe UI", 11, QFont.Bold))
        self.lbl_wifi_standard.setWordWrap(True)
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

        self.lbl_wifi_rf_caps = QLabel("Potência Tx: -- • Região: -- • Bandas Suportadas: --")
        self.lbl_wifi_rf_caps.setFont(QFont("Segoe UI", 9))
        self.lbl_wifi_rf_caps.setWordWrap(True)
        self.lbl_wifi_rf_caps.setStyleSheet(f"color: {self.palette['text_sub']};")
        cspec_layout.addWidget(self.lbl_wifi_rf_caps)

        self.lbl_wifi_ip_dns = QLabel("IPv4: -- • Gateway: -- • DNS: --")
        self.lbl_wifi_ip_dns.setFont(QFont("Segoe UI", 9))
        self.lbl_wifi_ip_dns.setWordWrap(True)
        self.lbl_wifi_ip_dns.setStyleSheet(f"color: {self.palette['text_sub']};")
        cspec_layout.addWidget(self.lbl_wifi_ip_dns)

        cspec_layout.addStretch(1)
        hero_layout.addWidget(card_spec, 1)
        layout.addLayout(hero_layout)

        # Card 3: Latência RF, SNR, Contadores de Estação & Hardware
        card_radio = QFrame(content)
        card_radio.setObjectName("cardFrame")
        cr_layout = QVBoxLayout(card_radio)
        cr_layout.setContentsMargins(16, 14, 16, 14)
        cr_layout.setSpacing(8)

        lbl_radio_t = QLabel("⚡ TELEMETRIA RF, CONTADORES DE QUADROS E HARDWARE")
        lbl_radio_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_radio_t.setStyleSheet(f"color: {self.palette['accent']};")
        cr_layout.addWidget(lbl_radio_t)

        grid_radio = QGridLayout()
        grid_radio.setHorizontalSpacing(14)
        grid_radio.setVerticalSpacing(7)

        radio_items = [
            ("Latência / Jitter até Gateway Wi-Fi:", "lbl_wifi_ping", "Ping: -- ms • Jitter: -- ms • Perda: 0%"),
            ("Relação Sinal-Ruído (SNR):", "lbl_wifi_snr", "SNR: -- dB (Ruído de Fundo: -95 dBm)"),
            ("Congestionamento do Canal Atual:", "lbl_wifi_congestion", "Auditando canal de rádio..."),
            ("Contadores de Camada MAC (iw station):", "lbl_wifi_counters", "TX Retries: 0 • TX Falhas: 0 • RX Drops: 0 • Beacon Loss: 0"),
            ("Adaptador Físico / Driver / MAC:", "lbl_wifi_hw", "Controlador: -- | Driver: --"),
        ]
        for row, (k, attr_n, def_v) in enumerate(radio_items):
            lbl_k = QLabel(k)
            lbl_k.setFont(QFont("Segoe UI", 9))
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

        # Card 4: Resumo Rápido dos Melhores Canais 2.4 / 5 / 6 GHz
        card_best = QFrame(content)
        card_best.setObjectName("cardFrame")
        cb_layout = QVBoxLayout(card_best)
        cb_layout.setContentsMargins(16, 12, 16, 12)
        cb_layout.setSpacing(8)

        cb_hdr = QHBoxLayout()
        lbl_best_t = QLabel("🏆 MELHORES CANAIS RECOMENDADOS POR FAIXA (2.4 / 5 / 6 GHz)")
        lbl_best_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_best_t.setStyleSheet(f"color: {self.palette['accent']};")
        cb_hdr.addWidget(lbl_best_t)
        cb_hdr.addStretch(1)
        btn_open_spec = QPushButton("📈 Abrir Analisador Gráfico de Canais")
        btn_open_spec.clicked.connect(lambda: self.tabs.setCurrentIndex(1))
        cb_hdr.addWidget(btn_open_spec)
        cb_layout.addLayout(cb_hdr)

        best_row = QHBoxLayout()
        best_row.setSpacing(10)
        self.lbl_best_24 = QLabel("2.4 GHz: Aguardando varredura...")
        self.lbl_best_5 = QLabel("5 GHz: Aguardando varredura...")
        self.lbl_best_6 = QLabel("6 GHz: Aguardando varredura...")
        for lbl_b in (self.lbl_best_24, self.lbl_best_5, self.lbl_best_6):
            lbl_b.setWordWrap(True)
            lbl_b.setFont(QFont("Segoe UI", 9, QFont.Bold))
            lbl_b.setStyleSheet(
                f"background-color: {self.palette['card_inner']}; border: 1px solid {self.palette['border']}; "
                "border-radius: 6px; padding: 8px 10px;"
            )
            best_row.addWidget(lbl_b, 1)
        cb_layout.addLayout(best_row)
        layout.addWidget(card_best)
        layout.addStretch(1)

        scroll.setWidget(content)
        return scroll

    def _create_spectrum_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        # Barra de seleção de faixa 2.4 / 5 / 6 GHz + Exportar PNG
        bar = QFrame(page)
        bar.setObjectName("cardFrame")
        bar_l = QHBoxLayout(bar)
        bar_l.setContentsMargins(12, 8, 12, 8)
        bar_l.setSpacing(8)

        lbl_band = QLabel("<b>Faixa de Frequência:</b>")
        bar_l.addWidget(lbl_band)

        self.btn_band_24 = QPushButton("2.4 GHz (0 APs)")
        self.btn_band_5 = QPushButton("5 GHz (0 APs)")
        self.btn_band_6 = QPushButton("6 GHz (0 APs)")
        for btn, band in ((self.btn_band_24, "2.4 GHz"), (self.btn_band_5, "5 GHz"), (self.btn_band_6, "6 GHz")):
            btn.setCheckable(True)
            btn.clicked.connect(lambda _chk, b=band: self.select_spectrum_band(b))
            bar_l.addWidget(btn)
        self.btn_band_24.setChecked(True)

        bar_l.addStretch(1)
        self.btn_export_spectrum = QPushButton("💾 Exportar Gráfico PNG")
        self.btn_export_spectrum.clicked.connect(self.export_spectrum_png)
        bar_l.addWidget(self.btn_export_spectrum)
        layout.addWidget(bar)

        # Gráfico Espectral RF customizado
        self.spectrum_widget = WifiSpectrumWidget(page, is_dark=self.is_dark)
        layout.addWidget(self.spectrum_widget, 2)

        # Ranking de canais recomendados da faixa ativa
        card_rank = QFrame(page)
        card_rank.setObjectName("cardFrame")
        cr_l = QVBoxLayout(card_rank)
        cr_l.setContentsMargins(12, 10, 12, 10)
        cr_l.setSpacing(6)

        self.lbl_rank_title = QLabel("🏆 RANKING DE MELHORES CANAIS — 2.4 GHz")
        self.lbl_rank_title.setFont(QFont("Segoe UI", 9, QFont.Bold))
        self.lbl_rank_title.setStyleSheet(f"color: {self.palette['accent']};")
        cr_l.addWidget(self.lbl_rank_title)

        self.table_channel_ranking = QTableWidget(0, 7)
        self.table_channel_ranking.setHorizontalHeaderLabels([
            "Canal", "Frequência", "Nota (0–100)", "Qualidade", "Co-Canal", "Adjacentes", "Observação Técnica"
        ])
        self.table_channel_ranking.verticalHeader().setVisible(False)
        self.table_channel_ranking.setAlternatingRowColors(True)
        for col in range(6):
            self.table_channel_ranking.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.table_channel_ranking.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.table_channel_ranking.setMinimumHeight(175)
        cr_l.addWidget(self.table_channel_ranking)
        layout.addWidget(card_rank, 1)

        return page

    def _create_nearby_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        filter_bar = QFrame(page)
        filter_bar.setObjectName("cardFrame")
        fb_l = QHBoxLayout(filter_bar)
        fb_l.setContentsMargins(12, 8, 12, 8)
        fb_l.setSpacing(10)

        fb_l.addWidget(QLabel("<b>Filtrar SSID / BSSID:</b>"))
        self.txt_filter_ssid = QLineEdit()
        self.txt_filter_ssid.setPlaceholderText("🔍 Digite nome da rede, MAC ou fabricante...")
        self.txt_filter_ssid.setClearButtonEnabled(True)
        self.txt_filter_ssid.textChanged.connect(self._apply_nearby_filters)
        fb_l.addWidget(self.txt_filter_ssid, 1)

        fb_l.addWidget(QLabel("<b>Faixa:</b>"))
        self.combo_filter_band = QComboBox()
        self.combo_filter_band.addItems(["Todas", "2.4 GHz", "5 GHz", "6 GHz"])
        self.combo_filter_band.currentIndexChanged.connect(self._apply_nearby_filters)
        fb_l.addWidget(self.combo_filter_band)

        self.lbl_nearby_count = QLabel("0 redes")
        self.lbl_nearby_count.setStyleSheet(f"color: {self.palette['accent']}; font-weight: bold;")
        fb_l.addWidget(self.lbl_nearby_count)
        layout.addWidget(filter_bar)

        card_scan = QFrame(page)
        card_scan.setObjectName("cardFrame")
        cscan_layout = QVBoxLayout(card_scan)
        cscan_layout.setContentsMargins(12, 12, 12, 12)
        cscan_layout.setSpacing(8)

        lbl_scan_t = QLabel("📡 PONTOS DE ACESSO DETECTADOS NO AMBIENTE (2.4 / 5 / 6 GHz)")
        lbl_scan_t.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_scan_t.setStyleSheet(f"color: {self.palette['accent']};")
        cscan_layout.addWidget(lbl_scan_t)

        self.table_nearby = QTableWidget(0, 9)
        self.table_nearby.setHorizontalHeaderLabels([
            "Status", "Nome da Rede (SSID)", "Sinal", "dBm", "Canal",
            "Frequência / Faixa", "Segurança", "Padrão / Largura", "BSSID / Fabricante"
        ])
        self.table_nearby.verticalHeader().setVisible(False)
        self.table_nearby.setAlternatingRowColors(True)
        for col in (0, 2, 3, 4, 5, 6, 7):
            self.table_nearby.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.table_nearby.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_nearby.horizontalHeader().setSectionResizeMode(8, QHeaderView.ResizeToContents)
        cscan_layout.addWidget(self.table_nearby, 1)
        layout.addWidget(card_scan, 1)

        return page

    def _create_stability_audit_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        # 1. Monitor ao vivo RSSI + Ping RF
        card_live = QFrame(page)
        card_live.setObjectName("cardFrame")
        cl_l = QVBoxLayout(card_live)
        cl_l.setContentsMargins(12, 10, 12, 10)
        cl_l.setSpacing(6)

        hdr_l = QHBoxLayout()
        lbl_lt = QLabel("📈 MONITOR CONTÍNUO DE SINAL (RSSI) & LATÊNCIA RF AO GATEWAY")
        lbl_lt.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_lt.setStyleSheet(f"color: {self.palette['accent']};")
        hdr_l.addWidget(lbl_lt)
        hdr_l.addStretch(1)
        btn_clear_live = QPushButton("🗑️ Limpar Gráfico")
        btn_clear_live.clicked.connect(lambda: self.live_chart.clear())
        hdr_l.addWidget(btn_clear_live)
        cl_l.addLayout(hdr_l)

        self.live_chart = WifiTimeSeriesWidget(card_live, is_dark=self.is_dark)
        cl_l.addWidget(self.live_chart)

        self.lbl_stability_result = QLabel(
            "⚡ Estabilidade RF vs Internet: Clique em '⚡ Estabilidade RF' para isolar se há perda no Wi-Fi ou no provedor."
        )
        self.lbl_stability_result.setWordWrap(True)
        self.lbl_stability_result.setFont(QFont("Segoe UI", 9, QFont.Bold))
        self.lbl_stability_result.setStyleSheet(
            f"background-color: {self.palette['card_inner']}; border: 1px solid {self.palette['border']}; "
            "border-radius: 6px; padding: 8px 10px;"
        )
        cl_l.addWidget(self.lbl_stability_result)
        layout.addWidget(card_live)

        # 2. Auditoria de Segurança & Roaming Multi-AP
        card_audit = QFrame(page)
        card_audit.setObjectName("cardFrame")
        ca_l = QVBoxLayout(card_audit)
        ca_l.setContentsMargins(12, 10, 12, 10)
        ca_l.setSpacing(6)

        lbl_at = QLabel("🛡️ AUDITORIA DE SEGURANÇA WI-FI, EVIL TWIN & GRUPOS DE ROAMING (MULTI-BSSID)")
        lbl_at.setFont(QFont("Segoe UI", 9, QFont.Bold))
        lbl_at.setStyleSheet(f"color: {self.palette['accent']};")
        ca_l.addWidget(lbl_at)

        self.table_audit = QTableWidget(0, 4)
        self.table_audit.setHorizontalHeaderLabels(["Severidade", "Diagnóstico", "Alvo", "Detalhe / Recomendação"])
        self.table_audit.verticalHeader().setVisible(False)
        self.table_audit.setAlternatingRowColors(True)
        self.table_audit.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        ca_l.addWidget(self.table_audit, 1)

        self.lbl_roaming_summary = QLabel("Roaming Multi-AP: Aguardando varredura...")
        self.lbl_roaming_summary.setWordWrap(True)
        self.lbl_roaming_summary.setFont(QFont("Segoe UI", 8))
        self.lbl_roaming_summary.setStyleSheet(f"color: {self.palette['text_sub']};")
        ca_l.addWidget(self.lbl_roaming_summary)
        layout.addWidget(card_audit, 1)

        return page

    def toggle_fullscreen(self):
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
        current = self._get_current_wifi_iface_name() or self.initial_iface
        self.combo_wifi_iface.blockSignals(True)
        self.combo_wifi_iface.clear()
        try:
            w_ifaces = get_wifi_interfaces()
            if w_ifaces:
                selected_idx = 0
                for idx, w in enumerate(w_ifaces):
                    self.combo_wifi_iface.addItem(f"{w['name']}", w)
                    if current and w["name"] == current:
                        selected_idx = idx
                self.combo_wifi_iface.setCurrentIndex(selected_idx)
            else:
                self.combo_wifi_iface.addItem("Nenhuma Placa Wi-Fi Detectada", None)
        except Exception:
            self.combo_wifi_iface.addItem("Nenhuma Placa Wi-Fi Detectada", None)
        self.combo_wifi_iface.blockSignals(False)

    def _get_current_wifi_iface_name(self) -> str:
        if not hasattr(self, "combo_wifi_iface"):
            return ""
        data = self.combo_wifi_iface.currentData()
        if isinstance(data, dict):
            return data.get("name", "")
        txt = self.combo_wifi_iface.currentText()
        if "Nenhuma" in txt:
            return ""
        return txt.split(" ")[0].strip()

    def run_wifi_measurement(self, force_rescan: bool = False):
        if self.wifi_worker and self.wifi_worker.isRunning():
            return

        w_iface = self._get_current_wifi_iface_name()
        self.btn_measure_wifi.setEnabled(False)
        self.btn_scan_nearby.setEnabled(False)
        self.lbl_global_status.setText(
            "● Varrendo espectro 2.4 / 5 / 6 GHz e redes próximas..."
            if force_rescan
            else "● Executando diagnóstico e medição de sinal Wi-Fi..."
        )
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['accent']};")

        self.wifi_worker = LocalWifiDiagWorker(interface_name=w_iface, force_demo=False, force_rescan=force_rescan)
        self.wifi_worker.status_updated.connect(lambda s: self.lbl_global_status.setText(f"● {s}"))
        self.wifi_worker.diag_completed.connect(self._on_wifi_diag_success)
        self.wifi_worker.error_occurred.connect(self._on_wifi_diag_error)
        self.wifi_worker.finished.connect(self._on_wifi_measurement_finished)
        self.wifi_worker.start()

    def _on_wifi_measurement_finished(self):
        self.btn_measure_wifi.setEnabled(True)
        self.btn_scan_nearby.setEnabled(True)

    def scan_nearby_wifi_action(self):
        self.run_wifi_measurement(force_rescan=True)

    def run_wifi_demo_measurement(self):
        self.run_wifi_measurement()

    def toggle_live_monitor(self, checked: bool):
        if checked:
            w_iface = self._get_current_wifi_iface_name()
            if not w_iface:
                self.btn_live_monitor.setChecked(False)
                QMessageBox.information(self, "Monitor Ao Vivo", "Nenhuma placa Wi-Fi ativa detectada para monitorar.")
                return
            self.btn_live_monitor.setText("⏹ Parar Monitor")
            self.live_timer.start()
            self._poll_live_sample()
        else:
            self.btn_live_monitor.setText("📈 Monitor Ao Vivo")
            self.live_timer.stop()

    def _poll_live_sample(self):
        if not self.isVisible() or (self.live_worker and self.live_worker.isRunning()):
            return
        w_iface = self._get_current_wifi_iface_name()
        if not w_iface:
            return
        gw = self.current_wifi_result.gateway_ip if self.current_wifi_result else ""
        self.live_worker = WifiLiveSampleWorker(w_iface, gw)
        self.live_worker.sample_ready.connect(self._on_live_sample_ready)
        self.live_worker.start()

    @pyqtSlot(dict)
    def _on_live_sample_ready(self, sample: dict):
        if sample.get("connected"):
            self.live_chart.add_sample(sample.get("signal_dbm", -100), sample.get("ping_ms", 0.0))
            self.lbl_global_status.setText(
                f"● Monitor Ao Vivo [{sample.get('timestamp')}]: {sample.get('signal_dbm')} dBm "
                f"({sample.get('signal_pct')}%) • SNR {sample.get('snr_db')} dB • "
                f"Tx {sample.get('tx_bitrate_mbps', 0):.0f} Mbps • Ping {sample.get('ping_ms', 0):.1f} ms"
            )

    def run_stability_test_action(self):
        if self.stability_worker and self.stability_worker.isRunning():
            return
        gw = self.current_wifi_result.gateway_ip if self.current_wifi_result else ""
        if not gw or gw == "--":
            QMessageBox.information(
                self,
                "Estabilidade RF",
                "Nenhum gateway Wi-Fi conectado detectado. Conecte-se a uma rede Wi-Fi e execute a medição primeiro.",
            )
            return
        self.btn_stability_test.setEnabled(False)
        self.lbl_stability_result.setText(f"⚡ Executando rajada de 8 pacotes para Gateway ({gw}) e Internet (1.1.1.1)...")
        self.tabs.setCurrentIndex(3)

        self.stability_worker = WifiStabilityWorker(gateway_ip=gw, internet_target="1.1.1.1", count=8)
        self.stability_worker.stability_completed.connect(self._on_stability_completed)
        self.stability_worker.error_occurred.connect(self._on_stability_error)
        self.stability_worker.finished.connect(lambda: self.btn_stability_test.setEnabled(True))
        self.stability_worker.start()

    @pyqtSlot(dict)
    def _on_stability_completed(self, data: dict):
        gw = data.get("gateway", {})
        inet = data.get("internet", {})
        verdict = data.get("verdict", "")
        txt = (
            f"⚡ [{data.get('timestamp', '')}] {verdict}\n"
            f"• Gateway Wi-Fi ({gw.get('target', '--')}): Mín {gw.get('min_ms', 0):.1f} ms • "
            f"Méd {gw.get('avg_ms', 0):.1f} ms • Máx {gw.get('max_ms', 0):.1f} ms • "
            f"Jitter {gw.get('jitter_ms', 0):.1f} ms • Perda {gw.get('loss_pct', 0):.0f}%\n"
            f"• Internet ({inet.get('target', '1.1.1.1')}): Mín {inet.get('min_ms', 0):.1f} ms • "
            f"Méd {inet.get('avg_ms', 0):.1f} ms • Máx {inet.get('max_ms', 0):.1f} ms • "
            f"Jitter {inet.get('jitter_ms', 0):.1f} ms • Perda {inet.get('loss_pct', 0):.0f}%"
        )
        self.lbl_stability_result.setText(txt)

    @pyqtSlot(str)
    def _on_stability_error(self, err: str):
        self.lbl_stability_result.setText(f"⚠️ {err}")

    def select_spectrum_band(self, band: str):
        self._active_spectrum_band = band
        for btn, b in ((self.btn_band_24, "2.4 GHz"), (self.btn_band_5, "5 GHz"), (self.btn_band_6, "6 GHz")):
            btn.blockSignals(True)
            btn.setChecked(b == band)
            btn.blockSignals(False)
        self.spectrum_widget.set_band(band)
        self._populate_channel_ranking_table(band)

    def export_spectrum_png(self):
        default_name = f"wifi_espectro_{self._active_spectrum_band.replace(' ', '_').replace('.', '')}.png"
        path, _ = QFileDialog.getSaveFileName(self, "Exportar Gráfico de Espectro Wi-Fi", default_name, "Imagens PNG (*.png)")
        if path:
            if not path.lower().endswith(".png"):
                path += ".png"
            if self.spectrum_widget.export_png(path):
                QMessageBox.information(self, "Exportado", f"Gráfico espectral salvo em:\n{path}")
            else:
                QMessageBox.warning(self, "Erro", "Não foi possível salvar a imagem PNG.")

    def _cleanup_worker(self):
        """Encerra com segurança todos os workers e timers antes da destruição do diálogo."""
        self._auto_start_timer.stop()
        self.live_timer.stop()

        for attr in ("wifi_worker", "stability_worker", "live_worker"):
            worker = getattr(self, attr, None)
            if worker is not None:
                try:
                    worker.disconnect()
                except Exception:
                    pass
                if worker.isRunning():
                    worker.stop()
                    worker.wait(2000)
                setattr(self, attr, None)

    def closeEvent(self, event):
        self._cleanup_worker()
        event.accept()

    def reject(self):
        self._cleanup_worker()
        super().reject()

    @pyqtSlot(object)
    def _on_wifi_diag_success(self, res: WifiDiagResult):
        self.current_wifi_result = res

        # 1. Sinal, Health Score & QoE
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
            if self.live_chart and not self.live_chart.samples:
                self.live_chart.add_sample(res.signal_dbm, res.ping_gateway_ms)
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
            self.lbl_wifi_ssid_bssid.setText("Conecte um adaptador Wi-Fi USB ou ative a placa sem fio para auditoria.")

        score = int(getattr(res, "health_score", 0) or 0)
        score_col = self.palette["success"] if score >= 80 else (self.palette["warning"] if score >= 55 else self.palette["danger"])
        self.lbl_health_score.setText(f"Score Wi-Fi: {score}/100")
        self.lbl_health_score.setStyleSheet(
            f"background-color: {self.palette['card_inner']}; color: {score_col}; "
            f"border: 1px solid {score_col}; border-radius: 6px; padding: 3px 10px; font-weight: bold;"
        )

        qoe = getattr(res, "qoe_ratings", {}) or {}
        self.lbl_qoe_voip.setText(f"🎙️ VoIP: {qoe.get('voip', '--')}")
        self.lbl_qoe_4k.setText(f"🎬 4K: {qoe.get('streaming_4k', '--')}")
        self.lbl_qoe_gaming.setText(f"🎮 Jogos: {qoe.get('gaming', '--')}")
        self.lbl_qoe_work.setText(f"💼 Trabalho: {qoe.get('work', '--')}")

        # 2. Padrão, Canal, Capacidades e IP/DNS
        self.lbl_wifi_standard.setText(f"Padrão: {res.wifi_standard}")
        band_txt = f"Faixa / Canal: {res.frequency_band} • Canal {res.channel or '--'}"
        if res.channel_width_mhz:
            band_txt += f" ({res.channel_width_mhz} MHz)"
        self.lbl_wifi_band_chan.setText(band_txt)

        self.lbl_wifi_bitrate.setText(
            f"Velocidade PHY: Tx {res.tx_bitrate_mbps:.1f} Mbps • Rx {res.rx_bitrate_mbps:.1f} Mbps"
            if res.tx_bitrate_mbps > 0
            else "Velocidade PHY: --"
        )
        self.lbl_wifi_sec.setText(f"Segurança & Cifra: {res.security}")

        txp = f"{res.tx_power_dbm:.0f} dBm" if res.tx_power_dbm is not None else "--"
        reg = res.regulatory_domain or "--"
        bands_sup = ", ".join(res.supported_bands) if res.supported_bands else "--"
        self.lbl_wifi_rf_caps.setText(f"Potência Tx: {txp} • Domínio: {reg} • Bandas Suportadas: {bands_sup}")

        dns_txt = ", ".join(res.dns_servers) if res.dns_servers else "--"
        self.lbl_wifi_ip_dns.setText(f"IPv4: {res.ip_address or '--'} • Gateway: {res.gateway_ip or '--'} • DNS: {dns_txt}")

        badge_txt = res.wifi_standard.split(" ")[0] if res.wifi_standard != "--" else "Wi-Fi"
        self.lbl_wifi_badge.setText(badge_txt)

        # 3. Latência RF, Ruído, Contadores e Hardware
        self.lbl_wifi_ping.setText(
            f"Ping: {res.ping_gateway_ms:.1f} ms • Jitter: {res.jitter_ms:.1f} ms • Perda: {res.packet_loss_pct:.0f}%"
            if res.ping_gateway_ms > 0
            else "Ping Gateway: Não testado (Sem gateway ativo)"
        )
        self.lbl_wifi_snr.setText(
            f"SNR: {res.snr_db} dB (Ruído de Fundo: {res.noise_dbm} dBm — {'Excelente' if res.snr_db >= 35 else 'Normal'})"
        )
        self.lbl_wifi_congestion.setText(f"{res.channel_congestion}")
        self.lbl_wifi_counters.setText(
            f"TX Retries: {res.tx_retries} • TX Falhas: {res.tx_failed} • "
            f"RX Drops: {res.rx_drop_misc} • Beacon Loss: {res.beacon_loss} • Quedas Link: {res.flaps}"
        )
        self.lbl_wifi_hw.setText(f"Controlador: {res.adapter_model} | Driver: {res.driver} | MAC: {res.mac_address}")

        # 4. Contagem por faixa + Espectro 2.4 / 5 / 6 GHz + Ranking
        counts = {"2.4 GHz": 0, "5 GHz": 0, "6 GHz": 0}
        for net in res.nearby_networks:
            b = net.band or normalize_band(net.frequency_mhz, net.channel)
            if b in counts:
                counts[b] += 1
        self.btn_band_24.setText(f"2.4 GHz ({counts['2.4 GHz']} APs)")
        self.btn_band_5.setText(f"5 GHz ({counts['5 GHz']} APs)")
        self.btn_band_6.setText(f"6 GHz ({counts['6 GHz']} APs)")

        recs = res.channel_recommendations or {}
        self.spectrum_widget.set_networks(res.nearby_networks, recs)

        # Se a rede conectada está em 5 GHz ou 6 GHz, seleciona automaticamente a faixa correspondente
        pref_band = res.frequency_band if res.frequency_band in ("2.4 GHz", "5 GHz", "6 GHz") else self._active_spectrum_band
        if counts.get(pref_band, 0) == 0:
            for cand_b in ("5 GHz", "2.4 GHz", "6 GHz"):
                if counts[cand_b] > 0:
                    pref_band = cand_b
                    break
        self.select_spectrum_band(pref_band)

        self._update_best_channel_cards(recs)
        self._populate_nearby_table(res.nearby_networks)
        self._populate_audit_table(res.security_findings or [], res.roaming_groups or [])

        self.lbl_global_status.setText(f"✓ Auditoria Wi-Fi concluída! {res.overall_condition}")
        self.lbl_global_status.setStyleSheet(f"color: {self.palette['success']};")

    def _update_best_channel_cards(self, recs: Dict[str, List[Dict]]):
        for band, lbl in (("2.4 GHz", self.lbl_best_24), ("5 GHz", self.lbl_best_5), ("6 GHz", self.lbl_best_6)):
            rows = recs.get(band, [])
            if rows:
                top = rows[0]
                alt = f" | Alt: Ch {rows[1]['channel']}" if len(rows) > 1 else ""
                lbl.setText(
                    f"{band}: ★ Canal {top['channel']} ({top['frequency_mhz']} MHz)\n"
                    f"Score {top['score']}/100 • {top['reason']}{alt}"
                )
            else:
                lbl.setText(f"{band}: Sem dados espectrais")

    def _populate_channel_ranking_table(self, band: str):
        self.lbl_rank_title.setText(f"🏆 RANKING DE MELHORES CANAIS — {band}")
        self.table_channel_ranking.setRowCount(0)
        if not self.current_wifi_result:
            return
        rows = (self.current_wifi_result.channel_recommendations or {}).get(band, [])
        for entry in rows[:15]:
            r = self.table_channel_ranking.rowCount()
            self.table_channel_ranking.insertRow(r)

            ch_item = QTableWidgetItem(f"Canal {entry['channel']}")
            ch_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
            self.table_channel_ranking.setItem(r, 0, ch_item)
            self.table_channel_ranking.setItem(r, 1, QTableWidgetItem(f"{entry['frequency_mhz']} MHz"))

            score = entry["score"]
            sc_item = QTableWidgetItem(f"{score}/100")
            sc_col = self.palette["success"] if score >= 80 else (self.palette["warning"] if score >= 55 else self.palette["danger"])
            sc_item.setForeground(QColor(sc_col))
            sc_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
            self.table_channel_ranking.setItem(r, 2, sc_item)

            stars = "★" * entry["stars"] + "☆" * (5 - entry["stars"])
            self.table_channel_ranking.setItem(r, 3, QTableWidgetItem(stars))
            self.table_channel_ranking.setItem(r, 4, QTableWidgetItem(str(entry["co_channel_aps"])))
            self.table_channel_ranking.setItem(r, 5, QTableWidgetItem(str(entry["overlapping_aps"])))
            self.table_channel_ranking.setItem(r, 6, QTableWidgetItem(entry["reason"]))

    def _populate_nearby_table(self, networks: List[NearbyWifiNetwork]):
        self.table_nearby.setRowCount(0)
        for net in networks:
            row = self.table_nearby.rowCount()
            self.table_nearby.insertRow(row)

            status_item = QTableWidgetItem("🟢 Conectado" if net.in_use else "⚪ Próximo")
            if net.in_use:
                status_item.setForeground(QColor(self.palette["success"]))
            self.table_nearby.setItem(row, 0, status_item)

            ssid_item = QTableWidgetItem(net.ssid)
            if net.in_use:
                ssid_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
            self.table_nearby.setItem(row, 1, ssid_item)

            sig_item = QTableWidgetItem(f"{net.signal_pct}%")
            if net.signal_pct >= 75:
                sig_item.setForeground(QColor(self.palette["success"]))
            elif net.signal_pct >= 50:
                sig_item.setForeground(QColor(self.palette["warning"]))
            else:
                sig_item.setForeground(QColor(self.palette["danger"]))
            self.table_nearby.setItem(row, 2, sig_item)

            self.table_nearby.setItem(row, 3, QTableWidgetItem(f"{net.signal_dbm} dBm"))
            self.table_nearby.setItem(row, 4, QTableWidgetItem(f"Ch {net.channel}" if net.channel else "--"))

            band = net.band or normalize_band(net.frequency_mhz, net.channel)
            freq_item = QTableWidgetItem(f"{net.frequency_mhz} MHz ({band})")
            freq_item.setData(Qt.UserRole, band)
            self.table_nearby.setItem(row, 5, freq_item)

            self.table_nearby.setItem(row, 6, QTableWidgetItem(net.security))

            std_short = net.wifi_standard.split("(")[0].strip()
            self.table_nearby.setItem(row, 7, QTableWidgetItem(f"{std_short} • {net.channel_width_mhz} MHz"))

            bssid_txt = f"{net.bssid} ({net.vendor})" if net.vendor else net.bssid
            self.table_nearby.setItem(row, 8, QTableWidgetItem(bssid_txt))

        self._apply_nearby_filters()

    def _apply_nearby_filters(self):
        if not hasattr(self, "table_nearby"):
            return
        query = self.txt_filter_ssid.text().strip().lower() if hasattr(self, "txt_filter_ssid") else ""
        band_filter = self.combo_filter_band.currentText() if hasattr(self, "combo_filter_band") else "Todas"
        visible = 0
        total = self.table_nearby.rowCount()
        for r in range(total):
            ssid_txt = (self.table_nearby.item(r, 1).text() if self.table_nearby.item(r, 1) else "").lower()
            bssid_txt = (self.table_nearby.item(r, 8).text() if self.table_nearby.item(r, 8) else "").lower()
            band_val = self.table_nearby.item(r, 5).data(Qt.UserRole) if self.table_nearby.item(r, 5) else ""
            match_q = (not query) or (query in ssid_txt) or (query in bssid_txt)
            match_b = (band_filter == "Todas") or (band_val == band_filter)
            hide = not (match_q and match_b)
            self.table_nearby.setRowHidden(r, hide)
            if not hide:
                visible += 1
        if hasattr(self, "lbl_nearby_count"):
            self.lbl_nearby_count.setText(f"{visible}/{total} redes" if visible != total else f"{total} redes")

    def _populate_audit_table(self, findings: List[Dict[str, str]], roaming_groups: List[Dict]):
        self.table_audit.setRowCount(0)
        sev_colors = {
            "CRITICAL": self.palette["danger"],
            "HIGH": self.palette["danger"],
            "MEDIUM": self.palette["warning"],
            "WARNING": self.palette["warning"],
            "INFO": self.palette["accent"],
            "OK": self.palette["success"],
        }
        for f in findings:
            r = self.table_audit.rowCount()
            self.table_audit.insertRow(r)
            sev = f.get("severity", "INFO")
            s_item = QTableWidgetItem(sev)
            s_item.setFont(QFont("Segoe UI", 9, QFont.Bold))
            s_item.setForeground(QColor(sev_colors.get(sev, self.palette["text_main"])))
            self.table_audit.setItem(r, 0, s_item)
            self.table_audit.setItem(r, 1, QTableWidgetItem(f.get("title", "")))
            self.table_audit.setItem(r, 2, QTableWidgetItem(f.get("target", "")))
            self.table_audit.setItem(r, 3, QTableWidgetItem(f.get("detail", "")))

        if not findings:
            r = self.table_audit.rowCount()
            self.table_audit.insertRow(r)
            ok_item = QTableWidgetItem("OK")
            ok_item.setForeground(QColor(self.palette["success"]))
            self.table_audit.setItem(r, 0, ok_item)
            self.table_audit.setItem(r, 1, QTableWidgetItem("Nenhuma anomalia crítica detectada"))
            self.table_audit.setItem(r, 2, QTableWidgetItem("--"))
            self.table_audit.setItem(r, 3, QTableWidgetItem("Ambiente sem redes abertas/WEP ou conflitos graves."))

        if roaming_groups:
            parts = [
                f"{g['ssid']} ({g['bssid_count']} BSSIDs em {', '.join(g['bands'])})"
                for g in roaming_groups[:5]
            ]
            self.lbl_roaming_summary.setText("Grupos de Roaming / Mesh (Multi-AP): " + " • ".join(parts))
        else:
            self.lbl_roaming_summary.setText("Grupos de Roaming / Mesh: nenhum SSID com múltiplos BSSIDs detectado.")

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
        recs_lines = []
        for band in ("2.4 GHz", "5 GHz", "6 GHz"):
            rows = (w.channel_recommendations or {}).get(band, [])
            if rows:
                top = rows[0]
                recs_lines.append(f"• Melhor Canal {band}: Canal {top['channel']} ({top['frequency_mhz']} MHz) — Score {top['score']}/100 ({top['reason']})")
        audit_lines = [f"• [{f['severity']}] {f['title']} ({f['target']}): {f['detail']}" for f in (w.security_findings or [])]

        report = f"""# LAUDO TÉCNICO DE AUDITORIA, SINAL E ESPECTRO WI-FI (WIRELESS)
Gerado por: IP Scan IGT
Data/Hora: {w.test_timestamp}

--- DADOS DA CONEXÃO SEM FIO ---
• Rede Wi-Fi (SSID): {w.ssid}
• Ponto de Acesso (BSSID): {w.bssid}
• Score Geral de Saúde Wi-Fi: {w.health_score}/100
• Potência de Sinal (RSSI): {w.signal_dbm} dBm ({w.signal_percent}%)
• Qualidade da Conexão: {w.signal_quality_desc}
• Padrão / Geração: {w.wifi_standard}
• Faixa de Frequência: {w.frequency_band} ({w.frequency_mhz} MHz)
• Canal de Rádio: Canal {w.channel} ({w.channel_width_mhz} MHz de largura)
• Velocidade PHY Negociada: Tx {w.tx_bitrate_mbps:.1f} Mbps | Rx {w.rx_bitrate_mbps:.1f} Mbps
• Autenticação & Criptografia: {w.security}

--- LATÊNCIA DE RÁDIO, RUÍDO & CONTADORES ---
• Latência até Gateway Wi-Fi: {w.ping_gateway_ms:.2f} ms (Jitter {w.jitter_ms:.2f} ms | Perda {w.packet_loss_pct:.1f}%)
• Relação Sinal-Ruído (SNR): {w.snr_db} dB (Ruído de fundo: {w.noise_dbm} dBm)
• Avaliação de Congestionamento: {w.channel_congestion}
• Contadores MAC: TX Retries={w.tx_retries}, TX Failed={w.tx_failed}, RX Drops={w.rx_drop_misc}, Beacon Loss={w.beacon_loss}

--- MELHORES CANAIS RECOMENDADOS (2.4 / 5 / 6 GHz) ---
{chr(10).join(recs_lines) if recs_lines else "• Não avaliado"}

--- AUDITORIA DE SEGURANÇA & RF ---
{chr(10).join(audit_lines) if audit_lines else "• Nenhuma anomalia detectada"}

--- HARDWARE DA PLACA WIRELESS ---
• Dispositivo: {w.adapter_model}
• Driver: {w.driver}
• Endereço MAC: {w.mac_address}
• Bandas Suportadas: {", ".join(w.supported_bands) if w.supported_bands else "--"}
"""
        QApplication.clipboard().setText(report)
        QMessageBox.information(self, "Copiado", "Laudo técnico completo de auditoria Wi-Fi copiado com sucesso!")
