#!/usr/bin/env python3
"""
Interface Executiva do Configurador IE & Microsoft Edge (Modo IE) para Câmeras CFTV — IP Scan IGT.
Pode ser aberta tanto integrada ao IP Scan IGT quanto como executável standalone (.exe).
"""

from __future__ import annotations

import os
import sys
from typing import Dict, List, Optional

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QColor, QFont, QIcon, QPixmap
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
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.config_paths import get_resource_path
from core.ie_camera_config_engine import (
    BRAND_PRESETS,
    INSTALL_STEPS,
    RESTORE_STEPS,
    IeCameraConfigWorker,
    get_environment_status,
    get_xml_path,
    is_windows,
    is_windows_admin,
    load_camera_site_list,
    normalize_camera_url,
    relaunch_as_admin,
    restart_microsoft_edge,
    save_camera_site_list,
)
from core.version import get_short_version


def _get_ie_palette(is_dark: bool) -> dict:
    if is_dark:
        return {
            "bg": "#0b0f17",
            "card_bg": "#111827",
            "card_inner": "#162032",
            "border": "#1f2937",
            "text_main": "#f8fafc",
            "text_sub": "#94a3b8",
            "text_muted": "#64748b",
            "accent": "#38bdf8",
            "btn_bg": "#1e293b",
            "btn_hover": "#334155",
            "btn_text": "#f8fafc",
            "table_bg": "#0e141f",
            "table_alt": "#131d31",
            "table_hdr": "#162032",
            "table_hdr_text": "#94a3b8",
            "progress_bg": "#1e293b",
            "progress_border": "#334155",
            "install_bg": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #059669, stop:1 #0d9488)",
            "install_hover": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #10b981, stop:1 #14b8a6)",
            "restore_bg": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #b45309, stop:1 #dc2626)",
            "restore_hover": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #d97706, stop:1 #ef4444)",
            "success": "#10b981",
            "success_bg": "#064e3b",
            "success_text": "#6ee7b7",
            "warning": "#f59e0b",
            "warning_bg": "#78350f",
            "warning_text": "#fde68a",
            "danger": "#ef4444",
            "danger_bg": "#7f1d1d",
            "danger_text": "#fca5a5",
            "pill_bg": "#1a2436",
        }
    return {
        "bg": "#dcdcdc",
        "card_bg": "#e4e4e4",
        "card_inner": "#ededed",
        "border": "#b4b4b4",
        "text_main": "#1e242b",
        "text_sub": "#3b424a",
        "text_muted": "#555f69",
        "accent": "#2b6595",
        "btn_bg": "#e0e0e0",
        "btn_hover": "#d2dce6",
        "btn_text": "#1e242b",
        "table_bg": "#ececec",
        "table_alt": "#e2e2e2",
        "table_hdr": "#cfcfcf",
        "table_hdr_text": "#1e242b",
        "progress_bg": "#d0d0d0",
        "progress_border": "#a8a8a8",
        "install_bg": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0f766e, stop:1 #107c41)",
        "install_hover": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #115e59, stop:1 #0e6b37)",
        "restore_bg": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #b45309, stop:1 #b91c1c)",
        "restore_hover": "qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #92400e, stop:1 #991b1b)",
        "success": "#107c41",
        "success_bg": "#d1fae5",
        "success_text": "#065f46",
        "warning": "#b45309",
        "warning_bg": "#fef3c7",
        "warning_text": "#92400e",
        "danger": "#b91c1c",
        "danger_bg": "#fee2e2",
        "danger_text": "#991b1b",
        "pill_bg": "#d4d8dd",
    }


def _build_dialog_stylesheet(p: dict) -> str:
    return f"""
    QDialog {{
        background-color: {p['bg']};
        color: {p['text_main']};
        font-family: "Segoe UI", "Noto Sans", "Ubuntu", sans-serif;
    }}
    QFrame#heroCard, QFrame#actionCard, QFrame#progressCard, QFrame#collapsibleCard {{
        background-color: {p['card_bg']};
        border: 1px solid {p['border']};
        border-radius: 10px;
    }}
    QLabel {{
        color: {p['text_main']};
        background: transparent;
        border: none;
    }}
    QPushButton {{
        background-color: {p['btn_bg']};
        color: {p['btn_text']};
        border: 1px solid {p['border']};
        border-radius: 7px;
        padding: 6px 12px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: {p['btn_hover']};
    }}
    QPushButton:disabled {{
        opacity: 0.55;
    }}
    QPushButton#btnInstall {{
        background: {p['install_bg']};
        color: #ffffff;
        border: none;
        border-radius: 8px;
        font-size: 14px;
        font-weight: 700;
        padding: 10px 16px;
    }}
    QPushButton#btnInstall:hover {{
        background: {p['install_hover']};
    }}
    QPushButton#btnRestore {{
        background: {p['restore_bg']};
        color: #ffffff;
        border: none;
        border-radius: 8px;
        font-size: 14px;
        font-weight: 700;
        padding: 10px 16px;
    }}
    QPushButton#btnRestore:hover {{
        background: {p['restore_hover']};
    }}
    QProgressBar {{
        background-color: {p['progress_bg']};
        border: 1px solid {p['progress_border']};
        border-radius: 9px;
        text-align: center;
        color: transparent;
    }}
    QProgressBar::chunk {{
        border-radius: 8px;
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0284c7, stop:1 #10b981);
    }}
    QTableWidget {{
        background-color: {p['table_bg']};
        alternate-background-color: {p['table_alt']};
        border: 1px solid {p['border']};
        border-radius: 7px;
        gridline-color: {p['border']};
        color: {p['text_main']};
        selection-background-color: #0284c7;
        selection-color: #ffffff;
    }}
    QHeaderView::section {{
        background-color: {p['table_hdr']};
        color: {p['table_hdr_text']};
        border: none;
        border-bottom: 1px solid {p['border']};
        padding: 5px 8px;
        font-weight: 700;
        font-size: 11px;
    }}
    QLineEdit, QComboBox {{
        background-color: {p['card_inner']};
        color: {p['text_main']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 5px 8px;
    }}
    QTextEdit#logBox {{
        background-color: #0a0e14;
        color: #dbeafe;
        border: 1px solid {p['border']};
        border-radius: 7px;
        font-family: "Consolas", "DejaVu Sans Mono", monospace;
        font-size: 11px;
    }}
    """


class IeCameraConfirmDialog(QDialog):
    """Janela explicativa exibida ao clicar no botão 🌐 IE perguntando OK ou Cancelar."""

    def __init__(self, parent=None, is_dark: bool = True):
        super().__init__(parent)
        self.is_dark = is_dark
        self._palette = _get_ie_palette(is_dark)
        self.setWindowTitle("🌐 Configurador IE / Edge — Confirmação do Processo")
        self.setModal(True)
        self.setMinimumWidth(560)
        self.resize(600, 440)
        self._build_ui()
        self._apply_theme()

    def _build_ui(self) -> None:
        p = self._palette
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 14)
        root.setSpacing(12)

        # Cabeçalho explicativo
        hdr_card = QFrame()
        hdr_card.setObjectName("confirmHero")
        hdr_lay = QHBoxLayout(hdr_card)
        hdr_lay.setContentsMargins(14, 12, 14, 12)
        hdr_lay.setSpacing(12)

        lbl_icon = QLabel("🌐")
        lbl_icon.setStyleSheet("font-size: 30px; background: transparent; border: none;")
        hdr_lay.addWidget(lbl_icon, 0, Qt.AlignTop)

        hdr_text = QVBoxLayout()
        hdr_text.setSpacing(4)
        lbl_title = QLabel("Configuração do Navegador (IE / Edge Modo IE) para Câmeras")
        lbl_title.setWordWrap(True)
        lbl_title.setStyleSheet(
            f"font-size: 14px; font-weight: 800; color: {p['text_main']}; background: transparent; border: none;"
        )
        hdr_text.addWidget(lbl_title)

        lbl_sub = QLabel(
            "Antes de prosseguir, confira exatamente o que este processo realiza no navegador "
            "para habilitar a visualização de câmeras IP, DVRs e NVRs:"
        )
        lbl_sub.setWordWrap(True)
        lbl_sub.setStyleSheet(
            f"font-size: 11.5px; color: {p['text_sub']}; background: transparent; border: none;"
        )
        hdr_text.addWidget(lbl_sub)
        hdr_lay.addLayout(hdr_text, 1)
        root.addWidget(hdr_card)

        # Lista detalhada das ações do processo
        body_card = QFrame()
        body_card.setObjectName("confirmBody")
        body_lay = QVBoxLayout(body_card)
        body_lay.setContentsMargins(14, 12, 14, 12)
        body_lay.setSpacing(7)

        steps_html = (
            "<div style='line-height: 1.45;'>"
            "<b>1. Backup automático do Registro:</b> cria cópia de segurança (<code>.reg</code>) antes de aplicar qualquer alteração.<br>"
            "<b>2. Motor Internet Explorer (MSHTML):</b> verifica e ativa/instala o recurso do IE no Windows 10/11 via DISM, se necessário.<br>"
            "<b>3. Modo IE no Microsoft Edge + Lista XML:</b> ativa o Modo IE no Edge e configura a lista de sites/IPs de câmeras para abrir em compatibilidade IE.<br>"
            "<b>4. ActiveX e Sites Confiáveis (LAN):</b> libera plugins ActiveX de vídeo CFTV e inclui as redes locais (<code>192.168.*.*</code>, <code>10.*.*.*</code>, <code>172.16-31.*.*</code>) nos Sites Confiáveis.<br>"
            "<b>5. TLS legado (1.0 / 1.1 / 1.2):</b> habilita compatibilidade de criptografia exigida por câmeras e gravadores mais antigos.<br>"
            "<b>6. Totalmente reversível:</b> na própria ferramenta há o botão <b>Retornar Padrão (Default)</b> para desfazer as alterações."
            "</div>"
        )
        self.lbl_explanation = QLabel(steps_html)
        self.lbl_explanation.setTextFormat(Qt.RichText)
        self.lbl_explanation.setWordWrap(True)
        self.lbl_explanation.setStyleSheet(
            f"font-size: 11.5px; color: {p['text_main']}; background: transparent; border: none;"
        )
        body_lay.addWidget(self.lbl_explanation)
        root.addWidget(body_card, 1)

        # Observação / pergunta final
        note_text = (
            "Deseja abrir o Configurador IE / Edge para continuar? "
            "(Nenhuma alteração será aplicada ao sistema até você confirmar a instalação como Administrador.)"
        )
        if not is_windows():
            note_text = (
                "Obs.: no Linux nenhuma alteração de navegador Windows é aplicada (apenas visualização/edição da lista XML).\n"
                "Deseja abrir o Configurador IE / Edge mesmo assim?"
            )
        self.lbl_question = QLabel(note_text)
        self.lbl_question.setWordWrap(True)
        self.lbl_question.setStyleSheet(
            f"font-size: 11.5px; font-weight: 600; color: {p['accent']}; background: transparent; border: none;"
        )
        root.addWidget(self.lbl_question)

        # Botões Cancelar / OK
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        btn_row.addStretch()

        self.btn_cancel = QPushButton("Cancelar")
        self.btn_cancel.setObjectName("confirmCancelBtn")
        self.btn_cancel.setMinimumSize(110, 34)
        self.btn_cancel.setCursor(Qt.PointingHandCursor)
        self.btn_cancel.clicked.connect(self.reject)
        btn_row.addWidget(self.btn_cancel)

        self.btn_ok = QPushButton("OK")
        self.btn_ok.setObjectName("confirmOkBtn")
        self.btn_ok.setMinimumSize(120, 34)
        self.btn_ok.setDefault(True)
        self.btn_ok.setCursor(Qt.PointingHandCursor)
        self.btn_ok.clicked.connect(self.accept)
        btn_row.addWidget(self.btn_ok)

        root.addLayout(btn_row)

    def _apply_theme(self) -> None:
        p = self._palette
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {p['bg']};
                color: {p['text_main']};
            }}
            QFrame#confirmHero, QFrame#confirmBody {{
                background-color: {p['card_bg']};
                border: 1px solid {p['border']};
                border-radius: 8px;
            }}
            QPushButton#confirmCancelBtn {{
                background-color: {p['btn_bg']};
                color: {p['btn_text']};
                border: 1px solid {p['border']};
                border-radius: 6px;
                padding: 5px 16px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#confirmCancelBtn:hover {{
                background-color: {p['btn_hover']};
            }}
            QPushButton#confirmOkBtn {{
                background: {p['install_bg']};
                color: #ffffff;
                border: none;
                border-radius: 6px;
                padding: 5px 20px;
                font-size: 12px;
                font-weight: 700;
            }}
            QPushButton#confirmOkBtn:hover {{
                background: {p['install_hover']};
            }}
        """)


class IeCameraConfigDialog(QDialog):
    """Tela apresentável para Instalar / Retornar Padrão do IE & Edge Modo IE para câmeras CFTV."""

    def __init__(
        self,
        parent=None,
        is_dark: bool = True,
        standalone: bool = False,
        suggested_ips: Optional[List[str]] = None,
    ):
        super().__init__(parent)
        self.is_dark = is_dark
        self.standalone = standalone
        self.suggested_ips = [normalize_camera_url(ip) for ip in (suggested_ips or []) if normalize_camera_url(ip)]
        self._palette = _get_ie_palette(is_dark)
        self._worker: Optional[IeCameraConfigWorker] = None
        self._entries: List[Dict[str, str]] = []
        self._xml_version: int = 1

        self.setWindowTitle(f"Configurador IE / Edge para Câmeras CFTV — IP Scan IGT {get_short_version()}")
        self.setMinimumSize(940, 680)
        self.resize(1020, 740)

        icon_path = get_resource_path("icon.png")
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))

        self.setStyleSheet(_build_dialog_stylesheet(self._palette))

        self._init_ui()
        self._load_sites_into_table()
        self._populate_steps_table(INSTALL_STEPS)
        self.refresh_status()

    def _make_status_pill(self, title: str) -> QLabel:
        lbl = QLabel(f"{title}: ...")
        lbl.setAlignment(Qt.AlignCenter)
        lbl.setStyleSheet(
            f"background-color: {self._palette['pill_bg']}; color: {self._palette['text_sub']}; "
            f"border: 1px solid {self._palette['border']}; border-radius: 11px; "
            "padding: 3px 10px; font-size: 11px; font-weight: 600;"
        )
        return lbl

    def _set_pill_state(self, lbl: QLabel, text: str, level: str = "neutral") -> None:
        p = self._palette
        if level == "ok":
            bg, fg, bd = p["success_bg"], p["success_text"], p["success"]
        elif level == "warn":
            bg, fg, bd = p["warning_bg"], p["warning_text"], p["warning"]
        elif level == "err":
            bg, fg, bd = p["danger_bg"], p["danger_text"], p["danger"]
        else:
            bg, fg, bd = p["pill_bg"], p["text_sub"], p["border"]
        lbl.setText(text)
        lbl.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {bd}; "
            "border-radius: 11px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )

    def _init_ui(self) -> None:
        p = self._palette
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # ------------------------------------------------------------------
        # 1. HEADER EXECUTIVO + STATUS PILLS
        # ------------------------------------------------------------------
        hero = QFrame()
        hero.setObjectName("heroCard")
        hero_lay = QVBoxLayout(hero)
        hero_lay.setContentsMargins(14, 12, 14, 12)
        hero_lay.setSpacing(8)

        top_row = QHBoxLayout()
        top_row.setSpacing(12)

        lbl_logo = QLabel()
        lbl_logo.setFixedSize(44, 44)
        icon_png = get_resource_path("icon.png")
        if os.path.exists(icon_png):
            pix = QPixmap(icon_png).scaled(42, 42, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            lbl_logo.setPixmap(pix)
        else:
            lbl_logo.setText("🌐")
            lbl_logo.setAlignment(Qt.AlignCenter)
            lbl_logo.setStyleSheet("font-size: 26px;")
        top_row.addWidget(lbl_logo)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_line = QHBoxLayout()
        title_line.setSpacing(8)

        lbl_title = QLabel("Configurador IE / Edge para Câmeras IP, DVRs e NVRs")
        lbl_title.setStyleSheet(f"font-size: 16px; font-weight: 800; color: {p['text_main']};")
        title_line.addWidget(lbl_title)

        lbl_brand = QLabel(f"IP Scan IGT {get_short_version()}")
        lbl_brand.setStyleSheet(
            f"background-color: {p['accent']}; color: #0b0f17; border-radius: 10px; "
            "padding: 2px 9px; font-size: 10.5px; font-weight: 800;"
        )
        title_line.addWidget(lbl_brand)
        title_line.addStretch()
        title_col.addLayout(title_line)

        lbl_sub = QLabel(
            "Prepara o Windows 10/11 em 1 clique: instala o motor IE, ativa o Modo IE no Microsoft Edge, "
            "libera ActiveX, adiciona redes LAN aos Sites Confiáveis e habilita TLS legado para câmeras."
        )
        lbl_sub.setWordWrap(True)
        lbl_sub.setStyleSheet(f"font-size: 11.5px; color: {p['text_sub']};")
        title_col.addWidget(lbl_sub)
        top_row.addLayout(title_col, 1)
        hero_lay.addLayout(top_row)

        pills_row = QHBoxLayout()
        pills_row.setSpacing(6)
        self.pill_os = self._make_status_pill("Sistema")
        self.pill_admin = self._make_status_pill("Admin")
        self.pill_ie = self._make_status_pill("Motor IE")
        self.pill_edge = self._make_status_pill("Edge Modo IE")
        self.pill_activex = self._make_status_pill("ActiveX")
        self.pill_xml = self._make_status_pill("Câmeras XML")
        for pill in (self.pill_os, self.pill_admin, self.pill_ie, self.pill_edge, self.pill_activex, self.pill_xml):
            pills_row.addWidget(pill)
        pills_row.addStretch()
        hero_lay.addLayout(pills_row)
        root.addWidget(hero)

        # ------------------------------------------------------------------
        # 2. DOIS CARDS PRINCIPAIS LADO A LADO (INSTALAR vs RETORNAR PADRÃO)
        # ------------------------------------------------------------------
        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)

        # Card Esquerdo: Instalar e Configurar
        card_install = QFrame()
        card_install.setObjectName("actionCard")
        ci_lay = QVBoxLayout(card_install)
        ci_lay.setContentsMargins(14, 12, 14, 12)
        ci_lay.setSpacing(6)

        lbl_ci_title = QLabel("Configuração Completa para Câmeras")
        lbl_ci_title.setStyleSheet(f"font-size: 13.5px; font-weight: 800; color: {p['success']};")
        ci_lay.addWidget(lbl_ci_title)

        lbl_ci_desc = QLabel(
            "• Cria backup automático do Registro antes de alterar\n"
            "• Instala/ativa motor IE (MSHTML) + Edge em Modo IE + lista XML\n"
            "• Libera ActiveX, desativa Modo Protegido, libera LAN e TLS 1.0–1.2"
        )
        lbl_ci_desc.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; line-height: 1.35;")
        ci_lay.addWidget(lbl_ci_desc)

        self.btn_install = QPushButton("🚀  Instalar / Configurar para Câmeras")
        self.btn_install.setObjectName("btnInstall")
        self.btn_install.setMinimumHeight(46)
        self.btn_install.setCursor(Qt.PointingHandCursor)
        self.btn_install.clicked.connect(self.start_install)
        ci_lay.addWidget(self.btn_install)
        cards_row.addWidget(card_install, 1)

        # Card Direito: Retornar Padrão (Default)
        card_restore = QFrame()
        card_restore.setObjectName("actionCard")
        cr_lay = QVBoxLayout(card_restore)
        cr_lay.setContentsMargins(14, 12, 14, 12)
        cr_lay.setSpacing(6)

        lbl_cr_title = QLabel("Reverter Alterações (Modo Padrão)")
        lbl_cr_title.setStyleSheet(f"font-size: 13.5px; font-weight: 800; color: {p['warning']};")
        cr_lay.addWidget(lbl_cr_title)

        lbl_cr_desc = QLabel(
            "• Remove políticas de Modo IE aplicadas ao Microsoft Edge\n"
            "• Limpa faixas de rede e domínios DDNS gerenciados pelo CameraIE\n"
            "• Restaura o backup original do Registro do Windows (.reg)"
        )
        lbl_cr_desc.setStyleSheet(f"font-size: 11px; color: {p['text_sub']}; line-height: 1.35;")
        cr_lay.addWidget(lbl_cr_desc)

        self.btn_restore = QPushButton("↩️  Retornar Padrão (Default)")
        self.btn_restore.setObjectName("btnRestore")
        self.btn_restore.setMinimumHeight(46)
        self.btn_restore.setCursor(Qt.PointingHandCursor)
        self.btn_restore.clicked.connect(self.start_restore)
        cr_lay.addWidget(self.btn_restore)
        cards_row.addWidget(card_restore, 1)

        root.addLayout(cards_row)

        # ------------------------------------------------------------------
        # 3. CARD DE PROGRESSO AO VIVO + TABELA DE ETAPAS
        # ------------------------------------------------------------------
        prog_card = QFrame()
        prog_card.setObjectName("progressCard")
        prog_lay = QVBoxLayout(prog_card)
        prog_lay.setContentsMargins(14, 10, 14, 10)
        prog_lay.setSpacing(8)

        prog_hdr = QHBoxLayout()
        self.lbl_progress_status = QLabel("Pronto. Escolha 'Instalar / Configurar' ou 'Retornar Padrão'.")
        self.lbl_progress_status.setStyleSheet(f"font-size: 12.5px; font-weight: 700; color: {p['text_main']};")
        prog_hdr.addWidget(self.lbl_progress_status, 1)

        self.lbl_progress_pct = QLabel("0%")
        self.lbl_progress_pct.setStyleSheet(f"font-size: 13px; font-weight: 800; color: {p['accent']};")
        prog_hdr.addWidget(self.lbl_progress_pct)
        prog_lay.addLayout(prog_hdr)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(20)
        self.progress_bar.setTextVisible(False)
        prog_lay.addWidget(self.progress_bar)

        self.tbl_steps = QTableWidget(0, 3)
        self.tbl_steps.setHorizontalHeaderLabels(["Etapa", "Status", "Detalhes"])
        self.tbl_steps.setAlternatingRowColors(True)
        self.tbl_steps.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl_steps.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl_steps.verticalHeader().setVisible(False)
        self.tbl_steps.setMinimumHeight(190)
        hdr = self.tbl_steps.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.Stretch)
        prog_lay.addWidget(self.tbl_steps, 1)

        root.addWidget(prog_card, 1)

        # ------------------------------------------------------------------
        # 4. PAINEL COLAPSÁVEL: GERENCIAR IPs / DDNS DE CÂMERAS
        # ------------------------------------------------------------------
        self.sites_panel = QFrame()
        self.sites_panel.setObjectName("collapsibleCard")
        self.sites_panel.setVisible(False)
        sp_lay = QVBoxLayout(self.sites_panel)
        sp_lay.setContentsMargins(12, 10, 12, 10)
        sp_lay.setSpacing(6)

        add_row = QHBoxLayout()
        add_row.setSpacing(6)
        self.txt_camera_url = QLineEdit()
        self.txt_camera_url.setPlaceholderText("IP, porta ou DDNS da câmera/DVR (ex: 192.168.1.108, 192.168.1.64:8080, dvr.ddns.net)")
        add_row.addWidget(self.txt_camera_url, 1)

        self.cmb_compat = QComboBox()
        self.cmb_compat.addItems(["Default", "IE11", "IE8Enterprise", "IE7Enterprise", "IE5"])
        add_row.addWidget(self.cmb_compat)

        self.btn_add_camera = QPushButton("+ Adicionar")
        self.btn_add_camera.clicked.connect(self._on_add_camera)
        add_row.addWidget(self.btn_add_camera)

        self.btn_remove_camera = QPushButton("Remover")
        self.btn_remove_camera.clicked.connect(self._on_remove_camera)
        add_row.addWidget(self.btn_remove_camera)

        self.btn_save_cameras = QPushButton("💾 Salvar XML")
        self.btn_save_cameras.clicked.connect(self._on_save_cameras)
        add_row.addWidget(self.btn_save_cameras)
        sp_lay.addLayout(add_row)

        preset_row = QHBoxLayout()
        preset_row.setSpacing(6)
        lbl_pr = QLabel("Presets:")
        lbl_pr.setStyleSheet(f"font-size: 11px; font-weight: 700; color: {p['text_sub']};")
        preset_row.addWidget(lbl_pr)

        for preset_name in BRAND_PRESETS:
            btn_p = QPushButton(f"+ {preset_name}")
            btn_p.setStyleSheet("padding: 3px 8px; font-size: 11px;")
            btn_p.clicked.connect(lambda _chk=False, name=preset_name: self._apply_preset(name))
            preset_row.addWidget(btn_p)

        if self.suggested_ips:
            btn_imp = QPushButton(f"+ Importar do Scan ({len(self.suggested_ips)})")
            btn_imp.setStyleSheet("padding: 3px 8px; font-size: 11px;")
            btn_imp.clicked.connect(self._import_suggested_ips)
            preset_row.addWidget(btn_imp)

        preset_row.addStretch()
        sp_lay.addLayout(preset_row)

        self.tbl_sites = QTableWidget(0, 2)
        self.tbl_sites.setHorizontalHeaderLabels(["IP / URL / DDNS", "Modo Compatibilidade"])
        self.tbl_sites.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl_sites.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl_sites.verticalHeader().setVisible(False)
        self.tbl_sites.setMaximumHeight(130)
        shdr = self.tbl_sites.horizontalHeader()
        shdr.setSectionResizeMode(0, QHeaderView.Stretch)
        shdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        sp_lay.addWidget(self.tbl_sites)

        opts_row = QHBoxLayout()
        self.chk_intranet_all = QCheckBox("Enviar todos os sites da Intranet automaticamente para Modo IE")
        self.chk_zone3_internet = QCheckBox("Liberar ActiveX também na Zona 3 (Internet pública - menos seguro)")
        opts_row.addWidget(self.chk_intranet_all)
        opts_row.addWidget(self.chk_zone3_internet)
        opts_row.addStretch()
        sp_lay.addLayout(opts_row)

        root.addWidget(self.sites_panel)

        # ------------------------------------------------------------------
        # 5. PAINEL COLAPSÁVEL: LOG TÉCNICO
        # ------------------------------------------------------------------
        self.txt_log = QTextEdit()
        self.txt_log.setObjectName("logBox")
        self.txt_log.setReadOnly(True)
        self.txt_log.setMaximumHeight(125)
        self.txt_log.setVisible(False)
        root.addWidget(self.txt_log)

        # ------------------------------------------------------------------
        # 6. RODAPÉ DE AÇÕES RÁPIDAS
        # ------------------------------------------------------------------
        footer = QHBoxLayout()
        footer.setSpacing(8)

        self.btn_restart_edge = QPushButton("🔄 Reiniciar Microsoft Edge")
        self.btn_restart_edge.clicked.connect(self._on_restart_edge)
        footer.addWidget(self.btn_restart_edge)

        self.btn_toggle_sites = QPushButton("🎥 Gerenciar IPs / DDNS")
        self.btn_toggle_sites.setCheckable(True)
        self.btn_toggle_sites.toggled.connect(self.sites_panel.setVisible)
        footer.addWidget(self.btn_toggle_sites)

        self.btn_toggle_log = QPushButton("📋 Log Técnico")
        self.btn_toggle_log.setCheckable(True)
        self.btn_toggle_log.toggled.connect(self.txt_log.setVisible)
        footer.addWidget(self.btn_toggle_log)

        self.btn_refresh = QPushButton("🔍 Atualizar Status")
        self.btn_refresh.clicked.connect(self.refresh_status)
        footer.addWidget(self.btn_refresh)

        footer.addStretch()

        self.btn_close = QPushButton("Fechar")
        self.btn_close.clicked.connect(self.close)
        footer.addWidget(self.btn_close)

        root.addLayout(footer)

    # ------------------------------------------------------------------
    # Atualização de Status e Lista XML
    # ------------------------------------------------------------------
    def refresh_status(self) -> None:
        st = get_environment_status()
        self._set_pill_state(self.pill_os, st["os_label"], "ok" if st["is_windows"] else "warn")

        if st["is_windows"]:
            self._set_pill_state(
                self.pill_admin,
                "Admin: OK" if st["is_admin"] else "Admin: Necessário",
                "ok" if st["is_admin"] else "warn",
            )
            ie_state = str(st["ie_capability_state"])
            self._set_pill_state(
                self.pill_ie,
                f"Motor IE: {ie_state}",
                "ok" if ie_state.lower() == "installed" else "warn",
            )
            self._set_pill_state(
                self.pill_edge,
                "Edge Modo IE: Ativo" if st["edge_ie_mode_active"] else "Edge Modo IE: Padrão",
                "ok" if st["edge_ie_mode_active"] else "neutral",
            )
            self._set_pill_state(
                self.pill_activex,
                "ActiveX: Liberado" if st["activex_ready"] else "ActiveX: Padrão",
                "ok" if st["activex_ready"] else "neutral",
            )
        else:
            self._set_pill_state(self.pill_admin, "Modo Preview (Linux)", "warn")
            self._set_pill_state(self.pill_ie, "Motor IE: Windows 10/11", "neutral")
            self._set_pill_state(self.pill_edge, "Edge Modo IE: Windows 10/11", "neutral")
            self._set_pill_state(self.pill_activex, "ActiveX: Windows 10/11", "neutral")

        cam_count = int(st.get("camera_count", 0))
        self._set_pill_state(
            self.pill_xml,
            f"Câmeras XML: {cam_count}",
            "ok" if cam_count > 0 else "neutral",
        )
        self.btn_toggle_sites.setText(f"🎥 Gerenciar IPs / DDNS ({cam_count})")

    def _load_sites_into_table(self) -> None:
        self._xml_version, self._entries = load_camera_site_list()
        self._sync_sites_table()

    def _sync_sites_table(self) -> None:
        self.tbl_sites.setRowCount(len(self._entries))
        for row, entry in enumerate(self._entries):
            self.tbl_sites.setItem(row, 0, QTableWidgetItem(entry["url"]))
            self.tbl_sites.setItem(row, 1, QTableWidgetItem(entry.get("compat_mode", "Default")))

    def _add_entries(self, items: List[Dict[str, str]]) -> int:
        existing = {e["url"].lower(): e for e in self._entries}
        added = 0
        for item in items:
            norm = normalize_camera_url(item.get("url", ""))
            if not norm:
                continue
            compat = item.get("compat_mode", "Default") or "Default"
            if norm.lower() in existing:
                existing[norm.lower()]["compat_mode"] = compat
            else:
                new_item = {"url": norm, "compat_mode": compat}
                self._entries.append(new_item)
                existing[norm.lower()] = new_item
                added += 1
        self._sync_sites_table()
        return added

    def _on_add_camera(self) -> None:
        norm = normalize_camera_url(self.txt_camera_url.text())
        if not norm:
            QMessageBox.warning(self, "IP / DDNS", "Informe um IP, porta ou domínio DDNS válido.")
            return
        compat = self.cmb_compat.currentText()
        self._add_entries([{"url": norm, "compat_mode": compat}])
        self.txt_camera_url.clear()

    def _on_remove_camera(self) -> None:
        rows = sorted({idx.row() for idx in self.tbl_sites.selectedIndexes()}, reverse=True)
        for r in rows:
            if 0 <= r < len(self._entries):
                self._entries.pop(r)
        self._sync_sites_table()

    def _on_save_cameras(self) -> None:
        self._xml_version = save_camera_site_list(self._entries, current_version=self._xml_version)
        self.refresh_status()
        self._append_log("OK", f"XML salvo em {get_xml_path()} (v{self._xml_version}).")
        QMessageBox.information(
            self,
            "Lista Salva",
            f"Lista salva em:\n{get_xml_path()} (versão {self._xml_version}).",
        )

    def _apply_preset(self, preset_name: str) -> None:
        items = BRAND_PRESETS.get(preset_name, [])
        added = self._add_entries(items)
        self._append_log("INFO", f"Preset '{preset_name}' aplicado ({added} novo(s) endereço(s)).")

    def _import_suggested_ips(self) -> None:
        items = [{"url": ip, "compat_mode": "Default"} for ip in self.suggested_ips]
        added = self._add_entries(items)
        self._append_log("INFO", f"Importados {added} IP(s) de câmeras descobertas pelo IP Scan IGT.")

    # ------------------------------------------------------------------
    # Tabela de Etapas e Progresso
    # ------------------------------------------------------------------
    def _populate_steps_table(self, steps_spec: List[tuple]) -> None:
        self.tbl_steps.setRowCount(len(steps_spec))
        for row, (_, title) in enumerate(steps_spec):
            self.tbl_steps.setItem(row, 0, QTableWidgetItem(title))
            st_item = QTableWidgetItem("⏳ Aguardando")
            st_item.setForeground(QColor(self._palette["text_muted"]))
            self.tbl_steps.setItem(row, 1, st_item)
            self.tbl_steps.setItem(row, 2, QTableWidgetItem("—"))

    def _set_busy(self, busy: bool) -> None:
        for w in (self.btn_install, self.btn_restore, self.btn_restart_edge, self.btn_refresh):
            w.setEnabled(not busy)

    def _append_log(self, level: str, message: str) -> None:
        color_map = {
            "OK": "#34d399",
            "AVISO": "#fbbf24",
            "ERRO": "#f87171",
            "INFO": "#93c5fd",
        }
        color = color_map.get(level, "#e2e8f0")
        self.txt_log.append(f'<span style="color:{color};">[{level}] {message}</span>')
        if level in ("AVISO", "ERRO") and not self.btn_toggle_log.isChecked():
            self.btn_toggle_log.setChecked(True)

    def _ensure_windows_admin_ready(self) -> bool:
        if not is_windows():
            QMessageBox.information(
                self,
                "Execução no Windows 10/11",
                "Você está executando o IP Scan IGT no Linux.\n\n"
                "As alterações de Registro do Windows, DISM e Microsoft Edge (Modo IE) são aplicadas "
                "quando o programa (ou CameraIE_Configurador_IGT.exe) é executado no Windows 10/11.\n\n"
                f"Você ainda pode editar e salvar a lista XML em:\n{get_xml_path()}",
            )
            return False

        if not is_windows_admin():
            ans = QMessageBox.question(
                self,
                "Permissão de Administrador",
                "Para configurar o motor IE e as políticas do Edge é necessário executar como Administrador.\n\n"
                "Deseja reiniciar agora com privilégios de Administrador (UAC)?",
                QMessageBox.Yes | QMessageBox.No,
            )
            if ans == QMessageBox.Yes:
                extra = ["--ie-configurator"] if not self.standalone else []
                ok, msg = relaunch_as_admin(extra)
                if ok:
                    QTimer.singleShot(150, self.close)
                else:
                    QMessageBox.warning(self, "Elevação UAC", msg)
            return False
        return True

    def start_install(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        if not self._ensure_windows_admin_ready():
            return

        ans = QMessageBox.question(
            self,
            "Confirmar Configuração do Navegador (IE / Edge)",
            "Este processo irá:\n"
            "• Criar backup automático do Registro do Windows (.reg)\n"
            "• Ativar/instalar o motor Internet Explorer (MSHTML) se necessário\n"
            "• Configurar o Modo IE no Microsoft Edge e gerar a lista XML de câmeras\n"
            "• Liberar controles ActiveX, Sites Confiáveis LAN e TLS legado (1.0–1.2)\n\n"
            "Deseja continuar com a alteração do navegador?",
            QMessageBox.Ok | QMessageBox.Cancel,
            QMessageBox.Ok,
        )
        if ans != QMessageBox.Ok:
            return

        self._populate_steps_table(INSTALL_STEPS)
        self.progress_bar.setValue(0)
        self.lbl_progress_pct.setText("0%")
        self.lbl_progress_status.setText("Iniciando instalação e configuração para câmeras...")
        self._set_busy(True)

        self._worker = IeCameraConfigWorker(
            mode="install",
            entries=list(self._entries),
            send_intranet_to_ie=self.chk_intranet_all.isChecked(),
            include_zone3_internet=self.chk_zone3_internet.isChecked(),
            parent=self,
        )
        self._connect_worker(self._worker)
        self._worker.start()

    def start_restore(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        if not self._ensure_windows_admin_ready():
            return

        ans = QMessageBox.question(
            self,
            "Confirmar Retorno ao Padrão",
            "Deseja remover as políticas de Modo IE do Edge, limpar as faixas CameraIE "
            "e restaurar o backup do Registro?",
            QMessageBox.Yes | QMessageBox.No,
        )
        if ans != QMessageBox.Yes:
            return

        self._populate_steps_table(RESTORE_STEPS)
        self.progress_bar.setValue(0)
        self.lbl_progress_pct.setText("0%")
        self.lbl_progress_status.setText("Restaurando configurações padrão (Default)...")
        self._set_busy(True)

        self._worker = IeCameraConfigWorker(mode="restore", parent=self)
        self._connect_worker(self._worker)
        self._worker.start()

    def _connect_worker(self, worker: IeCameraConfigWorker) -> None:
        worker.step_updated.connect(self._on_step_updated)
        worker.progress_changed.connect(self._on_progress_changed)
        worker.log_line.connect(self._append_log)
        worker.finished_operation.connect(self._on_worker_finished)

    def _on_step_updated(self, row: int, status: str, detail: str) -> None:
        if row < 0 or row >= self.tbl_steps.rowCount():
            return
        badge_map = {
            "RUNNING": ("🔄 Executando...", self._palette["accent"]),
            "OK": ("✅ Concluído", self._palette["success"]),
            "AVISO": ("⚠️ Aviso", self._palette["warning"]),
            "ERRO": ("❌ Erro", self._palette["danger"]),
        }
        badge_text, color_hex = badge_map.get(status, (status, self._palette["text_main"]))
        st_item = QTableWidgetItem(badge_text)
        st_item.setForeground(QColor(color_hex))
        font = QFont()
        font.setBold(True)
        st_item.setFont(font)
        self.tbl_steps.setItem(row, 1, st_item)
        self.tbl_steps.setItem(row, 2, QTableWidgetItem(detail))
        self.tbl_steps.scrollToItem(st_item)

    def _on_progress_changed(self, pct: int, message: str) -> None:
        self.progress_bar.setValue(max(0, min(100, pct)))
        self.lbl_progress_pct.setText(f"{pct}%")
        self.lbl_progress_status.setText(message)

    def _on_worker_finished(self, ok: bool, summary: str) -> None:
        self._set_busy(False)
        self.progress_bar.setValue(100)
        self.lbl_progress_pct.setText("100%")
        self.lbl_progress_status.setText(summary)
        self.refresh_status()
        if ok:
            QMessageBox.information(self, "Concluído", summary)
        else:
            QMessageBox.warning(self, "Atenção", summary)

    def _on_restart_edge(self) -> None:
        ok, msg = restart_microsoft_edge("edge://compat/enterprise")
        self._append_log("OK" if ok else "AVISO", msg)
        if ok:
            QMessageBox.information(self, "Microsoft Edge", msg)
        else:
            QMessageBox.warning(self, "Microsoft Edge", msg)

    def closeEvent(self, event) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(3000)
        super().closeEvent(event)
