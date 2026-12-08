#!/usr/bin/env python3
"""
RTSP Credentials Database Manager & Multi-Camera Viewer Dialog for IP Scan IGT.

Provides:
- Tab 0: Credential Profiles DB (groups/clients, vendor hints, priority ordering, JSON import/export)
- Tab 1: Bound Cameras (MAC/IP -> Credential profile or custom login, quick watch/edit/delete)
- Tab 2: Multi-Camera Wall (batch auto-authentication, Substream vs Main Stream, Grid Mosaic & M3U Playlist)
- QuickCameraCredDialog: Fast inline prompt when an unknown camera requires RTSP authentication
"""

from __future__ import annotations

import concurrent.futures
import json
import threading
from typing import Dict, List, Optional

from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QFont
from PyQt5.QtWidgets import (
    QAbstractItemView,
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
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.onvif_engine import launch_video_player, launch_multi_rtsp_wall
from core.rtsp_credentials_db import (
    RtspCredentialsDB,
    convert_rtsp_stream_quality,
    get_rtsp_db,
    inject_rtsp_credentials,
    normalize_mac,
    resolve_authenticated_rtsp,
    strip_rtsp_credentials,
    test_rtsp_auth,
)


def _palette(is_dark: bool) -> Dict[str, str]:
    if is_dark:
        return {
            "bg": "#0f172a",
            "card": "#1e293b",
            "hover": "#263449",
            "border": "#334155",
            "text": "#f8fafc",
            "sub": "#94a3b8",
            "table_bg": "#0b1120",
            "table_alt": "#131d31",
            "accent": "#38bdf8",
            "accent_dark": "#0284c7",
            "green": "#10b981",
            "amber": "#f59e0b",
            "red": "#ef4444",
        }
    return {
        "bg": "#dcdcdc",
        "card": "#e8e8e8",
        "hover": "#d4e0ec",
        "border": "#a8a8a8",
        "text": "#1e242b",
        "sub": "#475569",
        "table_bg": "#f8fafc",
        "table_alt": "#eef2f6",
        "accent": "#164e78",
        "accent_dark": "#0d3553",
        "green": "#15803d",
        "amber": "#b45309",
        "red": "#b91c1c",
    }


class ProfileEditorDialog(QDialog):
    """Modal dialog for adding or editing a credential profile."""

    def __init__(self, parent=None, profile: Optional[Dict] = None, is_dark: bool = False):
        super().__init__(parent)
        self.profile = profile
        self.is_dark = is_dark
        self.result_data: Optional[Dict] = None

        pal = _palette(is_dark)
        self.setWindowTitle("Editar Perfil RTSP" if profile else "Novo Perfil de Credencial RTSP")
        self.setMinimumWidth(470)
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)
        self.setStyleSheet(f"""
            QDialog {{ background-color: {pal['bg']}; color: {pal['text']}; }}
            QLabel {{ border: none; background: transparent; color: {pal['text']}; font-size: 12px; }}
            QLineEdit, QComboBox, QSpinBox {{
                background-color: {pal['card']};
                color: {pal['text']};
                border: 1px solid {pal['border']};
                border-radius: 5px;
                padding: 5px 8px;
                font-size: 12px;
            }}
        """)

        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(16, 14, 16, 14)
        vbox.setSpacing(10)

        form = QFormLayout()
        form.setSpacing(8)

        self.txt_label = QLineEdit((profile or {}).get("label", ""))
        self.txt_label.setPlaceholderText("Ex: Cliente Matriz - Hikvision")
        form.addRow("Nome do Perfil:", self.txt_label)

        self.txt_group = QLineEdit((profile or {}).get("client_group", ""))
        self.txt_group.setPlaceholderText("Ex: Condomínio Alfa / Fábrica / Obra")
        form.addRow("Cliente / Grupo:", self.txt_group)

        self.combo_vendor = QComboBox()
        self.combo_vendor.setEditable(True)
        for v in ["Genérico", "Hikvision", "Intelbras", "Dahua", "TP-Link / VIGI", "Axis", "Foscam", "ONVIF"]:
            self.combo_vendor.addItem(v)
        if profile and profile.get("vendor_hint"):
            self.combo_vendor.setCurrentText(profile["vendor_hint"])
        form.addRow("Fabricante:", self.combo_vendor)

        self.txt_user = QLineEdit((profile or {}).get("username", "admin"))
        form.addRow("Usuário RTSP:", self.txt_user)

        pass_row = QHBoxLayout()
        pass_row.setSpacing(6)
        self.txt_pass = QLineEdit((profile or {}).get("password", ""))
        self.txt_pass.setEchoMode(QLineEdit.Password)
        self.btn_eye = QPushButton("Mostrar")
        self.btn_eye.setCheckable(True)
        self.btn_eye.setFixedWidth(74)
        self.btn_eye.toggled.connect(lambda c: self.txt_pass.setEchoMode(QLineEdit.Normal if c else QLineEdit.Password))
        pass_row.addWidget(self.txt_pass, 1)
        pass_row.addWidget(self.btn_eye)
        form.addRow("Senha RTSP:", pass_row)

        self.txt_path = QLineEdit((profile or {}).get("rtsp_path", ""))
        self.txt_path.setPlaceholderText("Opcional: /Streaming/Channels/101 ou /cam/realmonitor?channel=1&subtype=0")
        form.addRow("Caminho RTSP:", self.txt_path)

        prio_row = QHBoxLayout()
        self.spin_prio = QSpinBox()
        self.spin_prio.setRange(1, 999)
        self.spin_prio.setValue(int((profile or {}).get("priority", 10)))
        self.chk_enabled = QCheckBox("Perfil ativo na detecção automática")
        self.chk_enabled.setChecked(bool((profile or {}).get("enabled", 1)))
        prio_row.addWidget(self.spin_prio)
        prio_row.addWidget(self.chk_enabled, 1)
        form.addRow("Prioridade (menor = 1º):", prio_row)

        self.txt_notes = QLineEdit((profile or {}).get("notes", ""))
        self.txt_notes.setPlaceholderText("Observações opcionais...")
        form.addRow("Observações:", self.txt_notes)

        vbox.addLayout(form)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn_cancel = QPushButton("Cancelar")
        btn_cancel.clicked.connect(self.reject)
        btn_save = QPushButton("✔ Salvar Perfil")
        btn_save.setDefault(True)
        btn_save.setStyleSheet(f"background-color: {pal['accent_dark']}; color: #ffffff; border: none; border-radius: 5px; padding: 6px 14px; font-weight: bold;")
        btn_save.clicked.connect(self._on_save)
        btn_row.addWidget(btn_cancel)
        btn_row.addWidget(btn_save)
        vbox.addLayout(btn_row)

    def _on_save(self):
        label = self.txt_label.text().strip()
        user = self.txt_user.text()
        if not label and not user:
            QMessageBox.warning(self, "Perfil RTSP", "Informe pelo menos um nome ou usuário para o perfil.")
            return
        self.result_data = {
            "label": label or f"{user} ({self.combo_vendor.currentText().strip() or 'RTSP'})",
            "client_group": self.txt_group.text().strip(),
            "vendor_hint": self.combo_vendor.currentText().strip() or "Genérico",
            "username": user,
            "password": self.txt_pass.text(),
            "rtsp_path": self.txt_path.text().strip(),
            "priority": self.spin_prio.value(),
            "enabled": self.chk_enabled.isChecked(),
            "notes": self.txt_notes.text().strip(),
        }
        self.accept()


class QuickCameraCredDialog(QDialog):
    """
    Fast prompt displayed when an unknown camera requires RTSP credentials (401),
    or when the user sets/changes credentials for a specific camera right from the context menu.
    """

    def __init__(
        self,
        parent=None,
        ip: str = "",
        mac: str = "",
        vendor: str = "",
        rtsp_url: str = "",
        is_dark: bool = False,
        db: Optional[RtspCredentialsDB] = None,
    ):
        super().__init__(parent)
        self.ip = (ip or "").strip()
        self.mac = normalize_mac(mac)
        self.vendor = (vendor or "").strip()
        self.base_url = strip_rtsp_credentials(rtsp_url) if rtsp_url else f"rtsp://{self.ip}:554/"
        self.is_dark = is_dark
        self.db = db or get_rtsp_db()
        self.result_url: str = ""

        pal = _palette(is_dark)
        self.setWindowTitle(f"🔑 Credenciais RTSP — {self.ip}")
        self.setMinimumWidth(500)
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)
        self.setStyleSheet(f"""
            QDialog {{ background-color: {pal['bg']}; color: {pal['text']}; }}
            QLabel {{ border: none; background: transparent; color: {pal['text']}; font-size: 12px; }}
            QLineEdit, QComboBox {{
                background-color: {pal['card']};
                color: {pal['text']};
                border: 1px solid {pal['border']};
                border-radius: 5px;
                padding: 5px 8px;
                font-size: 12px;
            }}
        """)

        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(16, 14, 16, 14)
        vbox.setSpacing(10)

        hdr = QFrame()
        hdr.setObjectName("quickCredHdr")
        hdr.setStyleSheet(f"""
            QFrame#quickCredHdr {{
                background-color: {pal['card']};
                border: 1px solid {pal['border']};
                border-radius: 6px;
            }}
        """)
        hl = QVBoxLayout(hdr)
        hl.setContentsMargins(12, 8, 12, 8)
        hl.setSpacing(2)
        t_lbl = QLabel(f"Câmera IP: {self.ip}  •  MAC: {self.mac or 'N/D'}  •  {self.vendor or 'ONVIF/RTSP'}")
        t_lbl.setStyleSheet(f"font-weight: bold; color: {pal['accent']}; font-size: 12px;")
        s_lbl = QLabel("Selecione um perfil salvo no banco ou informe usuário e senha para salvar o vínculo desta câmera.")
        s_lbl.setWordWrap(True)
        s_lbl.setStyleSheet(f"font-size: 11px; color: {pal['sub']};")
        hl.addWidget(t_lbl)
        hl.addWidget(s_lbl)
        vbox.addWidget(hdr)

        form = QFormLayout()
        form.setSpacing(8)

        self.combo_profile = QComboBox()
        self.combo_profile.addItem("• Digitar Usuário / Senha Manualmente", None)
        for p in self.db.list_profiles(enabled_only=False):
            grp = f"[{p['client_group']}] " if p.get("client_group") else ""
            self.combo_profile.addItem(f"{grp}{p['label']} ({p['username']})", p["id"])
        self.combo_profile.currentIndexChanged.connect(self._on_profile_selected)
        form.addRow("Perfil do Banco:", self.combo_profile)

        self.txt_user = QLineEdit("admin")
        form.addRow("Usuário:", self.txt_user)

        pass_row = QHBoxLayout()
        self.txt_pass = QLineEdit()
        self.txt_pass.setEchoMode(QLineEdit.Password)
        self.btn_eye = QPushButton("Mostrar")
        self.btn_eye.setCheckable(True)
        self.btn_eye.setFixedWidth(74)
        self.btn_eye.toggled.connect(lambda c: self.txt_pass.setEchoMode(QLineEdit.Normal if c else QLineEdit.Password))
        pass_row.addWidget(self.txt_pass, 1)
        pass_row.addWidget(self.btn_eye)
        form.addRow("Senha:", pass_row)

        self.txt_url = QLineEdit(self.base_url)
        form.addRow("URL RTSP:", self.txt_url)

        self.chk_save_profile = QCheckBox("Salvar também como perfil no Banco de Senhas (para outras câmeras)")
        self.txt_new_prof_label = QLineEdit()
        self.txt_new_prof_label.setPlaceholderText("Nome do novo perfil (ex: Cliente Loja Centro)")
        self.txt_new_prof_label.setVisible(False)
        self.chk_save_profile.toggled.connect(self.txt_new_prof_label.setVisible)

        vbox.addLayout(form)
        vbox.addWidget(self.chk_save_profile)
        vbox.addWidget(self.txt_new_prof_label)

        # Load existing binding if any
        existing = self.db.get_binding(ip=self.ip, mac=self.mac)
        if existing:
            if existing.get("profile_id"):
                idx = self.combo_profile.findData(existing["profile_id"])
                if idx >= 0:
                    self.combo_profile.setCurrentIndex(idx)
            else:
                self.txt_user.setText(existing.get("effective_username", "admin"))
                self.txt_pass.setText(existing.get("effective_password", ""))
            if existing.get("rtsp_url"):
                self.txt_url.setText(existing["rtsp_url"])

        self.lbl_status = QLabel("")
        self.lbl_status.setWordWrap(True)
        self.lbl_status.setStyleSheet(f"font-size: 11px; font-weight: bold; color: {pal['sub']};")
        vbox.addWidget(self.lbl_status)

        btn_row = QHBoxLayout()
        self.btn_test = QPushButton("▶ Testar RTSP")
        self.btn_test.clicked.connect(self._on_test)
        btn_row.addWidget(self.btn_test)
        btn_row.addStretch()

        btn_cancel = QPushButton("Cancelar")
        btn_cancel.clicked.connect(self.reject)
        btn_row.addWidget(btn_cancel)

        self.btn_save = QPushButton("✔ Salvar e Usar")
        self.btn_save.setDefault(True)
        self.btn_save.setStyleSheet(f"background-color: {pal['green']}; color: #ffffff; border: none; border-radius: 5px; padding: 6px 14px; font-weight: bold;")
        self.btn_save.clicked.connect(self._on_save)
        btn_row.addWidget(self.btn_save)
        vbox.addLayout(btn_row)

    def _on_profile_selected(self):
        pid = self.combo_profile.currentData()
        if pid is None:
            self.txt_user.setEnabled(True)
            self.txt_pass.setEnabled(True)
            self.chk_save_profile.setEnabled(True)
            return
        prof = self.db.get_profile(pid)
        if prof:
            self.txt_user.setText(prof.get("username", ""))
            self.txt_pass.setText(prof.get("password", ""))
            self.txt_user.setEnabled(False)
            self.txt_pass.setEnabled(False)
            self.chk_save_profile.setChecked(False)
            self.chk_save_profile.setEnabled(False)
            if prof.get("rtsp_path"):
                p = prof["rtsp_path"] if prof["rtsp_path"].startswith("/") else f"/{prof['rtsp_path']}"
                self.txt_url.setText(f"rtsp://{self.ip}:554{p}")

    def _on_test(self):
        pal = _palette(self.is_dark)
        url = self.txt_url.text().strip() or self.base_url
        user = self.txt_user.text()
        pwd = self.txt_pass.text()
        self.lbl_status.setText("Testando autenticação RTSP...")
        QApplication.processEvents()
        ok, code, msg = test_rtsp_auth(url, user, pwd, timeout=2.0)
        color = pal["green"] if ok else pal["red"]
        self.lbl_status.setStyleSheet(f"font-size: 11px; font-weight: bold; color: {color};")
        self.lbl_status.setText(f"{'✔' if ok else '✕'} {msg}")

    def _on_save(self):
        pid = self.combo_profile.currentData()
        user = self.txt_user.text()
        pwd = self.txt_pass.text()
        url = strip_rtsp_credentials(self.txt_url.text().strip() or self.base_url)

        if pid is None and self.chk_save_profile.isChecked():
            pname = self.txt_new_prof_label.text().strip() or f"{self.vendor or 'Câmera'} ({user})"
            pid = self.db.add_profile(
                label=pname,
                username=user,
                password=pwd,
                vendor_hint=self.vendor or "Genérico",
                priority=5,
            )

        self.db.upsert_binding(
            ip=self.ip,
            mac=self.mac,
            vendor=self.vendor,
            profile_id=pid,
            custom_username="" if pid is not None else user,
            custom_password="" if pid is not None else pwd,
            rtsp_url=url,
            verified=False,
        )
        self.result_url = inject_rtsp_credentials(url, user, pwd) if (user or pwd) else url
        self.accept()


class RtspBatchAuthWorker(QThread):
    """Background worker authenticating multiple RTSP cameras against the credential DB in parallel."""

    progress = pyqtSignal(int, int, str)
    cam_resolved = pyqtSignal(str, dict)
    finished_all = pyqtSignal(int, int)

    def __init__(
        self,
        cameras: List[Dict],
        preferred_profile_id: Optional[int] = None,
        substream: bool = True,
        db: Optional[RtspCredentialsDB] = None,
    ):
        super().__init__()
        self.cameras = cameras
        self.preferred_profile_id = preferred_profile_id
        self.substream = substream
        self.db = db or get_rtsp_db()
        self._cancel_evt = threading.Event()

    def cancel(self):
        self._cancel_evt.set()

    def run(self):
        total = len(self.cameras)
        ok_count = 0
        done = 0

        def _probe_one(cam: Dict):
            if self._cancel_evt.is_set():
                return cam.get("ip", ""), None
            ip = cam.get("ip", "")
            res = resolve_authenticated_rtsp(
                ip=ip,
                base_url=cam.get("rtsp_url", ""),
                mac=cam.get("mac", ""),
                vendor=cam.get("vendor", ""),
                auto_probe=True,
                preferred_profile_id=self.preferred_profile_id,
                substream=self.substream,
                timeout=1.0,
                db=self.db,
            )
            return ip, res

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(_probe_one, c) for c in self.cameras]
            for fut in concurrent.futures.as_completed(futs):
                if self._cancel_evt.is_set():
                    break
                done += 1
                try:
                    ip, res = fut.result()
                    if res:
                        if res.get("authenticated"):
                            ok_count += 1
                        self.cam_resolved.emit(ip, res)
                    self.progress.emit(done, total, ip)
                except Exception:
                    pass

        self.finished_all.emit(ok_count, total)


class RtspCredentialsDialog(QDialog):
    """
    Centralized RTSP Credentials Database & Simultaneous Multi-Camera Viewer Dialog.
    """

    def __init__(
        self,
        parent=None,
        cameras: Optional[List[Dict]] = None,
        is_dark: bool = False,
        initial_tab: int = 0,
        db: Optional[RtspCredentialsDB] = None,
    ):
        super().__init__(parent)
        self.is_dark = is_dark
        self.db = db or get_rtsp_db()
        self.cameras = list(cameras or [])
        self._show_passwords = False
        self._batch_worker: Optional[RtspBatchAuthWorker] = None
        self._wall_rows: Dict[str, Dict] = {}

        self.pal = _palette(is_dark)
        self.setWindowTitle("◆ Banco de Senhas RTSP & Visualizador Multi-Câmeras")
        self.setWindowFlags(self.windowFlags() | Qt.WindowMinMaxButtonsHint | Qt.WindowCloseButtonHint)
        self.resize(1120, 680)

        self._init_ui()
        self._reload_profiles()
        self._reload_bindings()
        self._populate_wall_table()
        if 0 <= initial_tab < self.tabs.count():
            self.tabs.setCurrentIndex(initial_tab)

    def _init_ui(self):
        p = self.pal
        self.setStyleSheet(f"""
            QDialog {{ background-color: {p['bg']}; color: {p['text']}; }}
            QLabel {{ border: none; background: transparent; color: {p['text']}; }}
            QCheckBox {{ color: {p['text']}; font-size: 11px; font-weight: bold; spacing: 6px; }}
            QLineEdit, QComboBox {{
                background-color: {p['card']};
                color: {p['text']};
                border: 1px solid {p['border']};
                border-radius: 5px;
                padding: 4px 8px;
                font-size: 11px;
            }}
            QComboBox QAbstractItemView {{
                background-color: {p['card']};
                color: {p['text']};
                selection-background-color: {p['accent_dark']};
                selection-color: #ffffff;
            }}
        """)

        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(14, 10, 14, 10)
        vbox.setSpacing(8)

        # Header
        hdr = QFrame()
        hdr.setObjectName("rtspDbHdr")
        hdr.setStyleSheet(f"""
            QFrame#rtspDbHdr {{
                background-color: {p['card']};
                border: 1px solid {p['border']};
                border-radius: 8px;
            }}
        """)
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(12, 8, 12, 8)
        hl.setSpacing(10)
        lbl_t = QLabel("◆ Banco de Credenciais RTSP & Mosaico Multi-Câmeras")
        lbl_t.setStyleSheet(f"font-size: 14px; font-weight: bold; color: {p['accent']};")
        lbl_s = QLabel("Salve usuários/senhas por cliente ou fabricante, autentique automaticamente em lote e assista várias câmeras juntas.")
        lbl_s.setStyleSheet(f"font-size: 11px; color: {p['sub']};")
        hl.addWidget(lbl_t)
        hl.addWidget(lbl_s, 1)
        vbox.addWidget(hdr)

        # Tabs
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                border: 1px solid {p['border']};
                border-radius: 8px;
                background-color: {p['bg']};
                padding: 4px;
            }}
            QTabBar::tab {{
                background-color: {p['card']};
                color: {p['sub']};
                border: 1px solid {p['border']};
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                padding: 7px 16px;
                font-size: 12px;
                font-weight: bold;
                margin-right: 4px;
            }}
            QTabBar::tab:selected {{
                background-color: {p['accent'] if self.is_dark else p['hover']};
                color: {"#ffffff" if self.is_dark else p['accent']};
                border-color: {p['accent']};
            }}
        """)

        self.tab_profiles = self._build_profiles_tab()
        self.tab_bindings = self._build_bindings_tab()
        self.tab_wall = self._build_wall_tab()

        self.tabs.addTab(self.tab_profiles, "◆ Perfis de Senhas")
        self.tabs.addTab(self.tab_bindings, "◈ Câmeras Vinculadas")
        self.tabs.addTab(self.tab_wall, f"▶ Multi-Câmeras ({len(self.cameras)})")
        vbox.addWidget(self.tabs, 1)

        # Bottom bar
        bot = QHBoxLayout()
        self.lbl_footer = QLabel("Armazenamento local SQLite sincronizado por MAC e IP.")
        self.lbl_footer.setStyleSheet(f"font-size: 11px; color: {p['sub']};")
        bot.addWidget(self.lbl_footer, 1)
        btn_close = QPushButton("✕ Fechar")
        btn_close.setFixedHeight(30)
        btn_close.setStyleSheet(self._btn_style())
        btn_close.clicked.connect(self.accept)
        bot.addWidget(btn_close)
        vbox.addLayout(bot)

    def _table_style(self) -> str:
        p = self.pal
        return f"""
            QTableWidget {{
                background-color: {p['table_bg']};
                alternate-background-color: {p['table_alt']};
                border: 1px solid {p['border']};
                border-radius: 6px;
                gridline-color: {p['border']};
                color: {p['text']};
                font-size: 12px;
                selection-background-color: #0284c7;
                selection-color: #ffffff;
            }}
            QHeaderView::section {{
                background-color: {p['card']};
                color: {p['text']};
                padding: 6px;
                border: none;
                border-bottom: 1px solid {p['border']};
                border-right: 1px solid {p['border']};
                font-weight: bold;
                font-size: 11px;
            }}
        """

    def _btn_style(self, accent: bool = False) -> str:
        p = self.pal
        if accent:
            return f"""
                QPushButton {{
                    background-color: {p['accent_dark']};
                    color: #ffffff;
                    border: none;
                    border-radius: 5px;
                    padding: 5px 12px;
                    font-size: 11px;
                    font-weight: bold;
                }}
                QPushButton:hover {{ opacity: 0.9; }}
            """
        return f"""
            QPushButton {{
                background-color: {p['card']};
                color: {p['text']};
                border: 1px solid {p['border']};
                border-radius: 5px;
                padding: 5px 10px;
                font-size: 11px;
                font-weight: bold;
            }}
            QPushButton:hover {{ border-color: {p['accent']}; }}
        """

    # ------------------------------------------------------------------
    # TAB 0: PROFILES
    # ------------------------------------------------------------------
    def _build_profiles_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        bar.setSpacing(6)

        self.txt_prof_search = QLineEdit()
        self.txt_prof_search.setPlaceholderText("Filtrar por nome, cliente, fabricante ou usuário...")
        self.txt_prof_search.setFixedHeight(28)
        self.txt_prof_search.textChanged.connect(self._reload_profiles)
        bar.addWidget(self.txt_prof_search, 1)

        self.btn_prof_add = QPushButton("+ Novo Perfil")
        self.btn_prof_add.setStyleSheet(self._btn_style(accent=True))
        self.btn_prof_add.clicked.connect(self._add_profile)
        bar.addWidget(self.btn_prof_add)

        self.btn_prof_edit = QPushButton("Editar")
        self.btn_prof_edit.setStyleSheet(self._btn_style())
        self.btn_prof_edit.clicked.connect(self._edit_profile)
        bar.addWidget(self.btn_prof_edit)

        self.btn_prof_del = QPushButton("Excluir")
        self.btn_prof_del.setStyleSheet(self._btn_style())
        self.btn_prof_del.clicked.connect(self._delete_profile)
        bar.addWidget(self.btn_prof_del)

        self.btn_prof_up = QPushButton("▲")
        self.btn_prof_up.setToolTip("Aumentar prioridade (testar antes)")
        self.btn_prof_up.setStyleSheet(self._btn_style())
        self.btn_prof_up.clicked.connect(lambda: self._move_profile(-10))
        bar.addWidget(self.btn_prof_up)

        self.btn_prof_down = QPushButton("▼")
        self.btn_prof_down.setToolTip("Diminuir prioridade")
        self.btn_prof_down.setStyleSheet(self._btn_style())
        self.btn_prof_down.clicked.connect(lambda: self._move_profile(10))
        bar.addWidget(self.btn_prof_down)

        self.btn_toggle_pw = QPushButton("Mostrar Senhas")
        self.btn_toggle_pw.setCheckable(True)
        self.btn_toggle_pw.setStyleSheet(self._btn_style())
        self.btn_toggle_pw.toggled.connect(self._on_toggle_passwords)
        bar.addWidget(self.btn_toggle_pw)

        self.btn_prof_export = QPushButton("Exportar JSON")
        self.btn_prof_export.setStyleSheet(self._btn_style())
        self.btn_prof_export.clicked.connect(self._export_json)
        bar.addWidget(self.btn_prof_export)

        self.btn_prof_import = QPushButton("Importar JSON")
        self.btn_prof_import.setStyleSheet(self._btn_style())
        self.btn_prof_import.clicked.connect(self._import_json)
        bar.addWidget(self.btn_prof_import)

        lay.addLayout(bar)

        self.tbl_profiles = QTableWidget()
        self.tbl_profiles.setColumnCount(8)
        self.tbl_profiles.setHorizontalHeaderLabels([
            "Prior.", "Nome do Perfil", "Cliente / Grupo", "Fabricante", "Usuário", "Senha", "Caminho RTSP", "Status"
        ])
        self.tbl_profiles.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl_profiles.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tbl_profiles.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl_profiles.setAlternatingRowColors(True)
        self.tbl_profiles.verticalHeader().setVisible(False)
        self.tbl_profiles.setStyleSheet(self._table_style())
        hdr = self.tbl_profiles.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        self.tbl_profiles.doubleClicked.connect(self._edit_profile)
        lay.addWidget(self.tbl_profiles, 1)
        return w

    def _reload_profiles(self):
        q = self.txt_prof_search.text().strip().lower() if hasattr(self, "txt_prof_search") else ""
        profiles = self.db.list_profiles(enabled_only=False)
        self.tbl_profiles.setRowCount(0)
        for prof in profiles:
            blob = f"{prof.get('label','')} {prof.get('client_group','')} {prof.get('vendor_hint','')} {prof.get('username','')}".lower()
            if q and q not in blob:
                continue
            row = self.tbl_profiles.rowCount()
            self.tbl_profiles.insertRow(row)
            pw_raw = prof.get("password", "")
            pw_disp = pw_raw if self._show_passwords else ("••••••" if pw_raw else "(vazia)")
            vals = [
                str(prof.get("priority", 50)),
                prof.get("label", ""),
                prof.get("client_group", "") or "—",
                prof.get("vendor_hint", "") or "Genérico",
                prof.get("username", ""),
                pw_disp,
                prof.get("rtsp_path", "") or "(auto)",
                "Ativo" if prof.get("enabled", 1) else "Inativo",
            ]
            for col, txt in enumerate(vals):
                it = QTableWidgetItem(txt)
                it.setData(Qt.UserRole, prof["id"])
                if col in (0, 5, 7):
                    it.setTextAlignment(Qt.AlignCenter)
                self.tbl_profiles.setItem(row, col, it)
        self._refresh_wall_profile_combo()

    def _selected_profile_id(self) -> Optional[int]:
        row = self.tbl_profiles.currentRow()
        if row < 0:
            return None
        it = self.tbl_profiles.item(row, 0)
        return int(it.data(Qt.UserRole)) if it else None

    def _on_toggle_passwords(self, checked: bool):
        self._show_passwords = checked
        self._reload_profiles()
        self._reload_bindings()

    def _add_profile(self):
        dlg = ProfileEditorDialog(self, is_dark=self.is_dark)
        if dlg.exec_() == QDialog.Accepted and dlg.result_data:
            d = dlg.result_data
            self.db.add_profile(**d)
            self._reload_profiles()

    def _edit_profile(self):
        pid = self._selected_profile_id()
        if pid is None:
            return
        prof = self.db.get_profile(pid)
        if not prof:
            return
        dlg = ProfileEditorDialog(self, profile=prof, is_dark=self.is_dark)
        if dlg.exec_() == QDialog.Accepted and dlg.result_data:
            self.db.update_profile(pid, **dlg.result_data)
            self._reload_profiles()
            self._reload_bindings()

    def _delete_profile(self):
        pid = self._selected_profile_id()
        if pid is None:
            return
        ret = QMessageBox.question(self, "Excluir Perfil", "Deseja remover este perfil do banco de senhas?", QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ret == QMessageBox.Yes:
            self.db.delete_profile(pid)
            self._reload_profiles()
            self._reload_bindings()

    def _move_profile(self, delta: int):
        pid = self._selected_profile_id()
        if pid is None:
            return
        self.db.move_profile_priority(pid, delta)
        self._reload_profiles()

    def _export_json(self):
        path, _ = QFileDialog.getSaveFileName(self, "Exportar Banco de Senhas RTSP", "rtsp_credentials_backup.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.db.export_to_dict(), f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, "Exportar", f"Backup salvo em:\n{path}")
        except Exception as e:
            QMessageBox.critical(self, "Erro", str(e))

    def _import_json(self):
        path, _ = QFileDialog.getOpenFileName(self, "Importar Banco de Senhas RTSP", "", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            pa, ba = self.db.import_from_dict(data)
            self._reload_profiles()
            self._reload_bindings()
            QMessageBox.information(self, "Importar", f"Importação concluída:\n• {pa} novo(s) perfil(is)\n• {ba} vínculo(s) de câmera(s)")
        except Exception as e:
            QMessageBox.critical(self, "Erro", str(e))

    # ------------------------------------------------------------------
    # TAB 1: CAMERA BINDINGS
    # ------------------------------------------------------------------
    def _build_bindings_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        bar.setSpacing(6)
        lbl = QLabel("Vínculos salvos automaticamente ao autenticar câmeras (chave por MAC e IP):")
        lbl.setStyleSheet(f"font-size: 11px; color: {self.pal['sub']};")
        bar.addWidget(lbl, 1)

        btn_watch = QPushButton("▶ Assistir Selecionadas")
        btn_watch.setStyleSheet(self._btn_style(accent=True))
        btn_watch.clicked.connect(self._watch_selected_bindings)
        bar.addWidget(btn_watch)

        btn_edit = QPushButton("Editar")
        btn_edit.setStyleSheet(self._btn_style())
        btn_edit.clicked.connect(self._edit_binding)
        bar.addWidget(btn_edit)

        btn_del = QPushButton("Remover")
        btn_del.setStyleSheet(self._btn_style())
        btn_del.clicked.connect(self._delete_binding)
        bar.addWidget(btn_del)
        lay.addLayout(bar)

        self.tbl_bindings = QTableWidget()
        self.tbl_bindings.setColumnCount(7)
        self.tbl_bindings.setHorizontalHeaderLabels([
            "IP", "MAC", "Fabricante / Apelido", "Perfil / Usuário", "Senha", "URL RTSP", "Verificado em"
        ])
        self.tbl_bindings.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl_bindings.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.tbl_bindings.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl_bindings.setAlternatingRowColors(True)
        self.tbl_bindings.verticalHeader().setVisible(False)
        self.tbl_bindings.setStyleSheet(self._table_style())
        hdr = self.tbl_bindings.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.Stretch)
        lay.addWidget(self.tbl_bindings, 1)
        return w

    def _reload_bindings(self):
        bindings = self.db.list_bindings()
        self.tbl_bindings.setRowCount(0)
        for b in bindings:
            row = self.tbl_bindings.rowCount()
            self.tbl_bindings.insertRow(row)
            prof_txt = b.get("profile_label") or f"Manual ({b.get('effective_username','')})"
            pw_raw = b.get("effective_password", "")
            pw_disp = pw_raw if self._show_passwords else ("••••••" if pw_raw else "(vazia)")
            vals = [
                b.get("ip", ""),
                b.get("mac", "") or "—",
                f"{b.get('vendor','')} {b.get('label','')}".strip() or "Câmera IP",
                prof_txt,
                pw_disp,
                b.get("rtsp_url", "") or f"rtsp://{b.get('ip','')}:554/",
                b.get("last_verified_at", "") or "—",
            ]
            for col, txt in enumerate(vals):
                it = QTableWidgetItem(txt)
                it.setData(Qt.UserRole, b)
                if col in (0, 1, 4, 6):
                    it.setTextAlignment(Qt.AlignCenter)
                self.tbl_bindings.setItem(row, col, it)

    def _watch_selected_bindings(self):
        rows = sorted({idx.row() for idx in self.tbl_bindings.selectionModel().selectedRows()})
        if not rows:
            QMessageBox.information(self, "Assistir", "Selecione uma ou mais câmeras vinculadas.")
            return
        entries = []
        for r in rows:
            b = self.tbl_bindings.item(r, 0).data(Qt.UserRole)
            u = b.get("effective_username", "")
            pw = b.get("effective_password", "")
            url = b.get("rtsp_url") or f"rtsp://{b.get('ip','')}:554/"
            authed = inject_rtsp_credentials(url, u, pw) if (u or pw) else url
            entries.append((f"{b.get('ip','')} ({b.get('vendor','') or 'Câmera'})", authed))

        if len(entries) == 1:
            if not launch_video_player(entries[0][1], title=entries[0][0]):
                from ui.vlc_install_dialog import show_vlc_install_dialog
                show_vlc_install_dialog(self, rtsp_url=entries[0][1], is_dark=self.is_dark)
        else:
            screen = QApplication.primaryScreen()
            geo = screen.availableGeometry() if screen else None
            rect = (geo.x(), geo.y(), geo.width(), geo.height()) if geo else (0, 0, 1920, 1080)
            cnt, _ = launch_multi_rtsp_wall(entries, screen_rect=rect, mode="grid", mute=True)
            if cnt == 0:
                from ui.vlc_install_dialog import show_vlc_install_dialog
                show_vlc_install_dialog(self, rtsp_url=entries[0][1], is_dark=self.is_dark)

    def _edit_binding(self):
        row = self.tbl_bindings.currentRow()
        if row < 0:
            return
        b = self.tbl_bindings.item(row, 0).data(Qt.UserRole)
        dlg = QuickCameraCredDialog(
            self,
            ip=b.get("ip", ""),
            mac=b.get("mac", ""),
            vendor=b.get("vendor", ""),
            rtsp_url=b.get("rtsp_url", ""),
            is_dark=self.is_dark,
            db=self.db,
        )
        if dlg.exec_() == QDialog.Accepted:
            self._reload_profiles()
            self._reload_bindings()

    def _delete_binding(self):
        rows = sorted({idx.row() for idx in self.tbl_bindings.selectionModel().selectedRows()})
        if not rows:
            return
        for r in rows:
            b = self.tbl_bindings.item(r, 0).data(Qt.UserRole)
            self.db.delete_binding(b["id"])
        self._reload_bindings()

    # ------------------------------------------------------------------
    # TAB 2: MULTI-CAMERA WALL (MOSAIC)
    # ------------------------------------------------------------------
    def _build_wall_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(8)

        ctrl = QHBoxLayout()
        ctrl.setSpacing(8)

        ctrl.addWidget(QLabel("Credencial:"))
        self.combo_wall_profile = QComboBox()
        self.combo_wall_profile.setFixedHeight(28)
        ctrl.addWidget(self.combo_wall_profile)

        ctrl.addWidget(QLabel("Qualidade:"))
        self.combo_wall_quality = QComboBox()
        self.combo_wall_quality.setFixedHeight(28)
        self.combo_wall_quality.addItem("Substream (Leve p/ Mosaico)", True)
        self.combo_wall_quality.addItem("Main Stream (HD)", False)
        self.combo_wall_quality.currentIndexChanged.connect(self._refresh_wall_urls_preview)
        ctrl.addWidget(self.combo_wall_quality)

        self.chk_wall_mute = QCheckBox("Sem áudio (Mudo)")
        self.chk_wall_mute.setChecked(True)
        ctrl.addWidget(self.chk_wall_mute)

        ctrl.addStretch()

        btn_sel_all = QPushButton("Marcar Todas")
        btn_sel_all.setStyleSheet(self._btn_style())
        btn_sel_all.clicked.connect(lambda: self._set_all_wall_checked(True))
        ctrl.addWidget(btn_sel_all)

        btn_sel_none = QPushButton("Desmarcar")
        btn_sel_none.setStyleSheet(self._btn_style())
        btn_sel_none.clicked.connect(lambda: self._set_all_wall_checked(False))
        ctrl.addWidget(btn_sel_none)

        self.btn_wall_auth = QPushButton("⚡ Auto-Autenticar do Banco")
        self.btn_wall_auth.setStyleSheet(self._btn_style(accent=True))
        self.btn_wall_auth.clicked.connect(self._start_batch_auth)
        ctrl.addWidget(self.btn_wall_auth)

        lay.addLayout(ctrl)

        self.tbl_wall = QTableWidget()
        self.tbl_wall.setColumnCount(7)
        self.tbl_wall.setHorizontalHeaderLabels([
            "Ver", "IP", "MAC", "Fabricante / Modelo", "Status Auth", "Perfil / Usuário", "URL RTSP (Mascarada)"
        ])
        self.tbl_wall.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tbl_wall.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tbl_wall.setAlternatingRowColors(True)
        self.tbl_wall.verticalHeader().setVisible(False)
        self.tbl_wall.setStyleSheet(self._table_style())
        hdr = self.tbl_wall.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(6, QHeaderView.Stretch)
        lay.addWidget(self.tbl_wall, 1)

        self.wall_prog = QProgressBar()
        self.wall_prog.setFixedHeight(6)
        self.wall_prog.setTextVisible(False)
        self.wall_prog.setVisible(False)
        lay.addWidget(self.wall_prog)

        act = QHBoxLayout()
        act.setSpacing(8)
        self.btn_open_grid = QPushButton("▶ Abrir Selecionadas em Grade (Mosaico)")
        self.btn_open_grid.setFixedHeight(32)
        self.btn_open_grid.setStyleSheet(self._btn_style(accent=True))
        self.btn_open_grid.clicked.connect(lambda: self._launch_wall("grid"))
        act.addWidget(self.btn_open_grid)

        self.btn_open_m3u = QPushButton("≡ Abrir Playlist no VLC (.m3u)")
        self.btn_open_m3u.setFixedHeight(32)
        self.btn_open_m3u.setStyleSheet(self._btn_style())
        self.btn_open_m3u.clicked.connect(lambda: self._launch_wall("playlist"))
        act.addWidget(self.btn_open_m3u)

        self.btn_copy_urls = QPushButton("Copiar URLs RTSP")
        self.btn_copy_urls.setFixedHeight(32)
        self.btn_copy_urls.setStyleSheet(self._btn_style())
        self.btn_copy_urls.clicked.connect(self._copy_wall_urls)
        act.addWidget(self.btn_copy_urls)

        act.addStretch()
        self.lbl_wall_status = QLabel("")
        self.lbl_wall_status.setStyleSheet(f"font-size: 11px; color: {self.pal['sub']};")
        act.addWidget(self.lbl_wall_status)
        lay.addLayout(act)

        self._refresh_wall_profile_combo()
        return w

    def _refresh_wall_profile_combo(self):
        if not hasattr(self, "combo_wall_profile"):
            return
        cur = self.combo_wall_profile.currentData()
        self.combo_wall_profile.clear()
        self.combo_wall_profile.addItem("⚡ Auto-Detectar (Vínculo + Banco)", None)
        for p in self.db.list_profiles(enabled_only=True):
            grp = f"[{p['client_group']}] " if p.get("client_group") else ""
            self.combo_wall_profile.addItem(f"{grp}{p['label']} ({p['username']})", p["id"])
        if cur is not None:
            idx = self.combo_wall_profile.findData(cur)
            if idx >= 0:
                self.combo_wall_profile.setCurrentIndex(idx)

    def _populate_wall_table(self):
        self.tbl_wall.setRowCount(0)
        self._wall_rows.clear()
        sub = bool(self.combo_wall_quality.currentData()) if hasattr(self, "combo_wall_quality") else True

        for cam in self.cameras:
            ip = cam.get("ip", "")
            mac = cam.get("mac", "")
            vendor = cam.get("vendor", "") or cam.get("model", "") or "Câmera IP"
            base_url = cam.get("rtsp_url", "") or f"rtsp://{ip}:554/"
            res = resolve_authenticated_rtsp(
                ip=ip, base_url=base_url, mac=mac, vendor=vendor, auto_probe=False, substream=sub, db=self.db
            )
            self._wall_rows[ip] = {"cam": cam, "res": res}

            row = self.tbl_wall.rowCount()
            self.tbl_wall.insertRow(row)

            chk_item = QTableWidgetItem()
            chk_item.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled | Qt.ItemIsSelectable)
            chk_item.setCheckState(Qt.Checked)
            chk_item.setData(Qt.UserRole, ip)
            self.tbl_wall.setItem(row, 0, chk_item)

            it_ip = QTableWidgetItem(ip)
            it_ip.setTextAlignment(Qt.AlignCenter)
            self.tbl_wall.setItem(row, 1, it_ip)

            it_mac = QTableWidgetItem(mac or "—")
            it_mac.setTextAlignment(Qt.AlignCenter)
            self.tbl_wall.setItem(row, 2, it_mac)

            self.tbl_wall.setItem(row, 3, QTableWidgetItem(vendor))

            has_cred = bool(res.get("username") or res.get("password"))
            st_txt = "✔ Vinculada" if has_cred else "Pendente Auth"
            it_st = QTableWidgetItem(st_txt)
            it_st.setTextAlignment(Qt.AlignCenter)
            it_st.setForeground(QColor(self.pal["green"] if has_cred else self.pal["amber"]))
            self.tbl_wall.setItem(row, 4, it_st)

            self.tbl_wall.setItem(row, 5, QTableWidgetItem(res.get("profile_label") or "—"))
            self.tbl_wall.setItem(row, 6, QTableWidgetItem(res.get("masked_url") or base_url))

    def _refresh_wall_urls_preview(self):
        sub = bool(self.combo_wall_quality.currentData())
        for r in range(self.tbl_wall.rowCount()):
            ip = self.tbl_wall.item(r, 0).data(Qt.UserRole)
            entry = self._wall_rows.get(ip)
            if not entry:
                continue
            res = entry["res"]
            res["url"] = convert_rtsp_stream_quality(res["url"], substream=sub)
            res["masked_url"] = strip_rtsp_credentials(res["url"], mask=True)
            self.tbl_wall.item(r, 6).setText(res["masked_url"])

    def _set_all_wall_checked(self, state: bool):
        st = Qt.Checked if state else Qt.Unchecked
        for r in range(self.tbl_wall.rowCount()):
            it = self.tbl_wall.item(r, 0)
            if it:
                it.setCheckState(st)

    def _checked_wall_cameras(self) -> List[Dict]:
        out = []
        for r in range(self.tbl_wall.rowCount()):
            it = self.tbl_wall.item(r, 0)
            if it and it.checkState() == Qt.Checked:
                ip = it.data(Qt.UserRole)
                if ip in self._wall_rows:
                    out.append(self._wall_rows[ip]["cam"])
        return out

    def _start_batch_auth(self):
        cams = self._checked_wall_cameras()
        if not cams:
            QMessageBox.information(self, "Multi-Câmeras", "Marque ao menos uma câmera para autenticar.")
            return
        if self._batch_worker and self._batch_worker.isRunning():
            self._batch_worker.cancel()
            self._batch_worker.wait(1000)

        pref_pid = self.combo_wall_profile.currentData()
        sub = bool(self.combo_wall_quality.currentData())
        self.btn_wall_auth.setEnabled(False)
        self.wall_prog.setRange(0, len(cams))
        self.wall_prog.setValue(0)
        self.wall_prog.setVisible(True)
        self.lbl_wall_status.setText(f"Autenticando {len(cams)} câmera(s) contra o banco...")

        self._batch_worker = RtspBatchAuthWorker(cams, preferred_profile_id=pref_pid, substream=sub, db=self.db)
        self._batch_worker.progress.connect(self._on_batch_progress)
        self._batch_worker.cam_resolved.connect(self._on_batch_cam_resolved)
        self._batch_worker.finished_all.connect(self._on_batch_finished)
        self._batch_worker.start()

    def _on_batch_progress(self, done: int, total: int, ip: str):
        self.wall_prog.setValue(done)
        self.lbl_wall_status.setText(f"Testando [{done}/{total}]: {ip}...")

    def _on_batch_cam_resolved(self, ip: str, res: Dict):
        if ip in self._wall_rows:
            self._wall_rows[ip]["res"] = res
        for r in range(self.tbl_wall.rowCount()):
            if self.tbl_wall.item(r, 0).data(Qt.UserRole) == ip:
                ok = bool(res.get("authenticated"))
                code = res.get("status_code", 0)
                st_txt = "✔ Autenticada" if ok else (f"✕ Erro {code}" if code else "Sem Resposta")
                col = self.pal["green"] if ok else (self.pal["red"] if code == 401 else self.pal["amber"])
                it_st = self.tbl_wall.item(r, 4)
                it_st.setText(st_txt)
                it_st.setForeground(QColor(col))
                self.tbl_wall.item(r, 5).setText(res.get("profile_label") or res.get("username") or "—")
                self.tbl_wall.item(r, 6).setText(res.get("masked_url") or "")
                break

    def _on_batch_finished(self, ok_count: int, total: int):
        self.btn_wall_auth.setEnabled(True)
        self.wall_prog.setVisible(False)
        self.lbl_wall_status.setText(f"Concluído: {ok_count}/{total} câmera(s) autenticada(s) e vinculadas no banco.")
        self._reload_bindings()

    def _selected_wall_entries(self) -> List[tuple]:
        sub = bool(self.combo_wall_quality.currentData())
        pref_pid = self.combo_wall_profile.currentData()
        entries = []
        for cam in self._checked_wall_cameras():
            ip = cam.get("ip", "")
            row_data = self._wall_rows.get(ip, {})
            res = row_data.get("res") or {}
            url = res.get("url") or cam.get("rtsp_url") or f"rtsp://{ip}:554/"
            if pref_pid is not None and not res.get("authenticated"):
                prof = self.db.get_profile(pref_pid)
                if prof:
                    url = inject_rtsp_credentials(url, prof["username"], prof["password"])
            url = convert_rtsp_stream_quality(url, substream=sub)
            lbl = f"{ip} — {cam.get('vendor') or cam.get('model') or 'Câmera'}"
            entries.append((lbl, url))
        return entries

    def _launch_wall(self, mode: str):
        entries = self._selected_wall_entries()
        if not entries:
            QMessageBox.information(self, "Multi-Câmeras", "Marque ao menos uma câmera na lista.")
            return
        screen = QApplication.primaryScreen()
        geo = screen.availableGeometry() if screen else None
        rect = (geo.x(), geo.y(), geo.width(), geo.height()) if geo else (0, 0, 1920, 1080)
        count, player = launch_multi_rtsp_wall(entries, screen_rect=rect, mode=mode, mute=self.chk_wall_mute.isChecked())
        if count == 0:
            from ui.vlc_install_dialog import show_vlc_install_dialog
            show_vlc_install_dialog(self, rtsp_url=entries[0][1], is_dark=self.is_dark)
        else:
            self.lbl_wall_status.setText(f"▶ {count} câmera(s) aberta(s) via {player}.")

    def _copy_wall_urls(self):
        entries = self._selected_wall_entries()
        if not entries:
            return
        QApplication.clipboard().setText("\n".join(u for _, u in entries))
        self.lbl_wall_status.setText(f"{len(entries)} URL(s) RTSP autenticada(s) copiada(s) para a área de transferência.")

    def _cleanup(self):
        if self._batch_worker and self._batch_worker.isRunning():
            self._batch_worker.cancel()
            self._batch_worker.wait(2000)

    def accept(self):
        self._cleanup()
        super().accept()

    def reject(self):
        self._cleanup()
        super().reject()

    def closeEvent(self, event):
        self._cleanup()
        super().closeEvent(event)
