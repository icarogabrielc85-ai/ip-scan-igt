#!/usr/bin/env python3
"""
VLC Installation & Helper Dialog for IP Scan IGT.
Provides 1-click automatic installation, direct download link, terminal command copy,
and RTSP stream address copying when VLC Media Player is not installed on the system.
"""

import os
import shutil
import subprocess
import sys
from typing import Optional, Set

from PyQt5.QtCore import Qt, QThread, QUrl, pyqtSignal
from PyQt5.QtGui import QDesktopServices
from PyQt5.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
)

from core.config_paths import build_clean_subprocess_env
from core.i18n import tr
from core.onvif_engine import is_ffplay_installed, launch_video_player

IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"
_ACTIVE_INSTALL_THREADS: Set[QThread] = set()


def detect_os_family() -> str:
    """Detects the operating system family (windows, debian, fedora, arch, suse, generic_linux)."""
    if IS_WINDOWS:
        return "windows"
    try:
        if os.path.exists("/etc/os-release"):
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                content = f.read().lower()
                if any(x in content for x in ["ubuntu", "debian", "mint", "pop", "kali", "tuxedo"]):
                    return "debian"
                elif any(x in content for x in ["fedora", "rhel", "centos", "rocky", "alma"]):
                    return "fedora"
                elif any(x in content for x in ["arch", "manjaro", "endeavouros"]):
                    return "arch"
                elif "suse" in content:
                    return "suse"
    except Exception:
        pass
    if shutil.which("apt") or shutil.which("apt-get"):
        return "debian"
    if shutil.which("dnf"):
        return "fedora"
    if shutil.which("pacman"):
        return "arch"
    return "generic_linux"


def get_vlc_install_command() -> str:
    """Returns the standard CLI install command for VLC based on the current OS."""
    family = detect_os_family()
    if family == "windows":
        return "winget install VideoLAN.VLC --accept-source-agreements --accept-package-agreements"
    elif family == "debian":
        return "sudo apt update && sudo apt install -y ffmpeg vlc"
    elif family == "fedora":
        return "sudo dnf install -y vlc"
    elif family == "arch":
        return "sudo pacman -Sy --noconfirm vlc"
    elif family == "suse":
        return "sudo zypper install -y vlc"
    elif shutil.which("flatpak"):
        return "flatpak install -y flathub org.videolan.VLC"
    elif shutil.which("snap"):
        return "sudo snap install vlc"
    return "sudo apt update && sudo apt install -y vlc"


def get_vlc_direct_url() -> str:
    """Returns the official VLC download page."""
    return "https://www.videolan.org/vlc/"


def launch_in_terminal(cmd_str: str) -> bool:
    """Launches command in an external interactive terminal window."""
    if IS_WINDOWS:
        try:
            subprocess.Popen(["cmd.exe", "/c", "start", "Instalar VLC", "cmd.exe", "/k", cmd_str])
            return True
        except Exception:
            return False

    terms = ["x-terminal-emulator", "konsole", "gnome-terminal", "xfce4-terminal", "xterm"]
    clean_env = build_clean_subprocess_env()
    for t in terms:
        p = shutil.which(t)
        if p:
            try:
                if "gnome-terminal" in t:
                    subprocess.Popen([p, "--", "bash", "-c", f"{cmd_str}; echo; read -p 'Pressione Enter para fechar...'"], env=clean_env, start_new_session=True)
                elif t in ("konsole", "xterm"):
                    subprocess.Popen([p, "-e", "bash", "-c", f"{cmd_str}; echo; read -p 'Pressione Enter para fechar...'"], env=clean_env, start_new_session=True)
                else:
                    subprocess.Popen([p, "-e", f"bash -c '{cmd_str}; echo; read -p \"Pressione Enter para fechar...\"'"], env=clean_env, start_new_session=True)
                return True
            except Exception:
                pass
    return False


class VlcInstallThread(QThread):
    """Background worker thread to run automatic package installation without freezing UI."""
    install_finished = pyqtSignal(bool, str)

    def run(self):
        family = detect_os_family()
        if IS_WINDOWS:
            try:
                cmd = ["winget", "install", "VideoLAN.VLC", "--accept-source-agreements", "--accept-package-agreements"]
                run_kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "text": True, "timeout": 300}
                if hasattr(subprocess, "CREATE_NO_WINDOW"):
                    run_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
                res = subprocess.run(cmd, **run_kwargs)
                if res.returncode == 0:
                    self.install_finished.emit(True, "VLC instalado com sucesso via winget!")
                else:
                    self.install_finished.emit(False, res.stderr or res.stdout or "Falha no instalador winget.")
            except Exception as e:
                self.install_finished.emit(False, str(e))
            return

        # Linux / Unix
        has_pkexec = bool(shutil.which("pkexec"))
        has_flatpak = bool(shutil.which("flatpak"))

        if family == "generic_linux" and has_flatpak:
            run_cmd = ["flatpak", "install", "-y", "flathub", "org.videolan.VLC"]
        elif not has_pkexec:
            if has_flatpak:
                run_cmd = ["flatpak", "install", "-y", "flathub", "org.videolan.VLC"]
            else:
                self.install_finished.emit(False, "pkexec_unavailable")
                return
        else:
            if family == "debian":
                run_cmd = [
                    "pkexec",
                    "bash",
                    "-c",
                    "DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y ffmpeg vlc",
                ]
            elif family == "fedora":
                run_cmd = ["pkexec", "dnf", "install", "-y", "vlc"]
            elif family == "arch":
                run_cmd = ["pkexec", "pacman", "-Sy", "--noconfirm", "vlc"]
            elif family == "suse":
                run_cmd = ["pkexec", "zypper", "install", "-y", "vlc"]
            else:
                run_cmd = ["pkexec", "apt-get", "install", "-y", "vlc"]

        try:
            res = subprocess.run(run_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300)
            if res.returncode == 0:
                self.install_finished.emit(True, "VLC instalado com sucesso!")
            else:
                err = res.stderr.strip() or res.stdout.strip() or "Instalação cancelada ou sem permissão."
                self.install_finished.emit(False, err)
        except Exception as e:
            self.install_finished.emit(False, str(e))


class VlcInstallDialog(QDialog):
    """
    Modern modal dialog offering automatic 1-click installation of VLC,
    direct download link, installation command copying, and RTSP URL copying.
    """

    def __init__(self, parent=None, rtsp_url: str = "", is_dark: bool = False):
        super().__init__(parent)
        self.rtsp_url = (rtsp_url or "").strip()
        self.is_dark = is_dark
        self.install_cmd = get_vlc_install_command()
        self._thread: Optional[VlcInstallThread] = None
        self.install_success = False

        self.setWindowTitle(tr("vlc_dialog_title"))
        self.setMinimumWidth(560)
        self.init_ui()

    def init_ui(self):
        vbox = QVBoxLayout(self)
        vbox.setContentsMargins(20, 18, 20, 18)
        vbox.setSpacing(14)

        bg_card = "#162032" if self.is_dark else "#f1f5f9"
        border_col = "#1f2937" if self.is_dark else "#cbd5e1"
        text_title = "#38bdf8" if self.is_dark else "#0369a1"
        text_desc = "#94a3b8" if self.is_dark else "#475569"

        # 1. Header Card
        hdr = QFrame()
        hdr.setStyleSheet(f"""
            QFrame {{
                background-color: {bg_card};
                border: 1px solid {border_col};
                border-radius: 8px;
                padding: 12px;
            }}
        """)
        hdr_lay = QHBoxLayout(hdr)
        hdr_lay.setContentsMargins(10, 8, 10, 8)
        hdr_lay.setSpacing(14)

        icon_lbl = QLabel("🎬")
        icon_lbl.setStyleSheet("font-size: 34px;")
        hdr_lay.addWidget(icon_lbl)

        txt_box = QVBoxLayout()
        txt_box.setSpacing(4)
        title_lbl = QLabel(tr("vlc_dialog_title"))
        title_lbl.setStyleSheet(f"font-size: 15px; font-weight: bold; color: {text_title};")
        desc_lbl = QLabel(tr("vlc_dialog_desc"))
        desc_lbl.setWordWrap(True)
        desc_lbl.setStyleSheet(f"font-size: 12px; color: {text_desc};")
        txt_box.addWidget(title_lbl)
        txt_box.addWidget(desc_lbl)
        hdr_lay.addLayout(txt_box, stretch=1)
        vbox.addWidget(hdr)

        # 2. RTSP URL Box (if provided)
        if self.rtsp_url:
            rtsp_card = QFrame()
            rtsp_card.setStyleSheet(f"""
                QFrame {{
                    background-color: {bg_card};
                    border: 1px solid {border_col};
                    border-radius: 8px;
                    padding: 8px 12px;
                }}
            """)
            rtsp_lay = QVBoxLayout(rtsp_card)
            rtsp_lay.setContentsMargins(8, 6, 8, 6)
            rtsp_lay.setSpacing(6)

            rtsp_hdr = QLabel(f"<b>{tr('vlc_rtsp_label', 'Fluxo RTSP da Câmera:')}</b>")
            rtsp_hdr.setStyleSheet(f"font-size: 12px; color: {text_title};")
            rtsp_lay.addWidget(rtsp_hdr)

            url_row = QHBoxLayout()
            url_row.setSpacing(8)
            self.txt_rtsp = QLineEdit(self.rtsp_url)
            self.txt_rtsp.setReadOnly(True)
            self.txt_rtsp.setStyleSheet(f"""
                QLineEdit {{
                    padding: 6px 8px;
                    border: 1px solid {border_col};
                    border-radius: 5px;
                    background-color: {"#0b0f17" if self.is_dark else "#ffffff"};
                    font-family: monospace;
                    font-size: 12px;
                }}
            """)
            url_row.addWidget(self.txt_rtsp, stretch=1)

            self.btn_copy_rtsp = QPushButton(tr("vlc_btn_copy_rtsp"))
            self.btn_copy_rtsp.setFixedHeight(30)
            self.btn_copy_rtsp.setStyleSheet("""
                QPushButton {
                    padding: 4px 12px;
                    border-radius: 5px;
                    font-weight: bold;
                }
            """)
            self.btn_copy_rtsp.clicked.connect(self._copy_rtsp)
            url_row.addWidget(self.btn_copy_rtsp)
            rtsp_lay.addLayout(url_row)
            vbox.addWidget(rtsp_card)

        # 3. Quick Play with FFplay (if already installed)
        if is_ffplay_installed():
            self.btn_ffplay = QPushButton(tr("vlc_btn_use_ffplay"))
            self.btn_ffplay.setFixedHeight(34)
            self.btn_ffplay.setStyleSheet("""
                QPushButton {
                    background-color: #0284c7;
                    color: #ffffff;
                    font-weight: bold;
                    border-radius: 6px;
                    font-size: 13px;
                }
                QPushButton:hover {
                    background-color: #0369a1;
                }
            """)
            self.btn_ffplay.clicked.connect(self._play_with_ffplay)
            vbox.addWidget(self.btn_ffplay)

        # 4. Action Buttons Box
        actions_box = QVBoxLayout()
        actions_box.setSpacing(8)

        self.btn_auto_install = QPushButton(tr("vlc_btn_install_auto"))
        self.btn_auto_install.setFixedHeight(38)
        self.btn_auto_install.setStyleSheet("""
            QPushButton {
                background-color: #10b981;
                color: #ffffff;
                font-weight: bold;
                font-size: 13px;
                border-radius: 6px;
            }
            QPushButton:hover {
                background-color: #059669;
            }
            QPushButton:disabled {
                background-color: #6ee7b7;
                color: #f0fdf4;
            }
        """)
        self.btn_auto_install.clicked.connect(self._start_auto_install)
        actions_box.addWidget(self.btn_auto_install)

        row_secondary = QHBoxLayout()
        row_secondary.setSpacing(8)

        self.btn_direct_link = QPushButton(tr("vlc_btn_direct_link"))
        self.btn_direct_link.setFixedHeight(34)
        self.btn_direct_link.clicked.connect(self._open_direct_link)
        row_secondary.addWidget(self.btn_direct_link)

        self.btn_copy_cmd = QPushButton(tr("vlc_btn_copy_cmd"))
        self.btn_copy_cmd.setFixedHeight(34)
        self.btn_copy_cmd.clicked.connect(self._copy_install_command)
        row_secondary.addWidget(self.btn_copy_cmd)

        actions_box.addLayout(row_secondary)
        vbox.addLayout(actions_box)

        # 5. Progress Bar and Status feedback
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(6)
        self.progress_bar.setVisible(False)
        vbox.addWidget(self.progress_bar)

        self.lbl_feedback = QLabel("")
        self.lbl_feedback.setWordWrap(True)
        self.lbl_feedback.setAlignment(Qt.AlignCenter)
        self.lbl_feedback.setStyleSheet("font-size: 12px; font-weight: bold;")
        vbox.addWidget(self.lbl_feedback)

        # 6. Post-install action button (hidden until success)
        self.btn_play_now = QPushButton(tr("vlc_btn_play_now"))
        self.btn_play_now.setFixedHeight(36)
        self.btn_play_now.setVisible(False)
        self.btn_play_now.setStyleSheet("""
            QPushButton {
                background-color: #10b981;
                color: #ffffff;
                font-weight: bold;
                border-radius: 6px;
                font-size: 13px;
            }
            QPushButton:hover {
                background-color: #059669;
            }
        """)
        self.btn_play_now.clicked.connect(self._play_now)
        vbox.addWidget(self.btn_play_now)

        # 7. Bottom Close
        bot_row = QHBoxLayout()
        bot_row.addStretch()
        self.btn_close = QPushButton(tr("vlc_btn_close", "✕ Fechar"))
        self.btn_close.setFixedWidth(100)
        self.btn_close.clicked.connect(self.accept)
        bot_row.addWidget(self.btn_close)
        vbox.addLayout(bot_row)

    def _copy_rtsp(self):
        if self.rtsp_url:
            QApplication.clipboard().setText(self.rtsp_url)
            self.lbl_feedback.setText(f"✓ {tr('vlc_rtsp_copied')}")
            self.lbl_feedback.setStyleSheet("color: #10b981; font-weight: bold; font-size: 12px;")

    def _copy_install_command(self):
        QApplication.clipboard().setText(self.install_cmd)
        self.lbl_feedback.setText(f"✓ {tr('vlc_cmd_copied')}")
        self.lbl_feedback.setStyleSheet("color: #10b981; font-weight: bold; font-size: 12px;")

    def _open_direct_link(self):
        QDesktopServices.openUrl(QUrl(get_vlc_direct_url()))
        self.lbl_feedback.setText(tr("vlc_opening_download", "Abrindo página oficial de download do VLC no navegador..."))
        self.lbl_feedback.setStyleSheet("color: #38bdf8; font-size: 12px;")

    def _play_with_ffplay(self):
        if self.rtsp_url:
            launch_video_player(self.rtsp_url, title="Câmera IP — IP Scan IGT", preferred_override="ffplay")
        self.accept()

    def _start_auto_install(self):
        self.btn_auto_install.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.lbl_feedback.setText(tr("vlc_installing"))
        self.lbl_feedback.setStyleSheet("color: #38bdf8; font-size: 12px;")

        thread = VlcInstallThread()
        self._thread = thread
        _ACTIVE_INSTALL_THREADS.add(thread)
        thread.install_finished.connect(self._on_install_finished)
        thread.finished.connect(lambda t=thread: self._cleanup_thread(t))
        thread.start()

    @staticmethod
    def _cleanup_thread(thread: QThread):
        _ACTIVE_INSTALL_THREADS.discard(thread)
        thread.deleteLater()

    def _detach_active_thread(self):
        if self._thread is not None:
            try:
                self._thread.install_finished.disconnect(self._on_install_finished)
            except Exception:
                pass
            self._thread = None

    def done(self, result: int):
        self._detach_active_thread()
        super().done(result)

    def _on_install_finished(self, success: bool, message: str):
        self.progress_bar.setVisible(False)
        self.btn_auto_install.setEnabled(True)

        if success:
            self.install_success = True
            self.lbl_feedback.setText(f"✓ {tr('vlc_install_success')}")
            self.lbl_feedback.setStyleSheet("color: #10b981; font-weight: bold; font-size: 13px;")
            self.btn_auto_install.setVisible(False)
            if self.rtsp_url:
                self.btn_play_now.setVisible(True)
                if launch_video_player(self.rtsp_url, title="Câmera IP — IP Scan IGT"):
                    self.accept()
        else:
            if message == "pkexec_unavailable":
                # Fallback to terminal
                launched = launch_in_terminal(self.install_cmd)
                if launched:
                    self.lbl_feedback.setText(
                        tr("vlc_terminal_opened", "Terminal aberto com comando de instalação. Conclua a instalação no terminal.")
                    )
                    self.lbl_feedback.setStyleSheet("color: #f59e0b; font-size: 12px;")
                else:
                    hint = tr("vlc_install_manual_hint", "Use o comando manual ou o link oficial.")
                    self.lbl_feedback.setText(f"{tr('vlc_install_failed')} {hint}")
                    self.lbl_feedback.setStyleSheet("color: #ef4444; font-size: 12px;")
            else:
                self.lbl_feedback.setText(f"{tr('vlc_install_failed')} ({message})")
                self.lbl_feedback.setStyleSheet("color: #ef4444; font-size: 12px;")

    def _play_now(self):
        if self.rtsp_url:
            launch_video_player(self.rtsp_url, title="Câmera IP — IP Scan IGT")
        self.accept()


def show_vlc_install_dialog(parent=None, rtsp_url: str = "", is_dark: bool = False) -> bool:
    """Shows the VLC installation helper dialog."""
    dlg = VlcInstallDialog(parent=parent, rtsp_url=rtsp_url, is_dark=is_dark)
    try:
        dlg.exec_()
        return dlg.install_success
    finally:
        dlg.deleteLater()
