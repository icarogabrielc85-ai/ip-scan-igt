#!/usr/bin/env python3
"""
Entry point standalone para o executável Windows CameraIE_Configurador_IGT.exe.
"""

from __future__ import annotations

import argparse
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from PyQt5.QtWidgets import QApplication

from ui.ie_camera_config_dialog import IeCameraConfigDialog


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Configurador IE & Edge (Modo IE) para Câmeras IP, DVRs e NVRs — IP Scan IGT"
    )
    parser.add_argument(
        "--light",
        action="store_true",
        help="Abre a interface no tema claro industrial.",
    )
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setApplicationName("CameraIE Configurador IGT")
    dlg = IeCameraConfigDialog(standalone=True, is_dark=not args.light)
    dlg.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
