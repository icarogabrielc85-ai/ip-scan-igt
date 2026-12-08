# -*- mode: python ; coding: utf-8 -*-

import os

block_cipher = None
ROOT = os.path.abspath(os.path.join(SPECPATH, '..'))

added_files = [
    (os.path.join(ROOT, 'assets', 'mac-vendors.txt'), 'assets'),
    (os.path.join(ROOT, 'assets', 'icon.png'), 'assets'),
    (os.path.join(ROOT, 'assets', 'icon.ico'), 'assets'),
]
try:
    from PyInstaller.utils.hooks import collect_data_files
    added_files += collect_data_files('certifi')
except Exception:
    pass

a = Analysis(
    [os.path.join(ROOT, 'main.py')],
    pathex=[ROOT],
    binaries=[],
    datas=added_files,
    hiddenimports=[
        'PyQt5',
        'PyQt5.QtCore',
        'PyQt5.QtGui',
        'PyQt5.QtWidgets',
        'PyQt5.QtPrintSupport',
        'psutil',
        'core',
        'core.config_paths',
        'core.version',
        'core.i18n',
        'core.oui_db',
        'core.scanner_engine',
        'core.onvif_engine',
        'core.nmap_engine',
        'core.nmap_scripts_db',
        'core.nmap_scripts_i18n',
        'core.snmp_engine',
        'core.cve_engine',
        'core.watchdog_engine',
        'core.network_guard_engine',
        'core.snapshot_engine',
        'core.upnp_engine',
        'core.lldp_engine',
        'core.cable_diagnostic_engine',
        'core.wifi_diagnostic_engine',
        'core.cctv_discovery_engine',
        'core.cctv_maintenance_engine',
        'core.ie_camera_config_engine',
        'core.updater_engine',
        'core.speed_test_engine',
        'core.rtsp_credentials_db',
        'ui',
        'ui.ui_theme',
        'ui.topology_widget',
        'ui.switch_visual_widget',
        'ui.interface_dialog',
        'ui.internet_test_dialog',
        'ui.nmap_dialog',
        'ui.lldp_dialog',
        'ui.cable_diagnostic_dialog',
        'ui.wifi_diagnostic_dialog',
        'ui.wifi_spectrum_widget',
        'ui.cctv_discovery_dialog',
        'ui.ie_camera_config_dialog',
        'ui.traceroute_dialog',
        'ui.ssh_dialog',
        'ui.video_config_dialog',
        'ui.vlc_install_dialog',
        'ui.rtsp_credentials_dialog',
        'ui.system_doctor_dialog',
        'ui.manual_dialog',
        'sqlite3',
        'ssl',
        'certifi',
        'socket',
        'subprocess',
        'xml.etree.ElementTree',
        'urllib.request',
        'urllib.parse',
        'concurrent.futures',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'scipy', 'numpy', 'test', 'unittest'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='IPScanIGT',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=os.path.join(ROOT, 'assets', 'icon.png'),
)
