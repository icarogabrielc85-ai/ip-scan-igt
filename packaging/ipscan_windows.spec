# -*- mode: python ; coding: utf-8 -*-

import glob
import os
import sys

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

# Coleta explícita das DLLs do Python e do Visual C++ Runtime / Universal CRT (evita erro "Failed to load Python DLL")
extra_binaries = []
if sys.platform.startswith('win'):
    search_dirs = [
        sys.base_prefix,
        sys.prefix,
        os.path.join(sys.base_prefix, 'DLLs'),
        os.path.join(sys.base_prefix, 'Library', 'bin'),
        os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'),
        os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'downlevel'),
    ]
    dll_patterns = [
        'python3*.dll',
        'vcruntime140*.dll',
        'msvcp140*.dll',
        'concrt140*.dll',
        'vccorlib140*.dll',
        'ucrtbase*.dll',
        'api-ms-win-crt-*.dll',
    ]
    seen_dlls = set()
    for d in search_dirs:
        if not d or not os.path.isdir(d):
            continue
        for pat in dll_patterns:
            for dll_path in glob.glob(os.path.join(d, pat)):
                dll_name = os.path.basename(dll_path).lower()
                if dll_name not in seen_dlls and os.path.isfile(dll_path):
                    seen_dlls.add(dll_name)
                    extra_binaries.append((dll_path, '.'))

a = Analysis(
    [os.path.join(ROOT, 'main.py')],
    pathex=[ROOT],
    binaries=extra_binaries,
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
        'core.dhcp_detector_engine',
        'core.nic_hardware_engine',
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
        'ui.dhcp_detector_dialog',
        'ui.nic_hardware_dialog',
        'ui.system_doctor_dialog',
        'ui.manual_dialog',
        'sqlite3',
        'ctypes',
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

# 1) Executável Portátil Standalone (dist/IPScanIGT.exe) sem compressão UPX
exe_portable = EXE(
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
    icon=os.path.join(ROOT, 'assets', 'icon.ico'),
)

# 2) Bundle de Diretório Nativo (dist/IPScanIGT_dir/) para o Instalador Inno Setup
exe_dir = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='IPScanIGT',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    contents_directory='.',
    icon=os.path.join(ROOT, 'assets', 'icon.ico'),
)

coll = COLLECT(
    exe_dir,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='IPScanIGT_dir',
)
