# -*- mode: python ; coding: utf-8 -*-

import glob
import os
import sys

block_cipher = None
ROOT = os.path.abspath(os.path.join(SPECPATH, '..'))

added_files = [
    (os.path.join(ROOT, 'assets', 'icon.png'), 'assets'),
    (os.path.join(ROOT, 'assets', 'icon.ico'), 'assets'),
]

# Coleta explícita das DLLs do Python e do Visual C++ Runtime / Universal CRT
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
    [os.path.join(ROOT, 'tools', 'camera_ie_configurator.py')],
    pathex=[ROOT],
    binaries=extra_binaries,
    datas=added_files,
    hiddenimports=[
        'PyQt5',
        'PyQt5.QtCore',
        'PyQt5.QtGui',
        'PyQt5.QtWidgets',
        'core',
        'core.config_paths',
        'core.version',
        'core.ie_camera_config_engine',
        'ui',
        'ui.ie_camera_config_dialog',
        'ctypes',
        'subprocess',
        'xml.etree.ElementTree',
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
    name='CameraIE_Configurador_IGT',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    uac_admin=True,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=os.path.join(ROOT, 'assets', 'icon.ico'),
)
