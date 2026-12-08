#!/usr/bin/env python3
"""
Config Paths Utility for IP Scan IGT.
Provides standard, cross-platform configuration and data storage paths:
- Windows: %APPDATA%\\IPScanIGT (e.g. C:\\Users\\<User>\\AppData\\Roaming\\IPScanIGT)
- Linux: ~/.config/ipscan-igt (with seamless backwards-compatible fallback to ~/.config/linux-ipscan)
"""
import os
import shutil
import sys

IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"


def get_project_root() -> str:
    """
    Retorna o diretório raiz do projeto (ou o diretório temporário _MEIPASS em builds PyInstaller).
    """
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    # Este arquivo reside em <root>/core/config_paths.py -> sobe dois níveis até <root>
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build_clean_subprocess_env() -> dict:
    """
    Returns a sanitized copy of os.environ for launching external binaries (VLC, FFplay,
    terminals, or restarting the frozen PyInstaller binary) without inheriting _MEIPASS
    library/Qt plugin overrides.
    """
    env = os.environ.copy()
    meipass = getattr(sys, "_MEIPASS", "") or env.get("_MEIPASS2", "") or env.get("_MEIPASS", "")

    def _is_meipass_entry(entry: str) -> bool:
        if not entry:
            return False
        norm_entry = os.path.abspath(entry)
        if meipass:
            norm_mei = os.path.abspath(meipass)
            if norm_entry == norm_mei or norm_entry.startswith(norm_mei + os.sep):
                return True
        return any(part.startswith("_MEI") for part in norm_entry.replace("\\", "/").split("/"))

    for var, orig_var in (("LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG"), ("LIBPATH", "LIBPATH_ORIG")):
        if orig_var in env:
            orig_val = env.pop(orig_var)
            if orig_val:
                env[var] = orig_val
            else:
                env.pop(var, None)
        elif var in env:
            kept = [p for p in env[var].split(os.pathsep) if not _is_meipass_entry(p)]
            if kept:
                env[var] = os.pathsep.join(kept)
            else:
                env.pop(var, None)

    for key in (
        "_MEIPASS",
        "_MEIPASS2",
        "QT_PLUGIN_PATH",
        "QT_QPA_PLATFORM_PLUGIN_PATH",
        "QML2_IMPORT_PATH",
        "PYTHONHOME",
        "PYTHONPATH",
    ):
        val = env.get(key)
        if not val:
            continue
        if key in ("_MEIPASS", "_MEIPASS2") or any(_is_meipass_entry(p) for p in val.split(os.pathsep)):
            env.pop(key, None)

    return env


def get_resource_path(filename: str) -> str:
    """
    Resolve o caminho absoluto de um asset/recurso do projeto, priorizando assets/<filename>
    e mantendo fallback para a raiz (compatibilidade com empacotamentos legados).
    """
    root = get_project_root()
    assets_candidate = os.path.join(root, "assets", filename)
    if os.path.exists(assets_candidate):
        return assets_candidate
    root_candidate = os.path.join(root, filename)
    if os.path.exists(root_candidate):
        return root_candidate
    return assets_candidate


def get_config_dir() -> str:
    """
    Retorna o diretório de dados/configuração adequado para o sistema operacional:
    - No Windows: %APPDATA%\\IPScanIGT
    - No Linux / Unix: ~/.config/linux-ipscan (ou ~/.config/ipscan-igt)
    Garante a criação do diretório e a migração de configurações legadas.
    """
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        if appdata:
            base_dir = os.path.join(appdata, "IPScanIGT")
        else:
            base_dir = os.path.expanduser("~/AppData/Roaming/IPScanIGT")
    else:
        # No Linux, prioriza ~/.config/linux-ipscan se já existir por retrocompatibilidade
        legacy_dir = os.path.expanduser("~/.config/linux-ipscan")
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if os.path.exists(legacy_dir):
            base_dir = legacy_dir
        elif xdg_config:
            base_dir = os.path.join(xdg_config, "ipscan-igt")
        else:
            base_dir = os.path.expanduser("~/.config/ipscan-igt")

    try:
        os.makedirs(base_dir, exist_ok=True)
    except Exception:
        pass

    # Migração automática no Windows caso existam arquivos salvos no formato antigo ~/.config/
    if IS_WINDOWS:
        for legacy_candidate in [
            os.path.expanduser("~/.config/linux-ipscan"),
            os.path.expanduser("~/.config/ipscan-igt"),
        ]:
            if os.path.exists(legacy_candidate) and os.path.abspath(legacy_candidate) != os.path.abspath(base_dir):
                try:
                    for item in os.listdir(legacy_candidate):
                        src = os.path.join(legacy_candidate, item)
                        dst = os.path.join(base_dir, item)
                        if not os.path.exists(dst) and os.path.isfile(src):
                            shutil.copy2(src, dst)
                except Exception:
                    pass

    return base_dir


def get_config_file(filename: str) -> str:
    """
    Retorna o caminho absoluto de um arquivo de configuração dentro do diretório oficial.
    Se o arquivo não existir no diretório oficial mas existir em local legado, copia automaticamente.
    """
    target_dir = get_config_dir()
    target_path = os.path.join(target_dir, filename)

    if not os.path.exists(target_path):
        for alt_dir in [
            os.path.expanduser("~/.config/ipscan-igt"),
            os.path.expanduser("~/.config/linux-ipscan"),
        ]:
            alt_path = os.path.join(alt_dir, filename)
            if os.path.exists(alt_path) and os.path.isfile(alt_path):
                try:
                    shutil.copy2(alt_path, target_path)
                    break
                except Exception:
                    return alt_path

    return target_path
