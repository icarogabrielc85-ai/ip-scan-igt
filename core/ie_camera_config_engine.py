#!/usr/bin/env python3
"""
Motor de Configuração de Internet Explorer e Microsoft Edge (Modo IE) para Câmeras IP / DVRs / NVRs.
Integrado ao IP Scan IGT — executa com segurança tanto em Windows 10/11 (Registro, DISM, Edge)
quanto em Linux (modo somente leitura e gerenciamento do arquivo XML Schema v2).
"""

from __future__ import annotations

import ctypes
import datetime
import os
import platform
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

from PyQt5.QtCore import QThread, pyqtSignal

from core.config_paths import get_config_dir

APP_TITLE = "Configurador IE / Edge para Câmeras CFTV"
ENGINE_VERSION = "1.0.0"

EDGE_POLICY_SUBKEY = r"SOFTWARE\Policies\Microsoft\Edge"
INET_SETTINGS_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
IE_PRIVACIE_SUBKEY = r"Software\Microsoft\Internet Explorer\Safety\PrivacIE"
IE_NEW_WINDOWS_SUBKEY = r"Software\Microsoft\Internet Explorer\New Windows"

MANAGED_EDGE_POLICY_NAMES = (
    "InternetExplorerIntegrationLevel",
    "InternetExplorerIntegrationReloadInIEModeAllowed",
    "InternetExplorerModeToolbarButtonEnabled",
    "InternetExplorerIntegrationTestingAllowed",
    "InternetExplorerIntegrationLocalFileAllowed",
    "InternetExplorerIntegrationSiteList",
    "SendIntranetToInternetExplorer",
)

ACTIVEX_ZONE_DWORDS: Dict[str, int] = {
    "1001": 0,  # Baixar controles ActiveX assinados
    "1004": 0,  # Baixar controles ActiveX não assinados
    "1200": 0,  # Executar controles ActiveX e plug-ins
    "1201": 0,  # Executar script de controles ActiveX não marcados como seguros
    "1208": 0,  # Permitir ActiveX não aprovados anteriormente sem avisar
    "1209": 0,  # Permitir Scriptlets
    "120A": 0,  # Permitir ActiveX em domínios não permitidos anteriormente
    "120B": 0,  # Substituir bloqueio por domínio para ActiveX
    "1405": 0,  # Executar script de controles ActiveX marcados como seguros
    "1609": 0,  # Exibir conteúdo misto (HTTP/HTTPS)
    "1804": 0,  # Executar aplicativos e arquivos não seguros
    "2000": 0,  # Comportamento de binários e scripts
    "2201": 0,  # Avisos automáticos para controles ActiveX
    "2500": 3,  # Desabilitar Modo Protegido (3 = Desabilitado)
}

LAN_TRUSTED_RANGES: Tuple[Tuple[str, str], ...] = (
    ("CameraIE_LAN_192_168", "192.168.*.*"),
    ("CameraIE_LAN_10", "10.*.*.*"),
    ("CameraIE_LAN_172", "172.16-31.*.*"),
)

DEFAULT_CAMERA_ENTRIES: List[Dict[str, str]] = [
    {"url": "192.168.1.108", "compat_mode": "Default"},
    {"url": "192.168.1.64", "compat_mode": "Default"},
    {"url": "192.168.1.10", "compat_mode": "Default"},
    {"url": "192.168.0.10", "compat_mode": "Default"},
]

BRAND_PRESETS: Dict[str, List[Dict[str, str]]] = {
    "Intelbras / Dahua": [
        {"url": "192.168.1.108", "compat_mode": "Default"},
        {"url": "192.168.0.108", "compat_mode": "Default"},
    ],
    "Hikvision / HiLook": [
        {"url": "192.168.1.64", "compat_mode": "Default"},
        {"url": "192.168.0.64", "compat_mode": "Default"},
        {"url": "192.0.0.64", "compat_mode": "Default"},
    ],
    "Giga / JFL / Luxvision": [
        {"url": "192.168.1.10", "compat_mode": "Default"},
        {"url": "192.168.0.10", "compat_mode": "Default"},
        {"url": "192.168.1.9", "compat_mode": "Default"},
    ],
    "IPs Comuns": [
        {"url": "192.168.1.100", "compat_mode": "Default"},
        {"url": "192.168.1.200", "compat_mode": "Default"},
        {"url": "192.168.0.100", "compat_mode": "Default"},
        {"url": "192.168.15.100", "compat_mode": "Default"},
    ],
}

INSTALL_STEPS: List[Tuple[str, str]] = [
    ("backup_registry", "1. Backup de segurança do Registro do Windows"),
    ("ensure_ie_engine", "2. Verificar / instalar motor do Internet Explorer (DISM)"),
    ("write_sitelist", "3. Gerar lista local de câmeras/DVRs (Schema v2 XML)"),
    ("edge_policies", "4. Configurar Modo IE e botão na barra do Microsoft Edge"),
    ("activex_zones", "5. Liberar ActiveX, scripts e desativar Modo Protegido"),
    ("trusted_sites", "6. Adicionar redes locais (LAN) e DDNS aos Sites Confiáveis"),
    ("tls_popups", "7. Ativar TLS 1.0/1.1/1.2 e desativar Filtro ActiveX / Pop-ups"),
]

RESTORE_STEPS: List[Tuple[str, str]] = [
    ("remove_edge_policies", "1. Remover políticas de Modo IE do Microsoft Edge"),
    ("remove_trusted", "2. Remover faixas LAN e domínios gerenciados dos Sites Confiáveis"),
    ("restore_backup", "3. Restaurar backup do Registro ou padrões seguros do Windows"),
    ("verify_default", "4. Validar retorno ao estado padrão"),
]


def is_windows() -> bool:
    return sys.platform.startswith("win") or os.name == "nt"


def _win_no_window_kwargs() -> dict:
    if not is_windows():
        return {}
    kwargs: dict = {}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    kwargs["startupinfo"] = startupinfo
    return kwargs


def is_windows_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args: Optional[List[str]] = None) -> Tuple[bool, str]:
    """Solicita elevação UAC no Windows para o executável ou script atual."""
    if not is_windows():
        return False, "Elevação UAC disponível apenas no Windows."
    try:
        params: List[str] = []
        if not getattr(sys, "frozen", False):
            params.append(f'"{os.path.abspath(sys.argv[0])}"')
        for arg in (extra_args or []):
            if arg:
                params.append(f'"{arg}"' if " " in arg and not arg.startswith('"') else arg)
        arg_str = " ".join(params)
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, arg_str, None, 1
        )
        if int(rc) > 32:
            return True, "Reiniciando com privilégios de Administrador..."
        return False, f"Elevação UAC cancelada ou recusada (código {rc})."
    except Exception as exc:
        return False, f"Falha ao solicitar elevação UAC: {exc}"


def get_work_dir() -> str:
    """Retorna C:\\CameraIE no Windows ou pasta isolada dentro do config dir no Linux."""
    if is_windows():
        work_dir = r"C:\CameraIE"
    else:
        work_dir = os.path.join(get_config_dir(), "camera_ie")
    os.makedirs(work_dir, exist_ok=True)
    return work_dir


def get_xml_path() -> str:
    return os.path.join(get_work_dir(), "sites_cameras.xml")


def get_xml_file_uri() -> str:
    path = get_xml_path().replace("\\", "/")
    if not path.startswith("/"):
        return f"file:///{path}"
    return f"file://{path}"


def get_backup_root() -> str:
    path = os.path.join(get_work_dir(), "backups")
    os.makedirs(path, exist_ok=True)
    return path


def get_managed_domains_file() -> str:
    return os.path.join(get_work_dir(), "managed_domains.txt")


def normalize_camera_url(raw_url: str) -> str:
    if not raw_url:
        return ""
    cleaned = raw_url.strip()
    cleaned = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", cleaned)
    cleaned = cleaned.rstrip("/")
    return cleaned.strip()


def extract_host_from_url(norm_url: str) -> str:
    if not norm_url:
        return ""
    first_part = norm_url.split("/", 1)[0]
    m_ipv6 = re.match(r"^\[([^\]]+)\]", first_part)
    if m_ipv6:
        return m_ipv6.group(1).strip()
    return first_part.split(":", 1)[0].strip()


def _is_private_ipv4(host: str) -> bool:
    return bool(re.match(r"^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)", host))


def _is_ipv4(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))


def _indent_xml(elem: ET.Element, level: int = 0) -> None:
    indent = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = indent + "  "
        for child in elem:
            _indent_xml(child, level + 1)
        if not elem[-1].tail or not elem[-1].tail.strip():
            elem[-1].tail = indent
    elif level and (not elem.tail or not elem.tail.strip()):
        elem.tail = indent


def load_camera_site_list(xml_path: Optional[str] = None) -> Tuple[int, List[Dict[str, str]]]:
    """Lê a lista XML de câmeras (Schema v2), inicializando com padrões se não existir."""
    target = xml_path or get_xml_path()
    if not os.path.exists(target):
        entries = [dict(item) for item in DEFAULT_CAMERA_ENTRIES]
        version = save_camera_site_list(entries, xml_path=target, current_version=0)
        return version, entries

    version = 1
    entries: List[Dict[str, str]] = []
    try:
        tree = ET.parse(target)
        root = tree.getroot()
        ver_str = root.attrib.get("version", "1")
        try:
            version = int(ver_str)
        except ValueError:
            version = 1

        seen = set()
        for site_el in root.findall("site"):
            url_val = normalize_camera_url(site_el.attrib.get("url", ""))
            if not url_val or url_val.lower() in seen:
                continue
            seen.add(url_val.lower())
            compat_el = site_el.find("compat-mode")
            compat = (compat_el.text or "").strip() if compat_el is not None else "Default"
            if not compat:
                compat = "Default"
            entries.append({"url": url_val, "compat_mode": compat})
    except Exception:
        entries = [dict(item) for item in DEFAULT_CAMERA_ENTRIES]

    return version, entries


def save_camera_site_list(
    entries: List[Dict[str, str]],
    xml_path: Optional[str] = None,
    current_version: int = -1,
) -> int:
    """Salva o XML Enterprise Mode Site List Schema v2 incrementando a versão."""
    target = xml_path or get_xml_path()
    os.makedirs(os.path.dirname(target), exist_ok=True)

    if current_version < 0 and os.path.exists(target):
        try:
            existing_root = ET.parse(target).getroot()
            current_version = int(existing_root.attrib.get("version", "1"))
        except Exception:
            current_version = 1
    if current_version < 0:
        current_version = 0

    next_version = current_version + 1
    root = ET.Element("site-list", {"version": str(next_version)})

    created_by = ET.SubElement(root, "created-by")
    ET.SubElement(created_by, "tool").text = "IPScanIGT-CameraIE"
    ET.SubElement(created_by, "version").text = ENGINE_VERSION
    ET.SubElement(created_by, "date-created").text = datetime.datetime.utcnow().strftime(
        "%m/%d/%Y %H:%M:%S"
    )

    seen = set()
    for item in entries:
        norm_url = normalize_camera_url(item.get("url", ""))
        if not norm_url or norm_url.lower() in seen:
            continue
        seen.add(norm_url.lower())

        compat = (item.get("compat_mode") or "Default").strip() or "Default"
        site_el = ET.SubElement(root, "site", {"url": norm_url})
        ET.SubElement(site_el, "compat-mode").text = compat
        open_in_el = ET.SubElement(site_el, "open-in", {"allow-redirect": "true"})
        open_in_el.text = "IE11"

    _indent_xml(root)
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    with open(target, "wb") as f:
        f.write(xml_bytes)
        if not xml_bytes.endswith(b"\n"):
            f.write(b"\n")

    return next_version


def get_edge_executable() -> Optional[str]:
    if not is_windows():
        return None
    candidates = [
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def get_iexplore_executable() -> Optional[str]:
    if not is_windows():
        return None
    candidates = [
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Internet Explorer", "iexplore.exe"),
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Internet Explorer", "iexplore.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def _winreg_get_value(root_hive, subkey: str, name: str, default=None):
    if not is_windows():
        return default
    import winreg
    try:
        with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except OSError:
        return default


def _winreg_set_value(root_hive, subkey: str, name: str, value, reg_type: int) -> None:
    import winreg
    with winreg.CreateKeyEx(root_hive, subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, reg_type, value)


def _winreg_delete_value(root_hive, subkey: str, name: str) -> None:
    import winreg
    try:
        with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
    except OSError:
        pass


def _winreg_delete_tree(root_hive, subkey: str) -> None:
    import winreg
    try:
        with winreg.OpenKey(root_hive, subkey, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                    _winreg_delete_tree(root_hive, f"{subkey}\\{child}")
                except OSError:
                    break
        winreg.DeleteKey(root_hive, subkey)
    except OSError:
        pass


def get_ie_capability_status() -> Tuple[str, str]:
    """Retorna (nome_capacidade, estado) via DISM no Windows."""
    cap_name = "Browser.InternetExplorer~~~~0.0.11.0"
    if not is_windows():
        return cap_name, "N/A (Linux)"
    try:
        proc = subprocess.run(
            ["dism.exe", "/Online", "/Get-Capabilities", "/English"],
            capture_output=True,
            text=True,
            timeout=25,
            **_win_no_window_kwargs(),
        )
        m = re.search(
            r"Capability Identity\s*:\s*(Browser\.InternetExplorer[^\r\n]+)\r?\n\s*State\s*:\s*([^\r\n]+)",
            proc.stdout or "",
            flags=re.IGNORECASE,
        )
        if m:
            return m.group(1).strip(), m.group(2).strip()
    except Exception:
        pass
    return cap_name, "Desconhecido"


def get_latest_backup_dir() -> Optional[str]:
    root = get_backup_root()
    if not os.path.isdir(root):
        return None
    dirs = [
        os.path.join(root, d)
        for d in os.listdir(root)
        if os.path.isdir(os.path.join(root, d))
    ]
    if not dirs:
        return None
    dirs.sort(reverse=True)
    return dirs[0]


def get_environment_status() -> Dict[str, object]:
    """Inspeciona o ambiente atual de forma segura (Windows e Linux)."""
    xml_path = get_xml_path()
    xml_exists = os.path.exists(xml_path)
    camera_count = 0
    xml_version = 0
    if xml_exists:
        xml_version, entries = load_camera_site_list(xml_path)
        camera_count = len(entries)

    latest_backup = get_latest_backup_dir()

    if not is_windows():
        return {
            "is_windows": False,
            "os_label": f"{platform.system()} {platform.release()}",
            "is_admin": False,
            "edge_exe": None,
            "iexplore_exe": None,
            "ie_capability_name": "Browser.InternetExplorer~~~~0.0.11.0",
            "ie_capability_state": "Somente Windows 10/11",
            "edge_ie_mode_active": False,
            "edge_toolbar_button": False,
            "edge_sitelist": "",
            "activex_ready": False,
            "lan_ranges_count": 0,
            "secure_protocols": None,
            "xml_exists": xml_exists,
            "xml_version": xml_version,
            "camera_count": camera_count,
            "has_backup": bool(latest_backup),
            "latest_backup": latest_backup or "",
        }

    import winreg
    edge_exe = get_edge_executable()
    iexplore_exe = get_iexplore_executable()
    cap_name, cap_state = get_ie_capability_status()

    ie_level = _winreg_get_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationLevel", 0)
    toolbar_btn = _winreg_get_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerModeToolbarButtonEnabled", 0)
    sitelist_val = _winreg_get_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationSiteList", "")

    z1_1200 = _winreg_get_value(winreg.HKEY_CURRENT_USER, rf"{INET_SETTINGS_SUBKEY}\Zones\1", "1200", None)
    z2_1200 = _winreg_get_value(winreg.HKEY_CURRENT_USER, rf"{INET_SETTINGS_SUBKEY}\Zones\2", "1200", None)
    z2_2500 = _winreg_get_value(winreg.HKEY_CURRENT_USER, rf"{INET_SETTINGS_SUBKEY}\Zones\2", "2500", None)
    activex_ready = (z1_1200 == 0 and z2_1200 == 0 and z2_2500 == 3)

    lan_count = 0
    for key_name, _ in LAN_TRUSTED_RANGES:
        rng = _winreg_get_value(
            winreg.HKEY_CURRENT_USER,
            rf"{INET_SETTINGS_SUBKEY}\ZoneMap\Ranges\{key_name}",
            ":Range",
            None,
        )
        if rng:
            lan_count += 1

    secure_proto = _winreg_get_value(winreg.HKEY_CURRENT_USER, INET_SETTINGS_SUBKEY, "SecureProtocols", None)

    return {
        "is_windows": True,
        "os_label": f"Windows {platform.release()} ({platform.version()})",
        "is_admin": is_windows_admin(),
        "edge_exe": edge_exe,
        "iexplore_exe": iexplore_exe,
        "ie_capability_name": cap_name,
        "ie_capability_state": cap_state,
        "edge_ie_mode_active": (ie_level == 1),
        "edge_toolbar_button": (toolbar_btn == 1),
        "edge_sitelist": sitelist_val or "",
        "activex_ready": activex_ready,
        "lan_ranges_count": lan_count,
        "secure_protocols": secure_proto,
        "xml_exists": xml_exists,
        "xml_version": xml_version,
        "camera_count": camera_count,
        "has_backup": bool(latest_backup),
        "latest_backup": latest_backup or "",
    }


def restart_microsoft_edge(url: str = "edge://compat/enterprise") -> Tuple[bool, str]:
    if not is_windows():
        return False, "Reinício do Microsoft Edge disponível apenas no Windows."
    edge_exe = get_edge_executable()
    if not edge_exe:
        return False, "Microsoft Edge (msedge.exe) não encontrado neste computador."
    try:
        subprocess.run(
            ["taskkill.exe", "/F", "/IM", "msedge.exe"],
            capture_output=True,
            text=True,
            timeout=10,
            **_win_no_window_kwargs(),
        )
        time.sleep(1.0)
        subprocess.Popen([edge_exe, url], **_win_no_window_kwargs())
        return True, f"Microsoft Edge reiniciado em {url}."
    except Exception as exc:
        return False, f"Falha ao reiniciar Microsoft Edge: {exc}"


# ==============================================================================
# Passos de Instalação e Restauração (Windows)
# ==============================================================================
def _step_backup_registry() -> Tuple[str, str]:
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = os.path.join(get_backup_root(), stamp)
    os.makedirs(backup_dir, exist_ok=True)

    exports = [
        (r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "edge_policies.reg"),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings", "internet_settings.reg"),
        (r"HKCU\Software\Microsoft\Internet Explorer", "internet_explorer.reg"),
    ]
    saved = 0
    for key_path, filename in exports:
        out_file = os.path.join(backup_dir, filename)
        proc = subprocess.run(
            ["reg.exe", "export", key_path, out_file, "/y"],
            capture_output=True,
            text=True,
            timeout=20,
            **_win_no_window_kwargs(),
        )
        if proc.returncode == 0 and os.path.isfile(out_file):
            saved += 1

    return "OK", f"Backup salvo em {backup_dir} ({saved} arquivo(s) .reg)"


def _step_ensure_ie_engine() -> Tuple[str, str]:
    cap_name, state = get_ie_capability_status()
    if state.lower() == "installed":
        return "OK", f"Motor IE já instalado ({cap_name})"

    proc = subprocess.run(
        ["dism.exe", "/Online", "/Add-Capability", f"/CapabilityName:{cap_name}"],
        capture_output=True,
        text=True,
        timeout=300,
        **_win_no_window_kwargs(),
    )
    if proc.returncode == 0:
        return "OK", f"Motor IE instalado com sucesso ({cap_name})"
    if proc.returncode == 3010:
        return "AVISO", "Motor IE instalado; reinicie o Windows ao finalizar"
    return (
        "AVISO",
        f"DISM retornou código {proc.returncode} (verifique Windows Update / internet; políticas do Edge ainda serão aplicadas)",
    )


def _step_write_sitelist(entries: Optional[List[Dict[str, str]]]) -> Tuple[str, str]:
    if entries is None:
        _, entries = load_camera_site_list()
    version = save_camera_site_list(entries)
    return "OK", f"Lista XML v{version} gravada com {len(entries)} endereço(s)"


def _step_configure_edge_policies(send_intranet_to_ie: bool = False) -> Tuple[str, str]:
    import winreg
    _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationLevel", 1, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationReloadInIEModeAllowed", 1, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerModeToolbarButtonEnabled", 1, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationTestingAllowed", 1, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationLocalFileAllowed", 1, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "InternetExplorerIntegrationSiteList", get_xml_file_uri(), winreg.REG_SZ)

    if send_intranet_to_ie:
        _winreg_set_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "SendIntranetToInternetExplorer", 1, winreg.REG_DWORD)
    else:
        _winreg_delete_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, "SendIntranetToInternetExplorer")

    return "OK", f"Políticas do Edge gravadas (SiteList: {get_xml_file_uri()})"


def _step_configure_activex_zones(include_zone3_internet: bool = False) -> Tuple[str, str]:
    import winreg
    zones = [1, 2]
    if include_zone3_internet:
        zones.append(3)

    for z in zones:
        subkey = rf"{INET_SETTINGS_SUBKEY}\Zones\{z}"
        for dword_name, dword_val in ACTIVEX_ZONE_DWORDS.items():
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, dword_name, dword_val, winreg.REG_DWORD)
        if z == 2:
            cur_flags = int(_winreg_get_value(winreg.HKEY_CURRENT_USER, subkey, "Flags", 67) or 67)
            new_flags = cur_flags & (~4)
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "Flags", new_flags, winreg.REG_DWORD)

    return "OK", f"ActiveX liberado e Modo Protegido desativado nas Zonas {', '.join(map(str, zones))}"


def _step_configure_trusted_sites(entries: Optional[List[Dict[str, str]]]) -> Tuple[str, str]:
    import winreg
    for key_name, cidr_mask in LAN_TRUSTED_RANGES:
        subkey = rf"{INET_SETTINGS_SUBKEY}\ZoneMap\Ranges\{key_name}"
        _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, ":Range", cidr_mask, winreg.REG_SZ)
        _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "http", 2, winreg.REG_DWORD)
        _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "https", 2, winreg.REG_DWORD)

    if entries is None:
        _, entries = load_camera_site_list()

    domains_file = get_managed_domains_file()
    managed_domains = set()
    if os.path.isfile(domains_file):
        with open(domains_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    managed_domains.add(line.strip())

    extra_count = 0
    for item in entries:
        host = extract_host_from_url(normalize_camera_url(item.get("url", "")))
        if not host or _is_private_ipv4(host):
            continue
        if _is_ipv4(host):
            key_name = "CameraIE_Host_" + host.replace(".", "_")
            subkey = rf"{INET_SETTINGS_SUBKEY}\ZoneMap\Ranges\{key_name}"
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, ":Range", host, winreg.REG_SZ)
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "http", 2, winreg.REG_DWORD)
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "https", 2, winreg.REG_DWORD)
            extra_count += 1
        else:
            subkey = rf"{INET_SETTINGS_SUBKEY}\ZoneMap\Domains\{host}"
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "http", 2, winreg.REG_DWORD)
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "https", 2, winreg.REG_DWORD)
            managed_domains.add(host)
            extra_count += 1

    if managed_domains:
        with open(domains_file, "w", encoding="utf-8") as f:
            for dom in sorted(managed_domains):
                f.write(dom + "\n")

    return "OK", f"3 faixas LAN + {extra_count} host(s) externo(s)/DDNS confiáveis"


def _step_configure_tls_and_popups() -> Tuple[str, str]:
    import winreg
    cur_proto = int(_winreg_get_value(winreg.HKEY_CURRENT_USER, INET_SETTINGS_SUBKEY, "SecureProtocols", 0x0800) or 0x0800)
    new_proto = cur_proto | 0x0A80
    _winreg_set_value(winreg.HKEY_CURRENT_USER, INET_SETTINGS_SUBKEY, "SecureProtocols", new_proto, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_CURRENT_USER, IE_PRIVACIE_SUBKEY, "StartMode", 0, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_CURRENT_USER, IE_NEW_WINDOWS_SUBKEY, "PopupMgr", "no", winreg.REG_SZ)
    return "OK", f"SecureProtocols=0x{new_proto:04X} (TLS 1.0/1.1/1.2) | Filtro ActiveX e Pop-ups desativados"


def _step_remove_edge_policies() -> Tuple[str, str]:
    import winreg
    for name in MANAGED_EDGE_POLICY_NAMES:
        _winreg_delete_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, name)
    return "OK", "Políticas de Modo IE removidas de HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge"


def _step_remove_trusted_entries() -> Tuple[str, str]:
    import winreg
    ranges_subkey = rf"{INET_SETTINGS_SUBKEY}\ZoneMap\Ranges"
    removed_ranges = 0
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ranges_subkey, 0, winreg.KEY_READ) as key:
            subkeys = []
            idx = 0
            while True:
                try:
                    subkeys.append(winreg.EnumKey(key, idx))
                    idx += 1
                except OSError:
                    break
        for child in subkeys:
            if child.startswith("CameraIE_"):
                _winreg_delete_tree(winreg.HKEY_CURRENT_USER, rf"{ranges_subkey}\{child}")
                removed_ranges += 1
    except OSError:
        pass

    removed_domains = 0
    domains_file = get_managed_domains_file()
    if os.path.isfile(domains_file):
        with open(domains_file, "r", encoding="utf-8") as f:
            for line in f:
                dom = line.strip()
                if dom:
                    _winreg_delete_tree(winreg.HKEY_CURRENT_USER, rf"{INET_SETTINGS_SUBKEY}\ZoneMap\Domains\{dom}")
                    removed_domains += 1
        try:
            os.remove(domains_file)
        except OSError:
            pass

    return "OK", f"Removidas {removed_ranges} faixa(s) CameraIE_* e {removed_domains} domínio(s) DDNS"


def _step_restore_registry_backup() -> Tuple[str, str]:
    import winreg
    latest_dir = get_latest_backup_dir()
    if latest_dir:
        imported = 0
        for fname in sorted(os.listdir(latest_dir)):
            if fname.lower().endswith(".reg"):
                fpath = os.path.join(latest_dir, fname)
                proc = subprocess.run(
                    ["reg.exe", "import", fpath],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    **_win_no_window_kwargs(),
                )
                if proc.returncode == 0:
                    imported += 1
        # Garante remoção das políticas gerenciadas mesmo se edge_policies.reg não existia originalmente
        for name in MANAGED_EDGE_POLICY_NAMES:
            _winreg_delete_value(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, name)
        return "OK", f"Backup restaurado ({imported} arquivo(s) .reg de {latest_dir})"

    # Fallback seguro se não houver pasta de backup
    for z in (1, 2):
        subkey = rf"{INET_SETTINGS_SUBKEY}\Zones\{z}"
        _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "2500", 0, winreg.REG_DWORD)
        if z == 2:
            cur_flags = int(_winreg_get_value(winreg.HKEY_CURRENT_USER, subkey, "Flags", 67) or 67)
            _winreg_set_value(winreg.HKEY_CURRENT_USER, subkey, "Flags", cur_flags | 4, winreg.REG_DWORD)
    _winreg_set_value(winreg.HKEY_CURRENT_USER, IE_NEW_WINDOWS_SUBKEY, "PopupMgr", "yes", winreg.REG_SZ)
    return "OK", "Padrões seguros do Windows restaurados (sem backup prévio encontrado)"


def _step_verify_default_state() -> Tuple[str, str]:
    status = get_environment_status()
    if not status.get("edge_ie_mode_active"):
        return "OK", "Edge e configurações de segurança retornaram ao padrão"
    return "AVISO", "Política do Edge ainda presente; reinicie o Microsoft Edge"


class IeCameraConfigWorker(QThread):
    """Worker assíncrono para instalar ou restaurar padrões exibindo progresso passo a passo."""

    step_updated = pyqtSignal(int, str, str)
    progress_changed = pyqtSignal(int, str)
    log_line = pyqtSignal(str, str)
    finished_operation = pyqtSignal(bool, str)

    def __init__(
        self,
        mode: str = "install",
        entries: Optional[List[Dict[str, str]]] = None,
        send_intranet_to_ie: bool = False,
        include_zone3_internet: bool = False,
        parent=None,
    ):
        super().__init__(parent)
        self.mode = mode
        self.entries = entries
        self.send_intranet_to_ie = send_intranet_to_ie
        self.include_zone3_internet = include_zone3_internet

    def run(self) -> None:
        if not is_windows():
            self.log_line.emit("AVISO", "Execução de Registro/DISM disponível apenas no Windows 10/11.")
            self.progress_changed.emit(100, "Ambiente Linux: apenas gerenciamento do XML disponível.")
            self.finished_operation.emit(False, "Operação disponível apenas no Windows 10/11.")
            return

        if not is_windows_admin():
            self.log_line.emit("ERRO", "Privilégios de Administrador necessários para gravar políticas em HKLM.")
            self.finished_operation.emit(False, "Execute o programa como Administrador.")
            return

        if self.mode == "restore":
            steps = [
                ("Removendo políticas do Microsoft Edge...", _step_remove_edge_policies),
                ("Limpando Sites Confiáveis do CameraIE...", _step_remove_trusted_entries),
                ("Restaurando backup do Registro...", _step_restore_registry_backup),
                ("Verificando estado padrão...", _step_verify_default_state),
            ]
        else:
            steps = [
                ("Criando backup de segurança do Registro...", _step_backup_registry),
                ("Verificando / instalando motor Internet Explorer...", _step_ensure_ie_engine),
                ("Gerando lista local XML de câmeras...", lambda: _step_write_sitelist(self.entries)),
                ("Aplicando políticas de Modo IE no Edge...", lambda: _step_configure_edge_policies(self.send_intranet_to_ie)),
                ("Liberando ActiveX e desativando Modo Protegido...", lambda: _step_configure_activex_zones(self.include_zone3_internet)),
                ("Adicionando redes LAN e DDNS aos Sites Confiáveis...", lambda: _step_configure_trusted_sites(self.entries)),
                ("Configurando TLS 1.0/1.1/1.2 e bloqueador de pop-ups...", _step_configure_tls_and_popups),
            ]

        total = len(steps)
        had_error = False
        had_warning = False

        for idx, (label, fn) in enumerate(steps):
            pct_start = int((idx / total) * 100)
            self.progress_changed.emit(pct_start, label)
            self.step_updated.emit(idx, "RUNNING", label)
            self.log_line.emit("INFO", label)

            try:
                status, detail = fn()
                if status == "AVISO":
                    had_warning = True
                elif status == "ERRO":
                    had_error = True
                self.step_updated.emit(idx, status, detail)
                self.log_line.emit(status, detail)
            except Exception as exc:
                had_error = True
                msg = f"Falha: {exc}"
                self.step_updated.emit(idx, "ERRO", msg)
                self.log_line.emit("ERRO", msg)

            pct_done = int(((idx + 1) / total) * 100)
            self.progress_changed.emit(pct_done, label)

        if had_error:
            summary = "Concluído com erros. Verifique o Log Técnico."
            self.finished_operation.emit(False, summary)
        elif self.mode == "restore":
            summary = "Configurações padrão (Default) restauradas! Reinicie o Microsoft Edge."
            self.finished_operation.emit(True, summary)
        elif had_warning:
            summary = "Configuração aplicada com avisos. Reinicie o Microsoft Edge para testar."
            self.finished_operation.emit(True, summary)
        else:
            summary = "Instalação e configuração concluídas com 100% de sucesso! Reinicie o Microsoft Edge."
            self.finished_operation.emit(True, summary)
