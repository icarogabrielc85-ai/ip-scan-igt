#!/usr/bin/env python3
"""
Motor de Manutenção e Recuperação CFTV — IP Scan IGT.

Implementa operações reais sobre câmeras IP, DVRs e NVRs:
- Reset completo via ISAPI (mode=full) e Reset básico via ISAPI (mode=basic)
- Reset via ONVIF (tds:SetSystemFactoryDefault Soft / Hard com WS-Security)
- Alteração de IP via Multicast SADP por endereço MAC (mesmo em outra sub-rede)
- Recuperação oficial de senha via protocolo SADP (consulta EncryptString, exportação XML/dossiê e aplicação de código)
- Guias técnicos estruturados de Reset ou Regravação via Hardware (botão, jumpers, TFTP, SPI/UART)
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

from PyQt5.QtCore import QThread, pyqtSignal

from core.cctv_discovery_engine import (
    SADP_MCAST_IP,
    SADP_PORT,
    CctvDevice,
    _create_udp_discovery_socket,
    normalize_mac,
)


@dataclass
class CameraOpResult:
    ok: bool
    protocol: str
    operation: str
    status_code: int = 0
    message: str = ""
    raw_response: str = ""
    extra: Dict[str, str] = field(default_factory=dict)


HARDWARE_RECOVERY_GUIDES: Dict[str, dict] = {
    "Hikvision / HiLook": {
        "default_hold_seconds": 15,
        "tftp_pc_ip": "192.0.0.128",
        "physical_button_steps": [
            "Desconecte a alimentação (12V ou cabo PoE) da câmera.",
            "Localize o botão RESET (tampa lateral/inferior vedada ou próximo ao slot microSD).",
            "Pressione e MANTENHA o botão RESET pressionado enquanto reconecta a energia.",
            "Continue segurando por 15 a 20 segundos até os LEDs piscarem ou o IR reiniciar.",
            "Solte o botão e aguarde 60–90 segundos para a câmera subir no IP padrão (192.0.0.64 ou DHCP).",
        ],
        "board_jumper_steps": [
            "Com o equipamento totalmente desligado da energia, abra a carcaça observando proteção antiestática (ESD).",
            "Procure na PCB por dois pads/pinos serigrafados como RST, RESET, J1 ou GND+KEY.",
            "Feche curto entre os pads de RESET com pinça metálica ou jumper antes de energizar.",
            "Ligue a alimentação mantendo o curto por 15 segundos e remova o jumper em seguida.",
        ],
        "tftp_recovery_steps": [
            "Configure a placa de rede Ethernet do PC para IP fixo 192.0.0.128 / Máscara 255.255.255.0.",
            "Conecte o cabo de rede diretamente entre o PC e a câmera (ou switch isolado sem servidor DHCP).",
            "Inicie o servidor TFTP oficial da Hikvision apontando para o arquivo digicap.dav compatível com o modelo.",
            "Reinicie a câmera: nos primeiros 3 segundos do bootloader ela buscará digicap.dav no IP 192.0.0.128.",
            "Aguarde o log 'Completed file transmit' e aguarde 3–5 minutos sem desligar até o reboot completo.",
        ],
        "spi_uart_steps": [
            "Checklist obrigatório: fotografe a placa, anote modelo exato e faça BACKUP completo da memória SPI Flash original antes de apagar/gravar!",
            "UART Serial (3.3V TTL — nunca 5V): conecte TX/RX/GND no header J1/UART (115200 8N1) para acessar U-Boot e comandos 'update' / 'eraseenv'.",
            "Regravação SPI Flash (SOIC-8 / WSON-8, ex.: W25Q128 / GD25Q128): remova ou use pinça SOIC8 com programador CH341A/RT809F em 3.3V.",
            "Sempre valide a leitura (Read + Verify x2) para preservar partição de MAC, número de série e calibração de sensor.",
        ],
    },
    "Intelbras / Dahua": {
        "default_hold_seconds": 15,
        "tftp_pc_ip": "192.168.254.254",
        "physical_button_steps": [
            "Localize o micro-botão RESET na placa principal ou no rabicho do cabo (modelos mais novos possuem tampa inferior).",
            "Com a câmera ou DVR ligado e já inicializado, pressione e segure o botão RESET por 10 a 15 segundos.",
            "Em câmeras dome/bullet sem botão externo, desligue a energia, segure o botão interno e ligue mantendo por 15 segundos.",
            "Aguarde o reinício automático (IP padrão Intelbras/Dahua: 192.168.1.108 ou DHCP).",
        ],
        "board_jumper_steps": [
            "Desligue completamente o equipamento da fonte/PoE.",
            "Nos gravadores DVR/NVR Intelbras antigos e câmeras VIP, localize os pads J1 / RESET / SW1 ou bateria CR2032.",
            "Para zerar apenas RTC/configs auxiliares em DVRs: remova a bateria e feche curto no pad RST_CMOS por 10s (não apaga senha em firmwares atuais).",
            "Para reset de fábrica em câmeras sem botão soldado: feche curto nos 2 pads marcados RESET por 15s com a placa energizada.",
        ],
        "tftp_recovery_steps": [
            "Defina o IP fixo do PC para 192.168.254.254 / Máscara 255.255.255.0 (porta padrão do bootloader Dahua/Intelbras).",
            "Disponibilize o firmware oficial descompactado (.bin / update.img / commands.txt) no servidor TFTP raiz.",
            "Ligue a câmera conectada direto ao PC; o U-Boot buscará automaticamente o arquivo em 192.168.254.254.",
            "Não interrompa a alimentação durante a gravação da flash.",
        ],
        "spi_uart_steps": [
            "Checklist obrigatório: faça DUMP completo da SPI NOR/NAND Flash original antes de qualquer gravação!",
            "UART (3.3V TTL, 115200 bps): interrompa o U-Boot pressionando '*' ou 'Enter' e utilize 'run dr' / 'run dk' / 'tftp' conforme o mapa de partições.",
            "Regravação direta em bancada (SPI Flash): grave apenas um dump compatível com o modelo/revisão de placa exatos e mantenha o MAC/Serial originais.",
        ],
    },
    "Giga / JFL / Luxvision / XM (Xiongmai)": {
        "default_hold_seconds": 10,
        "tftp_pc_ip": "192.168.1.107",
        "physical_button_steps": [
            "Pressione o botão RESET no cabo ou na placa com a câmera energizada por 10 segundos.",
            "Observe o relé do filtro IR clicar ou os LEDs de rede apagarem e acenderem.",
            "Após reiniciar, tente acesso pelo IP padrão (192.168.1.10 ou 192.168.1.9) via Modo IE.",
        ],
        "board_jumper_steps": [
            "Desligue a câmera e abra a carcaça usando pulseira antiestática.",
            "Em placas Xiongmai (XM) e similares, procure os pinos/pads marcados RST, KEY ou dois furos próximos ao regulador/SoC.",
            "Em placas sem botão: verifique se há header UART (GND, TX, RX, 3V3) para enviar comando de limpeza da partição /mnt/mtd.",
        ],
        "tftp_recovery_steps": [
            "Configure o PC com IP 192.168.1.107 / Máscara 255.255.255.0.",
            "Coloque os arquivos de firmware extraídos (u-boot, kernel, romfs, web, custom) na raiz do servidor TFTP.",
            "Conecte direto ao PC e reinicie a câmera; caso tenha UART, execute 'run up' no prompt hisilicon/xm.",
        ],
        "spi_uart_steps": [
            "Checklist obrigatório: faça BACKUP completo da SPI Flash (8MB ou 16MB) antes de regravar!",
            "Em placas XM com acesso UART (3.3V, 115200 bps): após o boot ou em single-user, é possível limpar arquivos de senha em /mnt/mtd/Config/Account1.",
            "Em gravadores DVR/NVR corrompidos no logo: regrave a memória SPI Flash com o dump exato do código da placa (ex.: AHB7008T-MH).",
        ],
    },
    "Axis / Corporativas (ONVIF)": {
        "default_hold_seconds": 20,
        "tftp_pc_ip": "192.168.0.90",
        "physical_button_steps": [
            "Desconecte a alimentação PoE ou fonte.",
            "Pressione e segure o botão Control/Reset.",
            "Reconecte a energia mantendo o botão pressionado por 15–30 segundos até o LED de status piscar em âmbar.",
            "Solte o botão; quando o LED ficar verde, a câmera estará no padrão de fábrica (DHCP ou 192.168.0.90).",
        ],
        "board_jumper_steps": [
            "Equipamentos corporativos normalmente possuem micro-switch dedicado na placa ou tampa traseira.",
            "Nunca feche curto em pinos desconhecidos próximos a capacitores PoE (48V).",
        ],
        "tftp_recovery_steps": [
            "Utilize o utilitário oficial do fabricante (Axis Device Manager) para recuperação de firmware via rede.",
            "Caso haja servidor DHCP na rede, verifique o novo IP atribuído na aba Descoberta (ONVIF).",
        ],
        "spi_uart_steps": [
            "Faça backup integral antes de qualquer intervenção em memória NAND/eMMC.",
            "Equipamentos corporativos costumam ter Secure Boot assinado; utilize preferencialmente o procedimento oficial do fabricante.",
        ],
    },
}


# ==============================================================================
# Utilitários de Parsing e Segurança
# ==============================================================================
def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    if ":" in tag:
        return tag.split(":", 1)[1]
    return tag


def format_sadp_mac(mac: str) -> str:
    """Converte qualquer MAC para o formato aa-bb-cc-dd-ee-ff usado em pacotes SADP."""
    hex_chars = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()
    if len(hex_chars) != 12:
        return (mac or "").strip().lower()
    return "-".join(hex_chars[i : i + 2] for i in range(0, 12, 2))


def parse_isapi_response_status(xml_text: str) -> Tuple[int, str, str]:
    """Extrai (statusCode, statusString, subStatusCode) de respostas XML ISAPI."""
    status_code = 0
    status_str = ""
    sub_code = ""
    try:
        root = ET.fromstring((xml_text or "").strip())
        for elem in root.iter():
            tag = _strip_ns(elem.tag).lower()
            val = (elem.text or "").strip()
            if tag == "statuscode" and val:
                try:
                    status_code = int(val)
                except ValueError:
                    pass
            elif tag == "statusstring" and val:
                status_str = val
            elif tag == "substatuscode" and val:
                sub_code = val
    except ET.ParseError:
        m_code = re.search(r"<statusCode>\s*(\d+)\s*</statusCode>", xml_text or "", re.IGNORECASE)
        if m_code:
            status_code = int(m_code.group(1))
        m_str = re.search(r"<statusString>\s*([^<]+)\s*</statusString>", xml_text or "", re.IGNORECASE)
        if m_str:
            status_str = m_str.group(1).strip()
        m_sub = re.search(r"<subStatusCode>\s*([^<]+)\s*</subStatusCode>", xml_text or "", re.IGNORECASE)
        if m_sub:
            sub_code = m_sub.group(1).strip()
    return status_code, status_str, sub_code


def _build_http_opener(url: str, username: str, password: str, use_https: bool) -> urllib.request.OpenerDirector:
    handlers: List[urllib.request.BaseHandler] = []
    if use_https:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))

    if username:
        mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        mgr.add_password(None, url, username, password or "")
        handlers.append(urllib.request.HTTPDigestAuthHandler(mgr))
        handlers.append(urllib.request.HTTPBasicAuthHandler(mgr))

    return urllib.request.build_opener(*handlers)


# ==============================================================================
# 1. Reset Completo e Reset Básico via ISAPI
# ==============================================================================
def isapi_factory_reset(
    ip: str,
    mode: str = "basic",
    port: int = 80,
    username: str = "admin",
    password: str = "",
    use_https: bool = False,
    timeout: float = 8.0,
) -> CameraOpResult:
    """Envia comando ISAPI de Reset Completo (`mode=full`) ou Reset Básico (`mode=basic`)."""
    clean_ip = (ip or "").strip()
    if not clean_ip:
        return CameraOpResult(False, "ISAPI", f"factoryReset ({mode})", message="IP da câmera não informado.")

    clean_mode = (mode or "basic").strip().lower()
    if clean_mode not in ("full", "basic"):
        return CameraOpResult(False, "ISAPI", f"factoryReset ({mode})", message="Modo ISAPI inválido. Use 'full' ou 'basic'.")

    scheme = "https" if use_https else "http"
    endpoints = [
        f"{scheme}://{clean_ip}:{int(port)}/ISAPI/System/factoryReset?mode={clean_mode}",
        f"{scheme}://{clean_ip}:{int(port)}/ISAPI/System/factoryDefault?mode={clean_mode}",
    ]

    last_code = 0
    last_body = ""
    last_err = ""

    for idx, url in enumerate(endpoints):
        opener = _build_http_opener(url, username, password, use_https)
        req = urllib.request.Request(url, data=b"", method="PUT")
        req.add_header("Content-Type", "application/xml; charset=utf-8")
        try:
            with opener.open(req, timeout=timeout) as resp:
                http_code = int(getattr(resp, "status", 200) or 200)
                body = resp.read().decode("utf-8", errors="ignore")
                sc, ss, sub = parse_isapi_response_status(body)
                if 200 <= http_code < 300 and sc in (0, 1, 7):
                    mode_desc = (
                        "Reset Completo (apaga configurações, senha e IP)"
                        if clean_mode == "full"
                        else "Reset Básico (mantém rede e usuários)"
                    )
                    extra_msg = f" [{ss}]" if ss else ""
                    return CameraOpResult(
                        ok=True,
                        protocol="ISAPI",
                        operation=f"factoryReset?mode={clean_mode}",
                        status_code=http_code,
                        message=f"{mode_desc} aceito pela câmera {clean_ip}{extra_msg}. Aguarde o reboot.",
                        raw_response=body,
                        extra={"statusCode": str(sc), "statusString": ss, "subStatusCode": sub},
                    )
                return CameraOpResult(
                    ok=False,
                    protocol="ISAPI",
                    operation=f"factoryReset?mode={clean_mode}",
                    status_code=http_code,
                    message=f"Câmera retornou status ISAPI {sc} ({ss or sub or 'erro desconhecido'}).",
                    raw_response=body,
                )
        except urllib.error.HTTPError as herr:
            last_code = int(herr.code)
            try:
                last_body = herr.read().decode("utf-8", errors="ignore")
            except Exception:
                last_body = str(herr)
            if herr.code == 404 and idx == 0:
                continue
            if herr.code in (401, 403):
                return CameraOpResult(
                    ok=False,
                    protocol="ISAPI",
                    operation=f"factoryReset?mode={clean_mode}",
                    status_code=herr.code,
                    message=f"Falha de autenticação HTTP {herr.code}: usuário ou senha inválidos.",
                    raw_response=last_body,
                )
            sc, ss, sub = parse_isapi_response_status(last_body)
            last_err = f"HTTP {herr.code}: {ss or sub or herr.reason}"
            break
        except Exception as exc:
            last_err = f"Erro de conexão com {clean_ip}:{port} ({exc})"
            break

    return CameraOpResult(
        ok=False,
        protocol="ISAPI",
        operation=f"factoryReset?mode={clean_mode}",
        status_code=last_code,
        message=last_err or "Não foi possível executar o reset via ISAPI.",
        raw_response=last_body,
    )


# ==============================================================================
# 2. Reset via ONVIF (SetSystemFactoryDefault)
# ==============================================================================
def build_wsse_header(
    username: str,
    password: str,
    utc_time: Optional[datetime.datetime] = None,
) -> str:
    """Gera cabeçalho SOAP WS-Security UsernameToken PasswordDigest para ONVIF."""
    if not username:
        return ""
    now_utc = utc_time or datetime.datetime.utcnow()
    created = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce_raw = os.urandom(16)
    nonce_b64 = base64.b64encode(nonce_raw).decode("ascii")
    digest_raw = hashlib.sha1(nonce_raw + created.encode("utf-8") + (password or "").encode("utf-8")).digest()
    digest_b64 = base64.b64encode(digest_raw).decode("ascii")

    return (
        '<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
        'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        "<wsse:UsernameToken>"
        f"<wsse:Username>{xml_escape(username)}</wsse:Username>"
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f"{digest_b64}</wsse:Password>"
        '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f"{nonce_b64}</wsse:Nonce>"
        f"<wsu:Created>{created}</wsu:Created>"
        "</wsse:UsernameToken>"
        "</wsse:Security>"
    )


def get_onvif_device_utc_time(service_url: str, timeout: float = 3.0) -> Optional[datetime.datetime]:
    """Consulta GetSystemDateAndTime (sem autenticação) para sincronizar o WS-Security."""
    envelope = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        "<s:Body><tds:GetSystemDateAndTime/></s:Body>"
        "</s:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        service_url,
        data=envelope,
        headers={"Content-Type": 'application/soap+xml; charset=utf-8; action="http://www.onvif.org/ver10/device/wsdl/GetSystemDateAndTime"'},
        method="POST",
    )
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="ignore")
        root = ET.fromstring(text)
        utc_el = None
        for elem in root.iter():
            if _strip_ns(elem.tag) == "UTCDateTime":
                utc_el = elem
                break
        if utc_el is None:
            return None
        vals: Dict[str, int] = {}
        for sub in utc_el.iter():
            t = _strip_ns(sub.tag)
            if t in ("Year", "Month", "Day", "Hour", "Minute", "Second") and sub.text:
                vals[t] = int(sub.text.strip())
        if len(vals) == 6:
            return datetime.datetime(
                vals["Year"], vals["Month"], vals["Day"],
                vals["Hour"], vals["Minute"], vals["Second"],
            )
    except Exception:
        pass
    return None


def parse_onvif_fault(xml_text: str) -> str:
    try:
        root = ET.fromstring((xml_text or "").strip())
        reasons: List[str] = []
        for elem in root.iter():
            tag = _strip_ns(elem.tag)
            if tag in ("Text", "faultstring", "Reason", "Value") and elem.text and elem.text.strip():
                txt = elem.text.strip()
                if txt not in reasons:
                    reasons.append(txt)
        if reasons:
            return " | ".join(reasons)
    except Exception:
        pass
    return ""


def onvif_factory_reset(
    ip: str,
    factory_default: str = "Soft",
    port: int = 80,
    xaddrs: str = "",
    username: str = "admin",
    password: str = "",
    timeout: float = 8.0,
) -> CameraOpResult:
    """Envia comando ONVIF SetSystemFactoryDefault (`Soft` ou `Hard`)."""
    clean_ip = (ip or "").strip()
    if not clean_ip and not (xaddrs or "").strip():
        return CameraOpResult(False, "ONVIF", "SetSystemFactoryDefault", message="IP ou XAddrs ONVIF não informado.")

    fd_mode = (factory_default or "Soft").strip().capitalize()
    if fd_mode not in ("Soft", "Hard"):
        return CameraOpResult(False, "ONVIF", "SetSystemFactoryDefault", message="Tipo ONVIF inválido. Use 'Soft' ou 'Hard'.")

    candidates: List[str] = []
    for tok in (xaddrs or "").split():
        tok = tok.strip()
        if tok.startswith(("http://", "https://")) and tok not in candidates:
            candidates.append(tok)
    if clean_ip:
        for p in (int(port), 80, 8899, 8000, 8080):
            url = f"http://{clean_ip}:{p}/onvif/device_service"
            if url not in candidates:
                candidates.append(url)

    last_code = 0
    last_raw = ""
    last_msg = ""

    for svc_url in candidates:
        utc_dt = get_onvif_device_utc_time(svc_url, timeout=min(3.0, timeout))
        wsse = build_wsse_header(username, password, utc_time=utc_dt)
        header_xml = f"<s:Header>{wsse}</s:Header>" if wsse else ""
        envelope = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
            'xmlns:tt="http://www.onvif.org/ver10/schema">'
            f"{header_xml}"
            "<s:Body>"
            "<tds:SetSystemFactoryDefault>"
            f"<tds:FactoryDefault>{fd_mode}</tds:FactoryDefault>"
            "</tds:SetSystemFactoryDefault>"
            "</s:Body>"
            "</s:Envelope>"
        ).encode("utf-8")

        opener = _build_http_opener(svc_url, username, password, svc_url.startswith("https://"))
        req = urllib.request.Request(
            svc_url,
            data=envelope,
            headers={"Content-Type": 'application/soap+xml; charset=utf-8; action="http://www.onvif.org/ver10/device/wsdl/SetSystemFactoryDefault"'},
            method="POST",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                http_code = int(getattr(resp, "status", 200) or 200)
                body = resp.read().decode("utf-8", errors="ignore")
                if "SetSystemFactoryDefaultResponse" in body or (200 <= http_code < 300 and "Fault" not in body):
                    return CameraOpResult(
                        ok=True,
                        protocol="ONVIF",
                        operation=f"SetSystemFactoryDefault ({fd_mode})",
                        status_code=http_code,
                        message=f"Reset ONVIF ({fd_mode}) enviado com sucesso para {svc_url}.",
                        raw_response=body,
                    )
                fault = parse_onvif_fault(body)
                return CameraOpResult(
                    ok=False,
                    protocol="ONVIF",
                    operation=f"SetSystemFactoryDefault ({fd_mode})",
                    status_code=http_code,
                    message=f"ONVIF retornou Fault: {fault or 'erro desconhecido'}",
                    raw_response=body,
                )
        except urllib.error.HTTPError as herr:
            last_code = int(herr.code)
            try:
                last_raw = herr.read().decode("utf-8", errors="ignore")
            except Exception:
                last_raw = str(herr)
            fault = parse_onvif_fault(last_raw)
            if herr.code in (401, 403):
                return CameraOpResult(
                    ok=False,
                    protocol="ONVIF",
                    operation=f"SetSystemFactoryDefault ({fd_mode})",
                    status_code=herr.code,
                    message=f"Falha de autenticação ONVIF ({herr.code}): verifique usuário e senha. {fault}".strip(),
                    raw_response=last_raw,
                )
            if herr.code == 404:
                last_msg = f"Endpoint {svc_url} retornou HTTP 404."
                continue
            last_msg = f"Erro ONVIF HTTP {herr.code}: {fault or herr.reason}"
            break
        except Exception as exc:
            last_msg = f"Falha ao conectar em {svc_url}: {exc}"
            continue

    return CameraOpResult(
        ok=False,
        protocol="ONVIF",
        operation=f"SetSystemFactoryDefault ({fd_mode})",
        status_code=last_code,
        message=last_msg or "Dispositivo não respondeu ao comando ONVIF SetSystemFactoryDefault.",
        raw_response=last_raw,
    )


# ==============================================================================
# 3. Alteração de IP via Multicast (SADP por MAC) & Recuperação via Protocolo
# ==============================================================================
def build_sadp_update_xml(
    mac: str,
    new_ip: str,
    new_mask: str = "255.255.255.0",
    new_gateway: str = "",
    password: str = "",
    http_port: int = 80,
    cmd_port: int = 8000,
    dhcp: bool = False,
    req_uuid: str = "",
) -> Tuple[str, bytes]:
    """Monta pacote XML SADP `<Types>update</Types>` endereçado ao MAC da câmera."""
    uid = req_uuid or str(uuid.uuid4()).upper()
    sadp_mac = format_sadp_mac(mac)
    dhcp_str = "true" if dhcp else "false"
    gw = (new_gateway or "").strip() or "0.0.0.0"

    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<Probe>"
        f"<Uuid>{xml_escape(uid)}</Uuid>"
        "<Types>update</Types>"
        f"<MAC>{xml_escape(sadp_mac)}</MAC>"
        f"<Password>{xml_escape(password or '')}</Password>"
        f"<IPv4Address>{xml_escape(new_ip.strip())}</IPv4Address>"
        f"<CommandPort>{int(cmd_port)}</CommandPort>"
        f"<HttpPort>{int(http_port)}</HttpPort>"
        f"<IPv4SubnetMask>{xml_escape(new_mask.strip())}</IPv4SubnetMask>"
        f"<IPv4Gateway>{xml_escape(gw)}</IPv4Gateway>"
        "<IPv6Address>::</IPv6Address>"
        "<IPv6Gateway>::</IPv6Gateway>"
        "<IPv6MaskLen>0</IPv6MaskLen>"
        f"<DHCP>{dhcp_str}</DHCP>"
        "</Probe>"
    )
    return uid, xml_str.encode("utf-8")


def build_sadp_get_encrypt_xml(mac: str, req_uuid: str = "") -> Tuple[str, bytes]:
    uid = req_uuid or str(uuid.uuid4()).upper()
    sadp_mac = format_sadp_mac(mac)
    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<Probe>"
        f"<Uuid>{xml_escape(uid)}</Uuid>"
        "<Types>getencryptstring</Types>"
        f"<MAC>{xml_escape(sadp_mac)}</MAC>"
        "</Probe>"
    )
    return uid, xml_str.encode("utf-8")


def build_sadp_reset_password_xml(
    mac: str,
    reset_key: str,
    new_password: str,
    req_uuid: str = "",
) -> Tuple[str, bytes]:
    uid = req_uuid or str(uuid.uuid4()).upper()
    sadp_mac = format_sadp_mac(mac)
    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<Probe>"
        f"<Uuid>{xml_escape(uid)}</Uuid>"
        "<Types>reset</Types>"
        f"<MAC>{xml_escape(sadp_mac)}</MAC>"
        f"<Code>{xml_escape((reset_key or '').strip())}</Code>"
        f"<Password>{xml_escape(new_password or '')}</Password>"
        "</Probe>"
    )
    return uid, xml_str.encode("utf-8")


def parse_sadp_operation_response(raw: bytes | str) -> Optional[Dict[str, str]]:
    text = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = text.strip("\x00 \r\n\t")
    if "<ProbeMatch" not in text:
        return None
    fields: Dict[str, str] = {"_raw": text}
    try:
        root = ET.fromstring(text)
        for elem in root.iter():
            tag = _strip_ns(elem.tag)
            if elem.text and elem.text.strip():
                fields[tag] = elem.text.strip()
    except ET.ParseError:
        for tag in (
            "Uuid",
            "Types",
            "MAC",
            "Result",
            "Description",
            "EncryptString",
            "Encrypt",
            "DeviceSN",
            "SoftwareVersion",
            "StartTime",
            "BootTime",
            "IPv4Address",
        ):
            m = re.search(rf"<{tag}>([^<]+)</{tag}>", text, re.IGNORECASE)
            if m:
                fields[tag] = m.group(1).strip()
    return fields


def _send_sadp_multicast_command(
    payload: bytes,
    target_mac: str,
    req_uuid: str,
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 3.5,
) -> Tuple[Optional[Dict[str, str]], str]:
    """Envia pacote UDP multicast SADP (239.255.255.250:37020) e aguarda resposta do MAC alvo."""
    norm_target_mac = normalize_mac(target_mac)
    sock = _create_udp_discovery_socket(local_ip, SADP_PORT, SADP_MCAST_IP, iface_name)
    deadline = time.monotonic() + max(0.8, timeout)
    resent = False
    last_raw = ""

    try:
        for dest in ((SADP_MCAST_IP, SADP_PORT), ("255.255.255.255", SADP_PORT)):
            try:
                sock.sendto(payload, dest)
            except OSError:
                pass

        while time.monotonic() < deadline:
            rem = deadline - time.monotonic()
            if not resent and rem <= timeout * 0.5:
                resent = True
                try:
                    sock.sendto(payload, (SADP_MCAST_IP, SADP_PORT))
                except OSError:
                    pass
            sock.settimeout(min(0.25, max(0.05, rem)))
            try:
                data, _addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break

            parsed = parse_sadp_operation_response(data)
            if not parsed:
                continue
            resp_mac = normalize_mac(parsed.get("MAC", ""))
            resp_uid = parsed.get("Uuid", "")
            resp_type = (parsed.get("Types", "") or "").lower()
            if resp_type == "inquiry" and not parsed.get("Result") and not parsed.get("EncryptString"):
                # Ignora respostas de inquiry paralelas sem resultado da operação
                if resp_uid != req_uuid:
                    continue
            if (resp_mac and resp_mac == norm_target_mac) or (resp_uid and resp_uid == req_uuid):
                return parsed, parsed.get("_raw", "")
            last_raw = parsed.get("_raw", "")
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return None, last_raw


def sadp_modify_network_multicast(
    mac: str,
    new_ip: str,
    new_mask: str = "255.255.255.0",
    new_gateway: str = "",
    password: str = "",
    http_port: int = 80,
    cmd_port: int = 8000,
    dhcp: bool = False,
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 3.5,
) -> CameraOpResult:
    """Altera IP/Máscara/Gateway/Portas da câmera via Multicast SADP usando o endereço MAC."""
    norm_mac = normalize_mac(mac)
    if len(re.sub(r"[^0-9A-F]", "", norm_mac)) != 12:
        return CameraOpResult(False, "SADP Multicast", "update", message="Endereço MAC inválido.")

    try:
        ipaddress.IPv4Address((new_ip or "").strip())
        ipaddress.IPv4Address((new_mask or "").strip())
        if (new_gateway or "").strip():
            ipaddress.IPv4Address(new_gateway.strip())
    except Exception as exc:
        return CameraOpResult(False, "SADP Multicast", "update", message=f"Parâmetro IPv4 inválido: {exc}")

    req_uuid, payload = build_sadp_update_xml(
        mac=norm_mac,
        new_ip=new_ip,
        new_mask=new_mask,
        new_gateway=new_gateway,
        password=password,
        http_port=http_port,
        cmd_port=cmd_port,
        dhcp=dhcp,
    )

    resp, raw = _send_sadp_multicast_command(
        payload,
        target_mac=norm_mac,
        req_uuid=req_uuid,
        local_ip=local_ip,
        iface_name=iface_name,
        timeout=timeout,
    )
    if resp is None:
        return CameraOpResult(
            ok=False,
            protocol="SADP Multicast",
            operation="update",
            message=(
                f"Sem resposta SADP para o MAC {norm_mac}. "
                "Verifique se o dispositivo está ligado no mesmo domínio Layer-2/VLAN e se a interface selecionada é a correta."
            ),
            raw_response=raw,
        )

    result_str = (resp.get("Result") or "").strip().lower()
    desc = (resp.get("Description") or "").strip()
    if result_str in ("success", "ok", "true", "0"):
        return CameraOpResult(
            ok=True,
            protocol="SADP Multicast",
            operation="update",
            status_code=200,
            message=f"IP alterado via multicast para {new_ip} (MAC {norm_mac})! Refaça a descoberta para confirmar.",
            raw_response=raw,
            extra=resp,
        )

    hint = ""
    if "encrypt" in desc.lower() or "rsa" in desc.lower() or "password" in desc.lower() or "denied" in desc.lower():
        hint = " (Firmwares Hikvision modernos podem exigir troca autenticada via SADP v3/RSA ou mesma faixa após ativação)."
    return CameraOpResult(
        ok=False,
        protocol="SADP Multicast",
        operation="update",
        message=f"Câmera respondeu '{resp.get('Result') or 'erro'}': {desc or 'operação recusada'}.{hint}",
        raw_response=raw,
        extra=resp,
    )


def sadp_request_encrypt_string(
    mac: str,
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 3.0,
) -> CameraOpResult:
    """Consulta o desafio oficial `EncryptString` via SADP para processo oficial de reset de senha."""
    norm_mac = normalize_mac(mac)
    if len(re.sub(r"[^0-9A-F]", "", norm_mac)) != 12:
        return CameraOpResult(False, "SADP", "getencryptstring", message="Endereço MAC inválido.")

    req_uuid, payload = build_sadp_get_encrypt_xml(norm_mac)
    resp, raw = _send_sadp_multicast_command(
        payload,
        target_mac=norm_mac,
        req_uuid=req_uuid,
        local_ip=local_ip,
        iface_name=iface_name,
        timeout=timeout,
    )
    if resp is None:
        return CameraOpResult(
            ok=False,
            protocol="SADP",
            operation="getencryptstring",
            message=(
                f"Dispositivo {norm_mac} não retornou EncryptString via SADP. "
                "Alguns modelos já incluem o serial/start time diretamente na resposta de descoberta."
            ),
            raw_response=raw,
        )

    enc = resp.get("EncryptString") or resp.get("Encrypt") or ""
    if enc:
        return CameraOpResult(
            ok=True,
            protocol="SADP",
            operation="getencryptstring",
            status_code=200,
            message=f"EncryptString obtido com sucesso ({len(enc)} caracteres).",
            raw_response=raw,
            extra=resp,
        )
    return CameraOpResult(
        ok=False,
        protocol="SADP",
        operation="getencryptstring",
        message=f"Resposta SADP recebida sem campo EncryptString ({resp.get('Description') or resp.get('Result') or 'não suportado'}).",
        raw_response=raw,
        extra=resp,
    )


def build_hikvision_recovery_xml(device: CctvDevice, encrypt_string: str = "") -> str:
    """Gera XML oficial `<ExportFile>` com dados do dispositivo para envio ao suporte do fabricante."""
    root = ET.Element("ExportFile")
    ET.SubElement(root, "DeviceSN").text = device.serial or ""
    ET.SubElement(root, "MAC").text = format_sadp_mac(device.mac)
    ET.SubElement(root, "DeviceDescription").text = device.model or ""
    ET.SubElement(root, "SoftwareVersion").text = device.firmware or ""
    ET.SubElement(root, "StartTime").text = device.boot_time or device.sadp_fields.get("StartTime", "")
    ET.SubElement(root, "IPv4Address").text = device.ip or ""
    ET.SubElement(root, "EncryptString").text = encrypt_string or device.encrypt_string or ""
    ET.SubElement(root, "ExportTime").text = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Identação simples e legível
    lines = ['<?xml version="1.0" encoding="utf-8"?>', "<ExportFile>"]
    for child in root:
        lines.append(f"  <{child.tag}>{xml_escape(child.text or '')}</{child.tag}>")
    lines.append("</ExportFile>")
    return "\n".join(lines) + "\n"


def build_support_dossier_text(device: CctvDevice, encrypt_string: str = "") -> str:
    """Gera dossiê textual completo do equipamento para abertura de chamado oficial de redefinição."""
    enc = encrypt_string or device.encrypt_string or "(não retornado — use Serial + StartTime/Data)"
    lines = [
        "====================================================================",
        "IP SCAN IGT — DOSSIÊ PARA REDEFINIÇÃO OFICIAL DE SENHA (CFTV)",
        "====================================================================",
        f"Data/Hora da Exportação : {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
        f"Fabricante / Protocolo  : {device.vendor or '-'} ({device.protocol or '-'})",
        f"Modelo / Descrição      : {device.model or '-'}",
        f"Número de Série (SN)    : {device.serial or '-'}",
        f"Endereço MAC            : {device.mac or '-'}",
        f"Endereço IP Atual       : {device.ip or '-'}",
        f"Máscara / Gateway       : {device.mask or '-'} / {device.gateway or '-'}",
        f"Firmware                : {device.firmware or '-'}",
        f"BootTime / StartTime    : {device.boot_time or device.sadp_fields.get('StartTime', '-')}",
        f"ResetAbility            : {device.reset_ability or '-'}",
        f"EncryptString (SADP)    : {enc}",
        "--------------------------------------------------------------------",
        "Instruções:",
        "1. Envie o arquivo XML exportado ou este dossiê pelo portal/suporte oficial do fabricante.",
        "2. Após receber o arquivo/código oficial de recuperação, aplique-o na aba 'Recuperação de Senha'.",
        "====================================================================",
    ]
    return "\n".join(lines) + "\n"


def export_recovery_bundle(
    device: CctvDevice,
    output_path: str,
    encrypt_string: str = "",
    fmt: str = "xml",
) -> CameraOpResult:
    """Exporta XML oficial (`fmt='xml'`) ou dossiê TXT (`fmt='txt'`) para o caminho escolhido."""
    if not output_path:
        return CameraOpResult(False, "Recovery", "export", message="Caminho do arquivo não informado.")
    try:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        content = (
            build_hikvision_recovery_xml(device, encrypt_string)
            if fmt.lower() == "xml"
            else build_support_dossier_text(device, encrypt_string)
        )
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
        return CameraOpResult(
            ok=True,
            protocol="Recovery",
            operation=f"export_{fmt.lower()}",
            message=f"Arquivo de recuperação salvo em: {output_path}",
            extra={"path": output_path},
        )
    except Exception as exc:
        return CameraOpResult(False, "Recovery", f"export_{fmt.lower()}", message=f"Falha ao exportar: {exc}")


def sadp_send_official_reset_code(
    mac: str,
    reset_key: str,
    new_password: str,
    local_ip: str = "",
    iface_name: str = "",
    timeout: float = 3.5,
) -> CameraOpResult:
    """Aplica o código oficial fornecido pelo fabricante via SADP multicast para redefinir a senha."""
    norm_mac = normalize_mac(mac)
    if len(re.sub(r"[^0-9A-F]", "", norm_mac)) != 12:
        return CameraOpResult(False, "SADP", "reset", message="Endereço MAC inválido.")
    if not (reset_key or "").strip():
        return CameraOpResult(False, "SADP", "reset", message="Informe o código/chave oficial recebido do fabricante.")
    if not new_password or len(new_password) < 8:
        return CameraOpResult(False, "SADP", "reset", message="A nova senha deve ter no mínimo 8 caracteres.")

    req_uuid, payload = build_sadp_reset_password_xml(norm_mac, reset_key, new_password)
    resp, raw = _send_sadp_multicast_command(
        payload,
        target_mac=norm_mac,
        req_uuid=req_uuid,
        local_ip=local_ip,
        iface_name=iface_name,
        timeout=timeout,
    )
    if resp is None:
        return CameraOpResult(
            ok=False,
            protocol="SADP",
            operation="reset",
            message=f"Sem resposta do equipamento {norm_mac} ao enviar o código de redefinição.",
            raw_response=raw,
        )

    res = (resp.get("Result") or "").strip().lower()
    desc = (resp.get("Description") or "").strip()
    if res in ("success", "ok", "true", "0"):
        return CameraOpResult(
            ok=True,
            protocol="SADP",
            operation="reset",
            status_code=200,
            message="Senha redefinida com sucesso via protocolo SADP!",
            raw_response=raw,
            extra=resp,
        )
    return CameraOpResult(
        ok=False,
        protocol="SADP",
        operation="reset",
        message=f"Câmera recusou o código ({resp.get('Result') or 'erro'}): {desc or 'verifique se o código corresponde ao XML/EncryptString atual sem reboot.'}",
        raw_response=raw,
        extra=resp,
    )


# ==============================================================================
# Worker Assíncrono para UI Responsiva
# ==============================================================================
class CctvMaintenanceWorker(QThread):
    progress_changed = pyqtSignal(int, str)
    finished_result = pyqtSignal(object)

    def __init__(self, action: str, kwargs: dict, parent=None):
        super().__init__(parent)
        self.action = action
        self.kwargs = dict(kwargs or {})

    def run(self) -> None:
        try:
            self.progress_changed.emit(25, f"Executando {self.action}...")
            if self.action == "isapi_full":
                res = isapi_factory_reset(mode="full", **self.kwargs)
            elif self.action == "isapi_basic":
                res = isapi_factory_reset(mode="basic", **self.kwargs)
            elif self.action == "onvif_reset":
                res = onvif_factory_reset(**self.kwargs)
            elif self.action == "sadp_ip":
                res = sadp_modify_network_multicast(**self.kwargs)
            elif self.action == "sadp_get_encrypt":
                res = sadp_request_encrypt_string(**self.kwargs)
            elif self.action == "sadp_apply_reset":
                res = sadp_send_official_reset_code(**self.kwargs)
            else:
                res = CameraOpResult(False, "CCTV", self.action, message=f"Operação desconhecida: {self.action}")
            self.progress_changed.emit(100, res.message)
            self.finished_result.emit(res)
        except Exception as exc:
            err_res = CameraOpResult(False, "CCTV", self.action, message=f"Erro inesperado: {exc}")
            self.progress_changed.emit(100, err_res.message)
            self.finished_result.emit(err_res)
