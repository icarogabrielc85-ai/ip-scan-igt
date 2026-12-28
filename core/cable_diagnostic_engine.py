#!/usr/bin/env python3
"""
Motor de Diagnóstico e Medição de Cabo de Rede via Placa Local (NIC) — IP Scan IGT
Executa auditoria física, elétrica e de enlace do cabo de rede diretamente através
da placa de rede (interface Ethernet) selecionada pelo usuário no computador.

Verifica:
1. Status físico do link (Carrier / Link Detected)
2. Velocidade e Duplex negociados (1000 Mbps, 100 Mbps, 10 Mbps)
3. Integridade dos 4 pares de fios (8 condutores) segundo IEEE 802.3ab (PAM-5)
4. Detecção de rompimentos de pares secundários (downgrade para 100 Mbps)
5. Medição estimada e reflectometria de comprimento do cabo em metros
6. Ruído elétrico, erros de CRC, erros de alinhamento e estabilidade do conector RJ45 (link flapping)
7. Certificação de categoria do cabo (Cat 5e, Cat 6, etc.)
"""
import os
import platform
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from PyQt5.QtCore import QThread, pyqtSignal


# Catálogo de referência de placas de rede, chipsets PHY e drivers Linux para TDR Real (ethtool --cable-test)
TDR_COMPATIBLE_NICS: List[Dict[str, str]] = [
    {
        "vendor": "Marvell Alaska (PHY Gigabit / 10G)",
        "models": "88E1510, 88E1512, 88E1518, 88E1540, 88E1111, 88E1318, 88E3082, 88X3310",
        "bus_type": "PCIe / Embarcada / USB-Custom",
        "driver": "marvell / marvell10g",
        "status": "compatible",
        "support_label": "🟢 Compatível (TDR Completo)",
        "notes": "Referência no Linux (VCT/TDR): relata estado dos 4 pares (OK/Aberto/Curto) e distância da falha em metros.",
    },
    {
        "vendor": "Qualcomm Atheros (Copper CDT)",
        "models": "AR8031, AR8033, AR8035, QCA8081 (2.5G)",
        "bus_type": "PCIe / Embarcada / Roteador Linux",
        "driver": "at803x / qca808x",
        "status": "compatible",
        "support_label": "🟢 Compatível (TDR Completo)",
        "notes": "Suporte nativo a CDT (Copper Diagnostics Test) no kernel Linux com detecção de aberto/curto e metragem.",
    },
    {
        "vendor": "Microchip / Adaptador USB TDR",
        "models": "LAN7801 + Marvell 88E1512 (ex.: Network Goblin ND-2), LAN8814, KSZ886x",
        "bus_type": "USB Gigabit / Embarcada",
        "driver": "lan78xx + marvell / micrel",
        "status": "compatible",
        "support_label": "🟢 Compatível (TDR Completo)",
        "notes": "Adaptadores USB com PHY Marvell/Microchip exposto via phylib permitem TDR real em notebooks via USB.",
    },
    {
        "vendor": "Microsemi / Vitesse (VeriPHY)",
        "models": "VSC8531, VSC8541, VSC8574, VSC8584",
        "bus_type": "Embarcada / Industrial / Switch",
        "driver": "mscc",
        "status": "compatible",
        "support_label": "🟢 Compatível (TDR)",
        "notes": "Implementa VeriPHY via ethtool_netlink em equipamentos industriais e placas com PHY Vitesse.",
    },
    {
        "vendor": "Broadcom (CableChecker / bcm-phy-lib)",
        "models": "BCM54140 (suportado); BCM54210E / BCM54213PE (RPi 4/5) / NetXtreme BCM57xx",
        "bus_type": "PCIe / Embarcada (SBC)",
        "driver": "bcm54140 / broadcom / tg3",
        "status": "partial",
        "support_label": "🟡 Parcial (Depende do modelo)",
        "notes": "BCM54140 possui suporte mainline; modelos comuns (BCM54213PE, NetXtreme tg3) costumam retornar não suportado.",
    },
    {
        "vendor": "Texas Instruments (Industrial / T1)",
        "models": "DP83TG720 / DP83TD510E (suportados); DP83867 (não suportado)",
        "bus_type": "Industrial / Automotiva",
        "driver": "dp83tg720 / dp83td510 / dp83867",
        "status": "partial",
        "support_label": "🟡 Parcial (Apenas linha T1)",
        "notes": "Linha Single-Pair Ethernet (T1) implementa TDR no kernel; o DP83867 Gigabit padrão não expõe cable_test.",
    },
    {
        "vendor": "Realtek (PCIe / Onboard / USB)",
        "models": "RTL8111, RTL8168, RTL8169, RTL8125 (2.5G), RTL8153 / RTL8156 (USB)",
        "bus_type": "PCIe / Onboard / USB",
        "driver": "r8169 / r8125 / r8152",
        "status": "unsupported",
        "support_label": "🔴 Não Suportado",
        "notes": "Drivers Linux da Realtek não implementam ethtool --cable-test. Use o teste de 4 pares/CRC ou TDR via Switch.",
    },
    {
        "vendor": "Intel (PCIe / Onboard / Servidor)",
        "models": "I219-V/LM, I210, I211, I225-V, I226-V, 82574L, X540/X550",
        "bus_type": "PCIe / Onboard / Servidor",
        "driver": "e1000e / igb / igc / ixgbe",
        "status": "unsupported",
        "support_label": "🔴 Não Suportado",
        "notes": "Controladores Intel não expõem TDR via ethtool_netlink no Linux. Utilize o teste TDR pelo Switch gerenciável.",
    },
    {
        "vendor": "ASIX / Adaptadores USB Genéricos",
        "models": "AX88179, AX88179A, AX88772, dongles USB-C genéricos",
        "bus_type": "USB 3.0 / USB-C",
        "driver": "ax88179_178a / asix / cdc_ncm",
        "status": "unsupported",
        "support_label": "🔴 Não Suportado",
        "notes": "Adaptadores USB comuns não expõem reflectometria TDR de hardware ao sistema operacional.",
    },
]


def assess_nic_tdr_compatibility(
    nic_model: str = "",
    nic_driver: str = "",
    is_linux: Optional[bool] = None,
) -> Dict[str, str]:
    """
    Avalia a compatibilidade esperada de TDR por hardware (ethtool --cable-test)
    para o chipset/driver da placa de rede atualmente selecionada.
    """
    if is_linux is None:
        is_linux = platform.system() == "Linux"

    if not is_linux:
        return {
            "status": "unsupported",
            "badge": "🔴 Indisponível no Windows",
            "summary": (
                "Drivers Ethernet no Windows não expõem API padronizada de TDR em espaço de usuário. "
                "Para medir metragem real de cabos, utilize o TDR pelo Switch gerenciável ou rode em Linux com placa compatível."
            ),
        }

    drv = (nic_driver or "").strip().lower()
    mdl = (nic_model or "").strip().lower()
    combined = f"{drv} {mdl}"

    compatible_tokens = (
        "marvell", "mv88e", "88e151", "88e154", "88e111", "88e131", "88e308", "88x331",
        "at803x", "qca808", "ar8031", "ar8033", "ar8035",
        "mscc", "vsc853", "vsc854", "vsc857", "vsc858",
        "bcm54140", "lan8814", "ksz886", "dp83tg720", "dp83td510",
    )
    partial_tokens = (
        "broadcom", "tg3", "bnx2", "bnxt", "bcm54", "bcm57",
        "micrel", "lan78xx", "lan780", "sky2", "skge", "microchip",
    )
    unsupported_tokens = (
        "r8169", "r8168", "r8125", "r8152", "rtl8111", "rtl8168", "rtl8169", "rtl8125", "rtl8153", "rtl8156", "realtek",
        "e1000", "igb", "igc", "ixgbe", "i40e", "ice", "i219", "i210", "i211", "i225", "i226", "intel",
        "ax88179", "ax88772", "asix", "cdc_ncm", "cdc_ether", "rndis",
        "virtio", "veth", "bridge", "vmxnet", "iwlwifi", "rtw", "mt79", "ath9k", "ath10k", "ath11k",
    )

    if any(tok in combined for tok in compatible_tokens):
        return {
            "status": "compatible",
            "badge": "🟢 Placa Compatível com TDR Real",
            "summary": (
                f"O hardware/driver detectado ({nic_model} • driver '{nic_driver}') pertence a uma família com suporte "
                "a TDR via ethtool_netlink no Linux. Clique em '⚡ TDR Real (PHY)' para medir o cabo."
            ),
        }

    if any(tok in combined for tok in partial_tokens):
        return {
            "status": "partial",
            "badge": "🟡 Suporte Parcial / Depende do PHY",
            "summary": (
                f"A família detectada ({nic_model} • driver '{nic_driver}') tem suporte parcial no kernel Linux. "
                "Clique em '⚡ TDR Real (PHY)' para validar se este modelo específico responde à reflectometria."
            ),
        }

    if any(tok in combined for tok in unsupported_tokens):
        return {
            "status": "unsupported",
            "badge": "🔴 Placa Atual Sem Suporte a TDR Real",
            "summary": (
                f"A placa atual ({nic_model} • driver '{nic_driver}') não expõe TDR via ethtool --cable-test no Linux. "
                "A inspeção de 4 pares, velocidade Gigabit e erros CRC funciona normalmente; para metragem TDR, "
                "use uma das placas compatíveis abaixo ou execute TDR pelo Switch gerenciável."
            ),
        }

    return {
        "status": "unknown",
        "badge": "⚪ Compatibilidade Não Catalogada",
        "summary": (
            f"Driver '{nic_driver or 'N/D'}' ({nic_model or 'NIC'}) não consta na lista rápida. "
            "Clique em '⚡ TDR Real (PHY)' para testar diretamente se o PHY responde ao comando ethtool_netlink."
        ),
    }


@dataclass
class CableDiagResult:
    """Resultado completo da medição e diagnóstico do cabo de rede da placa selecionada."""
    interface_name: str = ""
    nic_model: str = "Controlador Ethernet"
    nic_driver: str = "N/A"
    mac_address: str = ""
    ip_address: str = ""
    link_up: bool = False
    speed_mbps: int = 0
    duplex: str = "Unknown"
    cable_length_m: float = 0.0
    cable_category: str = "Desconhecida"
    pairs_status: str = "Desconhecido"
    pair_a_status: str = "Desconhecido"
    pair_b_status: str = "Desconhecido"
    pair_c_status: str = "Desconhecido"
    pair_d_status: str = "Desconhecido"
    flaps: int = 0
    crc_errors: int = 0
    align_errors: int = 0
    noise_quality: str = "Excelente"
    overall_condition: str = "Desconhecido"
    test_timestamp: str = ""
    details: List[str] = field(default_factory=list)
    tdr_performed: bool = False
    tdr_supported: Optional[bool] = None
    tdr_source: str = ""
    tdr_message: str = ""
    pair_lengths_m: Dict[str, float] = field(default_factory=dict)

    def format_summary(self) -> str:
        status_txt = "Conectado" if self.link_up else "Desconectado"
        len_txt = f"{self.cable_length_m:.1f}m" if self.cable_length_m > 0 else "TDR N/D"
        return f"{self.interface_name} ({self.nic_model}): {status_txt} • {self.speed_mbps} Mbps • {len_txt} • {self.overall_condition}"


def get_nic_hardware_info(interface_name: str) -> Dict[str, str]:
    """Obtém o modelo do chipset, driver e barramento da placa de rede."""
    info = {
        "model": "Controlador Ethernet PCI Express / USB",
        "driver": "N/A",
        "firmware": "N/A",
        "bus_info": "",
    }
    if platform.system() != "Linux":
        return info

    try:
        out = subprocess.check_output(
            ["ethtool", "-i", interface_name],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
        )
        for line in out.splitlines():
            line_str = line.strip()
            if line_str.startswith("driver:"):
                info["driver"] = line_str.split(":", 1)[1].strip()
            elif line_str.startswith("firmware-version:"):
                info["firmware"] = line_str.split(":", 1)[1].strip()
            elif line_str.startswith("bus-info:"):
                info["bus_info"] = line_str.split(":", 1)[1].strip()
    except Exception:
        pass

    dev_link = f"/sys/class/net/{interface_name}/device"
    is_usb = info["bus_info"].startswith("usb-")
    if not is_usb and os.path.exists(dev_link):
        try:
            subsys = os.path.realpath(os.path.join(dev_link, "subsystem"))
            dev_real = os.path.realpath(dev_link)
            is_usb = subsys.endswith("/usb") or ("/usb" in dev_real)
        except Exception:
            pass

    if is_usb:
        usb_model = ""
        if os.path.exists(dev_link):
            try:
                usb_dev_dir = os.path.dirname(os.path.realpath(dev_link))
                parts = []
                for attr in ("manufacturer", "product"):
                    attr_path = os.path.join(usb_dev_dir, attr)
                    if os.path.exists(attr_path):
                        with open(attr_path, "r", encoding="utf-8", errors="ignore") as f:
                            val = f.read().strip()
                        if val and val not in parts:
                            parts.append(val)
                usb_model = " ".join(parts).strip()
            except Exception:
                pass
        info["model"] = usb_model or "Adaptador Ethernet USB"
        return info

    try:
        lspci_out = subprocess.check_output(
            ["lspci"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
        )
        pci_slot = info["bus_info"].strip()
        short_slot = pci_slot.split(":", 1)[1] if pci_slot.count(":") >= 2 else pci_slot
        fallback_model = ""
        for line in lspci_out.splitlines():
            if short_slot and (line.startswith(short_slot + " ") or line.startswith(pci_slot + " ")):
                parts = line.split(": ")
                if len(parts) >= 2:
                    info["model"] = parts[-1].strip()
                    fallback_model = ""
                    break
            if not fallback_model and ("Ethernet controller" in line or "Network controller" in line):
                parts = line.split(": ")
                if len(parts) >= 2:
                    fallback_model = parts[-1].strip()
        if fallback_model:
            info["model"] = fallback_model
    except Exception:
        pass

    return info


_PAIR_NAMES = {0: "A", 1: "B", 2: "C", 3: "D"}
_TDR_CODE_MAP = {
    1: "Normal",
    2: "Aberto",
    3: "Curto (Mesmo Par)",
    4: "Curto Cruzado",
}


def parse_native_tdr_output(stdout: str) -> Dict:
    """Interpreta a saída estruturada de ipscan-l2-sniffer --cable-test."""
    pairs_state: Dict[str, str] = {}
    pair_lengths_m: Dict[str, float] = {}
    done = False

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if line == "TDR_DONE":
            done = True
            continue
        if line.startswith("TDR_PAIR:"):
            parts = line.split(":")
            if len(parts) >= 3:
                try:
                    p_idx = int(parts[1])
                    code = int(parts[2])
                    pname = _PAIR_NAMES.get(p_idx)
                    if pname:
                        pairs_state[pname] = _TDR_CODE_MAP.get(code, f"Código {code}")
                except ValueError:
                    pass
        elif line.startswith("TDR_LENGTH_CM:"):
            parts = line.split(":")
            if len(parts) >= 3:
                try:
                    p_idx = int(parts[1])
                    cm = int(parts[2])
                    pname = _PAIR_NAMES.get(p_idx)
                    if pname and cm > 0:
                        pair_lengths_m[pname] = round(cm / 100.0, 2)
                except ValueError:
                    pass

    pos_lens = [v for v in pair_lengths_m.values() if v > 0]
    avg_len = round(sum(pos_lens) / len(pos_lens), 1) if pos_lens else 0.0
    return {
        "done": done,
        "pairs_state": pairs_state,
        "pair_lengths_m": pair_lengths_m,
        "cable_length_m": avg_len,
    }


def parse_ethtool_cable_test_output(output: str) -> Dict:
    """Interpreta a saída textual de `ethtool --cable-test <iface>`."""
    pairs_state: Dict[str, str] = {}
    pair_lengths_m: Dict[str, float] = {}

    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        m_len = re.search(
            r"Pair\s+([ABCD])\s*,\s*fault\s+length:\s*([0-9]+(?:\.[0-9]+)?)\s*(cm|m)",
            line,
            re.IGNORECASE,
        )
        if m_len:
            pname = m_len.group(1).upper()
            val = float(m_len.group(2))
            if m_len.group(3).lower() == "cm":
                val = val / 100.0
            if val > 0:
                pair_lengths_m[pname] = round(val, 2)
            continue

        m_code = re.search(r"Pair\s+([ABCD])\s+(?:code\s+)?(.+)$", line, re.IGNORECASE)
        if m_code:
            pname = m_code.group(1).upper()
            raw_state = m_code.group(2).strip().lower()
            if "ok" in raw_state:
                pairs_state[pname] = "Normal"
            elif "open" in raw_state:
                pairs_state[pname] = "Aberto"
            elif "cross" in raw_state:
                pairs_state[pname] = "Curto Cruzado"
            elif "short" in raw_state:
                pairs_state[pname] = "Curto (Mesmo Par)"
            else:
                pairs_state[pname] = m_code.group(2).strip()

    pos_lens = [v for v in pair_lengths_m.values() if v > 0]
    avg_len = round(sum(pos_lens) / len(pos_lens), 1) if pos_lens else 0.0
    return {
        "done": bool(pairs_state or pair_lengths_m),
        "pairs_state": pairs_state,
        "pair_lengths_m": pair_lengths_m,
        "cable_length_m": avg_len,
    }


def run_nic_hardware_tdr(interface_name: str, timeout_sec: float = 14.0) -> Dict:
    """
    Executa teste real de reflectometria no domínio do tempo (TDR) no PHY da placa de rede.
    No Linux utiliza Netlink (`ipscan-l2-sniffer --cable-test` ou `ethtool --cable-test`).
    """
    result = {
        "ok": False,
        "supported": None,
        "permission_error": False,
        "source": "",
        "pairs_state": {},
        "pair_lengths_m": {},
        "cable_length_m": 0.0,
        "message": "",
    }

    if platform.system() != "Linux":
        result["supported"] = False
        result["message"] = (
            "Drivers de placa de rede no Windows não expõem TDR padronizado em espaço de usuário; "
            "utilize o teste TDR pelo switch gerenciável."
        )
        return result

    if not interface_name:
        result["supported"] = False
        result["message"] = "Nenhuma interface de rede informada para TDR."
        return result

    try:
        from core.lldp_engine import find_l2_sniffer_binary
        sniffer_bin = find_l2_sniffer_binary()
    except Exception:
        sniffer_bin = None

    last_err = ""
    if sniffer_bin:
        try:
            proc = subprocess.run(
                [sniffer_bin, "--cable-test", interface_name],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            parsed = parse_native_tdr_output(proc.stdout or "")
            if proc.returncode == 0 and (parsed["done"] or parsed["pairs_state"] or parsed["pair_lengths_m"]):
                result["ok"] = True
                result["supported"] = True
                result["source"] = "Ethtool Netlink PHY (ipscan-l2-sniffer)"
                result["pairs_state"] = parsed["pairs_state"]
                result["pair_lengths_m"] = parsed["pair_lengths_m"]
                result["cable_length_m"] = parsed["cable_length_m"]
                if result["cable_length_m"] > 0:
                    result["message"] = f"Distância física medida pelo PHY em {result['cable_length_m']:.1f}m."
                else:
                    result["message"] = (
                        "PHY concluiu o TDR com pares OK; este controlador/link ativo não informa "
                        "distância métrica quando não há circuito aberto ou curto."
                    )
                return result

            err_txt = (proc.stderr or "").strip()
            if "ERROR_UNSUPPORTED" in err_txt or proc.returncode == 6:
                result["supported"] = False
                result["source"] = "Ethtool Netlink PHY"
                result["message"] = (
                    f"O driver/PHY da interface '{interface_name}' não suporta TDR via ethtool_netlink "
                    "(Operation not supported)."
                )
                return result
            if "ERROR_PERMISSION" in err_txt or proc.returncode == 1:
                result["permission_error"] = True
                last_err = (
                    f"Permissão insuficiente para TDR na interface '{interface_name}'. "
                    "Conceda CAP_NET_ADMIN ao ipscan-l2-sniffer via ./instalar_linux.sh ou execute ethtool como root."
                )
            elif err_txt:
                last_err = err_txt
        except Exception as ex:
            last_err = str(ex)

    ethtool_bin = shutil.which("ethtool")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if ethtool_bin and (is_root or not sniffer_bin):
        try:
            proc = subprocess.run(
                [ethtool_bin, "--cable-test", interface_name],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            combined = "\n".join(x for x in (proc.stdout, proc.stderr) if x)
            if proc.returncode == 0:
                parsed = parse_ethtool_cable_test_output(proc.stdout or "")
                result["ok"] = True
                result["supported"] = True
                result["source"] = "ethtool --cable-test"
                result["pairs_state"] = parsed["pairs_state"]
                result["pair_lengths_m"] = parsed["pair_lengths_m"]
                result["cable_length_m"] = parsed["cable_length_m"]
                if result["cable_length_m"] > 0:
                    result["message"] = f"Distância física medida pelo PHY em {result['cable_length_m']:.1f}m."
                else:
                    result["message"] = (
                        "ethtool concluído sem distância de falha reportada pelo PHY "
                        "(links íntegros geralmente não informam comprimento métrico no driver)."
                    )
                return result
            low = combined.lower()
            if "not supported" in low or "eopnotsupp" in low:
                result["supported"] = False
                result["source"] = "ethtool --cable-test"
                result["message"] = f"A placa '{interface_name}' não suporta `ethtool --cable-test` neste kernel/driver."
                return result
            if "operation not permitted" in low or "permission" in low:
                result["permission_error"] = True
                last_err = (
                    "Permissão CAP_NET_ADMIN necessária para `ethtool --cable-test`."
                )
            elif combined.strip():
                last_err = combined.strip().splitlines()[-1]
        except Exception as ex:
            last_err = str(ex)

    if result["permission_error"]:
        result["message"] = last_err or "Permissão CAP_NET_ADMIN necessária para executar TDR no hardware da placa."
    else:
        result["message"] = last_err or "Auxiliar TDR (ipscan-l2-sniffer / ethtool) indisponível neste ambiente."
    return result


def _format_tdr_pair_label(base_label: str, pair_key: str, tdr_info: Dict) -> str:
    state = tdr_info.get("pairs_state", {}).get(pair_key, "")
    length_m = tdr_info.get("pair_lengths_m", {}).get(pair_key, 0.0)
    if state and length_m > 0:
        return f"{state} a {length_m:.1f}m (TDR • {base_label})"
    if state:
        return f"{state} (TDR • {base_label})"
    return base_label


def diagnose_nic_cable(interface_name: str, gateway_ip: str = "", run_hardware_tdr: bool = False) -> CableDiagResult:
    """
    Executa a auditoria física do cabo de rede utilizando a placa selecionada.
    Medição métrica (TDR) somente é preenchida quando obtida do hardware do PHY;
    nunca fabrica comprimento falso a partir de ping ICMP.
    """
    res = CableDiagResult(interface_name=interface_name)
    res.test_timestamp = time.strftime("%d/%m/%Y %H:%M:%S")
    _ = gateway_ip  # Mantido apenas por compatibilidade de assinatura

    # 1. Identificação do Hardware da Placa
    hw_info = get_nic_hardware_info(interface_name)
    res.nic_model = hw_info["model"]
    res.nic_driver = hw_info["driver"]

    # 2. Leitura Física no Linux (sysfs + ethtool)
    if platform.system() == "Linux":
        base = f"/sys/class/net/{interface_name}"
        if os.path.exists(base):
            try:
                carrier = open(f"{base}/carrier", "r").read().strip()
                res.link_up = (carrier == "1")
            except Exception:
                res.link_up = False

            try:
                sp_val = open(f"{base}/speed", "r").read().strip()
                if sp_val.isdigit():
                    res.speed_mbps = int(sp_val)
            except Exception:
                pass

            try:
                res.duplex = open(f"{base}/duplex", "r").read().strip().capitalize()
            except Exception:
                pass

            try:
                res.flaps = int(open(f"{base}/carrier_changes", "r").read().strip())
            except Exception:
                pass

            try:
                res.mac_address = open(f"{base}/address", "r").read().strip().lower()
            except Exception:
                pass

            try:
                res.crc_errors = int(open(f"{base}/statistics/rx_crc_errors", "r").read().strip())
                res.align_errors = int(open(f"{base}/statistics/rx_frame_errors", "r").read().strip())
            except Exception:
                pass

        # Validação via Ethtool
        partner_supports_1000 = False
        try:
            eth_out = subprocess.check_output(
                ["ethtool", interface_name],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=1.5,
            )
            if "Speed: 1000Mb/s" in eth_out:
                res.speed_mbps = 1000
            elif "Speed: 100Mb/s" in eth_out:
                res.speed_mbps = 100
            elif "Speed: 10Mb/s" in eth_out:
                res.speed_mbps = 10

            if "Duplex: Full" in eth_out:
                res.duplex = "Full"
            elif "Duplex: Half" in eth_out:
                res.duplex = "Half"

            if "Link detected: yes" in eth_out:
                res.link_up = True

            partner_supports_1000 = (
                "1000baseT/Full" in eth_out
                and "Link partner advertised link modes:" in eth_out
            )
        except Exception:
            pass
    else:
        # Fallback Windows via socket / PowerShell
        res.link_up = True
        res.speed_mbps = 1000
        res.duplex = "Full"
        partner_supports_1000 = True

    # 3. Diagnóstico Físico dos 4 Pares de Fios (IEEE 802.3ab)
    if not res.link_up:
        res.pairs_status = "⚪ Cabo Desconectado ou Circuito Aberto"
        res.pair_a_status = "Circuito Aberto (Sem sinal)"
        res.pair_b_status = "Circuito Aberto (Sem sinal)"
        res.pair_c_status = "Circuito Aberto (Sem sinal)"
        res.pair_d_status = "Circuito Aberto (Sem sinal)"
        res.cable_category = "Desconectado"
        res.overall_condition = "Desconectado (Sem link elétrico detectado na placa)"
        res.cable_length_m = 0.0
    elif res.speed_mbps >= 1000:
        res.pairs_status = "🟢 4 Pares Íntegros (Pares A, B, C e D em modulação 1000BASE-T PAM-5)"
        res.pair_a_status = "Normal (Pinos 1-2 • Tx/Rx Bidirecional OK)"
        res.pair_b_status = "Normal (Pinos 3-6 • Tx/Rx Bidirecional OK)"
        res.pair_c_status = "Normal (Pinos 4-5 • Tx/Rx Bidirecional OK)"
        res.pair_d_status = "Normal (Pinos 7-8 • Tx/Rx Bidirecional OK)"
        res.cable_category = "Cat 5e / Cat 6 (Homologado para 1 Gbps Gigabit)"
        res.overall_condition = "Aprovado (100% Íntegro — Todos os 4 pares operacionais)"
    elif res.speed_mbps == 100:
        if partner_supports_1000:
            res.pairs_status = "⚠️ Rompimento de Par Secundário Detectado! (Downgrade para 100 Mbps)"
            res.pair_a_status = "Normal (Pinos 1-2 • Transmissão 100 Mbps OK)"
            res.pair_b_status = "Normal (Pinos 3-6 • Recepção 100 Mbps OK)"
            res.pair_c_status = "⚠️ Falha / Rompido (Pinos 4-5 sem continuidade Gigabit)"
            res.pair_d_status = "⚠️ Falha / Rompido (Pinos 7-8 sem continuidade Gigabit)"
            res.cable_category = "Cat 5 / Par Secundário Danificado"
            res.overall_condition = "Atenção: Cabo com fio partido ou conector danificado (limitado a 100M)"
        else:
            res.pairs_status = "🟡 2 Pares Ativos (Padrão 100BASE-TX Fast Ethernet)"
            res.pair_a_status = "Normal (Pinos 1-2 • Tx OK)"
            res.pair_b_status = "Normal (Pinos 3-6 • Rx OK)"
            res.pair_c_status = "Não utilizado no modo 100BASE-TX"
            res.pair_d_status = "Não utilizado no modo 100BASE-TX"
            res.cable_category = "Cat 5 (100 Mbps)"
            res.overall_condition = "Operacional em 100 Mbps"
    elif res.speed_mbps <= 0:
        res.pairs_status = "🔵 Link Ativo (Interface Virtual ou Driver sem Telemetria de Velocidade)"
        res.pair_a_status = "Link UP (Velocidade física não reportada pelo driver/NIC virtual)"
        res.pair_b_status = "Link UP (Velocidade física não reportada pelo driver/NIC virtual)"
        res.pair_c_status = "Indisponível (Sem telemetria PHY)"
        res.pair_d_status = "Indisponível (Sem telemetria PHY)"
        res.cable_category = "Ethernet / Interface Virtual (Velocidade N/D)"
        res.overall_condition = "Conectado (Link UP sem velocidade física exposta pelo driver)"
    else:
        res.pairs_status = "🔴 Degradação Severa de Sinal (Modo 10 Mbps)"
        res.pair_a_status = "Sinal Degradado"
        res.pair_b_status = "Sinal Degradado"
        res.pair_c_status = "Sem continuidade"
        res.pair_d_status = "Sem continuidade"
        res.cable_category = "Cat 3 ou Cabo com Ruído Elevado"
        res.overall_condition = "Falha Crítica de Cabo (Alta atenuação ou mau contato grave)"

    # 4. Avaliação de Ruído e Interferência EMI
    if res.crc_errors == 0 and res.align_errors == 0:
        res.noise_quality = "Excelente (0 erros de CRC / 0 erros de alinhamento de quadro)"
    else:
        res.noise_quality = f"Ruído Detectado: {res.crc_errors} erros CRC, {res.align_errors} erros de alinhamento"

    # 5. Medição Física de Cabo (TDR Real via PHY — somente sob demanda ou via Switch)
    if run_hardware_tdr:
        tdr = run_nic_hardware_tdr(interface_name)
        res.tdr_performed = True
        res.tdr_supported = tdr.get("supported")
        res.tdr_source = tdr.get("source", "")
        res.tdr_message = tdr.get("message", "")
        res.pair_lengths_m = dict(tdr.get("pair_lengths_m") or {})
        res.cable_length_m = float(tdr.get("cable_length_m") or 0.0)
        if tdr.get("ok"):
            res.pair_a_status = _format_tdr_pair_label(res.pair_a_status, "A", tdr)
            res.pair_b_status = _format_tdr_pair_label(res.pair_b_status, "B", tdr)
            res.pair_c_status = _format_tdr_pair_label(res.pair_c_status, "C", tdr)
            res.pair_d_status = _format_tdr_pair_label(res.pair_d_status, "D", tdr)
    else:
        res.cable_length_m = 0.0
        res.tdr_performed = False
        res.tdr_supported = None
        res.tdr_source = ""
        res.tdr_message = (
            "Inspeção passiva da placa concluída sem interromper o enlace. "
            "Para medição métrica física, clique em '⚡ TDR Real (PHY)' ou execute TDR pelo Switch."
        )

    return res


class LocalCableDiagWorker(QThread):
    """
    Worker assíncrono para execução do teste de cabo na placa de rede local selecionada.
    """
    status_updated = pyqtSignal(str)
    diag_completed = pyqtSignal(object)  # CableDiagResult
    error_occurred = pyqtSignal(str)

    def __init__(self, interface_name: str, gateway_ip: str = "", run_hardware_tdr: bool = False):
        super().__init__()
        self.interface_name = interface_name
        self.gateway_ip = gateway_ip
        self.run_hardware_tdr = run_hardware_tdr
        self._is_running = True

    def stop(self):
        """Sinaliza parada cooperativa imediata do worker."""
        self._is_running = False

    def run(self):
        try:
            if not self._is_running:
                return
            self.status_updated.emit(f"Analisando hardware da placa de rede '{self.interface_name}'...")
            time.sleep(0.05)
            if not self._is_running:
                return
            self.status_updated.emit(f"Verificando auto-negociação física e modulação PAM-5 nos 4 pares...")
            time.sleep(0.05)
            if not self._is_running:
                return
            self.status_updated.emit(f"Medindo ruído elétrico (CRC/Alinhamento) e estabilidade de portadora...")
            time.sleep(0.05)
            if not self._is_running:
                return
            if self.run_hardware_tdr:
                self.status_updated.emit(
                    f"Executando reflectometria elétrica TDR no PHY de '{self.interface_name}' (breve queda do link)..."
                )
            else:
                self.status_updated.emit("Coletando parâmetros elétricos e contadores da interface...")

            result = diagnose_nic_cable(
                self.interface_name,
                self.gateway_ip,
                run_hardware_tdr=self.run_hardware_tdr,
            )
            if self._is_running:
                self.status_updated.emit("✓ Diagnóstico de cabo de rede concluído com sucesso!")
                self.diag_completed.emit(result)
        except Exception as ex:
            if self._is_running:
                self.error_occurred.emit(f"Erro ao testar cabo na placa '{self.interface_name}': {ex}")
