"""
Módulo de Versionamento do IP Scan IGT
Controla a versão semântica, numeração de compilação (build) e histórico de atualizações.
"""
import os
import subprocess
import sys

from core.config_paths import get_project_root

# Versão Semântica Oficial (MAJOR.MINOR.PATCH)
APP_VERSION = "2.17.0"
APP_RELEASE_DATE = "27/12/2026"

_IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"


def _win_no_window_kwargs() -> dict:
    if not _IS_WINDOWS:
        return {}
    kwargs = {}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    kwargs["startupinfo"] = startupinfo
    return kwargs


def get_git_info(repo_dir: str = None) -> tuple:
    """
    Obtém a contagem total de commits e o hash curto do Git para compor o build do versionamento.
    Suporta fallback para metadados de instalação ZIP (.version_meta.json) quando o Git não estiver disponível.
    """
    if not repo_dir:
        repo_dir = get_project_root()
    try:
        win_kw = _win_no_window_kwargs()
        count = subprocess.check_output(
            ["git", "rev-list", "--count", "HEAD"],
            cwd=repo_dir,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            **win_kw,
        ).strip()
        short_hash = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo_dir,
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=1.5,
            **win_kw,
        ).strip()
        if count and short_hash:
            return count, short_hash
    except Exception:
        pass

    # Fallback to .version_meta.json for non-git / manual zip installations
    try:
        meta_file = os.path.join(repo_dir, ".version_meta.json")
        if os.path.exists(meta_file):
            import json
            with open(meta_file, "r", encoding="utf-8") as f:
                d = json.load(f)
                sha = d.get("commit_sha", "").strip()
                if sha:
                    return "Release", sha
    except Exception:
        pass

    return "", ""


def get_full_version(repo_dir: str = None) -> str:
    """
    Retorna a versão completa formatada:
    Exemplo: v2.3.0 (Build 8 • 5dc18e1)
    """
    count, short_hash = get_git_info(repo_dir)
    if count and short_hash:
        return f"v{APP_VERSION} (Build {count} • {short_hash})"
    return f"v{APP_VERSION}"


def get_short_version() -> str:
    """
    Retorna a versão semântica simples:
    Exemplo: v2.3.0
    """
    return f"v{APP_VERSION}"


VERSION_HISTORY = [
    {
        "version": "v2.17.0",
        "date": "27/12/2026",
        "title": "Dossiê da Placa de Rede, Sonda ARP L2 Ativa, Catálogo TDR, DNS Local no Benchmark e Controles do Painel",
        "notes": [
            "Nova área **🖧 Placa de Rede** (aba na tela principal + janela dedicada em `Ferramentas` / menu de placas / `NetworkInterfaceDialog` — `core/nic_hardware_engine.py`, `ui/nic_hardware_dialog.py`): inspeção profunda de hardware sem root mostrando fabricante, chipset, placa/subsistema OEM, revisão, IDs PCI/USB, formato físico e tamanho de conector/slot (PCIe x1..x16, M.2 2230, USB, Virtual), geração e largura de banda do barramento, consumo elétrico USB, alerta automático de gargalo (ex.: placa Gigabit em porta USB 2.0), IRQ/IOMMU/BARs, driver, firmware, modos suportados e do parceiro, Jumbo Frames/MTU, offloads de hardware, Ring Buffers, WoL, EEE, PTP, Wi-Fi e telemetria RX/TX em tempo real.",
            "Sonda ARP L2 ativa em tempo real (`--arp-scan` em `native/l2_sniffer.c`, `active_arp_scan()` / `read_arp_states()` / `lookup_mac_for_ip()` em `core/scanner_engine.py`, `ScanWorker` em `main.py`): elimina falsos positivos de equipamentos desligados que permanecem no cache ARP do sistema operacional e corrige falso positivo de `ping.exe` no Windows (`Host de destino inacessível` com exit code 0), mantendo detecção confiável de hosts com firewall via ARP Reply ao vivo.",
            "Catálogo de Compatibilidade TDR Real (PHY) (`TDR_COMPATIBLE_NICS` e `assess_nic_tdr_compatibility()` em `core/cable_diagnostic_engine.py`, banner dinâmico e tabela de referência em `ui/cable_diagnostic_dialog.py`): avalia automaticamente se o chipset/driver da placa selecionada suporta reflectometria TDR por hardware (`ethtool --cable-test`) e exibe chipsets compatíveis, parciais e não suportados.",
            "Benchmark de Servidores DNS (`ui/internet_test_dialog.py`): inclusão automática e destaque visual dos servidores DNS atualmente configurados na placa de rede da máquina junto aos demais provedores do benchmark (sem duplicação quando o DNS local coincide com um provedor público, mantendo ordenação comparativa por latência e fallback `nmcli` no Linux).",
            "Painel Monitor de Ping Dinâmico & Detalhes (`main.py`, `ui/ui_theme.py`): adicionados controles sutis de Minimizar (`−`/`▴`) e Maximizar (`□`/`❐`) ao lado do botão Fechar, totalmente sincronizados com o arraste do divisor (`QSplitter`) para recolher em barra ou expandir em tela cheia, além de guarda contra pintura em altura zero no osciloscópio.",
            "Configurador IE / Edge (`main.py`, `ui/ie_camera_config_dialog.py`): ao clicar no botão `🌐 IE`, exibe primeiro uma janela explicativa detalhando tudo o que o processo faz no navegador (backup do Registro, motor IE, Modo IE/XML no Edge, ActiveX, Sites Confiáveis LAN, TLS legado e reversão) com opção `OK` ou `Cancelar`, além de confirmação explícita antes de aplicar as alterações.",
            "Menu Ajuda (`main.py`): adicionado submenu `📥 Download` com links diretos para a página de Releases e para o repositório oficial do projeto no GitHub.",
        ],
    },
    {
        "version": "v2.16.1",
        "date": "09/12/2026",
        "title": "Adaptação Dinâmica da Simulação do Detector de DHCP Intruso para Qualquer Sub-rede e CI",
        "notes": [
            "Correção em `core/dhcp_detector_engine.py` (`get_demo_dhcp_scan`) e `ui/dhcp_detector_dialog.py` (`run_demo_simulation`): a simulação do servidor legítimo agora deriva dinamicamente máscara, broadcast, gateway e IP oferecido a partir da sub-rede ativa da interface (incluindo redes `10.x.x.x/16` de runners CI e `192.168.0.0/24`), evitando conflito com o roteador intruso simulado.",
            "Adicionada cobertura de regressão multi-sub-rede em `tests/test_dhcp_detector.py` garantindo veredito `ROGUE_DETECTED` consistente (1 intruso e 1 autorizado) em qualquer ambiente.",
        ],
    },
    {
        "version": "v2.16.0",
        "date": "08/12/2026",
        "title": "Detector de DHCP Intruso (Rogue DHCP Detector) com Sonda L2/UDP, Whitelist e Diagnóstico RFC 2132",
        "notes": [
            "Novo motor `core/dhcp_detector_engine.py` RFC 2131/2132 enviando sondas `DHCPDISCOVER` com MAC sintético administrado localmente (`02:49:47:xx:xx:xx`) para nunca interferir no IP/lease ativo da máquina.",
            "Captura multi-estratégia: socket L2 `AF_PACKET` (com fallback automático via Polkit/`pkexec` no Linux) e UDP porta 68, capturando roteadores invasores mesmo fora da sub-rede local com MAC de origem L2 real, fabricante via base IEEE OUI e leitura do lease atual sem root.",
            "Classificação inteligente + Whitelist persistente (`dhcp_detector.json`): detecta roteadores intrusos em sub-rede conflitante, spoofing de MAC em servidor autorizado, múltiplos DHCPs concorrentes e injeção PXE/TFTP (Opções 66/67), além de modo Simulação e exportação `.txt`/`.json`/`.csv` em `ui/dhcp_detector_dialog.py` (`🛡️ Segurança ▾` e `Ctrl+Shift+D`).",
        ],
    },
    {
        "version": "v2.15.2",
        "date": "08/12/2026",
        "title": "Detecção Automática de VLC sem Módulo RTSP (`live555`) no Linux com Fallback para FFplay",
        "notes": [
            "Correção definitiva do travamento/carregamento infinito no VLC em distribuições Linux (Ubuntu 24.04 / Debian 12 / Tuxedo OS) onde o pacote `vlc` é compilado com `--disable-live555` e não possui módulo cliente RTSP compatível com câmeras IP (`core/onvif_engine.py`): `vlc_supports_rtsp()` verifica via `vlc --list` se há suporte a `live555` e redireciona automaticamente para o `ffplay` (`ffmpeg`) tanto no player individual quanto no Mosaico/Playlist Multi-Câmeras.",
            "Transparência na barra de status e nas configurações (`main.py`, `ui/video_config_dialog.py`): indica na barra inferior quando o stream é reproduzido via FFplay por ausência do módulo RTSP (`live555`) no VLC do sistema e exibe aviso explicativo + prévia efetiva na janela de Configuração de Vídeo.",
            "Instalador 1-clique no Linux Debian/Ubuntu (`ui/vlc_install_dialog.py`) atualizado para instalar `ffmpeg vlc` juntos, garantindo suporte RTSP nativo.",
        ],
    },
    {
        "version": "v2.15.1",
        "date": "08/12/2026",
        "title": "Correção de Abertura RTSP no VLC (Linux), Sanitização de Ambiente PyInstaller & Reinício Automático Pós-Atualização",
        "notes": [
            "Correção na abertura de câmeras RTSP no VLC (`core/onvif_engine.py`, `ui/video_config_dialog.py`): substituição do argumento global `--rtsp-tcp` (incompatível com builds VLC sem módulo `live555` como Debian/Ubuntu/Tuxedo) por `--avformat-options=rtsp_transport=tcp` + opção por item `:rtsp-tcp`, garantindo clique e reprodução funcionais em RTSP na barra inferior, itens filhos e duplo-clique na tabela de propriedades (`main.py`).",
            "Novo sanitizador de ambiente PyInstaller (`build_clean_subprocess_env()` em `core/config_paths.py`) restaurando `LD_LIBRARY_PATH_ORIG`/`LIBPATH_ORIG` e removendo variáveis `_MEIPASS`/`_MEIPASS2`/`QT_PLUGIN_PATH`/`QT_QPA_PLATFORM_PLUGIN_PATH` ao lançar players externos (VLC/FFplay), terminais ou o próprio executável.",
            "Correção da reinicialização automática pós-atualização em binários compilados (`core/updater_engine.py`, `main.py`): `restart_application()` agora executa de forma desacoplada com ambiente limpo e atraso seguro de 0,6s (`/bin/sh -c 'sleep 0.6; exec \"$@\"'` no Linux/macOS e `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` no Windows) e `on_update_completed()` define `self._force_quit = True` antes do fechamento.",
        ],
    },
    {
        "version": "v2.15.0",
        "date": "08/12/2026",
        "title": "Banco de Senhas RTSP (SQLite), Auto-Autenticação Basic/Digest & Visualizador Multi-Câmeras (Mosaico / Playlist .m3u)",
        "notes": [
            "Novo motor `core/rtsp_credentials_db.py` em SQLite local (`rtsp_credentials.db`) com perfis de credenciais por cliente/grupo/fabricante e prioridade, vínculos persistentes por MAC/IP, importação/exportação JSON, codificação segura de caracteres especiais na URL e conversão automática Main Stream ↔ Substream.",
            "Autenticação RTSP real em Python puro (`test_rtsp_auth` RFC 2326 Basic e MD5 Digest) com detecção automática (`resolve_authenticated_rtsp`): ao abrir uma câmera, testa o vínculo salvo e os perfis do banco por fabricante/prioridade e grava automaticamente o vínculo quando autenticado.",
            "Nova janela `ui/rtsp_credentials_dialog.py` (Perfis de Senhas, Câmeras Vinculadas e Multi-Câmeras) + `launch_multi_rtsp_wall` em `core/onvif_engine.py` para abrir dezenas de câmeras juntas em Grade (Mosaico posicionado via FFplay/VLC) ou Playlist VLC `.m3u`, além do prompt rápido `QuickCameraCredDialog` integrado na tela principal, CFTV/SADP, Configuração de Vídeo e Nmap.",
        ],
    },
    {
        "version": "v2.14.1",
        "date": "08/12/2026",
        "title": "Correção de Upload em Fibra (Escalonamento Multi-Stream) & Redesign UI/UX Completo do Speed Test",
        "notes": [
            "Correção do gargalo de upload em links de alta velocidade (`core/speed_test_engine.py`): escalonamento adaptativo de conexões HTTP/1.1 Keep-Alive com ramp-up dinâmico (até 28x/32x/40x conforme RTT e banda de download), remoção do teto fixo de `SO_SNDBUF` e filtragem de pico isolado no jitter.",
            "Redesign completo de UI/UX da janela de Teste de Velocidade e Benchmark DNS (`ui/internet_test_dialog.py`): escopo QSS por `QFrame#<id>` eliminando bordas duplicadas em `QLabel`, layout NOC balanceado em 2 colunas que cabe perfeitamente em `1366×768`, 3 Hero KPIs (Download, Upload, Ping) com badges, selo visual colorido de Bufferbloat (`A+..F`), gráfico amplo com eixo Y limpo e gradiente, matriz QoE 1×4 unificada e símbolos Unicode nítidos sem quadrados.",
        ],
    },
    {
        "version": "v2.14.0",
        "date": "08/12/2026",
        "title": "Speed Test Multi-Stream Profissional (Bufferbloat, Gráfico Ao Vivo & Histórico) e Instalador VLC 1-Clique + Cópia RTSP",
        "notes": [
            "Novo motor de Speed Test (`core/speed_test_engine.py`) com conexões HTTP/1.1 Keep-Alive persistentes, download e upload multi-stream adaptativos (até 8 fluxos paralelos com payload incompressível), modo Conexão Única, 3 perfis de duração (`fast`, `standard`, `precision`), exclusão da janela de aquecimento e média aparada steady-state.",
            "Medição simultânea de latência sob carga (Loaded Ping) durante Download e Upload com classificação de Bufferbloat (`A+` a `F` padrão Waveform), percentual de estabilidade da linha, gráfico em tempo real (`SpeedChartWidget`) e histórico persistente (`SpeedHistoryDialog`) com exportação CSV.",
            "Novo assistente de instalação do VLC em 1 clique (`ui/vlc_install_dialog.py`) com suporte a Linux (`pkexec` apt/dnf/pacman/zypper, Flatpak, terminal fallback), Windows (`winget`), botão rápido para FFplay, cópia do comando de instalação e link oficial.",
            "Ação rápida `📋 Copiar Endereço RTSP` com resolução ONVIF automática adicionada aos menus de contexto da tabela principal, favoritos, topologia, diálogo CFTV e diálogo Nmap, com tradução completa nos 9 idiomas.",
        ],
    },
    {
        "version": "v2.13.0",
        "date": "30/11/2026",
        "title": "Suíte Completa CFTV (ISAPI, ONVIF, SADP Multicast, Recuperação & Hardware), Configurador IE/Edge e Classificação na Lista de Câmeras",
        "notes": [
            "Lista de descoberta CFTV (`ui/cctv_discovery_dialog.py`) com classificação crescente/decrescente clicável por coluna (ordenação numérica de IP, máscara, gateway, status, protocolo, MAC, modelo, serial, firmware e portas), seletor/botão de ordem sincronizados, colunas reordenáveis e menu de contexto para exibir/ocultar/restaurar colunas — idêntico à tela principal.",
            "Novo motor `core/cctv_maintenance_engine.py` integrado em 5 abas na janela CFTV: Descoberta SADP/ONVIF/Dahua com filtros por protocolo, Alteração de IP via Multicast por MAC, Reset Completo (`mode=full`) e Básico (`mode=basic`) via ISAPI, Reset via ONVIF (`SetSystemFactoryDefault` Soft/Hard com WS-Security), Recuperação oficial de senha (`EncryptString`, exportação XML/dossiê e aplicação de código) e Guias de Hardware/Regravação com temporizador.",
            "Novo Configurador IE / Microsoft Edge (Modo IE) integrado (`🌐 Modo IE` no grupo CFTV e executável standalone `CameraIE_Configurador_IGT.exe` com elevação UAC) para instalar motor IE, configurar políticas do Edge, ActiveX, Sites Confiáveis LAN, TLS legado e restaurar padrão com 1 clique.",
            "Correção definitiva do erro de certificado SSL (`CERTIFICATE_VERIFY_FAILED`) no Auto-Updater para Windows combinando o repositório de certificados do sistema (CA Store) com o bundle `certifi` embutido, além da seleção segura do executável principal na atualização.",
        ],
    },
    {
        "version": "v2.12.9",
        "date": "29/11/2026",
        "title": "Redesign UI/UX NOC Compacto & Organizado para Telas de Notebook (1366×768)",
        "notes": [
            "Reorganização visual completa da janela principal (`main.py` e `ui/ui_theme.py`) com zero overflow horizontal em resoluções `1366×768` (`ribbonScroll` sem barra horizontal).",
            "Barra de ferramentas classificada em 4 grupos semânticos visuais (`REDE`, `CFTV`, `AUDITORIA` e `EXPORTAR`), consolidando Watchdog, Network Guard, Snapshots Diff, Traceroute e System Doctor no dropdown `🛡️ Segurança ▾`.",
            "Cabeçalho superior reorganizado em pílulas visuais (`ifacePill` e `rangePill`), controles do sistema (`Tema`, `Idioma`, `Atualizar`) ancorados à direita, barra de expansão e badges KPI movidos para o canto direito das abas (`QTabWidget.setCornerWidget`) e `NetworkTopologyWidget` com barra rolável.",
        ],
    },
    {
        "version": "v2.12.8",
        "date": "29/11/2026",
        "title": "Descoberta L2 de Câmeras IP / NVRs Mesmo Fora da Faixa IP (SADP, Dahua/Intelbras & ONVIF)",
        "notes": [
            "Novo modo nativo em C (`--discover-cctv <iface> [timeout]` em `native/l2_sniffer.c`) usando socket raw AF_PACKET com promiscuidade L2 para enviar e capturar sondas Hikvision SADP (`239.255.255.250:37020`), Dahua/Intelbras `DHDiscover` (`239.255.255.251:37810` + broadcast) e ONVIF WS-Discovery (`239.255.255.250:3702`), funcionando mesmo com `rp_filter` restritivo ou placas USB sem IPv4.",
            "Novo motor `core/cctv_discovery_engine.py` com parsers SADP XML, DHIP JSON/binário e ONVIF, detecção automática de faixa IP (`is_ip_in_subnet`), deduplicação multi-protocolo e conversão direta para `HostRecord` na tabela principal.",
            "Nova janela `ui/cctv_discovery_dialog.py` acessível pelo botão `🎥 SADP / L2` na barra principal e menu Ferramentas, com seletor de placa (incluindo USB sem IP), filtro 'Somente Fora da Faixa IP', envio em 1 clique para a tabela principal, cópia RTSP/CSV e integração automática no Scan principal (`ScanWorker`).",
        ],
    },
    {
        "version": "v2.12.7",
        "date": "29/11/2026",
        "title": "Suíte Completa Wi-Fi, Analisador Gráfico de Canais (2.4 / 5 / 6 GHz) & Otimização para Adaptadores Wi-Fi 6E/7 USB",
        "changes": [
            "Analisador Gráfico de Espectro RF (2.4 GHz, 5 GHz e 6 GHz): novo WifiSpectrumWidget em PyQt5 puro (QPainter) com curvas proporcionais à largura de banda (20/40/80/160/320 MHz), zonas DFS em 5 GHz, canais PSC em 6 GHz, destaque de canais não sobrepostos (1/6/11), marcador de melhor canal, tooltip detalhado e exportação PNG.",
            "Recomendação Inteligente de Canais & Auditoria de Segurança/Roaming: ranking 0–100 considerando interferência co-canal e adjacente, detecção de redes Abertas/WEP/WPA1, SNR baixo, possível Evil Twin (mismatch de segurança) e agrupamento Multi-BSSID para Roaming/Mesh.",
            "Monitor Ao Vivo & Estabilidade RF vs Internet: gráfico contínuo de RSSI (dBm) e Ping ao Gateway (WifiTimeSeriesWidget), teste comparativo Gateway vs 1.1.1.1 (WifiStabilityWorker), Score de Saúde Wi-Fi (0–100) e avaliação prática QoE (VoIP, 4K, Jogos, Trabalho).",
            "Otimização Sem Bloqueios para Placas Wi-Fi USB 6E/7 (rtw89 / nl80211): leitura de bandas via NetworkManager D-Bus (nmcli), driver via sysfs e piso de ruído via iw survey dump sem travar em WEXT/wiphy_lock durante varreduras de hardware real.",
        ],
    },
    {
        "version": "v2.12.6",
        "date": "29/11/2026",
        "title": "Seletor Direto de Placa de Rede na Tela Principal, Suporte a Interfaces USB sem IPv4 e TDR Real via Netlink",
        "changes": [
            "Seletor Direto de Placa de Rede na Barra Principal: novo combo 'Placa:' ao lado de Verificar com atualização automática via hot-plug (_RefreshableInterfaceCombo) permitindo trocar instantaneamente entre placas Ethernet, USB, Wi-Fi e VPN.",
            "Enumeração de Interfaces Físicas e USB sem IPv4 no Linux: get_all_network_interfaces() passa a incluir adaptadores USB e placas Ethernet físicas mesmo quando estão sem endereço IPv4 atribuído, exibindo status do link (UP/Sem Link), MAC, velocidade e fabricante/produto USB via sysfs.",
            "Detecção Precisa de Hardware USB vs PCIe: get_nic_hardware_info() lê manufacturer/product do dispositivo USB no sysfs em vez de exibir o controlador PCIe de lspci, e prioriza o slot PCIe exato via bus-info.",
            "Propagação da Placa Selecionada nos Diagnósticos: os diálogos de Diagnóstico de Cabo (CableDiagnosticDialog), Porta de Switch (LLDPSwitchDialog) e Gerenciador de Interfaces (NetworkInterfaceDialog) exibem interfaces sem IPv4 e pré-selecionam a placa ativa na tela principal.",
            "TDR Real via ethtool_netlink no Auxiliar Nativo e Empacotamento Seguro: implementação real de ETHTOOL_MSG_CABLE_TEST_ACT em native/l2_sniffer.c e remoção de setcap sobre o binário PyInstaller onefile no Linux.",
        ],
    },
    {
        "version": "v2.12.5",
        "date": "30/10/2026",
        "title": "Correção Crítica de Concorrência de Threads e Eliminação de Travamentos no Diagnóstico Wi-Fi",
        "changes": [
            "Eliminação do Travamento e Crash (SIGABRT/Exit 6): implementação de gerenciamento estrito do ciclo de vida das threads secundárias (LocalWifiDiagWorker e LocalCableDiagWorker) com métodos cooperativos de stop() e cancelamento gracioso em closeEvent() e reject().",
            "Prevenção contra Sobrescrita Concorrente de Workers: bloqueio de múltiplos disparos simultâneos ao alternar entre medições ('Medir Sinal' e 'Redes Vizinhas') com desativação síncrona dos botões de controle durante auditorias ativas.",
            "Otimização da Medição de Ping e Subprocessos: redução do tempo de resposta da auditoria Wi-Fi de ~9 segundos para ~1 segundo através de ping compacto (-c 2 -W 1 -i 0.2) e timeouts estritos em chamadas de sistema (ethtool, iw, nmcli, ip route).",
            "Correção do Padrão Wi-Fi (Wi-Fi 7 vs Wi-Fi 4): regex aprimorada com delimitadores de palavra inteira em deduce_wifi_standard, eliminando o falso positivo causado pelo termo 'beacon' no link do iw e identificando com exatidão redes 802.11n MIMO.",
            "Nova Suíte de Testes de Estabilidade (test_wifi_lifecycle.py): 6 novos testes automatizados cobrindo parada cooperativa de threads, proteção contra duplo clique e fechamento instantâneo do diálogo em meio à varredura.",
        ],
    },
    {
        "version": "v2.12.4",
        "date": "30/10/2026",
        "title": "Remoção de Simulação Wi-Fi, Padronização Fiel de Cores e Temas & Eliminação de Cortes de Texto (Pente Fino UI/UX)",
        "changes": [
            "Remoção Completa da Simulação Wi-Fi e Modo Demo: ferramentas de medição de rede sem fio (WifiDiagnosticDialog e CableDiagnosticDialog) agora operam exclusivamente com detecção física em tempo real de hardware e adaptadores sem fio locais.",
            "Padronização Completa de Cores e Temas (UI/UX): harmonização total das paletas de cores do CableDiagnosticDialog, WifiDiagnosticDialog e NmapDialog com o padrão da janela principal (cinza clássico industrial no Modo Claro e azul marinho profundo no Modo Escuro).",
            "Eliminação de Cortes em Caixas de Texto, Rótulos e Abas: introdução de área de rolagem responsiva na barra de ferramentas superior (Ribbon), remoção de limites verticais rígidos em linhas de resultados, e ajuste automático das abas principais ('Resultados') e campos de entrada/busca sem corte de texto.",
            "Auditoria Completa 'Pente Fino' de Confiabilidade: bateria de testes cobrindo fluxo de usuário, autodetecção de sub-rede, speed test, LLDP/switches, nmap e integridade gráfica com 100% de sucesso.",
        ],
    },
    {
        "version": "v2.12.3",
        "date": "30/10/2026",
        "title": "Tradução Multilíngue Completa do Catálogo de Scripts NSE (Descrições, Categorias e Presets)",
        "changes": [
            "Tradução Integral das Descrições Funcionais (nmap_scripts_i18n.py): todas as 605 descrições de scripts do catálogo NSE traduzidas com alta fidelidade para Português (pt_BR), adaptando-se instantaneamente quando o usuário altera o idioma do programa.",
            "Tradução Dinâmica de Categorias e Presets: todas as classes oficiais do Nmap (vuln, discovery, safe, auth, brute, etc.) e os 9 presets traduzidos nos 9 idiomas da aplicação (pt_BR, en, es, it, fr, ru, uk, zh_CN, pl).",
            "Seletor de Idioma Integrado no Diálogo Nmap (nmap_dialog.py): dropdown de bandeiras/idiomas no topo da tela do Nmap permitindo alternância instantânea sem sair da janela.",
            "Busca Bilingue / Multilíngue em Tempo Real: o campo de pesquisa agora localiza scripts tanto pelos termos originais em inglês quanto pelos equivalentes em português e nas categorias traduzidas.",
        ],
    },
    {
        "version": "v2.12.2",
        "date": "30/10/2026",
        "title": "Integração do Catálogo Oficial de 605 Scripts NSE do Nmap com Presets Rápidos e UI/UX Intuitiva",
        "changes": [
            "Catálogo Completo dos 605 Scripts NSE (nmap_scripts_db.py): parser nativo de script.db e metadados oficiais do Nmap com descrições em português, categorias (vuln, discovery, safe, auth, brute, web, etc.) e busca dinâmica em tempo real.",
            "Presets Rápidos de 1-Clique na Tela do Nmap (nmap_dialog.py): botões de disparo instantâneo para Vulnerabilidades/CVEs, Reconhecimento & Banners, Auditoria Web & APIs, Criptografia SSL/TLS, Windows & SMB (MS17-010 EternalBlue), Autenticação & Contas Fracas, Câmeras IP & CFTV e Padrão Seguro Oficial (-sC).",
            "Seleção Intuitiva Multi-Script e Preview do Comando: tabela interativa com checkboxes por linha, contadores de seleção em tempo real, seleção/desmarcação em massa e visualização ao vivo do comando Nmap formatado.",
            "Visualização Estruturada dos Achados de Scripts e CVEs: separador inteligente dos resultados dos scripts NSE com classificação de severidade (🚨 VULNERÁVEL, ⚠️ ALERTA, ℹ️ INFO) e correlação direta com a base local de CVEs.",
            "Interface Maximizada com Suporte a Tela Cheia (F11): layout imersivo com navegação por 4 abas estruturadas, suporte completo aos temas Dark e Light e atalho Ctrl+Enter para execução rápida.",
        ],
    },
    {
        "version": "v2.12.1",
        "date": "30/10/2026",
        "title": "Botão Dedicado Wi-Fi no Ribbon, Janelas em Tela Cheia e Padronização Visual de Temas (Cabo & Wi-Fi)",
        "changes": [
            "Botão Dedicado '📶 Wi-Fi Test' no Ribbon Principal e Menu Ferramentas (Ctrl+W): desacoplado da janela de teste de cabo e posicionado lado a lado com '⚡ Cable Test' para acesso direto em 1 clique.",
            "Abertura em Tela Cheia Maximizada por Padrão: tanto a tela de Diagnóstico de Cabo (CableDiagnosticDialog) quanto a de Wi-Fi (WifiDiagnosticDialog) iniciam maximizadas adaptando-se a 100% da resolução da tela, com suporte a F11 e scroll responsivo.",
            "Padronização Completa de Cores e Temas (Dark & Light Mode): sincronização total com os tokens de design do IP Scan IGT (ui_theme.py), eliminando cores fixas e garantindo alto contraste e elegância visual em ambos os modos.",
            "Desacoplamento Arquitetural (wifi_diagnostic_dialog.py): criação de diálogo visual independente para Wi-Fi sem botões ou abas confusas dentro da janela de cabo de rede.",
        ],
    },
    {
        "version": "v2.12.0",
        "date": "30/10/2026",
        "title": "Atualizador Automático In-App com Auto-Restart, Diagnóstico Wi-Fi Completo e Botão Cable Test no Ribbon",
        "changes": [
            "Atualizador Automático In-App em 1 Clique (updater_engine.py): comparação inteligente de versões diretamente contra o GitHub Releases, download de binários com barra de progresso em tempo real, substituição atômica de executáveis e reinicialização automática instantânea do aplicativo sem precisar abrir navegador.",
            "Diagnóstico Completo de Sinal e Redes Wi-Fi (wifi_diagnostic_engine.py): auditoria precisa de potência RSSI (-dBm e %), medidor de sinal gráfico colorido, reconhecimento de padrões Wi-Fi 4/5/6/7, frequência (2.4, 5 e 6 GHz), largura de canal (20/40/80/160 MHz), taxa de enlace PHY (Tx/Rx Bitrate), relação sinal-ruído (SNR), ping/jitter até o gateway e varredura de redes vizinhas com análise de congestionamento de canal.",
            "Botão Dedicado '⚡ Cable Test' no Ribbon Principal: atalho rápido na barra superior posicionado imediatamente ao lado do botão '🔌 Porta Switch' (Ctrl+K).",
            "Overhaul UI/UX da Janela de Diagnóstico (cable_diagnostic_dialog.py): alternância fluida entre [⚡ Cabo de Rede (Ethernet)] e [📶 Wi-Fi (Sinal & Redes)], barra visual de distância métrica (0-100m Cat 5e/6), layout gráfico dos 4 pares (IEEE 802.3ab PAM-5) e modo de homologação Wi-Fi 6 corporativo.",
        ],
    },
    {
        "version": "v2.11.3",
        "date": "30/10/2026",
        "title": "Diagnóstico e Medição de Cabo de Rede via Placa Local (NIC), Auditoria Híbrida Web/SNMP e Topologia Real",
        "changes": [
            "Botão Dedicado '⚡ Cable Test' no Ribbon Principal: posicionado estrategicamente ao lado do botão '🔌 Porta Switch' para acesso em 1 clique ao centro de diagnósticos físicos e de rádio da rede (atalho Ctrl+K).",
            "Novo Motor de Diagnóstico Completo de Wi-Fi (wifi_diagnostic_engine.py): auditoria de potência de sinal RSSI (-dBm e %), identificação de geração (Wi-Fi 4, Wi-Fi 5 Wave 2, Wi-Fi 6/6E 802.11ax, Wi-Fi 7), taxa PHY Tx/Rx, frequência e largura de canal (20/40/80/160 MHz), relação sinal-ruído (SNR), ping/jitter sem fio e varredura de redes vizinhas com análise de congestionamento de canal.",
            "Overhaul Visual UI/UX do CableDiagnosticDialog: nova interface em abas segmentadas [⚡ Cabo de Rede] e [📶 Wi-Fi], barra gráfica de distância do cabo (0-100m Cat 5e/6), mostrador luminoso de nível de sinal RSSI, tabela de espectro de canais e modo demonstrativo Wi-Fi 6 corporativo.",
            "Motor de Diagnóstico e Medição de Cabo de Rede via Placa Local (cable_diagnostic_engine.py): auditoria física e elétrica do cabo de rede executada diretamente através da placa de rede selecionada pelo usuário no computador (ex: enp7s0 / Realtek RTL8111/8168), sem depender de credenciais de switch.",
            "Janela Dedicada CableDiagnosticDialog (Ctrl+K): nova interface visual exibindo diagrama elétrico dos 4 pares de fios RJ-45 (Pares A, B, C e D em modulação IEEE 802.3ab PAM-5), medição de comprimento em metros (ex: 8.0m), análise de ruído/EMI (erros CRC e alinhamento) e estabilidade de conector (carrier flapping).",
            "Integração do Botão '⚡ Medir Cabo da Placa' no Diálogo do Switch (LLDPSwitchDialog): acionamento direto ao lado do seletor de interfaces de rede e no menu 'Ferramentas' da janela principal.",
            "Remoção dos modos de simulação demonstrativa da interface de auditoria do switch (LLDPSwitchDialog): exibição focada exclusivamente no switch e topologia física reais descobertos na rede local.",
            "Motor de Auditoria Híbrida Web/SNMP (Airoha EN8851 / EcoNet / FreeRTOS): suporte completo à extração do estado físico das portas (/portCur.xml) e tabela MAC FDB dinâmica (/dynamicmacentry.xml) via HTTP autenticado (SHA-256) com encerramento de sessão automático (/logout.cgi).",
            "Mapeamento e Decodificação de Bitmaps de Porta (L2 Topology): resolução da convenção interna de bitmask do SoC Airoha (Bit 0 reservado à CPU interna, '1 << N' mapeado à porta física N), identificando com precisão a Porta 1 (Uplink/Gateway) e Porta 16 (Estação de Trabalho Local).",
            "Validação Proativa de Capacidades no Sniffer L2 (l2_sniffer.c): nova flag '--test-cap' / '-t' e função check_sniffer_binary_cap() prevenindo 'Address family not supported' e garantindo seleção automática do binário auxiliar com CAP_NET_RAW no Linux.",
            "Interface de Credenciais no Diálogo LLDP (lldp_dialog.py): inclusão de campos de autenticação web rápida (usuário/senha) no painel de auditoria do switch com repasse ao worker assíncrono.",
        ],
    },
    {
        "version": "v2.11.2",
        "date": "28/10/2026",
        "title": "Sincronização Forçada de Binário Compilado e Resolução de Atualização no Gerenciador de Pacotes",
        "changes": [
            "Garantia de Compilação Inteligente (build_deb.sh): verificação dinâmica de timestamps nos arquivos-fonte Python para disparar automaticamente o PyInstaller antes da geração de pacotes, impedindo distribuição de binários desatualizados.",
            "Atualização de Versão para o Gerenciador de Pacotes (APT / Discover / QApt): avanço de versão de pacote para v2.11.2 permitindo ao sistema operacional detectar a atualização do .deb sem bloqueio por 'mesma versão já instalada'.",
            "Sincronização de Executáveis em Espaço de Usuário: atualização imediata de ~/.local/bin/ip-scan-igt e atalhos .desktop locais garantindo execução direta da versão mais recente.",
        ],
    },
    {
        "version": "v2.11.1",
        "date": "28/10/2026",
        "title": "Automação de Permissões L2 nos Instaladores (.deb / .exe), Polkit Interativo e Blindagem de Segurança",
        "changes": [
            "Automação L2 no Pacote Debian (.deb): inclusão de pós-instalação (DEBIAN/postinst) aplicando 'setcap cap_net_raw,cap_net_admin+eip' diretamente no binário e adição da dependência 'libcap2-bin', eliminando a necessidade de comandos manuais no terminal.",
            "Automação L2 no Script de Instalação Linux (instalar_linux.sh): concessão automática e permanente de 'setcap' no binário instalado (/opt/ipscan-igt, /usr/local/bin e ~/.local/bin) com verificação inteligente de integridade.",
            "Instalador Windows (.exe / Inno Setup): elevação administrativa nativa (PrivilegesRequired=admin) e regras automáticas de firewall liberando o tráfego de descoberta broadcast e multicast.",
            "Assistente Interativo de Permissão L2 (LLDPSwitchDialog): assistente visual com fallback inteligente para SNMP Bridge-MIB (sem requerer root), botão de elevação gráfica via Polkit (pkexec) em 1 clique e comando copiável para o clipboard.",
            "Auditoria Completa e Blindagem de Segurança: varredura no repositório confirmando ausência de tokens/chaves e reforço do .gitignore contra arquivos de credenciais, certificados e variáveis de ambiente.",
        ],
    },
    {
        "version": "v2.11.0",
        "date": "27/10/2026",
        "title": "Identificador Visual de Porta de Switch (LLDP / CDP / SNMP) e Overhaul de Auditoria L2/L3",
        "changes": [
            "Painel Frontal 1U Vetorial Interativo (SwitchFrontPanelWidget): renderização realista de switch em rack de 19 polegadas (8, 16, 24 e 48 portas RJ45 com pinos banhados a ouro e slots SFP+ de fibra), LEDs de link (UP/DOWN) e animação pulsante com patch cord conectado destacando a porta local exata.",
            "Escuta Passiva L2 Multicast (LLDP & Cisco CDP): captura de pacotes LLDP (IEEE 802.1AB) e CDP na camada de enlace sem interferir na rede, identificando Chassis ID, SysName, modelo, VLAN Nativa (PVID), capacidades e número da porta.",
            "Mapeamento Ativo via SNMP Bridge-MIB: correlação do endereço MAC da estação local na tabela de encaminhamento L2 (dot1dTpFdbTable / dot1dBasePortIfIndex) para localização física sem necessidade de privilégios de administrador/root.",
            "Presets de Demonstração Integrados: simulação instantânea com 1 clique de switches corporativos reais de mercado (Cisco Catalyst 2960X de 24 portas, Ubiquiti UniFi Pro PoE de 48 portas, MikroTik Cloud Router Switch CRS326 de 24 portas e HP Aruba 2530 de 8 portas).",
            "Janela Dedicada (LLDPSwitchDialog): seletor de interfaces de rede, IP do switch alvo, cards detalhados de dados do equipamento, porta local e diagnóstico com exportação de relatório técnico e download do painel em imagem PNG.",
            "Integração Global na Interface Principal: atalho rápido Ctrl+L, botão dedicado '🔌 Porta Switch' no Ribbon superior, opção no menu 'Ferramentas' e ação no menu de contexto de qualquer dispositivo da rede.",
        ],
    },
    {
        "version": "v2.10.0",
        "date": "27/10/2026",
        "title": "Novo Motor de Teste de Velocidade da Internet (Speed Test), Velocímetro Gráfico e Overhaul UI/UX",
        "changes": [
            "Motor Nativo de Speed Test (Cloudflare Edge): medição em tempo real de latência (Ping), Jitter, velocidade de Download (Mbps), velocidade de Upload (Mbps) e taxa prática de transferência de arquivos em MB/s.",
            "Velocímetro Gráfico Moderno (SpeedometerWidget): widget customizado com arco gradiente reativo, ponteiro luminoso com glow, indicação de picos instantâneos e auto-escala dinâmica (100, 250, 500 e 1000 Mbps).",
            "Matriz de Experiência Real do Usuário (QoE): avaliação automatizada de qualidade para Streaming 4K/8K HDR, Jogos Online (baixa latência/gaming competitivo), Videochamadas HD (Zoom/Teams) e estimativa de tempo para baixar 1 GB.",
            "Interface Reestruturada em Abas: reorganização elegante da janela de Diagnóstico em 2 abas: [🚀 Teste de Velocidade] e [⚡ Benchmark de Servidores DNS], com sincronização dinâmica de IP público, ISP e servidor PoP.",
            "Relatório Executivo Unificado: exportação instantânea e cópia para Área de Transferência reunindo as medições completas de velocidade, QoE e benchmark de todos os 30+ servidores DNS.",
        ],
    },
    {
        "version": "v2.9.2",
        "date": "26/10/2026",
        "title": "Auto-detecção Confiável de Sub-rede e Interface, Ajuste de Espaçamento na Topologia e Otimizações Globais",
        "changes": [
            "Auto-detecção Multi-camada de Sub-rede: resolução de IP local ativo em <0.1ms via socket de roteamento UDP do kernel, busca dinâmica de binários iproute2/ipconfig e fallback em Python puro via ioctl (SIOCGIFADDR/SIOCGIFNETMASK) no Linux.",
            "Compatibilidade Windows Multilíngue (OEM CP850 / UTF-8): parser resiliente a acentuação em português, validação estrita de máscaras (impedindo que IPs fossem interpretados como máscaras) e suporte a gateways IPv6/IPv4 em linhas secundárias.",
            "Sincronização Reativa da UI: recálculo automático de início/fim ao trocar de placa, alterar máscara no combo ou digitar faixas com notação CIDR (ex: 192.168.10.0/24).",
            "Controle de Densidade no Mapa de Topologia: nova barra deslizante (50% a 300%) para afastar ou aproximar os equipamentos na visualização gráfica em camadas e radial.",
            "Otimizações de Desempenho e Concorrência: compilação estática de regexes no motor CVE, thread-lock para leituras concorrentes da base de vulnerabilidades, eliminação de widgets duplicados no System Doctor e cache rápido de tabela ARP.",
        ],
    },
    {
        "version": "v2.9.1",
        "date": "26/10/2026",
        "title": "Manual do Usuário em PDF Interativo, Coluna 'Apelido' Editável, Novos Menus Separados & Correção Windows python311.dll",
        "changes": [
            "Manual Completo do Usuário (F1 / Menu Ajuda): manual interativo integrado com Índice de Capítulos, busca instantânea, documentação de todas as funções/ferramentas e botões diretos para 'Abrir como PDF' ou 'Baixar / Salvar PDF...' nativamente.",
            "Nova Coluna 'Apelido' Editável (logo após 'Nome'): permite definir um nome personalizado para qualquer ativo diretamente na tabela (duplo-clique na célula, tecla F2 ou menu de contexto) com salvamento automático persistente por MAC e IP.",
            "Reorganização da Barra de Menus: separação do antigo menu Ações em menus dedicados e intuitivos: 'Varredura', 'Ferramentas' e 'Segurança' (além de Arquivo, Exibir, Idioma e Ajuda).",
            "Padronização Global do Tema Cinza (estilo VirtualBox): aplicação uniforme da paleta cinza neutra (#dcdcdc / #d2d2d2 / #e2e2e2 / #2b6595) em todas as janelas e diálogos secundários do sistema.",
            "Correção Definitiva no Windows ('Failed to load Python DLL python311.dll'): desativação de compressão UPX em DLLs críticas, empacotamento explícito do Visual C++ Runtime / Universal CRT (vcruntime140, msvcp140, ucrtbase) e instalador Setup nativo em modo diretório (sem extração em %TEMP%).",
        ],
    },
    {
        "version": "v2.9.0",
        "date": "26/10/2026",
        "title": "Network Guard (ARP Spoofing & Intrusos), Snapshots de Auditoria (Diff), Relatório Executivo c/ Topologia & UPnP/Traceroute",
        "changes": [
            "Network Guard (Segurança L2): detecção passiva e ativa de ataques de ARP Spoofing (sequestro de Gateway), Conflito de IP (troca abrupta de MAC) e Novos Dispositivos Intrusos não autorizados, com gerenciamento de Whitelist de MACs confiáveis.",
            "Snapshots de Auditoria & Comparador de Mudanças (Baseline Diff): salvamento de fotografias da rede e comparação instantânea destacando novos dispositivos (🟢), servidores ausentes (🔴) e alterações de portas/CVEs/MAC (🟠).",
            "Relatório Executivo HTML / PDF Autocontido Avançado: inclui cálculo do Score de Segurança da Rede (0–100), Mapa Visual de Topologia embutido em Base64 PNG, Matriz de Vulnerabilidades (CVEs) e Telemetria SNMP/Impressoras/UPnP.",
            "Descoberta UPnP / SSDP (UDP 1900) & Traceroute Visual: extração de fabricante, modelo e número de série de Smart TVs, roteadores e IoT via XML UPnP + ferramenta gráfica de Traceroute por saltos (TTL) com grafo de latência.",
            "Refinamento Visual & UX: Tema Claro com paleta de tons de cinza inspirada no VirtualBox, abertura automática em tela cheia, espaçamento compacto entre linhas de itens escaneados e rótulos otimizados sem cortes (ex: 'Resultado Scan').",
        ],
    },
    {
        "version": "v2.8.0",
        "date": "25/10/2026",
        "title": "Correlação de Vulnerabilidades (CVEs), Watchdog Contínuo, Auditoria SNMP (UDP 161) & Mapa Visual de Topologia",
        "changes": [
            "Auditoria via SNMP (UDP 161) em Python puro (ASN.1 BER): extração de descrição de hardware, hostname, tempo de atividade (uptime), contagem de portas de switches e nível de toner/páginas impressas (Printer-MIB).",
            "Correlação de Vulnerabilidades (CVEs) com base SQLite local: cruzamento automático de banners HTTP/SSH/SSL/SNMP, portas expostas e versões do Nmap, destacando ativos em risco com score CVSS e recomendações de mitigação.",
            "Monitoramento Contínuo (Watchdog): execução em segundo plano para monitorar os dispositivos da aba Favoritos com histerese de falhas, notificações nativas no desktop (QSystemTrayIcon / notify-send) e log de incidentes.",
            "Mapeamento Visual Interativo de Topologia: nova aba com grafo interativo (QGraphicsView) conectando o Gateway padrão, infraestrutura (Switches, Proxmox, NVRs) e endpoints com zoom, arraste e exportação PNG.",
        ],
    },
    {
        "version": "v2.7.1",
        "date": "24/10/2026",
        "title": "Tradução Completa dos Resultados de Scan, Propriedades e Sub-Recursos nos 9 Idiomas & Otimização do Projeto",
        "changes": [
            "Tradução integral dinâmica de todos os itens escaneados na rede nos 9 idiomas suportados (pt_BR, en, es, it, uk, ru, zh_CN, pl, fr).",
            "Tradução de todas as classificações de dispositivos (NVR ONVIF, Câmeras IP, RTSP, Access Points, Proxmox VE, VMs, Servidores Windows/Linux, Impressoras, etc.).",
            "Tradução das linhas filhas de sub-recursos (Stream RTSP, Serviços ONVIF SOAP, Portas NVR, Web HTTP/HTTPS, SMB, FTP, RDP, SSH, Interface de Rede).",
            "Tradução completa da tabela de propriedades do dispositivo (15 campos traduzidos dinamicamente) e do osciloscópio de ping em tempo real.",
            "Re-renderização instantânea de todos os nós das tabelas ao alternar o idioma no menu sem necessidade de reiniciar ou refazer a varredura.",
            "Otimização do ciclo de vida das threads (LivePingWorker e PingSweepWorker) com parada responsiva imediata em menos de 50ms.",
            "Bateria de testes automatizados de ponta a ponta (E2E) com validação de 50 ciclos de stress e 100% de sucesso sem vazamentos.",
        ],
    },
    {
        "version": "v2.7.0",
        "date": "24/10/2026",
        "title": "Suporte Multilíngue (9 Idiomas) & Gerenciamento Customizado da Lista DNS",
        "changes": [
            "Suporte completo a 9 idiomas: Português (Brasil), Inglês, Espanhol, Italiano, Ucraniano, Russo, Chinês Simplificado, Polonês e Francês.",
            "Troca dinâmica de idioma em tempo real via menu ou seletor rápido no Ribbon, com persistência em settings.json.",
            "Gerenciamento completo da lista de servidores DNS: adicionar novo DNS, editar existente, excluir e restaurar padrões de fábrica.",
            "Diálogo dedicado de cadastro com validação de formato IPv4, categorias e seleção de ícones representativos.",
            "Menu de contexto rápido com o botão direito na tabela de benchmark de DNS para edição e remoção direta.",
            "Persistência automática da lista personalizada em ~/.config/linux-ipscan/dns_targets.json.",
        ],
    },
    {
        "version": "v2.6.2",
        "date": "24/10/2026",
        "title": "Abertura Maximizada Auto-Ajustável, Controle de Janela de Diagnóstico, Ping Silencioso & Correção SSL no Windows",
        "changes": [
            "Abertura padrão da janela principal em modo maximizado e auto-ajustado à resolução do monitor.",
            "Cálculo ergonômico da geometria ao desmaximizar (restaurar), centralizando a janela em 90% da área útil do display.",
            "Janela de Teste de Conexão e Benchmark de DNS inicia em tela cheia/maximizada por padrão.",
            "Inclusão de botões nativos de minimizar, maximizar/restaurar e fechar na janela de Diagnóstico de Internet.",
            "Execução 100% silenciosa de testes de ping e ipconfig no Windows (CREATE_NO_WINDOW + SW_HIDE), eliminando o piscar de janelas CMD.",
            "Correção de verificação SSL (CERTIFICATE_VERIFY_FAILED) com suporte a certifi e fallback seguro para auto-atualização no Windows.",
        ],
    },
    {
        "version": "v2.6.1",
        "date": "24/10/2026",
        "title": "Auto-Atualização Universal sem Git, Expansão DNS & Ordenação Dinâmica",
        "changes": [
            "Auto-atualização universal via download direto de ZIP do GitHub para instalações manuais sem Git no Windows e Linux.",
            "Detecção automática de instaladores compilados (.exe / .msi) com integração direta ao GitHub Releases.",
            "Expansão do benchmark com 10 novos provedores DNS primários e secundários (GigaDNS, CleanBrowsing, Control D, Alternate DNS, Mullvad, Comodo, Yandex, Level3, SafeDNS, Neustar UltraDNS).",
            "Tabela dedicada exclusiva para servidores DNS públicos, desacoplando o Gateway e o DNS local para seus próprios cards de métricas.",
            "Ordenação dinâmica crescente e decrescente por tempo de resposta DNS, ping ICMP, perda de pacotes e classificação de qualidade.",
            "Correção de ordenação numérica real (NumericTableWidgetItem) evitando distorção alfabética em milissegundos.",
        ],
    },
    {
        "version": "v2.6.0",
        "date": "24/10/2026",
        "title": "Diagnóstico de Saúde da Internet & Benchmark de Servidores DNS Mundiais",
        "changes": [
            "Botão dedicado '🌐 Testar Internet' no Ribbon e no menu Ações/Ajuda para auditoria completa de conexão WAN.",
            "Teste de latência e integridade do Gateway local e de todos os servidores DNS configurados na placa de rede.",
            "Benchmark comparativo em paralelo dos principais DNS globais e nacionais (Cloudflare, Google, GigaDNS Brasil, CleanBrowsing, Control D, OpenDNS, Quad9, AdGuard, Mullvad, Comodo, Yandex, Level3, SafeDNS, Neustar UltraDNS).",
            "Medição precisa de RTT via query DNS RFC 1035 UDP 53, ping ICMP (mín/méd/máx) e porcentagem de perda de pacotes.",
            "Detecção automática de IP Público (WAN) e exibição de badges com classificação colorida.",
            "Recomendação inteligente destacando o provedor DNS mais veloz (🏆) para a rota do usuário.",
            "Função de exportação com 1 clique do relatório técnico de diagnóstico de conexão para o Clipboard.",
        ],
    },
    {
        "version": "v2.5.0",
        "date": "24/10/2026",
        "title": "Doutor de Aptidão do Sistema, Auto-Instalador de Dependências & Resolução 800x600",
        "changes": [
            "Geração oficial de pacotes pré-compilados: pacote Debian (.deb) para Linux e instaladores .msi e .exe (Inno Setup) para Windows.",
            "Pipeline de compilação contínua no GitHub Actions publicando automaticamente os instaladores (.deb, .msi, .exe) na aba Releases.",
            "Script inteligente de instalação e resolução automática de dependências para Linux (instalar_linux.sh) e Windows (instalar_windows.bat).",
            "Módulo de Diagnóstico e Aptidão do Sistema (System Doctor) integrado diretamente na interface gráfica.",
            "Detecção em tempo real e comando de instalação em 1 clique para pacotes ausentes (FFplay, VLC, Nmap, Remmina, OpenSSH).",
            "Configuração oficial da resolução padrão de exibição de câmeras para 800x600 (SVGA) com persistência contínua.",
            "Criação automática de lançador de terminal (ipscan-igt) e atalho de aplicativo (.desktop) integrado ao sistema operacional.",
            "Atualização de requirements.txt com psutil e proteção contra falhas de bibliotecas ausentes.",
        ],
    },
    {
        "version": "v2.4.0",
        "date": "24/10/2026",
        "title": "Gerenciamento de Credenciais SSH Persistentes & Resolução de Câmeras Configurável",
        "changes": [
            "Prompt de credenciais ao conectar via SSH, com opção de salvar usuário e senha para acessos rápidos posteriores.",
            "Armazenamento ofuscado de credenciais SSH por IP em ~/.config/linux-ipscan/ssh_credentials.json.",
            "Botão dedicado '⚙️ Resolução'/'⚙️ Vídeo' no Ribbon e no painel de ações para configurar exibição de câmeras.",
            "Presets de resolução RTSP (HD 720p, Full HD 1080p, XGA, SVGA, VGA leve, auto nativo e largura x altura personalizada).",
            "Controle de protocolo de transporte (TCP/UDP), seleção de player (FFplay/VLC) e modo de ultra baixa latência.",
            "Redimensionamento ergonômico das caixas de faixa de IP e máscara eliminando cortes de texto em qualquer resolução.",
        ],
    },
    {
        "version": "v2.3.0",
        "date": "22/10/2026",
        "title": "Integração RDP, SSH, Wake-on-LAN, Relatório HTML/PDF e OUI Online",
        "changes": [
            "Conexão nativa RDP (Área de Trabalho Remota) em 1 clique via Remmina/xfreerdp no Linux e mstsc no Windows.",
            "Terminal SSH integrado disparando konsole / gnome-terminal / xterm automaticamente.",
            "Wake-on-LAN (Magic Packet UDP 9) para ligar estações remotas a partir do endereço MAC.",
            "Exportação de Relatório Executivo HTML Interativo com estatísticas de rede e modo de impressão para PDF.",
            "Consulta Online OUI Fallback para identificar fabricantes recentes não presentes no banco offline.",
            "Branding moderno com exibição da versão oficial e build diretamente ao lado do nome do programa.",
        ],
    },
    {
        "version": "v2.2.0",
        "date": "22/10/2026",
        "title": "Auto-Identificação de Máscara de Rede e Auto-Atualização em 1 Clique",
        "changes": [
            "Identificação automática e inteligente da máscara de rede real da placa na inicialização.",
            "Exibição clara de CIDR e máscara decimal (/24 • 255.255.255.0, /16 • 255.255.0.0, etc.).",
            "Cálculo bidirecional em tempo real: ao digitar qualquer faixa de IP, a máscara é detectada.",
            "Botão de 1 clique '🔄 Atualizar' com verificação direta no repositório GitHub.",
            "Auto-reinicialização do aplicativo após atualizar com sucesso.",
            "Sistema oficial de versionamento dinâmico com rastreamento de Build e Git Hash.",
        ],
    },
    {
        "version": "v2.1.0",
        "date": "21/10/2026",
        "title": "Edição Multiplataforma (Linux & Windows)",
        "changes": [
            "Compatibilidade nativa total com Windows 10/11 e distribuições Linux.",
            "Descoberta automática de câmeras de segurança e gravadores via ONVIF (WS-Discovery).",
            "Reprodução instantânea de streams RTSP via VLC / FFplay.",
            "Integração profunda de auditoria de portas e serviços com Nmap em espaço de usuário.",
            "Scripts de compilação automatizada (build_linux.sh e build_windows.bat).",
        ],
    },
    {
        "version": "v2.0.0",
        "date": "20/10/2026",
        "title": "Lançamento da Interface Moderna IP Scan IGT",
        "changes": [
            "Interface visual inspirada no clássico Advanced IP Scanner com abas [Resultados] e [Favoritos].",
            "Osciloscópio de Ping Instantâneo em tempo real com gráfico dinâmico.",
            "Resolução de nomes via NetBIOS, mDNS, SMB2 e certificados SSL.",
            "Base de dados offline IEEE OUI com mais de 40.000 fabricantes de placas de rede.",
        ],
    },
]
