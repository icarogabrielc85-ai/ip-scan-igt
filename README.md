# 🔍 IP Scan IGT (Linux & Windows) — v2.17.0

**IP Scan IGT** é uma ferramenta gráfica profissional de escaneamento, auditoria, segurança e diagnóstico de redes locais (LAN) inspirada no *Advanced IP Scanner*, desenvolvida em **Python 3** e **PyQt5** com suporte nativo multiplataforma (**Linux** e **Windows 10/11**).

---

## ✨ Principais Recursos e Motores

- **🚀 Teste de Velocidade da Internet (Speed Test Multi-Stream) & Benchmark DNS:** Motor nativo Keep-Alive multi-stream adaptativo (com modo Conexão Única e 3 perfis) medindo Latência em repouso e sob carga (Bufferbloat `A+..F`), Jitter, Perda, Download/Upload (Mbps), Estabilidade %, velocímetro gráfico (`SpeedometerWidget`), gráfico em tempo real (`SpeedChartWidget`), histórico persistente (`SpeedHistoryDialog`), avaliação QoE e benchmark de 30+ servidores DNS.
- **🌐 Auto-detecção de Sub-rede e Interface (< 0.1 ms):** Resolução de IP ativo via socket UDP de roteamento do kernel, busca dinâmica de binários `iproute2` e fallback direto em Python puro via `ioctl` (`SIOCGIFADDR`/`SIOCGIFNETMASK`) no Linux e decodificação OEM CP850/UTF-8 no Windows.
- **⚡ Varredura Ultrarrápida Multithread (64 workers) + Sonda ARP L2 Ativa:** Varre sub-redes inteiras `/24` ou faixas CIDR customizadas em poucos segundos com ping assíncrono e sonda ARP L2 em tempo real (`--arp-scan`), eliminando falsos positivos de cache ARP obsoleto.
- **🖧 Dossiê Completo de Hardware da Placa de Rede:** Nova aba dedicada e janela (`Ctrl+Shift+I`) exibindo fabricante, chipset, subsistema OEM, formato físico e slot (PCIe/M.2/USB/Virtual), geração e largura de banda do barramento, alerta de gargalo USB 2.0, IRQ/IOMMU/BARs, driver, firmware, Jumbo Frames, offloads, Ring Buffers, WoL, EEE, PTP, Wi-Fi e telemetria RX/TX ao vivo.
- **🗺️ Mapeamento Visual de Topologia (Grafo NOC Interativo):** Grafo dinâmico com layouts em Camadas e Radial, halos de alerta para CVEs, links coloridos por latência e barra de ajuste de densidade/distância dos nós (50% a 300%).
- **🛡️ Network Guard & 🚨 Detector de DHCP Intruso (Rogue DHCP):** Detecção em tempo real de ataques de **ARP Spoofing**, **Conflito de IP**, **Novos Dispositivos Intrusos** com Whitelist de MACs + **Detector de DHCP Intruso** (`core/dhcp_detector_engine.py`) via sondas RFC 2131/2132 (`DHCPDISCOVER` L2 `AF_PACKET` e UDP/68) com identificação de sub-redes conflitantes, spoofing de MAC, opções PXE/TFTP e Whitelist persistente.
- **📸 Snapshots de Auditoria & Comparador de Mudanças (Baseline Diff):** Fotografias completas da rede para auditoria comparativa destacando novos hosts (`🟢 +Novo`), servidores ausentes (`🔴 -Ausente`) e modificações de portas/CVEs (`🟠 ~Modificado`).
- **🚨 Correlação de Vulnerabilidades (CVEs via SQLite Local):** Cruza banners HTTP, SSH, SSL, SNMP e serviços do Nmap com base curada SQLite (`cve_knowledge.db`), calculando score de risco CVSS.
- **📊 Auditoria de Infraestrutura via SNMP (UDP 161 em Python Puro):** Extração de `sysDescr`, `sysName`, `sysUpTime`, contagem de interfaces de switches gerenciáveis e níveis de toner/páginas de impressoras (Printer-MIB).
- **🔌 Identificador Visual de Porta de Switch (LLDP / CDP / SNMP):** Painel frontal 1U de switch em rack de 19" (8, 16, 24 ou 48 portas), status de links (UP/DOWN), portas SFP+ e captura L2 via `ipscan-l2-sniffer` (`CAP_NET_RAW`) ou auditoria SNMP/Web.
- **⚡ Diagnóstico de Cabo (TDR/PAM-5 + Catálogo de Compatibilidade) & Wi-Fi 4/5/6/7:** Janelas dedicadas em tela cheia para medição física de cabo Ethernet pela NIC local com avaliação automática de compatibilidade TDR Real (PHY) e auditoria de sinal RSSI, SNR e espectro Wi-Fi.
- **👁️ Suíte CFTV Completa (SADP, ONVIF, ISAPI, Banco de Senhas RTSP, Multi-Câmeras, Recuperação & Hardware):** Descoberta L2/Multicast mesmo fora da faixa IP com classificação crescente/decrescente, **Banco de Senhas RTSP (SQLite)** com auto-autenticação Basic/Digest por cliente/fabricante, **Visualizador Multi-Câmeras (Mosaico em Grade & Playlist `.m3u` em Substream)**, alteração de IP via MAC multicast, Reset Básico/Completo via ISAPI, Reset via ONVIF (`SetSystemFactoryDefault`), recuperação oficial de senha (`EncryptString` + exportação XML/dossiê), guias de hardware/TFTP/SPI e **Configurador IE / Edge (Modo IE)** integrado.
- **📡 Descoberta UPnP / SSDP (UDP 1900) & Traceroute Visual (TTL):** Extração de fabricante, modelo e serial de Smart TVs e IoT + grafo visual de latência salto a salto.
- **📈 Osciloscópio de Ping Sub-Milissegundo:** Gráfico dinâmico contínuo de latência e jitter para diagnóstico instantâneo.
- **🔍 Auditoria Avançada com Nmap & Catálogo de 605 Scripts NSE:** Perfis rápidos sem necessidade de root (`-sT`), presets de 1 clique, tradução dinâmica multilíngue e streaming assíncrono de terminal.
- **🛡️ Monitoramento Contínuo em Segundo Plano (Watchdog):** Vigia 24/7 os ativos da aba Favoritos com histerese de falhas e notificações nativas no desktop (`QSystemTrayIcon` e `notify-send`).
- **📑 Relatório Executivo Autocontido em HTML / PDF:** Laudo completo com **Score de Segurança da Rede (0–100)**, **Topologia embutida em Base64 PNG**, Matriz de CVEs e telemetria SNMP.
- **🔄 Atualizador Automático In-App:** Verificação SemVer contra GitHub Releases com download em segundo plano e aplicação segura.
- **📖 Manual Completo do Usuário Integrado (`F1`):** Manual interativo com busca instantânea e exportação nativa para PDF.
- **🌍 Suporte Multilíngue Completo (9 Idiomas):** Português (`pt_BR`), Inglês (`en`), Espanhol (`es`), Italiano (`it`), Francês (`fr`), Polonês (`pl`), Russo (`ru`), Ucraniano (`uk`) e Chinês (`zh_CN`).
- **🎨 Temas Claro e Escuro:** Tema claro neutro industrial e Dark Mode de alto contraste.

---

## 🚀 Instalação e Execução

### 🐧 No Linux (Instalação em 1 Comando via Terminal)
```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/icarogabrielc85-ai/ip-scan-igt/main/instalar_linux.sh)"
```

Ou clone manualmente pelo Git:
```bash
git clone https://github.com/icarogabrielc85-ai/ip-scan-igt.git
cd ip-scan-igt
chmod +x instalar_linux.sh
./instalar_linux.sh
```

Para executar a qualquer momento:
```bash
ipscan-igt
```

### 🪟 No Windows (Instalação Automática)
Consulte o guia completo em [docs/README_WINDOWS.md](docs/README_WINDOWS.md) ou execute:
```cmd
instalar_windows.bat
```
Ou para execução direta:
```cmd
executar_windows.bat
```

---

## 📦 Downloads Oficiais Pré-Compilados (Releases v2.17.0)

Baixe os instaladores prontos direto na aba **[Releases](https://github.com/icarogabrielc85-ai/ip-scan-igt/releases)**:

### 🐧 Para Linux (Ubuntu, Debian, Linux Mint, Pop!_OS, Kali):
- **`ipscan-igt_2.17.0_amd64.deb`** — Pacote Debian oficial. Instale com duplo-clique ou pelo terminal:
  ```bash
  sudo apt install ./ipscan-igt_2.17.0_amd64.deb
  ```
- **`IPScanIGT`** — Executável binário portátil x64 autônomo para qualquer distribuição Linux.

### 🪟 Para Windows 10 e Windows 11:
- **`IPScanIGT-Setup-2.17.0.exe`** — Instalador assistente completo (Inno Setup) com atalhos na Área de Trabalho e Menu Iniciar.
- **`IPScanIGT.msi`** — Instalador corporativo padrão WiX MSI.
- **`IPScanIGT.exe`** — Executável portátil standalone (executa direto sem instalação).
- **`CameraIE_Configurador_IGT.exe`** — Configurador standalone com elevação UAC para ativar IE / Microsoft Edge (Modo IE), ActiveX, Sites Confiáveis e restaurar padrão para câmeras.

---

## 🧪 Testes Automatizados

Para rodar toda a suíte de testes em ambiente headless/offscreen:
```bash
QT_QPA_PLATFORM=offscreen python3 tests/run_all.py
```

---

## 📁 Persistência de Dados e Configurações

O IP Scan IGT armazena suas configurações, banco de CVEs, histórico de incidentes e snapshots através do módulo centralizado [`core/config_paths.py`](core/config_paths.py):

| Sistema Operacional | Diretório Oficial de Dados | Arquivos Armazenados |
| :--- | :--- | :--- |
| **Linux / Unix** | `~/.config/linux-ipscan/` (ou `~/.config/ipscan-igt/`) | `cve_knowledge.db`, `dns_targets.json`, `favorites.json`, `network_guard.json`, `snapshots.json`, `watchdog_events.json`, `settings.json`, `device_aliases.json`, `ssh_credentials.json`, `video_config.json` |
| **Windows** | `%APPDATA%\IPScanIGT\` | Os mesmos arquivos acima |

---

## 📂 Estrutura do Projeto

```text
├── main.py                         # Ponto de entrada e MainWindow (Ribbon, Tabela, Relatórios)
├── core/                           # Motores de rede, segurança, descoberta e utilitários
│   ├── config_paths.py             # Resolução multiplataforma de config e assets
│   ├── version.py                  # Controle de versão semântica e histórico
│   ├── i18n.py                     # Tradução dinâmica em 9 idiomas
│   ├── oui_db.py                   # Base IEEE OUI de fabricantes MAC
│   ├── scanner_engine.py           # Motor multithread de varredura, ping e ARP
│   ├── cve_engine.py               # Correlação de vulnerabilidades SQLite (CVSS)
│   ├── snmp_engine.py              # Cliente SNMPv1/v2c ASN.1 BER puro
│   ├── onvif_engine.py             # WS-Discovery ONVIF, RTSP e players de vídeo
│   ├── upnp_engine.py              # Descoberta UPnP / SSDP (UDP 1900)
│   ├── nmap_engine.py              # Execução assíncrona Nmap e parser
│   ├── nmap_scripts_db.py          # Catálogo de 605 scripts NSE
│   ├── nmap_scripts_i18n.py        # Traduções dinâmicas do catálogo NSE
│   ├── lldp_engine.py              # Escuta L2 LLDP/CDP e auditoria SNMP/Web de switches
│   ├── cable_diagnostic_engine.py  # Diagnóstico de cabo Ethernet via NIC local e catálogo TDR
│   ├── nic_hardware_engine.py      # Dossiê completo de hardware de placas de rede (PCIe/USB/Wi-Fi)
│   ├── wifi_diagnostic_engine.py   # Auditoria física e de espectro Wi-Fi
│   ├── network_guard_engine.py     # Network Guard L2 (ARP Spoofing, Conflito IP, Intrusos)
│   ├── snapshot_engine.py          # Snapshots de auditoria e Baseline Diff
│   ├── watchdog_engine.py          # Monitoramento contínuo 24/7 com notificações
│   └── updater_engine.py           # Auto-Updater SemVer via GitHub Releases
├── ui/                             # Diálogos e widgets PyQt5
│   ├── ui_theme.py                 # Temas Light/Dark QSS e Osciloscópio de Ping
│   ├── topology_widget.py          # Grafo interativo NOC de topologia
│   ├── switch_visual_widget.py     # Painel frontal vetorial 1U de switch
│   ├── interface_dialog.py         # Seletor de placas de rede
│   ├── nic_hardware_dialog.py      # Aba e janela dedicada de hardware completo da placa de rede
│   ├── internet_test_dialog.py     # Speed Test (Cloudflare Edge) & Benchmark DNS
│   ├── nmap_dialog.py              # Console Nmap & Scripts NSE
│   ├── lldp_dialog.py              # Identificador visual de porta de switch
│   ├── cable_diagnostic_dialog.py  # Diagnóstico visual de cabo Ethernet
│   ├── wifi_diagnostic_dialog.py   # Diagnóstico visual de rede Wi-Fi
│   ├── traceroute_dialog.py        # Traceroute visual TTL
│   ├── ssh_dialog.py               # Gerenciador de conexões SSH
│   ├── video_config_dialog.py      # Configurações de player RTSP
│   ├── system_doctor_dialog.py     # Verificador de aptidão do ambiente
│   └── manual_dialog.py            # Manual interativo e exportador PDF
├── native/                         # Auxiliar nativo C (Raw Socket L2)
│   └── l2_sniffer.c
├── assets/                         # Ícones e base offline IEEE OUI
│   ├── icon.png
│   ├── icon.ico
│   └── mac-vendors.txt
├── packaging/                      # Specs PyInstaller, WiX MSI, Inno Setup e .deb
│   ├── build_deb.sh
│   ├── ipscan_linux.spec
│   ├── ipscan_windows.spec
│   ├── ipscan_windows.iss
│   └── ipscan_windows.wxs
├── docs/                           # Documentação arquitetural e guias
│   ├── BLUEPRINT.md
│   └── README_WINDOWS.md
├── tests/                          # Suíte de testes automatizados e regressões
│   └── run_all.py
├── pyproject.toml                  # Metadados do projeto, pytest e ruff
├── requirements.txt                # Dependências Python
├── instalar_linux.sh / .bat        # Instaladores de dependências e atalhos
├── executar_linux.sh / .bat        # Inicializadores rápidos
├── build_linux.sh / .bat           # Scripts de compilação
└── .github/workflows/build.yml     # Pipeline CI/CD Linux (.deb) & Windows (.exe/.msi)
```

---

## 📄 Licença
Distribuído sob licença MIT. Livre para uso pessoal e comercial.
