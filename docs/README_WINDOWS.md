# Guia de Compilação e Execução para Windows (IP Scan IGT)

Este projeto foi adaptado para funcionar nativamente no **Windows 10, 11 e Server**, além do **Linux**.

---

## ⚡ Método 0: Executar Direto no Windows (Sem Compilar)

Se você só quer rodar o programa sem precisar gerar o `.exe`:
1. Dê um duplo-clique no arquivo:
   ```cmd
   executar_windows.bat
   ```
2. Ele verifica se o **PyQt5** e o **psutil** estão instalados; caso não estejam, instala automaticamente e abre o IP Scan IGT!

---

## 🚀 Método 1: Compilação do .exe em 1 Clique (Recomendado)

Se você deseja gerar o arquivo executável único portátil (`dist\IPScanIGT.exe`):

1. Dê um duplo-clique no arquivo:
   ```cmd
   build_windows.bat
   ```
2. O script irá:
   - Verificar a instalação do Python.
   - Verificar se `PyQt5`, `psutil` e `PyInstaller` estão instalados; se faltar algum, instala na hora automaticamente.
   - Empacotar todos os arquivos (`assets\icon.ico`, `assets\mac-vendors.txt`, temas, etc.).
   - Gerar o executável único **`dist\IPScanIGT.exe`** (e o instalador Inno Setup se instalado).

---

## 📦 Método 2: Compilação via Linha de Comando (Prompt / PowerShell)

No terminal da pasta raiz do projeto no Windows:

```cmd
python -m pip install -r requirements.txt
pyinstaller --clean packaging\ipscan_windows.spec
```

O executável final estará pronto em:
```text
dist\IPScanIGT.exe
```

---

## ☁️ Método 3: Compilação Automática na Nuvem (GitHub Actions)

O repositório já possui uma rotina de CI configurada em [`.github/workflows/build.yml`](../.github/workflows/build.yml).

Sempre que você enviar (`git push`) o projeto para o GitHub:
1. O GitHub iniciará máquinas Windows e Linux nativas.
2. Executará os testes automatizados e compilará os binários e instaladores automaticamente.
3. Os pacotes **`IPScanIGT.exe`**, **`IPScanIGT-Setup-*.exe`**, **`IPScanIGT.msi`**, **`IPScanIGT`** e **`ipscan-igt_*.deb`** estarão disponíveis nos artefatos do workflow e na aba **Releases**.

---

## 🛠️ Recursos Integrados para Windows

- **Ícone e Barra de Tarefas:** Registro nativo via `ctypes` (`SetCurrentProcessExplicitAppUserModelID`) e ícone [`assets/icon.ico`](../assets/icon.ico).
- **Detecção de Placas:** Leitura automática de adaptadores de rede, Wi-Fi, Ethernet e VPNs via `ipconfig /all`.
- **Ping e ARP:** Ping ICMP assíncrono em segundo plano (`CREATE_NO_WINDOW`) e leitura de tabela ARP do Windows.
- **Ping no Terminal:** Abre diretamente o prompt do Windows (`cmd.exe /k ping -t <ip>`).
- **Compartilhamento de Pastas (SMB):** Abre diretamente no Windows Explorer (`\\<ip>`).
- **Câmeras e Gravadores (ONVIF/RTSP):** Detecção automática de **VLC** e **FFplay**.
- **Nmap:** Detecção automática da instalação oficial do Nmap (`C:\Program Files (x86)\Nmap\nmap.exe`).
