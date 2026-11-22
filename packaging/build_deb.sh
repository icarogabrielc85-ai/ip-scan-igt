#!/usr/bin/env bash
# ==============================================================================
# IP SCAN IGT — Gerador de Pacote Debian (.deb)
# Empacota o executável compilado e metadados em um pacote .deb padrão
# ==============================================================================

set -e

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION=$(python3 -c "from core.version import APP_VERSION; print(APP_VERSION)") || {
    echo "[ERRO] Falha ao ler APP_VERSION de core.version."
    exit 1
}
ARCH="amd64"
PKG_NAME="ipscan-igt_${VERSION}_${ARCH}"
BUILD_DIR="$ROOT_DIR/build/deb/${PKG_NAME}"
DIST_DIR="$ROOT_DIR/dist"

echo "=============================================================================="
echo "          IP SCAN IGT — GERADOR DE PACOTE DEBIAN (.DEB)"
echo "          Versão: $VERSION • Arquitetura: $ARCH"
echo "=============================================================================="

# 1. Garantir que o binário foi compilado com o código mais recente
REBUILD=0
if [ ! -f "$DIST_DIR/IPScanIGT" ] || [ "$1" = "--rebuild" ]; then
    REBUILD=1
else
    NEWER=$(find "$ROOT_DIR/main.py" "$ROOT_DIR/core" "$ROOT_DIR/ui" -name "*.py" -newer "$DIST_DIR/IPScanIGT" 2>/dev/null | head -n 1)
    if [ -n "$NEWER" ]; then
        echo "[*] Alteração detectada no código fonte ($NEWER). Recompilando executável..."
        REBUILD=1
    fi
fi

if [ "$REBUILD" -eq 1 ]; then
    echo "[*] Iniciando compilação com PyInstaller..."
    python3 -m PyInstaller --clean packaging/ipscan_linux.spec
fi

echo "[*] Preparando estrutura do pacote Debian em: $BUILD_DIR..."
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/DEBIAN"
mkdir -p "$BUILD_DIR/opt/ipscan-igt"
mkdir -p "$BUILD_DIR/usr/bin"
mkdir -p "$BUILD_DIR/usr/share/applications"
mkdir -p "$BUILD_DIR/usr/share/pixmaps"

# 2. Copiar arquivos da aplicação para /opt/ipscan-igt
cp "$DIST_DIR/IPScanIGT" "$BUILD_DIR/opt/ipscan-igt/IPScanIGT"
chmod +x "$BUILD_DIR/opt/ipscan-igt/IPScanIGT"

# Compilar e incluir o auxiliar nativo L2 sniffer (C puro)
if [ -f "$ROOT_DIR/native/l2_sniffer.c" ]; then
    echo "[*] Compilando auxiliar nativo C de captura L2 (ipscan-l2-sniffer)..."
    gcc -O2 -Wall -Wextra "$ROOT_DIR/native/l2_sniffer.c" -o "$BUILD_DIR/opt/ipscan-igt/ipscan-l2-sniffer"
    strip "$BUILD_DIR/opt/ipscan-igt/ipscan-l2-sniffer" 2>/dev/null || true
    chmod +x "$BUILD_DIR/opt/ipscan-igt/ipscan-l2-sniffer"
    ln -sf "/opt/ipscan-igt/ipscan-l2-sniffer" "$BUILD_DIR/usr/bin/ipscan-l2-sniffer"
fi

if [ -f "$ROOT_DIR/assets/mac-vendors.txt" ]; then
    cp "$ROOT_DIR/assets/mac-vendors.txt" "$BUILD_DIR/opt/ipscan-igt/"
fi
if [ -f "$ROOT_DIR/assets/icon.png" ]; then
    cp "$ROOT_DIR/assets/icon.png" "$BUILD_DIR/opt/ipscan-igt/"
    cp "$ROOT_DIR/assets/icon.png" "$BUILD_DIR/usr/share/pixmaps/ipscan-igt.png"
fi

# 3. Criar links simbólicos /usr/bin/ipscan-igt e /usr/bin/ip-scan-igt
ln -sf "/opt/ipscan-igt/IPScanIGT" "$BUILD_DIR/usr/bin/ipscan-igt"
ln -sf "/opt/ipscan-igt/IPScanIGT" "$BUILD_DIR/usr/bin/ip-scan-igt"

# 4. Criar arquivo .desktop em /usr/share/applications/
cat << 'EOF' > "$BUILD_DIR/usr/share/applications/ipscan-igt.desktop"
[Desktop Entry]
Name=IP Scan IGT
GenericName=Scanner de Rede Local
Comment=Varredura ultrarrápida, descoberta de câmeras ONVIF, RTSP, osciloscópio de ping e auditoria Nmap
Exec=/usr/bin/ipscan-igt
Icon=ipscan-igt
Terminal=false
Type=Application
Categories=Network;System;Utility;
Keywords=network;scanner;ip;ping;onvif;nmap;rdp;ssh;
StartupNotify=true
EOF
chmod 644 "$BUILD_DIR/usr/share/applications/ipscan-igt.desktop"

# 5. Criar arquivo DEBIAN/control
cat << EOF > "$BUILD_DIR/DEBIAN/control"
Package: ipscan-igt
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Icaro Gabriel <icarogabrielc85-ai@users.noreply.github.com>
Depends: libgl1, libxcb-xinerama0, libcap2-bin
Recommends: ffmpeg, vlc, nmap, remmina, openssh-client
Homepage: https://github.com/icarogabrielc85-ai/ip-scan-igt
Description: IP Scan IGT - Ferramenta Grafica de Auditoria e Diagnostico de Rede
 Scanner de rede rapido inspirado no Advanced IP Scanner com deteccao
 automatica de cameras ONVIF, player RTSP em baixa latencia, osciloscopio
 de ping em tempo real, auditoria profunda de portas com Nmap, Wake-on-LAN
 e conexao remota via RDP e terminal SSH.
EOF

# 6. Criar scripts de pós-instalação e pós-remoção para atualizar cache de ícones/desktop e permissões L2
cat << 'EOF' > "$BUILD_DIR/DEBIAN/postinst"
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
# Concede permissão de captura bruta L2 (LLDP/CDP) e TDR apenas no auxiliar nativo C
# (nunca no executável PyInstaller onefile, pois setcap bloqueia leitura de /proc/<ppid>/exe)
if command -v setcap >/dev/null 2>&1; then
    if [ -f "/opt/ipscan-igt/ipscan-l2-sniffer" ]; then
        setcap cap_net_raw,cap_net_admin+eip /opt/ipscan-igt/ipscan-l2-sniffer || true
    fi
    if [ -f "/opt/ipscan-igt/IPScanIGT" ]; then
        setcap -r /opt/ipscan-igt/IPScanIGT 2>/dev/null || true
    fi
fi
exit 0
EOF
chmod 755 "$BUILD_DIR/DEBIAN/postinst"

cat << 'EOF' > "$BUILD_DIR/DEBIAN/postrm"
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF
chmod 755 "$BUILD_DIR/DEBIAN/postrm"

# 7. Empacotar via dpkg-deb (compressão xz para compatibilidade universal)
mkdir -p "$DIST_DIR"
DEB_FILE="$DIST_DIR/${PKG_NAME}.deb"
echo "[*] Gerando pacote .deb com dpkg-deb..."
dpkg-deb -Zxz --build "$BUILD_DIR" "$DEB_FILE"

cp "$DEB_FILE" "$DIST_DIR/ipscan-igt_latest_amd64.deb"

echo ""
echo "=============================================================================="
echo "✔ Pacote Debian (.deb) gerado com sucesso!"
echo "• Arquivo: $DEB_FILE"
echo "• Tamanho: $(du -h "$DEB_FILE" | cut -f1)"
echo ""
echo "Para instalar no Ubuntu/Debian/Mint/Pop!_OS, execute:"
echo "sudo apt install ./dist/${PKG_NAME}.deb"
echo "=============================================================================="
