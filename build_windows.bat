@echo off
chcp 65001 >nul
title Compilador IP Scan IGT para Windows
cd /d "%~dp0"

echo ======================================================================
echo           IP SCAN IGT - COMPILADOR AUTOMATICO PARA WINDOWS
echo ======================================================================
echo.

python --version >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo ======================================================================
    echo [ERRO] O Python nao esta instalado ou nao esta no PATH do Windows!
    echo ======================================================================
    echo.
    echo 1. Baixe o instalador oficial do Python (versao 3.10 ou mais recente):
    echo    https://www.python.org/downloads/
    echo.
    echo 2. IMPORTANTE: Na primeira tela do instalador, marque a caixa:
    echo    "[X] Add python.exe to PATH"
    echo.
    echo Depois de instalar, feche este terminal e tente novamente.
    echo.
    pause
    exit /b 1
)

echo [*] Python detectado com sucesso.
echo [*] Verificando se PyQt5 e PyInstaller estao instalados no sistema...

python -c "import PyQt5.QtCore, PyQt5.QtWidgets, PyInstaller" >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo.
    echo [*] PyQt5 ou PyInstaller ausentes.
    echo [*] Instalando dependencias automaticamente via pip...
    echo [*] Aguarde alguns instantes...
    echo.
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    if %ERRORLEVEL% neq 0 (
        echo.
        echo ======================================================================
        echo [ERRO] Falha ao instalar dependencias do requirements.txt!
        echo ======================================================================
        echo Verifique sua conexao com a internet ou execute este arquivo como Administrador.
        echo.
        pause
        exit /b 1
    )
    echo.
    echo [OK] Dependencias instaladas com sucesso!
) else (
    echo [OK] PyQt5 e PyInstaller ja estao instalados e prontos!
)

for /f "delims=" %%v in ('python -c "from core.version import APP_VERSION; print(APP_VERSION)"') do set APP_VER=%%v

echo.
echo [*] Iniciando empacotamento do executavel IPScanIGT.exe (v%APP_VER%)...
python -m PyInstaller --clean packaging\ipscan_windows.spec
if %ERRORLEVEL% neq 0 (
    echo.
    echo ======================================================================
    echo [ERRO] Ocorreu uma falha durante o processo do PyInstaller!
    echo ======================================================================
    echo.
    pause
    exit /b 1
)

echo.
echo [*] Empacotando executavel standalone CameraIE_Configurador_IGT.exe...
python -m PyInstaller --clean packaging\camera_ie_windows.spec
if %ERRORLEVEL% neq 0 (
    echo [AVISO] Falha ao compilar CameraIE_Configurador_IGT.exe, continuando...
)

echo.
if exist "dist\IPScanIGT.exe" (
    echo ======================================================================
    echo [SUCESSO] Compilacao concluida com exito!
    echo Executavel gerado em: dist\IPScanIGT.exe
    if exist "dist\CameraIE_Configurador_IGT.exe" (
        echo Configurador IE gerado em: dist\CameraIE_Configurador_IGT.exe
    )
    echo ======================================================================

    if exist "C:\Program Files (x86)\Inno Setup 6\iscc.exe" (
        echo.
        echo [*] Gerando instalador de configuracao IPScanIGT-Setup-%APP_VER%.exe...
        "C:\Program Files (x86)\Inno Setup 6\iscc.exe" /DMyAppVersion=%APP_VER% packaging\ipscan_windows.iss
    )
    echo.
    echo Abrindo a pasta dist...
    explorer dist
) else (
    echo [AVISO] O processo finalizou mas dist\IPScanIGT.exe nao foi localizado.
)

echo.
pause
