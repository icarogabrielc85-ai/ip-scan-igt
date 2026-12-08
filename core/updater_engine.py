#!/usr/bin/env python3
"""
Motor de Atualização Automática In-App (Auto-Updater) — IP Scan IGT
Executa verificação inteligente contra o GitHub Releases, comparação semântica de versões (SemVer),
download direto de binários/pacotes com indicador de progresso, substituição atômica de executáveis
e reinicialização automática instantânea do aplicativo.
"""

import io
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
from typing import Optional, Tuple
import urllib.error
import urllib.request

from PyQt5.QtCore import QProcess
from PyQt5.QtWidgets import QApplication

from core.config_paths import build_clean_subprocess_env, get_project_root
from core.version import APP_VERSION


GITHUB_REPO = "icarogabrielc85-ai/ip-scan-igt"
GITHUB_API_RELEASES = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_API_COMMITS = f"https://api.github.com/repos/{GITHUB_REPO}/commits/main"


class UpdateCancelledError(Exception):
    """Sinaliza cancelamento cooperativo pelo usuário durante a atualização."""


def build_updater_ssl_context() -> ssl.SSLContext:
    """
    Constrói um SSLContext estritamente verificado (CERT_REQUIRED + check_hostname=True)
    combinando o repositório de certificados do sistema (Windows/Linux) e o bundle certifi.
    """
    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True

    if hasattr(ctx, "load_default_certs"):
        try:
            ctx.load_default_certs()
        except Exception:
            pass

    ca_candidates = []
    try:
        import certifi
        ca_candidates.append(certifi.where())
    except Exception:
        pass

    ca_candidates.append(os.path.join(get_project_root(), "certifi", "cacert.pem"))

    for ca_path in ca_candidates:
        if ca_path and os.path.isfile(ca_path):
            try:
                ctx.load_verify_locations(cafile=ca_path)
                break
            except Exception:
                continue

    return ctx


def _format_ssl_error(exc: Exception) -> str:
    msg = str(exc)
    low = msg.lower()
    if "certificate" in low or "ssl" in low:
        return (
            f"Erro de verificação do certificado SSL ao conectar ao GitHub ({msg}). "
            "Verifique se a data/hora do Windows está correta e se não há proxy/antivírus interceptando HTTPS."
        )
    return msg


def parse_semver(v: str) -> tuple:
    """Converte 'v2.12.0', '2.11.3', '2.11.3-build4' em tupla comparável (2, 12, 0)."""
    if not v:
        return (0, 0, 0)
    cleaned = re.sub(r"^[^\d]*", "", str(v)).split("-")[0].split("+")[0]
    parts = []
    for p in cleaned.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _win_no_window_kwargs() -> dict:
    if platform.system() != "Windows":
        return {}
    kwargs = {}
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    kwargs["startupinfo"] = startupinfo
    return kwargs


def is_git_repository(repo_dir: str) -> bool:
    """Verifica se o diretório faz parte de um clone git funcional."""
    if not repo_dir or not os.path.isdir(repo_dir):
        return False
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=3,
            **_win_no_window_kwargs(),
        )
        return res.returncode == 0 and "true" in res.stdout
    except Exception:
        return False


def _get_desktop_dir() -> str:
    """Resolve a pasta Desktop do usuário respeitando o locale XDG no Linux."""
    if platform.system() != "Windows" and shutil.which("xdg-user-dir"):
        try:
            res = subprocess.run(
                ["xdg-user-dir", "DESKTOP"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            if res.returncode == 0:
                candidate = res.stdout.strip()
                if candidate and os.path.isdir(candidate):
                    return candidate
        except Exception:
            pass
    for name in ("Desktop", "Área de trabalho"):
        candidate = os.path.expanduser(f"~/{name}")
        if os.path.isdir(candidate):
            return candidate
    return ""


def _atomic_install_binary(src_path: str, dest_path: str) -> None:
    """Copia para arquivo temporário no diretório de destino e substitui via os.replace()."""
    dest_dir = os.path.dirname(os.path.abspath(dest_path))
    os.makedirs(dest_dir, exist_ok=True)
    tmp_path = os.path.join(dest_dir, f".{os.path.basename(dest_path)}.new.{os.getpid()}")
    try:
        shutil.copy2(src_path, tmp_path)
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, dest_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        raise


def _extract_binary_from_deb(deb_path: str, dest_bin_path: str) -> bool:
    """
    Extrai o binário IPScanIGT / ip-scan-igt de um pacote .deb com suporte a
    data.tar.zst, data.tar.xz e data.tar.gz.
    """
    def _scan_tar_stream(fileobj, mode: str) -> bool:
        with tarfile.open(fileobj=fileobj, mode=mode) as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                base = os.path.basename(member.name)
                if base in ("IPScanIGT", "ip-scan-igt", "ipscan-igt"):
                    f_in = tf.extractfile(member)
                    if f_in:
                        with open(dest_bin_path, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out)
                        os.chmod(dest_bin_path, 0o755)
                        return True
        return False

    # 1. Método principal: dpkg-deb --fsys-tarfile (suporta zstd, xz e gz nativamente)
    if shutil.which("dpkg-deb"):
        try:
            proc = subprocess.run(
                ["dpkg-deb", "--fsys-tarfile", deb_path],
                capture_output=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout:
                if _scan_tar_stream(io.BytesIO(proc.stdout), "r:*"):
                    return True
        except Exception:
            pass

    # 2. Fallback: inspeciona membros do arquivo ar
    if shutil.which("ar"):
        try:
            list_out = subprocess.run(["ar", "t", deb_path], capture_output=True, text=True, timeout=15)
            if list_out.returncode == 0:
                data_member = next(
                    (ln.strip() for ln in list_out.stdout.splitlines() if ln.strip().startswith("data.tar")),
                    "",
                )
                if data_member:
                    ar_out = subprocess.run(["ar", "p", deb_path, data_member], capture_output=True, timeout=30)
                    if ar_out.returncode == 0 and ar_out.stdout:
                        if data_member.endswith(".zst") and shutil.which("zstd"):
                            dec = subprocess.run(["zstd", "-d", "-c"], input=ar_out.stdout, capture_output=True, timeout=30)
                            if dec.returncode == 0 and _scan_tar_stream(io.BytesIO(dec.stdout), "r:*"):
                                return True
                        elif _scan_tar_stream(io.BytesIO(ar_out.stdout), "r:*"):
                            return True
        except Exception:
            pass

    return False


def check_for_updates(repo_dir: str = "") -> dict:
    """
    Analisa e compara a versão instalada localmente contra a versão mais recente no GitHub.
    Retorna dicionário estruturado com os dados da comparação.
    """
    if not repo_dir:
        repo_dir = get_project_root()

    is_frozen = getattr(sys, "frozen", False)
    is_git = is_git_repository(repo_dir) and not is_frozen

    current_ver = APP_VERSION
    local_tuple = parse_semver(current_ver)

    result = {
        "has_update": False,
        "current_version": current_ver,
        "remote_version": current_ver,
        "release_tag": "",
        "release_title": "",
        "release_notes": "",
        "download_url": "",
        "asset_name": "",
        "is_git": is_git,
        "is_frozen": is_frozen,
        "commits_ahead": 0,
        "error": None,
    }

    # 1. Se for ambiente de desenvolvimento Git ativo
    if is_git:
        try:
            win_kw = _win_no_window_kwargs()
            fetch_res = subprocess.run(
                ["git", "fetch", "origin", "main"],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                timeout=10,
                **win_kw,
            )
            if fetch_res.returncode == 0:
                rev_res = subprocess.run(
                    ["git", "rev-list", "HEAD..origin/main", "--count"],
                    cwd=repo_dir,
                    capture_output=True,
                    text=True,
                    timeout=4,
                    **win_kw,
                )
                if rev_res.returncode == 0:
                    count = int(rev_res.stdout.strip() or 0)
                    if count > 0:
                        result["has_update"] = True
                        result["commits_ahead"] = count
                        result["release_title"] = f"{count} novas atualizações no repositório GitHub"
                        result["release_notes"] = f"Existem {count} commit(s) mais recentes na branch main."
                        return result
        except Exception:
            pass

    # 2. Consulta a API oficial de Releases do GitHub
    try:
        ssl_ctx = build_updater_ssl_context()
        req = urllib.request.Request(GITHUB_API_RELEASES, headers={"User-Agent": f"IPScanIGT-Updater/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=8, context=ssl_ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            tag = data.get("tag_name", "").strip()
            remote_ver = tag.lstrip("v")
            remote_tuple = parse_semver(remote_ver)

            result["remote_version"] = remote_ver
            result["release_tag"] = tag
            result["release_title"] = data.get("name", f"IP Scan IGT {tag}")
            result["release_notes"] = data.get("body", "").strip()

            # Localiza o melhor ativo (asset) de download para o sistema operacional
            assets = data.get("assets", [])
            is_win = platform.system() == "Windows"

            selected_asset = None
            if is_win:
                for a in assets:
                    name = a.get("name", "").lower()
                    if name.endswith(".exe") and "setup" in name and "cameraie" not in name:
                        selected_asset = a
                        break
                if not selected_asset:
                    for a in assets:
                        if a.get("name", "").lower() == "ipscanigt.exe":
                            selected_asset = a
                            break
                if not selected_asset:
                    for a in assets:
                        name = a.get("name", "").lower()
                        if name.endswith(".exe") and "cameraie" not in name:
                            selected_asset = a
                            break
            else:
                # Linux: prioriza o binário direto IPScanIGT ou o pacote .deb
                for a in assets:
                    if a.get("name", "") == "IPScanIGT":
                        selected_asset = a
                        break
                if not selected_asset:
                    for a in assets:
                        name = a.get("name", "").lower()
                        if name.endswith(".deb") and "amd64" in name:
                            selected_asset = a
                            break

            if selected_asset:
                result["download_url"] = selected_asset.get("browser_download_url", "")
                result["asset_name"] = selected_asset.get("name", "")

            result["has_update"] = remote_tuple > local_tuple

    except Exception as e:
        result["error"] = _format_ssl_error(e)

    return result


def download_file_with_progress(url: str, dest_path: str, progress_callback=None, cancel_check=None) -> bool:
    """Baixa um arquivo via HTTP informando progresso percentual com suporte a cancelamento."""
    req = urllib.request.Request(url, headers={"User-Agent": f"IPScanIGT-Updater/{APP_VERSION}"})
    ssl_ctx = build_updater_ssl_context()
    tmp_dest = f"{dest_path}.part.{os.getpid()}"
    try:
        with urllib.request.urlopen(req, timeout=45, context=ssl_ctx) as resp:
            total_size = int(resp.headers.get("content-length", 0))
            downloaded = 0
            chunk_size = 64 * 1024  # 64 KB

            with open(tmp_dest, "wb") as f:
                while True:
                    if cancel_check and cancel_check():
                        raise UpdateCancelledError("Download cancelado pelo usuário.")
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
                    if progress_callback and total_size > 0:
                        pct = int((downloaded / total_size) * 100)
                        progress_callback(pct, downloaded, total_size)
        os.replace(tmp_dest, dest_path)
        return True
    except Exception:
        if os.path.exists(tmp_dest):
            try:
                os.remove(tmp_dest)
            except Exception:
                pass
        raise


def apply_update(update_info: dict, repo_dir: str, progress_callback=None, cancel_check=None) -> Tuple[bool, str]:
    """
    Aplica a atualização no ambiente correspondente:
    1. Se for Git: 'git pull' e sincronização de dependências;
    2. Se for Windows (.exe): inicia o instalador Setup ou agenda troca segura do binário frozen;
    3. Se for binário compilado (Linux): substitui o binário frozen de forma atômica (sem sobrescrever python3).
    """
    if not repo_dir:
        repo_dir = get_project_root()

    is_git = bool(update_info.get("is_git", False))
    is_frozen = bool(update_info.get("is_frozen", getattr(sys, "frozen", False)))
    download_url = update_info.get("download_url", "")
    asset_name = update_info.get("asset_name", "")

    if cancel_check and cancel_check():
        return False, "Atualização cancelada pelo usuário."

    # CASO 1: AMBIENTE GIT (Código-Fonte)
    if is_git:
        if progress_callback:
            progress_callback(10, 0, 0, "Sincronizando repositório via git pull...")
        win_kw = _win_no_window_kwargs()
        pull_res = subprocess.run(
            ["git", "pull", "--rebase", "origin", "main"],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=30,
            **win_kw,
        )
        if pull_res.returncode != 0:
            pull_res = subprocess.run(
                ["git", "pull", "origin", "main"],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                timeout=30,
                **win_kw,
            )
            if pull_res.returncode != 0:
                err = pull_res.stderr.strip() or pull_res.stdout.strip()
                return False, f"Falha ao executar git pull:\n{err}"

        local_bin = os.path.expanduser("~/.local/bin/ip-scan-igt")
        dist_bin = os.path.join(repo_dir, "dist", "IPScanIGT")
        if os.path.exists(dist_bin) and os.path.exists(local_bin):
            try:
                _atomic_install_binary(dist_bin, local_bin)
            except Exception:
                pass

        return True, "Código e arquivos atualizados com sucesso via Git!"

    # CASO 2: DOWNLOAD DE RELEASE
    if not download_url:
        return False, "Nenhum arquivo de download correspondente foi encontrado na versão de lançamento do GitHub."

    temp_dir = os.path.join(os.path.expanduser("~/.cache"), "ipscan-igt-update")
    os.makedirs(temp_dir, exist_ok=True)
    safe_asset_name = os.path.basename(asset_name) or "update_asset"
    downloaded_file = os.path.join(temp_dir, safe_asset_name)

    def _prog(pct, cur, total):
        if progress_callback:
            progress_callback(pct, cur, total, f"Baixando nova versão do GitHub ({pct}%)...")

    try:
        download_file_with_progress(download_url, downloaded_file, _prog, cancel_check=cancel_check)
    except UpdateCancelledError:
        return False, "Atualização cancelada pelo usuário."
    except Exception as e:
        return False, f"Erro ao baixar arquivo da nova versão:\n{_format_ssl_error(e)}"

    # CASO 2A: WINDOWS (.exe)
    if platform.system() == "Windows" or safe_asset_name.lower().endswith(".exe"):
        if "setup" in safe_asset_name.lower():
            try:
                subprocess.Popen([downloaded_file])
                update_info["_installer_launched"] = True
                return True, (
                    "Instalador da nova versão iniciado!\n"
                    "Siga as instruções na tela do assistente de instalação para concluir a atualização."
                )
            except Exception as e:
                return False, f"Falha ao iniciar instalador:\n{str(e)}"

        if not is_frozen:
            return True, (
                f"Arquivo baixado em:\n{downloaded_file}\n\n"
                "Como o programa está rodando via código-fonte Python, execute o instalador/executável manualmente."
            )

        # Portátil frozen Windows: cria script auxiliar que aguarda o encerramento e substitui o .exe
        target_exec = sys.executable
        bat_path = os.path.join(temp_dir, f"apply_update_{os.getpid()}.bat")
        bat_content = (
            "@echo off\n"
            "setlocal\n"
            "timeout /t 2 /nobreak >nul\n"
            "for /L %%i in (1,1,15) do (\n"
            f'  move /Y "{downloaded_file}" "{target_exec}" >nul 2>nul && goto :relaunch\n'
            "  timeout /t 1 /nobreak >nul\n"
            ")\n"
            "exit /b 1\n"
            ":relaunch\n"
            f'start "" "{target_exec}"\n'
            'del "%~f0"\n'
        )
        try:
            with open(bat_path, "w", encoding="utf-8") as f:
                f.write(bat_content)
            subprocess.Popen(["cmd.exe", "/c", bat_path], **_win_no_window_kwargs())
            update_info["_self_updating_bat"] = True
            return True, "Atualização baixada! O executável será substituído e reiniciado automaticamente."
        except Exception as e:
            return False, f"Erro ao agendar substituição do executável Windows:\n{str(e)}"

    # CASO 2B: LINUX — EXECUTÁVEL DIRETO OU .DEB
    extracted_bin: Optional[str] = None
    if safe_asset_name.endswith(".deb"):
        if progress_callback:
            progress_callback(95, 0, 0, "Extraindo binário atualizado do pacote Debian...")
        candidate_bin = os.path.join(temp_dir, "IPScanIGT_extracted")
        if _extract_binary_from_deb(downloaded_file, candidate_bin):
            extracted_bin = candidate_bin

        desktop_dir = _get_desktop_dir()
        if desktop_dir:
            try:
                shutil.copy2(downloaded_file, os.path.join(desktop_dir, safe_asset_name))
            except Exception:
                pass
    else:
        os.chmod(downloaded_file, 0o755)
        extracted_bin = downloaded_file

    # Proteção crítica: jamais sobrescrever o interpretador python3 quando rodando em modo não-frozen
    if not is_frozen:
        if safe_asset_name.endswith(".deb"):
            return True, (
                f"Pacote .deb salvo em:\n{downloaded_file}\n\n"
                f"Instale manualmente com:\nsudo apt install {downloaded_file}"
            )
        return True, (
            f"Binário atualizado baixado em:\n{downloaded_file}\n\n"
            "Como o aplicativo está executando via código-fonte Python, o interpretador não foi alterado."
        )

    if not extracted_bin or not os.path.exists(extracted_bin):
        return True, (
            f"Pacote baixado em:\n{downloaded_file}\n\n"
            "Não foi possível extrair o binário automaticamente; instale o pacote manualmente."
        )

    target_exec = sys.executable
    try:
        _atomic_install_binary(extracted_bin, target_exec)
    except Exception as e:
        return False, f"Não foi possível substituir o executável '{target_exec}':\n{str(e)}"

    local_bin = os.path.expanduser("~/.local/bin/ip-scan-igt")
    if os.path.abspath(target_exec) != os.path.abspath(local_bin) and os.path.exists(local_bin):
        try:
            _atomic_install_binary(extracted_bin, local_bin)
        except Exception:
            pass

    return True, "Aplicativo atualizado com sucesso!"


def should_restart_after_update(update_info: dict) -> bool:
    """Indica se o aplicativo deve chamar restart_application() após apply_update."""
    if update_info.get("_installer_launched") or update_info.get("_self_updating_bat"):
        return False
    if update_info.get("is_git"):
        return True
    return bool(update_info.get("is_frozen", getattr(sys, "frozen", False)))


def restart_application():
    """
    Reinicia o aplicativo em um novo processo totalmente desacoplado e com ambiente limpo
    (sem herdar LD_LIBRARY_PATH/_MEIPASS2 do processo PyInstaller prestes a encerrar).
    """
    is_frozen = getattr(sys, "frozen", False)
    if is_frozen:
        cmd = [sys.executable] + sys.argv[1:]
    else:
        main_py = os.path.abspath(sys.argv[0])
        cmd = [sys.executable, main_py] + sys.argv[1:]

    clean_env = build_clean_subprocess_env()
    try:
        if platform.system() == "Windows":
            flags = 0
            for attr in ("DETACHED_PROCESS", "CREATE_NEW_PROCESS_GROUP"):
                if hasattr(subprocess, attr):
                    flags |= getattr(subprocess, attr)
            subprocess.Popen(
                cmd,
                env=clean_env,
                creationflags=flags,
                close_fds=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            if os.path.exists("/bin/sh"):
                subprocess.Popen(
                    ["/bin/sh", "-c", 'sleep 0.6; exec "$@"', "--"] + cmd,
                    env=clean_env,
                    start_new_session=True,
                    close_fds=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                subprocess.Popen(
                    cmd,
                    env=clean_env,
                    start_new_session=True,
                    close_fds=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
    except Exception:
        if is_frozen:
            QProcess.startDetached(sys.executable, sys.argv[1:])
        else:
            QProcess.startDetached(sys.executable, [os.path.abspath(sys.argv[0])] + sys.argv[1:])

    QApplication.quit()
