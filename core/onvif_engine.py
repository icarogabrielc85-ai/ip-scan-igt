#!/usr/bin/env python3
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
from typing import Dict, List, Optional, Tuple

from core.config_paths import build_clean_subprocess_env, get_project_root

IS_WINDOWS = sys.platform.startswith("win") or os.name == "nt"

_VLC_RTSP_SUPPORT_CACHE: Dict[str, bool] = {}
LAST_LAUNCHED_PLAYER: str = ""
LAST_LAUNCH_FALLBACK_REASON: str = ""

WS_DISCOVERY_PROBE = f"""<?xml version="1.0" encoding="utf-8"?>
<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope" xmlns:dn="http://www.onvif.org/ver10/network/wsdl" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <Header>
    <wsa:MessageID>uuid:{uuid.uuid4()}</wsa:MessageID>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>
  </Header>
  <Body>
    <Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">
      <Types>dn:NetworkVideoTransmitter</Types>
    </Probe>
  </Body>
</Envelope>""".encode("utf-8")


def parse_onvif_scopes(scopes_str: str) -> dict:
    parsed = {"types": [], "raw": scopes_str}
    for item in scopes_str.split():
        item = urllib.parse.unquote(item.strip())
        if "/hardware/" in item:
            parsed["hardware"] = item.split("/hardware/")[-1]
        elif "/name/" in item:
            parsed["name"] = item.split("/name/")[-1]
        elif "/type/" in item:
            t = item.split("/type/")[-1]
            if t not in parsed["types"]:
                parsed["types"].append(t)
        elif "/mac/" in item:
            parsed["mac"] = item.split("/mac/")[-1].upper()
        elif "/manufacturer/" in item:
            parsed["manufacturer"] = item.split("/manufacturer/")[-1]
        elif "/location/" in item:
            loc = item.split("/location/")[-1]
            if loc:
                parsed["location"] = loc

    # Determine general device category
    types_lower = [t.lower() for t in parsed["types"]]
    name_lower = (parsed.get("name", "") + " " + parsed.get("hardware", "")).lower()

    if "networkvideorecorder" in types_lower or "nvr" in types_lower or "nvr" in name_lower:
        parsed["category"] = "NVR"
    else:
        parsed["category"] = "Camera"

    return parsed


def discover_onvif_devices(timeout: float = 1.8) -> Dict[str, dict]:
    """
    Multicast WS-Discovery probe across the local network (239.255.255.250:3702).
    Discovers all ONVIF cameras and NVRs in 1-2 seconds.
    """
    devices: Dict[str, dict] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(timeout)

    try:
        sock.sendto(WS_DISCOVERY_PROBE, ("239.255.255.250", 3702))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                remaining = max(0.05, deadline - time.time())
                sock.settimeout(remaining)
                data, addr = sock.recvfrom(65535)
                ip = addr[0]
                text = data.decode("utf-8", errors="ignore")

                xaddrs = re.findall(r"<[^:]*:?XAddrs[^>]*>([^<]+)", text)
                scopes = re.findall(r"<[^:]*:?Scopes[^>]*>([^<]+)", text)

                xaddr_val = xaddrs[0].strip().split()[0] if xaddrs else f"http://{ip}:8899/onvif/device_service"
                scopes_val = scopes[0].strip() if scopes else ""

                info = parse_onvif_scopes(scopes_val)
                info["ip"] = ip
                info["xaddrs"] = xaddr_val
                info["rtsp_url"] = f"rtsp://{ip}:554/"

                devices[ip] = info
            except socket.timeout:
                break
            except Exception:
                pass
    except Exception:
        pass
    finally:
        sock.close()

    return devices


def get_onvif_stream_uri(ip: str, port: int = 8899, timeout: float = 2.0) -> Optional[str]:
    """
    Connects to ONVIF Media Service on the camera and retrieves the exact RTSP stream URI
    (including any required channel, profile token, or session parameters).
    """
    ports_to_try = [port] if port else [8899, 2443, 8000, 80]
    if 8899 not in ports_to_try:
        ports_to_try.append(8899)

    for p in ports_to_try:
        try:
            # 1. Query GetProfiles
            req_profiles = """<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body><GetProfiles xmlns="http://www.onvif.org/ver10/media/wsdl"/></s:Body>
</s:Envelope>"""
            req = urllib.request.Request(
                f"http://{ip}:{p}/onvif/Media",
                data=req_profiles.encode("utf-8"),
                headers={"Content-Type": "application/soap+xml; charset=utf-8"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = resp.read().decode("utf-8", errors="ignore")
                tokens = re.findall(r'token="([^"]+)"', text)
                token = tokens[0] if tokens else "000"

            # 2. Query GetStreamUri with profile token
            req_uri = f"""<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetStreamUri xmlns="http://www.onvif.org/ver10/media/wsdl">
      <StreamSetup>
        <Stream xmlns="http://www.onvif.org/ver10/schema">RTP-Unicast</Stream>
        <Transport xmlns="http://www.onvif.org/ver10/schema"><Protocol>RTSP</Protocol></Transport>
      </StreamSetup>
      <ProfileToken>{token}</ProfileToken>
    </GetStreamUri>
  </s:Body>
</s:Envelope>"""
            req2 = urllib.request.Request(
                f"http://{ip}:{p}/onvif/Media",
                data=req_uri.encode("utf-8"),
                headers={"Content-Type": "application/soap+xml; charset=utf-8"}
            )
            with urllib.request.urlopen(req2, timeout=timeout) as resp2:
                text2 = resp2.read().decode("utf-8", errors="ignore")
                uris = re.findall(r'<[^:]*:?Uri>([^<]+)', text2)
                if uris:
                    return uris[0].replace("&amp;", "&").strip()
        except Exception:
            pass
    return None


def probe_onvif_unicast(ip: str, timeout: float = 1.0) -> Optional[dict]:
    """
    Unicast probe to a single IP for ONVIF service.
    """
    # 1. Unicast UDP WS-Discovery to 3702
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(WS_DISCOVERY_PROBE, (ip, 3702))
        data, _ = sock.recvfrom(65535)
        text = data.decode("utf-8", errors="ignore")
        xaddrs = re.findall(r"<[^:]*:?XAddrs[^>]*>([^<]+)", text)
        scopes = re.findall(r"<[^:]*:?Scopes[^>]*>([^<]+)", text)

        xaddr_val = xaddrs[0].strip().split()[0] if xaddrs else f"http://{ip}:8899/onvif/device_service"
        scopes_val = scopes[0].strip() if scopes else ""
        info = parse_onvif_scopes(scopes_val)
        info["ip"] = ip
        info["xaddrs"] = xaddr_val

        # Resolve exact working RTSP URI via ONVIF Media Service
        stream_uri = get_onvif_stream_uri(ip)
        info["rtsp_url"] = stream_uri or f"rtsp://{ip}:554/"
        return info
    except Exception:
        pass
    finally:
        sock.close()

    # 2. Check dedicated ONVIF TCP ports (exclude generic web port 80 to prevent false positives)
    for port in [8899, 2443, 8000]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                if s.connect_ex((ip, port)) == 0:
                    protocol = "https" if port in [443, 2443] else "http"
                    url = f"{protocol}://{ip}:{port}/onvif/device_service"
                    stream_uri = get_onvif_stream_uri(ip, port=port)
                    return {
                        "ip": ip,
                        "xaddrs": url,
                        "hardware": "Câmera ONVIF",
                        "name": f"ONVIF Port {port}",
                        "category": "Camera",
                        "rtsp_url": stream_uri or f"rtsp://{ip}:554/",
                    }
        except Exception:
            pass

    return None


def probe_rtsp(ip: str, port: int = 554, timeout: float = 1.2) -> Tuple[bool, str]:
    """
    Probes RTSP on port 554. Returns (is_open, banner).
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return False, ""
            s.sendall(f"OPTIONS rtsp://{ip}:{port} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: IPScanIGT\r\n\r\n".encode("utf-8"))
            data = s.recv(1024).decode("utf-8", errors="ignore")
            server_match = re.search(r"Server:\s*([^\r\n]+)", data, re.IGNORECASE)
            banner = server_match.group(1).strip() if server_match else "RTSP 1.0 Stream"
            return True, banner
    except Exception:
        return False, ""


def vlc_supports_rtsp(vlc_path: Optional[str] = None) -> bool:
    """
    Returns True if the given VLC executable has the RTSP client module (live555) enabled.
    Debian/Ubuntu/Tuxedo Linux builds compile VLC with `--disable-live555`, leaving
    only satip/realrtsp which cannot open standard IP camera rtsp:// streams.
    """
    if IS_WINDOWS or sys.platform == "darwin":
        return True
    if not vlc_path:
        vlc_path, ptype = find_video_player(preferred="vlc", require_rtsp=False)
        if ptype != "vlc" or not vlc_path:
            return False
    if vlc_path.startswith("flatpak:") or "/snap/" in vlc_path:
        return True
    if vlc_path in _VLC_RTSP_SUPPORT_CACHE:
        return _VLC_RTSP_SUPPORT_CACHE[vlc_path]

    supported = True
    try:
        res = subprocess.run(
            [vlc_path, "--list"],
            capture_output=True,
            text=True,
            timeout=3.0,
            env=build_clean_subprocess_env(),
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).lower()
        if out.strip():
            supported = "live555" in out
    except Exception:
        supported = True

    _VLC_RTSP_SUPPORT_CACHE[vlc_path] = supported
    return supported


def find_video_player(preferred: str = "auto", require_rtsp: bool = True) -> Tuple[Optional[str], str]:
    """
    Finds the best video player available on the operating system.
    Returns (executable_path, player_type) where player_type is 'ffplay' or 'vlc' or (None, '').
    When require_rtsp is True (default), skips Linux VLC builds compiled without live555 if possible
    and falls back automatically to ffplay.
    """
    if IS_WINDOWS:
        ffplay_candidates = [
            shutil.which("ffplay"),
            shutil.which("ffplay.exe"),
            os.path.join(get_project_root(), "ffplay.exe"),
            os.path.join(os.path.dirname(sys.executable), "ffplay.exe"),
        ]
        ffplay_path = None
        for c in ffplay_candidates:
            if c and os.path.exists(c):
                ffplay_path = c
                break

        vlc_candidates = [
            shutil.which("vlc"),
            shutil.which("vlc.exe"),
            os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "VideoLAN", "VLC", "vlc.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"), "VideoLAN", "VLC", "vlc.exe"),
            "C:\\Program Files\\VideoLAN\\VLC\\vlc.exe",
            "C:\\Program Files (x86)\\VideoLAN\\VLC\\vlc.exe",
        ]
        vlc_path = None
        for c in vlc_candidates:
            if c and os.path.exists(c):
                vlc_path = c
                break

        if preferred == "vlc" and vlc_path:
            return vlc_path, "vlc"
        if preferred == "ffplay" and ffplay_path:
            return ffplay_path, "ffplay"
        if ffplay_path:
            return ffplay_path, "ffplay"
        if vlc_path:
            return vlc_path, "vlc"
        return None, ""

    # Linux / macOS
    ffplay_path = None
    for c in [shutil.which("ffplay"), "/usr/bin/ffplay", "/usr/local/bin/ffplay"]:
        if c and os.path.exists(c) and os.access(c, os.X_OK):
            ffplay_path = c
            break

    vlc_path = None
    for c in [shutil.which("vlc"), "/usr/bin/vlc", "/snap/bin/vlc", "/usr/local/bin/vlc"]:
        if c and os.path.exists(c) and os.access(c, os.X_OK):
            vlc_path = c
            break

    if not vlc_path and shutil.which("flatpak"):
        for fp_dir in [
            "/var/lib/flatpak/app/org.videolan.VLC",
            os.path.expanduser("~/.local/share/flatpak/app/org.videolan.VLC"),
        ]:
            if os.path.isdir(fp_dir):
                vlc_path = "flatpak:org.videolan.VLC"
                break

    vlc_ok = bool(vlc_path) and (not require_rtsp or vlc_supports_rtsp(vlc_path))

    if preferred == "vlc":
        if vlc_ok:
            return vlc_path, "vlc"
        if ffplay_path:
            return ffplay_path, "ffplay"
        if vlc_path and not require_rtsp:
            return vlc_path, "vlc"
        return None, ""
    if preferred == "ffplay":
        if ffplay_path:
            return ffplay_path, "ffplay"
        if vlc_ok:
            return vlc_path, "vlc"
        return None, ""
    if ffplay_path:
        return ffplay_path, "ffplay"
    if vlc_ok:
        return vlc_path, "vlc"

    return None, ""


def is_vlc_installed(require_rtsp: bool = False) -> bool:
    """Returns True if VLC Media Player (native, snap, or flatpak) is installed."""
    path, ptype = find_video_player(preferred="vlc", require_rtsp=require_rtsp)
    return ptype == "vlc"


def is_vlc_rtsp_capable() -> bool:
    """Returns True if an installed VLC build actually supports RTSP (live555 enabled)."""
    path, ptype = find_video_player(preferred="vlc", require_rtsp=True)
    return ptype == "vlc"


def is_ffplay_installed() -> bool:
    """Returns True if FFplay is installed."""
    path, ptype = find_video_player(preferred="ffplay")
    return ptype == "ffplay"


def launch_video_player(
    rtsp_url: str,
    title: str = "Câmera IP — IP Scan IGT",
    preferred_override: Optional[str] = None,
) -> bool:
    """
    Launches ffplay or vlc with the given RTSP URL applying configured viewing resolution
    and latency parameters. Returns True if a player was launched.
    """
    try:
        from ui.video_config_dialog import get_video_config, get_video_dimensions
        cfg = get_video_config()
        width, height = get_video_dimensions()
    except Exception:
        cfg = {}
        width, height = 800, 600

    preferred = preferred_override or cfg.get("player", "auto")
    transport = cfg.get("transport", "tcp")
    low_latency = cfg.get("low_latency", True)
    auto_exit = cfg.get("auto_exit", True)

    global LAST_LAUNCHED_PLAYER, LAST_LAUNCH_FALLBACK_REASON
    player_path, player_type = find_video_player(preferred=preferred)
    if not player_path:
        LAST_LAUNCHED_PLAYER = ""
        LAST_LAUNCH_FALLBACK_REASON = ""
        return False

    LAST_LAUNCHED_PLAYER = player_type
    if preferred == "vlc" and player_type == "ffplay":
        LAST_LAUNCH_FALLBACK_REASON = "vlc_no_live555"
    else:
        LAST_LAUNCH_FALLBACK_REASON = ""

    try:
        if player_type == "ffplay":
            cmd = [player_path]
            if transport in ["tcp", "udp"]:
                cmd += ["-rtsp_transport", transport]
            if low_latency:
                cmd += ["-fflags", "nobuffer", "-flags", "low_delay", "-framedrop", "-infbuf"]
            if auto_exit:
                cmd += ["-autoexit"]
            if width and height and width > 0 and height > 0:
                cmd += ["-x", str(width), "-y", str(height)]
            cmd += ["-window_title", title, rtsp_url]
        elif player_path.startswith("flatpak:"):
            app_id = player_path.split(":", 1)[1]
            cmd = ["flatpak", "run", app_id]
            if transport == "tcp":
                cmd += ["--avformat-options=rtsp_transport=tcp"]
            if low_latency:
                cmd += ["--network-caching=300"]
            if width and height and width > 0 and height > 0:
                cmd += [f"--width={width}", f"--height={height}"]
            cmd += [rtsp_url]
            if transport == "tcp":
                cmd += [":rtsp-tcp"]
        else:
            cmd = [player_path]
            if transport == "tcp":
                cmd += ["--avformat-options=rtsp_transport=tcp"]
            if low_latency:
                cmd += ["--network-caching=300"]
            if width and height and width > 0 and height > 0:
                cmd += [f"--width={width}", f"--height={height}"]
            cmd += [rtsp_url]
            if transport == "tcp":
                cmd += [":rtsp-tcp"]

        popen_kwargs = {"env": build_clean_subprocess_env()}
        if not IS_WINDOWS:
            popen_kwargs["start_new_session"] = True
        if IS_WINDOWS and player_type == "ffplay" and hasattr(subprocess, "CREATE_NO_WINDOW"):
            popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        subprocess.Popen(cmd, **popen_kwargs)
        return True
    except Exception as e:
        print("Error launching video player:", e)
        return False


def launch_multi_rtsp_wall(
    entries: List[Tuple[str, str]],
    screen_rect: Optional[Tuple[int, int, int, int]] = None,
    mode: str = "grid",
    mute: bool = True,
) -> Tuple[int, str]:
    """
    Launches multiple RTSP camera streams simultaneously:
    - mode='grid': opens positioned mosaic grid windows using ffplay (preferred) or VLC.
    - mode='playlist': writes a temporary .m3u playlist and opens it in VLC (or ffplay fallback).
    Returns (launched_count, player_used).
    """
    valid = [(lbl, url) for lbl, url in entries if (url or "").strip()]
    if not valid:
        return 0, ""

    from core.rtsp_credentials_db import compute_grid_geometry, write_temp_m3u_playlist

    try:
        from ui.video_config_dialog import get_video_config
        cfg = get_video_config()
    except Exception:
        cfg = {}

    transport = cfg.get("transport", "tcp")
    low_latency = cfg.get("low_latency", True)
    popen_kwargs = {"env": build_clean_subprocess_env()}
    if not IS_WINDOWS:
        popen_kwargs["start_new_session"] = True
    if IS_WINDOWS and hasattr(subprocess, "CREATE_NO_WINDOW"):
        popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

    if mode == "playlist":
        vlc_path, vlc_ptype = find_video_player(preferred="vlc")
        if vlc_path and vlc_ptype == "vlc":
            m3u_path = write_temp_m3u_playlist(valid)
            if vlc_path.startswith("flatpak:"):
                app_id = vlc_path.split(":", 1)[1]
                cmd = ["flatpak", "run", app_id]
            else:
                cmd = [vlc_path]
            if transport == "tcp":
                cmd += ["--avformat-options=rtsp_transport=tcp"]
            if low_latency:
                cmd += ["--network-caching=300"]
            if mute:
                cmd += ["--no-audio"]
            cmd += [m3u_path]
            if transport == "tcp":
                cmd += [":rtsp-tcp"]
            try:
                subprocess.Popen(cmd, **popen_kwargs)
                return len(valid), "vlc-playlist"
            except Exception:
                return 0, ""
        # Fallback if only ffplay exists
        mode = "grid"

    # Grid mode: prefer ffplay because it supports exact (-left, -top, -x, -y) mosaic positioning
    ff_path, ff_type = find_video_player(preferred="ffplay")
    vlc_path, vlc_type = find_video_player(preferred="vlc")
    use_ffplay = ff_type == "ffplay" and ff_path
    use_vlc = (not use_ffplay) and vlc_type == "vlc" and vlc_path
    if not use_ffplay and not use_vlc:
        return 0, ""

    rect = screen_rect or (0, 0, 1920, 1080)
    rects = compute_grid_geometry(len(valid), rect)
    launched = 0

    for (label, url), (x, y, w, h) in zip(valid, rects):
        try:
            if use_ffplay:
                cmd = [
                    ff_path,
                    "-left", str(x),
                    "-top", str(y),
                    "-x", str(w),
                    "-y", str(h),
                ]
                if transport in ("tcp", "udp"):
                    cmd += ["-rtsp_transport", transport]
                if low_latency:
                    cmd += ["-fflags", "nobuffer", "-flags", "low_delay", "-framedrop", "-infbuf"]
                if mute:
                    cmd += ["-an"]
                cmd += ["-window_title", label or "Câmera IP", url]
                subprocess.Popen(cmd, **popen_kwargs)
                launched += 1
            else:
                if vlc_path.startswith("flatpak:"):
                    cmd = ["flatpak", "run", vlc_path.split(":", 1)[1]]
                else:
                    cmd = [vlc_path]
                if transport == "tcp":
                    cmd += ["--avformat-options=rtsp_transport=tcp"]
                if low_latency:
                    cmd += ["--network-caching=300"]
                if mute:
                    cmd += ["--no-audio"]
                cmd += [f"--width={w}", f"--height={h}", f"--meta-title={label}", url]
                if transport == "tcp":
                    cmd += [":rtsp-tcp"]
                subprocess.Popen(cmd, **popen_kwargs)
                launched += 1
        except Exception:
            pass

    return launched, ("ffplay" if use_ffplay else "vlc")
