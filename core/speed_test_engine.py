#!/usr/bin/env python3
"""
High-precision multi-stream Speed Test engine for IP Scan IGT.

Features:
- Persistent HTTP/1.1 Keep-Alive connections (no TLS handshake bias on pings/uploads)
- Adaptive multi-stream download & streaming upload (with single-connection mode)
- Warm-up window exclusion & 10% trimmed steady-state throughput calculation
- Real-time Loaded Latency & Bufferbloat grading (A+ through F)
- Quality of Experience (QoE) scoring & persistent atomic test history
- Instant cancellation by closing active sockets immediately
"""

import collections
import http.client
import json
import math
import os
import socket
import ssl
import statistics
import threading
import time
import urllib.request
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

from PyQt5.QtCore import QThread, pyqtSignal

from core.config_paths import get_config_file

try:
    import certifi
except Exception:
    certifi = None


USER_AGENT_BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

SPEED_HEADERS: Dict[str, str] = {
    "User-Agent": USER_AGENT_BROWSER,
    "Referer": "https://speed.cloudflare.com/",
    "Origin": "https://speed.cloudflare.com",
    "Accept": "*/*",
}

SPEED_PROFILES: Dict[str, Dict] = {
    "fast": {
        "label": "⚡ Rápido (~10s)",
        "ping_count": 8,
        "down_dur": 4.5,
        "up_dur": 5.5,
        "warmup": 1.2,
        "max_streams": 6,
        "max_up_streams": 28,
    },
    "standard": {
        "label": "● Completo (~18s)",
        "ping_count": 12,
        "down_dur": 7.5,
        "up_dur": 8.0,
        "warmup": 1.5,
        "max_streams": 6,
        "max_up_streams": 32,
    },
    "precision": {
        "label": "◈ Precisão (~28s)",
        "ping_count": 18,
        "down_dur": 11.5,
        "up_dur": 12.0,
        "warmup": 2.0,
        "max_streams": 8,
        "max_up_streams": 40,
    },
}

SPEED_HISTORY_FILE = get_config_file("speed_history.json")
_HISTORY_LOCK = threading.Lock()

FALLBACK_DOWNLOAD_URLS: List[Tuple[str, str]] = [
    ("ash-speed.hetzner.com", "/100MB.bin"),
    ("proof.ovh.net", "/files/100Mb.dat"),
]


def create_speed_ssl_context(verify: bool = True) -> ssl.SSLContext:
    """
    Creates an SSL context for speed test endpoints.
    Uses certifi CA bundle when available; supports unverified fallback for
    environments behind corporate SSL-inspecting proxies.
    """
    if not verify:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    cafile = certifi.where() if certifi is not None else None
    if cafile and os.path.exists(cafile):
        return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


def compute_steady_speed(
    samples: List[float],
    steady_bytes: int,
    steady_duration: float,
) -> Tuple[float, float, float, float]:
    """
    Computes (avg_mbps, peak_mbps, min_mbps, stability_pct) from steady-state samples.
    Discards the bottom 10% and top 10% outliers (trimmed mean), cross-validated
    with aggregate byte rate when samples are scarce.
    """
    valid = [float(x) for x in samples if x is not None and x > 0.0]
    dur = max(0.05, float(steady_duration))
    agg_mbps = max(0.0, (max(0, int(steady_bytes)) * 8.0) / (dur * 1_000_000.0))

    if not valid:
        return round(agg_mbps, 2), round(agg_mbps, 2), round(agg_mbps, 2), (100.0 if agg_mbps > 0 else 0.0)

    ordered = sorted(valid)
    peak_mbps = ordered[-1]
    min_mbps = ordered[0]

    n = len(ordered)
    trim = int(n * 0.10)
    if n >= 5 and trim >= 1 and (n - 2 * trim) >= 1:
        trimmed = ordered[trim : n - trim]
    else:
        trimmed = ordered

    trimmed_mean = statistics.mean(trimmed)
    if agg_mbps > 0.0 and len(trimmed) < 3:
        avg_mbps = (trimmed_mean * 0.6) + (agg_mbps * 0.4)
    elif agg_mbps > 0.0:
        # Guard against short sampling jitter vs real byte throughput
        ratio = trimmed_mean / agg_mbps
        if ratio < 0.70 or ratio > 1.35:
            avg_mbps = agg_mbps
        else:
            avg_mbps = trimmed_mean
    else:
        avg_mbps = trimmed_mean

    # Stability % from coefficient of variation of trimmed samples
    if len(trimmed) >= 2 and avg_mbps > 0.0:
        stdev = statistics.pstdev(trimmed)
        cv = stdev / max(0.001, statistics.mean(trimmed))
        stability_pct = max(0.0, min(100.0, (1.0 - min(1.0, cv)) * 100.0))
    else:
        stability_pct = 95.0 if avg_mbps > 0 else 0.0

    return round(avg_mbps, 2), round(peak_mbps, 2), round(min_mbps, 2), round(stability_pct, 1)


def evaluate_bufferbloat(
    idle_ping: float,
    loaded_down: Optional[float],
    loaded_up: Optional[float],
) -> Dict:
    """
    Evaluates Bufferbloat grade (Waveform standard A+ .. F) based on added latency under load.
    """
    base = max(0.0, float(idle_ping))
    added_down = max(0.0, float(loaded_down) - base) if loaded_down is not None else None
    added_up = max(0.0, float(loaded_up) - base) if loaded_up is not None else None

    deltas = [d for d in (added_down, added_up) if d is not None]
    if not deltas:
        return {
            "grade": "—",
            "status": "Não medido",
            "color_dark": "#94a3b8",
            "color_light": "#64748b",
            "desc": "Latência sob carga não disponível neste teste.",
            "added_down": None,
            "added_up": None,
            "added_max": None,
        }

    added_max = max(deltas)
    if added_max < 5.0:
        grade = "A+"
        status = "Zero Bufferbloat"
        c_dark, c_light = "#10b981", "#15803d"
        desc = f"Excelente! Latência praticamente inalterada sob carga (+{added_max:.1f} ms)."
    elif added_max < 30.0:
        grade = "A"
        status = "Muito Baixo"
        c_dark, c_light = "#34d399", "#16a34a"
        desc = f"Ótimo controle de fila (SQM/QoS). Acréscimo máximo de +{added_max:.1f} ms sob tráfego."
    elif added_max < 60.0:
        grade = "B"
        status = "Moderado"
        c_dark, c_light = "#38bdf8", "#0284c7"
        desc = f"Bufferbloat leve (+{added_max:.1f} ms sob carga). Bom para uso geral."
    elif added_max < 200.0:
        grade = "C"
        status = "Elevado"
        c_dark, c_light = "#f59e0b", "#d97706"
        desc = f"Latência sobe +{added_max:.1f} ms em carga total; jogos/calls podem oscilar durante downloads."
    elif added_max < 400.0:
        grade = "D"
        status = "Alto"
        c_dark, c_light = "#fb923c", "#ea580c"
        desc = f"Bufferbloat severo (+{added_max:.1f} ms). Considere habilitar SQM/QoS no roteador."
    else:
        grade = "F"
        status = "Crítico"
        c_dark, c_light = "#ef4444", "#dc2626"
        desc = f"Saturação extrema de buffer (+{added_max:.1f} ms). Forte impacto em voz e jogos sob carga."

    return {
        "grade": grade,
        "status": status,
        "color_dark": c_dark,
        "color_light": c_light,
        "desc": desc,
        "added_down": round(added_down, 1) if added_down is not None else None,
        "added_up": round(added_up, 1) if added_up is not None else None,
        "added_max": round(added_max, 1),
    }


def _format_transfer_time(mb_s: float) -> str:
    sec_1gb = int(1024 / max(0.05, mb_s))
    if sec_1gb < 60:
        return f"~{sec_1gb}s"
    min_1gb = sec_1gb // 60
    rem_sec = sec_1gb % 60
    return f"~{min_1gb}min {rem_sec}s"


def calculate_qoe(
    ping: float,
    jitter: float,
    download: float,
    upload: float,
    loaded_ping_down: Optional[float] = None,
    loaded_ping_up: Optional[float] = None,
    packet_loss: float = 0.0,
) -> dict:
    """
    Computes Quality of Experience (QoE) metrics for real-world scenarios:
    - 4K Streaming
    - Online Gaming (considers ping, jitter, packet loss & bufferbloat)
    - HD Video Calls
    - Practical File Transfer Rate (Download & Upload)
    - Bufferbloat assessment
    """
    bloat = evaluate_bufferbloat(ping, loaded_ping_down, loaded_ping_up)

    # 1. 4K Streaming
    if download >= 50.0:
        stream_score = "⭐⭐⭐⭐⭐"
        stream_status = "Excelente (4K HDR)"
        stream_desc = "Perfeito para múltiplos streams 4K HDR simultâneos sem travamentos."
    elif download >= 25.0:
        stream_score = "⭐⭐⭐⭐"
        stream_status = "Muito Bom (4K UHD)"
        stream_desc = "Ótimo para reprodução 4K UHD individual fluida e estável."
    elif download >= 10.0:
        stream_score = "⭐⭐⭐"
        stream_status = "Regular (Full HD)"
        stream_desc = "Suficiente para Full HD 1080p; pode haver espera em 4K."
    else:
        stream_score = "⭐⭐"
        stream_status = "Limitado (720p)"
        stream_desc = "Velocidade baixa; recomendável resolução até 720p/480p."

    # 2. Gaming
    added_max = bloat.get("added_max")
    severe_bloat = added_max is not None and added_max >= 200.0
    if packet_loss >= 2.0 or ping > 90.0:
        game_score = "⭐⭐"
        game_status = "Alto Lag"
        game_desc = (
            f"Alta latência ({ping:.1f} ms) ou perda ({packet_loss:.1f}%). Risco de atraso e delay em partidas."
        )
    elif ping <= 25.0 and jitter <= 5.0 and not severe_bloat:
        game_score = "⭐⭐⭐⭐⭐"
        game_status = "Ultra Baixo Ping"
        game_desc = f"Latência ultrabaixa ({ping:.1f} ms, jitter {jitter:.1f} ms). Nível competitivo para FPS/MOBA."
    elif ping <= 50.0 and jitter <= 12.0:
        game_score = "⭐⭐⭐⭐"
        game_status = "Ótimo para Jogos"
        extra = f" (Bufferbloat {bloat['grade']})" if severe_bloat else ""
        game_desc = f"Excelente resposta ({ping:.1f} ms, jitter {jitter:.1f} ms){extra}. Jogabilidade suave e sem lag perceptível."
    else:
        game_score = "⭐⭐⭐"
        game_status = "Jogável (Casual)"
        game_desc = f"Latência aceitável ({ping:.1f} ms). Adequado para jogos casuais e estratégicos."

    # 3. Video Calls
    if upload >= 5.0 and ping <= 60.0 and jitter <= 10.0 and packet_loss < 2.0:
        calls_score = "⭐⭐⭐⭐⭐"
        calls_status = "HD Cristalino"
        calls_desc = "Áudio cristalino e vídeo Full HD sem congelamentos (Zoom, Teams, Meet)."
    elif upload >= 2.0 and ping <= 100.0 and packet_loss < 5.0:
        calls_score = "⭐⭐⭐⭐"
        calls_status = "Boa Qualidade"
        calls_desc = "Chamadas de vídeo em boa qualidade com estabilidade adequada."
    elif upload >= 1.0:
        calls_score = "⭐⭐⭐"
        calls_status = "Qualidade Padrão"
        calls_desc = "Suficiente para reuniões normais; evite compartilhamento pesado."
    else:
        calls_score = "⭐⭐"
        calls_status = "Instável"
        calls_desc = "Upload insuficiente; pode haver áudio robotizado ou cortes."

    # 4. File Download & Upload Rate
    real_mbs = download / 8.0
    upload_mbs = upload / 8.0
    transfer_str = f"~{real_mbs:.1f} MB/s"
    upload_str = f"~{upload_mbs:.1f} MB/s"

    dl_time = _format_transfer_time(real_mbs)
    ul_time = _format_transfer_time(upload_mbs)
    transfer_desc = (
        f"Baixa 1 GB em {dl_time.lstrip('~')} (envia 1 GB em {ul_time.lstrip('~')})."
        if upload > 0
        else f"Baixa um arquivo de 1 GB em aproximadamente {dl_time.lstrip('~')}."
    )

    return {
        "streaming": {"score": stream_score, "status": stream_status, "desc": stream_desc},
        "gaming": {"score": game_score, "status": game_status, "desc": game_desc},
        "calls": {"score": calls_score, "status": calls_status, "desc": calls_desc},
        "transfer": {
            "rate": transfer_str,
            "desc": transfer_desc,
            "mbs": real_mbs,
            "upload_rate": upload_str,
            "upload_mbs": upload_mbs,
            "dl_1gb": dl_time,
            "ul_1gb": ul_time,
        },
        "bufferbloat": bloat,
    }


def load_speed_history() -> List[Dict]:
    """Loads saved speed test history records from disk safely."""
    with _HISTORY_LOCK:
        if not os.path.exists(SPEED_HISTORY_FILE):
            return []
        try:
            with open(SPEED_HISTORY_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    return data
        except Exception:
            pass
    return []


def save_speed_history(items: List[Dict]) -> bool:
    """Persists speed test history records atomically."""
    with _HISTORY_LOCK:
        try:
            os.makedirs(os.path.dirname(SPEED_HISTORY_FILE), exist_ok=True)
            tmp_path = f"{SPEED_HISTORY_FILE}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(items, f, indent=2, ensure_ascii=False)
            os.replace(tmp_path, SPEED_HISTORY_FILE)
            return True
        except Exception:
            return False


def append_speed_history(summary: Dict, max_items: int = 25) -> List[Dict]:
    """Appends a compact summary entry to persistent history (newest first)."""
    meta = summary.get("meta", {})
    bloat = summary.get("bufferbloat", {})
    entry = {
        "timestamp": summary.get("timestamp") or time.strftime("%d/%m/%Y %H:%M:%S"),
        "profile": summary.get("profile", "standard"),
        "connection_mode": summary.get("connection_mode", "multi"),
        "ip": meta.get("ip", "N/D"),
        "isp": meta.get("isp", "N/D"),
        "server": meta.get("server", "Cloudflare Edge"),
        "ping": round(float(summary.get("ping", 0.0)), 1),
        "jitter": round(float(summary.get("jitter", 0.0)), 1),
        "bufferbloat_grade": bloat.get("grade", "—"),
        "download": round(float(summary.get("download", 0.0)), 2),
        "download_peak": round(float(summary.get("download_peak", 0.0)), 2),
        "upload": round(float(summary.get("upload", 0.0)), 2),
        "upload_peak": round(float(summary.get("upload_peak", 0.0)), 2),
        "download_bytes_mb": round(float(summary.get("download_bytes_mb", 0.0)), 1),
        "upload_bytes_mb": round(float(summary.get("upload_bytes_mb", 0.0)), 1),
    }
    history = load_speed_history()
    history.insert(0, entry)
    history = history[:max_items]
    save_speed_history(history)
    return history


def clear_speed_history() -> bool:
    """Clears all saved speed test history records."""
    return save_speed_history([])


class SpeedTestWorker(QThread):
    """
    High-performance multi-stream internet speed test worker measuring:
    1. Public IP, ISP, ASN, and Cloudflare edge PoP
    2. Persistent Keep-Alive Latency (min, median, avg, p95, max), Jitter & Loss
    3. Adaptive Multi-Stream Download Speed (Mbps) + Loaded Latency
    4. Adaptive Multi-Stream Upload Speed (Mbps) + Loaded Latency
    5. Bufferbloat Grading (A+..F), Stability %, and QoE metrics
    """

    phase_changed = pyqtSignal(str)
    meta_received = pyqtSignal(dict)
    ping_sample = pyqtSignal(float, float)
    ping_finished = pyqtSignal(dict)
    sample = pyqtSignal(str, float, float, int)  # phase, current_mbps, peak_mbps, progress_pct
    live_metrics = pyqtSignal(dict)
    download_finished = pyqtSignal(float, float)  # avg_mbps, peak_mbps
    upload_finished = pyqtSignal(float, float)  # avg_mbps, peak_mbps
    finished = pyqtSignal(dict)
    error_occurred = pyqtSignal(str)

    def __init__(self, parent=None, profile: str = "standard", connection_mode: str = "multi"):
        super().__init__(parent)
        self.profile = profile if profile in SPEED_PROFILES else "standard"
        self.connection_mode = connection_mode if connection_mode in ("multi", "single") else "multi"
        self._cancelled = False
        self._cancel_event = threading.Event()
        self._conn_lock = threading.Lock()
        self._active_conns: Set[http.client.HTTPConnection] = set()
        self._ssl_ctx: Optional[ssl.SSLContext] = None

    def cancel(self):
        self._cancelled = True
        self._cancel_event.set()
        self._close_all_connections()

    def _is_aborted(self) -> bool:
        return self._cancelled or self._cancel_event.is_set()

    def _register_conn(self, conn: http.client.HTTPConnection):
        with self._conn_lock:
            self._active_conns.add(conn)

    def _unregister_conn(self, conn: http.client.HTTPConnection):
        with self._conn_lock:
            self._active_conns.discard(conn)

    def _close_conn_quietly(self, conn: Optional[http.client.HTTPConnection]):
        if conn is None:
            return
        self._unregister_conn(conn)
        try:
            if conn.sock is not None:
                try:
                    conn.sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
            conn.close()
        except Exception:
            pass

    def _close_all_connections(self):
        with self._conn_lock:
            conns = list(self._active_conns)
            self._active_conns.clear()
        for conn in conns:
            try:
                if conn.sock is not None:
                    try:
                        conn.sock.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                conn.close()
            except Exception:
                pass

    def _get_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_ctx is not None:
            return self._ssl_ctx
        try:
            ctx = create_speed_ssl_context(verify=True)
            conn = http.client.HTTPSConnection("speed.cloudflare.com", 443, timeout=3.0, context=ctx)
            self._register_conn(conn)
            try:
                conn.connect()
                self._ssl_ctx = ctx
                return ctx
            finally:
                self._close_conn_quietly(conn)
        except ssl.SSLError:
            self._ssl_ctx = create_speed_ssl_context(verify=False)
            return self._ssl_ctx
        except Exception:
            self._ssl_ctx = create_speed_ssl_context(verify=True)
            return self._ssl_ctx

    def _open_https_conn(self, host: str = "speed.cloudflare.com", timeout: float = 6.0) -> http.client.HTTPSConnection:
        ctx = self._get_ssl_context()
        conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
        self._register_conn(conn)
        return conn

    def _fetch_meta(self) -> Dict[str, str]:
        meta = {
            "ip": "N/D",
            "isp": "Identificando...",
            "city": "N/D",
            "country": "N/D",
            "server": "Cloudflare Edge",
        }
        conn = None
        try:
            conn = self._open_https_conn("speed.cloudflare.com", timeout=3.5)
            conn.request("GET", "/meta", headers=SPEED_HEADERS)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="ignore")
            if resp.status == 200 and raw:
                m = json.loads(raw)
                colo = m.get("colo", {}) or {}
                city_srv = colo.get("city") or m.get("city") or "Cloudflare Edge"
                iata = colo.get("iata") or "Edge"
                meta = {
                    "ip": m.get("clientIp", "N/D"),
                    "isp": m.get("asOrganization", "N/D"),
                    "asn": str(m.get("asn", "")),
                    "city": m.get("city", "N/D"),
                    "region": m.get("region", ""),
                    "country": m.get("country", "N/D"),
                    "server": f"{city_srv} ({iata})",
                }
                return meta
        except Exception:
            pass
        finally:
            self._close_conn_quietly(conn)

        if self._is_aborted():
            return meta

        try:
            req_ip = urllib.request.Request(
                "http://ip-api.com/json/?fields=status,query,country,city,isp,as",
                headers=SPEED_HEADERS,
            )
            with urllib.request.urlopen(req_ip, timeout=3.0) as resp:
                m2 = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if m2.get("status") == "success":
                    meta["ip"] = m2.get("query", "N/D")
                    meta["isp"] = m2.get("isp", m2.get("as", "N/D"))
                    meta["city"] = m2.get("city", "N/D")
                    meta["country"] = m2.get("country", "N/D")
                    meta["server"] = f"{meta['city']}, {meta['country']}"
                    return meta
        except Exception:
            pass

        try:
            req_v4 = urllib.request.Request("https://api.ipify.org?format=json", headers=SPEED_HEADERS)
            with urllib.request.urlopen(req_v4, timeout=2.5, context=self._get_ssl_context()) as resp:
                m3 = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if m3.get("ip"):
                    meta["ip"] = m3["ip"]
        except Exception:
            pass
        return meta

    def _measure_idle_ping(self, count: int) -> Dict:
        rtts: List[float] = []
        failed = 0
        conn: Optional[http.client.HTTPSConnection] = None

        try:
            conn = self._open_https_conn("speed.cloudflare.com", timeout=3.0)
            # Warm-up request to establish TCP + TLS session before timing
            try:
                conn.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
                resp = conn.getresponse()
                resp.read()
            except Exception:
                self._close_conn_quietly(conn)
                conn = None

            for _ in range(count):
                if self._is_aborted():
                    break
                try:
                    if conn is None:
                        conn = self._open_https_conn("speed.cloudflare.com", timeout=2.5)
                        conn.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
                        conn.getresponse().read()

                    t0 = time.perf_counter()
                    conn.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
                    resp = conn.getresponse()
                    resp.read()
                    rtt = (time.perf_counter() - t0) * 1000.0
                    rtts.append(rtt)

                    cur_jitter = (
                        statistics.mean([abs(rtts[j] - rtts[j - 1]) for j in range(1, len(rtts))])
                        if len(rtts) > 1
                        else 0.0
                    )
                    self.ping_sample.emit(rtt, cur_jitter)
                except Exception:
                    failed += 1
                    self._close_conn_quietly(conn)
                    conn = None

                if self._cancel_event.wait(0.03):
                    break
        finally:
            self._close_conn_quietly(conn)

        total_probes = len(rtts) + failed
        loss_pct = (failed / total_probes * 100.0) if total_probes > 0 else 0.0

        if rtts:
            ordered = sorted(rtts)
            p_min = ordered[0]
            p_max = ordered[-1]
            p_med = statistics.median(ordered)
            p_avg = statistics.mean(ordered)
            p95_idx = min(len(ordered) - 1, int((len(ordered) - 1) * 0.95))
            p_p95 = ordered[p95_idx]
            diffs = [abs(rtts[j] - rtts[j - 1]) for j in range(1, len(rtts))]
            if len(diffs) >= 5:
                diffs = sorted(diffs)[:-1]
            jitter = statistics.mean(diffs) if diffs else 0.0
        else:
            p_min = p_med = p_avg = p_max = p_p95 = 999.0
            jitter = 0.0

        return {
            "min": round(p_min, 1),
            "median": round(p_med, 1),
            "avg": round(p_avg, 1),
            "max": round(p_max, 1),
            "p95": round(p_p95, 1),
            "jitter": round(jitter, 1),
            "loss_pct": round(loss_pct, 1),
        }

    def _start_loaded_ping_probe(
        self, stop_event: threading.Event, samples_out: List[float], lock: threading.Lock
    ) -> threading.Thread:
        def _probe_loop():
            conn: Optional[http.client.HTTPSConnection] = None
            try:
                while not stop_event.is_set() and not self._is_aborted():
                    try:
                        if conn is None:
                            conn = self._open_https_conn("speed.cloudflare.com", timeout=2.5)
                            conn.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
                            conn.getresponse().read()
                        t0 = time.perf_counter()
                        conn.request("GET", "/__down?bytes=0", headers=SPEED_HEADERS)
                        resp = conn.getresponse()
                        resp.read()
                        rtt = (time.perf_counter() - t0) * 1000.0
                        with lock:
                            samples_out.append(rtt)
                    except Exception:
                        self._close_conn_quietly(conn)
                        conn = None
                    if stop_event.wait(0.32):
                        break
            finally:
                self._close_conn_quietly(conn)

        t = threading.Thread(target=_probe_loop, daemon=True)
        t.start()
        return t

    def _choose_download_plan(self, max_streams: int) -> Tuple[int, int]:
        """Runs a fast 1 MB Keep-Alive pre-probe to pick optimal stream count and chunk size."""
        probe_mbps = 50.0
        conn = None
        try:
            conn = self._open_https_conn("speed.cloudflare.com", timeout=4.0)
            t0 = time.perf_counter()
            conn.request("GET", "/__down?bytes=1000000", headers=SPEED_HEADERS)
            resp = conn.getresponse()
            got = 0
            while not self._is_aborted():
                chunk = resp.read(131072)
                if not chunk:
                    break
                got += len(chunk)
            dt = max(0.01, time.perf_counter() - t0)
            if got > 0:
                probe_mbps = (got * 8.0) / (dt * 1_000_000.0)
        except Exception:
            pass
        finally:
            self._close_conn_quietly(conn)

        if self.connection_mode == "single":
            req_bytes = 50_000_000 if probe_mbps >= 50.0 else (25_000_000 if probe_mbps >= 15.0 else 5_000_000)
            return 1, req_bytes

        if probe_mbps < 15.0:
            return min(2, max_streams), 5_000_000
        elif probe_mbps < 100.0:
            return min(4, max_streams), 25_000_000
        return max_streams, 50_000_000

    def _choose_upload_plan(
        self, max_up_streams: int, download_mbps: float = 100.0, idle_ping_ms: float = 25.0
    ) -> Tuple[int, int, int, int]:
        """
        Determines (initial_streams, max_target_streams, post_size, write_block) for HTTP/1.1 upload.
        Scales concurrent connections using download bandwidth & RTT because Cloudflare HTTP/1.1
        POST /__up caps single-connection window (~64 KB/RTT). Never caps SO_SNDBUF.
        """
        if self.connection_mode == "single":
            if download_mbps < 20.0:
                return 1, 1, 4 * 1024 * 1024, 32768
            elif download_mbps < 100.0:
                return 1, 1, 10 * 1024 * 1024, 65536
            return 1, 1, 25 * 1024 * 1024, 262144

        rtt_s = max(0.010, float(idle_ping_ms) / 1000.0)
        est_per_conn = max(6.0, min(60.0, (65536.0 * 8.0) / (rtt_s * 1_000_000.0)))
        expected_up = max(25.0, float(download_mbps) * 0.75)
        needed = max(1, math.ceil(expected_up / est_per_conn))

        if download_mbps < 20.0:
            return min(4, max_up_streams), min(8, max_up_streams), 4 * 1024 * 1024, 32768
        elif download_mbps < 100.0:
            return min(8, max_up_streams), min(16, max_up_streams), 10 * 1024 * 1024, 65536
        elif download_mbps < 350.0:
            init_s = max(12, min(needed, max_up_streams))
            return init_s, max_up_streams, 20 * 1024 * 1024, 131072
        else:
            init_s = max(20, min(needed, max_up_streams))
            return init_s, max_up_streams, 25 * 1024 * 1024, 262144

    def _run_download_phase(self, dur_sec: float, warmup_sec: float, max_streams: int) -> Dict:
        streams, req_bytes = self._choose_download_plan(max_streams)
        if self._is_aborted():
            return {}

        stop_evt = threading.Event()
        bytes_lock = threading.Lock()
        total_bytes = [0]
        loaded_rtts: List[float] = []
        loaded_lock = threading.Lock()

        def _dl_worker(host: str, path: str):
            conn: Optional[http.client.HTTPSConnection] = None
            read_size = 262144 if req_bytes >= 50_000_000 else 131072
            try:
                while not stop_evt.is_set() and not self._is_aborted():
                    try:
                        if conn is None:
                            conn = self._open_https_conn(host, timeout=8.0)
                        conn.request("GET", path, headers=SPEED_HEADERS)
                        resp = conn.getresponse()
                        if resp.status >= 400:
                            resp.read()
                            raise RuntimeError(f"HTTP {resp.status}")
                        while not stop_evt.is_set() and not self._is_aborted():
                            chunk = resp.read(read_size)
                            if not chunk:
                                break
                            with bytes_lock:
                                total_bytes[0] += len(chunk)
                    except Exception:
                        self._close_conn_quietly(conn)
                        conn = None
                        if stop_evt.wait(0.05):
                            break
            finally:
                self._close_conn_quietly(conn)

        host = "speed.cloudflare.com"
        path = f"/__down?bytes={req_bytes}"
        workers = [threading.Thread(target=_dl_worker, args=(host, path), daemon=True) for _ in range(streams)]
        for w in workers:
            w.start()
        probe_thread = self._start_loaded_ping_probe(stop_evt, loaded_rtts, loaded_lock)

        res = self._collect_throughput_samples(
            phase="download",
            dur_sec=dur_sec,
            warmup_sec=warmup_sec,
            streams=streams,
            stop_evt=stop_evt,
            bytes_lock=bytes_lock,
            total_bytes_ref=total_bytes,
            loaded_rtts=loaded_rtts,
            loaded_lock=loaded_lock,
            fallback_check=True,
        )

        stop_evt.set()
        self._close_all_connections()
        for w in workers:
            w.join(timeout=0.5)
        probe_thread.join(timeout=0.5)

        # Fallback mirror if Cloudflare download yielded 0 bytes
        if not self._is_aborted() and res.get("total_bytes", 0) == 0:
            for fb_host, fb_path in FALLBACK_DOWNLOAD_URLS:
                if self._is_aborted():
                    break
                stop_fb = threading.Event()
                total_fb = [0]
                fb_workers = [
                    threading.Thread(target=_dl_worker, args=(fb_host, fb_path), daemon=True)
                    for _ in range(min(4, streams))
                ]
                for w in fb_workers:
                    w.start()
                fb_res = self._collect_throughput_samples(
                    phase="download",
                    dur_sec=min(4.5, dur_sec),
                    warmup_sec=min(1.0, warmup_sec),
                    streams=min(4, streams),
                    stop_evt=stop_fb,
                    bytes_lock=bytes_lock,
                    total_bytes_ref=total_fb,
                    loaded_rtts=loaded_rtts,
                    loaded_lock=loaded_lock,
                    fallback_check=False,
                )
                stop_fb.set()
                self._close_all_connections()
                for w in fb_workers:
                    w.join(timeout=0.5)
                if fb_res.get("total_bytes", 0) > 0:
                    return fb_res

        return res

    def _run_upload_phase(
        self,
        dur_sec: float,
        warmup_sec: float,
        max_up_streams: int,
        download_mbps: float = 100.0,
        idle_ping_ms: float = 25.0,
    ) -> Dict:
        initial_streams, max_target_streams, post_size, write_block = self._choose_upload_plan(
            max_up_streams, download_mbps=download_mbps, idle_ping_ms=idle_ping_ms
        )
        if self._is_aborted():
            return {}

        stop_evt = threading.Event()
        bytes_lock = threading.Lock()
        total_bytes = [0]
        loaded_rtts: List[float] = []
        loaded_lock = threading.Lock()
        random_block = os.urandom(write_block)
        active_streams_ref = [initial_streams]

        def _ul_worker():
            conn: Optional[http.client.HTTPSConnection] = None
            try:
                while not stop_evt.is_set() and not self._is_aborted():
                    try:
                        if conn is None:
                            conn = self._open_https_conn("speed.cloudflare.com", timeout=10.0)
                            conn.connect()
                        conn.putrequest("POST", "/__up")
                        for k, v in SPEED_HEADERS.items():
                            conn.putheader(k, v)
                        conn.putheader("Content-Type", "application/octet-stream")
                        conn.putheader("Content-Length", str(post_size))
                        conn.endheaders()

                        sent = 0
                        while sent < post_size and not stop_evt.is_set() and not self._is_aborted():
                            to_send = min(write_block, post_size - sent)
                            conn.send(random_block[:to_send])
                            sent += to_send
                            with bytes_lock:
                                total_bytes[0] += to_send

                        if stop_evt.is_set() or self._is_aborted():
                            self._close_conn_quietly(conn)
                            conn = None
                            break

                        resp = conn.getresponse()
                        resp.read()
                    except Exception:
                        self._close_conn_quietly(conn)
                        conn = None
                        if stop_evt.wait(0.05):
                            break
            finally:
                self._close_conn_quietly(conn)

        workers = [threading.Thread(target=_ul_worker, daemon=True) for _ in range(initial_streams)]
        for w in workers:
            w.start()
        probe_thread = self._start_loaded_ping_probe(stop_evt, loaded_rtts, loaded_lock)

        def _ramp_up_cb(elapsed: float, cur_mbps: float) -> bool:
            if (
                self.connection_mode == "multi"
                and active_streams_ref[0] < max_target_streams
                and (cur_mbps / max(1, active_streams_ref[0])) >= 8.0
            ):
                extra = max_target_streams - active_streams_ref[0]
                for _ in range(extra):
                    w_extra = threading.Thread(target=_ul_worker, daemon=True)
                    workers.append(w_extra)
                    w_extra.start()
                active_streams_ref[0] = max_target_streams
                return True
            return False

        res = self._collect_throughput_samples(
            phase="upload",
            dur_sec=dur_sec,
            warmup_sec=warmup_sec,
            streams=active_streams_ref,
            stop_evt=stop_evt,
            bytes_lock=bytes_lock,
            total_bytes_ref=total_bytes,
            loaded_rtts=loaded_rtts,
            loaded_lock=loaded_lock,
            fallback_check=False,
            ramp_cb=_ramp_up_cb,
        )

        stop_evt.set()
        self._close_all_connections()
        for w in workers:
            w.join(timeout=0.5)
        probe_thread.join(timeout=0.5)
        return res

    def _collect_throughput_samples(
        self,
        phase: str,
        dur_sec: float,
        warmup_sec: float,
        streams,
        stop_evt: threading.Event,
        bytes_lock: threading.Lock,
        total_bytes_ref: List[int],
        loaded_rtts: List[float],
        loaded_lock: threading.Lock,
        fallback_check: bool = False,
        ramp_cb: Optional[Callable[[float, float], bool]] = None,
    ) -> Dict:
        t_start = time.perf_counter()
        window: Deque[Tuple[float, int]] = collections.deque([(t_start, 0)])
        all_samples: List[float] = []
        steady_samples: List[float] = []
        steady_start_t: Optional[float] = None
        steady_start_b: int = 0
        ramped = False

        def _cur_streams() -> int:
            return int(streams[0]) if isinstance(streams, list) else int(streams)

        while not self._is_aborted():
            if self._cancel_event.wait(0.15):
                break
            now = time.perf_counter()
            elapsed = now - t_start
            with bytes_lock:
                cur_bytes = total_bytes_ref[0]

            window.append((now, cur_bytes))
            while len(window) > 2 and (now - window[0][0]) > 0.50:
                window.popleft()

            dt_win = max(0.05, now - window[0][0])
            db_win = max(0, cur_bytes - window[0][1])
            cur_mbps = (db_win * 8.0) / (dt_win * 1_000_000.0)
            all_samples.append(cur_mbps)

            if not ramped and ramp_cb is not None and elapsed >= max(1.0, warmup_sec * 0.85):
                ramped = True
                if ramp_cb(elapsed, cur_mbps):
                    warmup_sec += 1.0
                    dur_sec += 1.0

            if elapsed >= warmup_sec:
                if steady_start_t is None:
                    steady_start_t = now
                    steady_start_b = cur_bytes
                steady_samples.append(cur_mbps)

            peak_mbps = max(steady_samples) if steady_samples else (max(all_samples) if all_samples else cur_mbps)
            with loaded_lock:
                loaded_ping = round(statistics.median(loaded_rtts), 1) if loaded_rtts else None

            if len(steady_samples) >= 3 and statistics.mean(steady_samples) > 0:
                mean_s = statistics.mean(steady_samples)
                cv = statistics.pstdev(steady_samples) / mean_s
                live_stab = round(max(0.0, min(100.0, (1.0 - min(1.0, cv)) * 100.0)), 1)
            else:
                live_stab = 0.0

            n_streams = _cur_streams()
            pct = min(98, int((elapsed / max(0.5, dur_sec)) * 100))
            self.sample.emit(phase, cur_mbps, peak_mbps, pct)
            self.live_metrics.emit(
                {
                    "phase": phase,
                    "cur_mbps": cur_mbps,
                    "peak_mbps": peak_mbps,
                    "loaded_ping": loaded_ping,
                    "bytes_mb": cur_bytes / 1_000_000.0,
                    "streams": n_streams,
                    "stability_pct": live_stab,
                    "elapsed_s": elapsed,
                    "progress_pct": pct,
                }
            )

            if fallback_check and elapsed >= 2.2 and cur_bytes == 0:
                break
            if elapsed >= dur_sec:
                break

        stop_evt.set()
        t_end = time.perf_counter()
        with bytes_lock:
            end_bytes = total_bytes_ref[0]

        if steady_start_t is not None and steady_samples:
            steady_bytes = max(0, end_bytes - steady_start_b)
            steady_dur = max(0.2, t_end - steady_start_t)
            use_samples = steady_samples
        else:
            steady_bytes = end_bytes
            steady_dur = max(0.2, t_end - t_start)
            use_samples = all_samples

        avg_mbps, peak_mbps, min_mbps, stab_pct = compute_steady_speed(use_samples, steady_bytes, steady_dur)
        with loaded_lock:
            loaded_ping = round(statistics.median(loaded_rtts), 1) if loaded_rtts else None

        return {
            "avg": avg_mbps,
            "peak": peak_mbps,
            "min": min_mbps,
            "stability": stab_pct,
            "total_bytes": end_bytes,
            "bytes_mb": round(end_bytes / 1_000_000.0, 2),
            "streams": _cur_streams(),
            "loaded_ping": loaded_ping,
            "series": [round(x, 2) for x in all_samples],
        }

    def run(self):
        try:
            prof = SPEED_PROFILES[self.profile]

            # 1. Metadata / ISP Identification
            self.phase_changed.emit("meta")
            meta = self._fetch_meta()
            self.meta_received.emit(meta)
            if self._is_aborted():
                return

            # 2. Idle Ping & Jitter (Keep-Alive)
            self.phase_changed.emit("ping")
            ping_stats = self._measure_idle_ping(prof["ping_count"])
            if self._is_aborted():
                return
            self.ping_finished.emit(ping_stats)

            # 3. Download (Adaptive Multi-Stream + Loaded Latency)
            self.phase_changed.emit("download")
            dl_res = self._run_download_phase(prof["down_dur"], prof["warmup"], prof["max_streams"])
            if self._is_aborted():
                return
            final_down_mbps = dl_res.get("avg", 0.0)
            final_down_peak = dl_res.get("peak", 0.0)
            self.download_finished.emit(final_down_mbps, final_down_peak)

            # 4. Upload (Adaptive Multi-Stream + Auto-Scale + Loaded Latency)
            self.phase_changed.emit("upload")
            ul_res = self._run_upload_phase(
                prof["up_dur"],
                prof["warmup"],
                prof.get("max_up_streams", 32),
                download_mbps=final_down_mbps,
                idle_ping_ms=ping_stats["median"],
            )
            if self._is_aborted():
                return
            final_up_mbps = ul_res.get("avg", 0.0)
            final_up_peak = ul_res.get("peak", 0.0)
            self.upload_finished.emit(final_up_mbps, final_up_peak)

            # 5. Bufferbloat, QoE & Complete Summary
            ping_med = ping_stats["median"]
            jitter_avg = ping_stats["jitter"]
            loaded_down = dl_res.get("loaded_ping")
            loaded_up = ul_res.get("loaded_ping")
            qoe = calculate_qoe(
                ping_med,
                jitter_avg,
                final_down_mbps,
                final_up_mbps,
                loaded_ping_down=loaded_down,
                loaded_ping_up=loaded_up,
                packet_loss=ping_stats["loss_pct"],
            )

            summary = {
                "timestamp": time.strftime("%d/%m/%Y %H:%M:%S"),
                "profile": self.profile,
                "connection_mode": self.connection_mode,
                "meta": meta,
                "ping": ping_med,
                "ping_min": ping_stats["min"],
                "ping_avg": ping_stats["avg"],
                "ping_max": ping_stats["max"],
                "ping_p95": ping_stats["p95"],
                "jitter": jitter_avg,
                "packet_loss": ping_stats["loss_pct"],
                "loaded_ping_down": loaded_down,
                "loaded_ping_up": loaded_up,
                "bufferbloat": qoe["bufferbloat"],
                "download": final_down_mbps,
                "download_peak": final_down_peak,
                "download_min": dl_res.get("min", 0.0),
                "download_stability": dl_res.get("stability", 0.0),
                "download_bytes_mb": dl_res.get("bytes_mb", 0.0),
                "download_streams": dl_res.get("streams", 1),
                "download_series": dl_res.get("series", []),
                "upload": final_up_mbps,
                "upload_peak": final_up_peak,
                "upload_min": ul_res.get("min", 0.0),
                "upload_stability": ul_res.get("stability", 0.0),
                "upload_bytes_mb": ul_res.get("bytes_mb", 0.0),
                "upload_streams": ul_res.get("streams", 1),
                "upload_series": ul_res.get("series", []),
                "download_mb_s": final_down_mbps / 8.0,
                "upload_mb_s": final_up_mbps / 8.0,
                "qoe": qoe,
            }
            self.phase_changed.emit("finished")
            self.finished.emit(summary)

        except Exception as e:
            if not self._is_aborted():
                self.error_occurred.emit(str(e))
        finally:
            self._close_all_connections()
