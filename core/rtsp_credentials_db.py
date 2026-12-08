#!/usr/bin/env python3
"""
RTSP Credentials Database (SQLite), RFC 2326 / MD5 Digest RTSP Auth Prober,
URL Credential Injector, Substream Converter, Grid Geometry & M3U Playlist Builder
for IP Scan IGT.
"""

from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import socket
import sqlite3
import tempfile
import threading
import time
import urllib.parse
from typing import Dict, List, Optional, Tuple

from core.config_paths import get_config_file

RTSP_DB_FILE = get_config_file("rtsp_credentials.db")

DEFAULT_SEED_PROFILES = [
    {
        "label": "Padrão Fábrica (Sem Senha)",
        "client_group": "Padrão de Fábrica",
        "vendor_hint": "Genérico",
        "username": "admin",
        "password": "",
        "rtsp_path": "",
        "priority": 100,
        "notes": "Perfil padrão inicial sem senha",
    },
    {
        "label": "Padrão Fábrica (admin / admin)",
        "client_group": "Padrão de Fábrica",
        "vendor_hint": "Genérico / Intelbras / Dahua",
        "username": "admin",
        "password": "admin",
        "rtsp_path": "",
        "priority": 110,
        "notes": "Credencial padrão comum em câmeras e DVRs antigos",
    },
    {
        "label": "Padrão Fábrica (admin / 12345)",
        "client_group": "Padrão de Fábrica",
        "vendor_hint": "Hikvision / Genérico",
        "username": "admin",
        "password": "12345",
        "rtsp_path": "",
        "priority": 120,
        "notes": "Credencial padrão clássica Hikvision",
    },
    {
        "label": "Padrão Fábrica (admin / 123456)",
        "client_group": "Padrão de Fábrica",
        "vendor_hint": "Genérico / ONVIF",
        "username": "admin",
        "password": "123456",
        "rtsp_path": "",
        "priority": 130,
        "notes": "Credencial padrão comum em câmeras Wi-Fi / ONVIF",
    },
    {
        "label": "Padrão Fábrica (admin / admin123)",
        "client_group": "Padrão de Fábrica",
        "vendor_hint": "Genérico / TP-Link / Multilaser",
        "username": "admin",
        "password": "admin123",
        "rtsp_path": "",
        "priority": 140,
        "notes": "Credencial padrão comum",
    },
]

VENDOR_RTSP_PATHS = {
    "hikvision": ["/Streaming/Channels/101", "/h264/ch1/main/av_stream", "/"],
    "dahua": ["/cam/realmonitor?channel=1&subtype=0", "/cam/realmonitor?channel=1&subtype=1", "/"],
    "intelbras": ["/cam/realmonitor?channel=1&subtype=0", "/cam/realmonitor?channel=1&subtype=1", "/"],
    "axis": ["/axis-media/media.amp", "/"],
    "tp-link": ["/stream1", "/stream2", "/"],
    "tapo": ["/stream1", "/stream2", "/"],
    "vigi": ["/stream1", "/stream2", "/"],
    "foscam": ["/videoMain", "/videoSub", "/"],
    "xm": ["/user=admin_password=_channel=1_stream=0.sdp", "/live/ch00_0", "/"],
    "generic": [
        "/Streaming/Channels/101",
        "/cam/realmonitor?channel=1&subtype=0",
        "/live/ch00_0",
        "/stream1",
        "/h264Preview_01_main",
        "/",
    ],
}


def normalize_mac(mac: str) -> str:
    """Normalizes MAC address to uppercase colon-separated AA:BB:CC:DD:EE:FF."""
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac.strip())
    if len(cleaned) != 12:
        return mac.strip().upper()
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))


def inject_rtsp_credentials(rtsp_url: str, username: str, password: str) -> str:
    """
    Safely injects or replaces URL-encoded username and password into an RTSP URL.
    Handles special characters like @, :, #, %, /, ! cleanly.
    """
    url = (rtsp_url or "").strip()
    if not url:
        return ""
    if not url.lower().startswith("rtsp://") and not url.lower().startswith("rtsps://"):
        url = f"rtsp://{url}"

    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if not host:
        return url

    port_part = f":{parsed.port}" if parsed.port else ""
    if ":" in host and not host.startswith("["):
        host_str = f"[{host}]"
    else:
        host_str = host

    user_q = urllib.parse.quote(username or "", safe="")
    pass_q = urllib.parse.quote(password or "", safe="")
    if username or password:
        netloc = f"{user_q}:{pass_q}@{host_str}{port_part}"
    else:
        netloc = f"{host_str}{port_part}"

    return urllib.parse.urlunsplit((parsed.scheme or "rtsp", netloc, parsed.path or "/", parsed.query, parsed.fragment))


def strip_rtsp_credentials(rtsp_url: str, mask: bool = False) -> str:
    """Removes or masks credentials from an RTSP URL for safe display/logging."""
    url = (rtsp_url or "").strip()
    if not url:
        return ""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ""
        if not host:
            return url
        port_part = f":{parsed.port}" if parsed.port else ""
        host_str = f"[{host}]" if (":" in host and not host.startswith("[")) else host
        if mask and parsed.username:
            u = urllib.parse.unquote(parsed.username)
            netloc = f"{u}:***@{host_str}{port_part}"
        else:
            netloc = f"{host_str}{port_part}"
        return urllib.parse.urlunsplit((parsed.scheme or "rtsp", netloc, parsed.path or "/", parsed.query, parsed.fragment))
    except Exception:
        return url


def extract_rtsp_credentials(rtsp_url: str) -> Tuple[str, str]:
    """Extracts (username, password) from an RTSP URL if embedded."""
    if not rtsp_url:
        return "", ""
    try:
        parsed = urllib.parse.urlsplit(rtsp_url)
        return (
            urllib.parse.unquote(parsed.username or ""),
            urllib.parse.unquote(parsed.password or ""),
        )
    except Exception:
        return "", ""


def convert_rtsp_stream_quality(rtsp_url: str, substream: bool = False) -> str:
    """
    Converts common vendor RTSP paths between Main Stream (HD) and Substream (lightweight for wall grids).
    Supports Hikvision, Dahua/Intelbras, TP-Link/VIGI, Reolink, XM/Generic.
    """
    url = (rtsp_url or "").strip()
    if not url:
        return url

    if substream:
        # Hikvision: /Streaming/Channels/101 -> 102 (or X01 -> X02)
        url = re.sub(r"(/Streaming/Channels/\d+)01\b", r"\g<1>02", url, flags=re.IGNORECASE)
        # Dahua / Intelbras: subtype=0 -> subtype=1
        url = re.sub(r"([?&]subtype=)0\b", r"\g<1>1", url, flags=re.IGNORECASE)
        # TP-Link / generic: /stream1 -> /stream2
        url = re.sub(r"(/stream)1\b", r"\g<1>2", url, flags=re.IGNORECASE)
        # XM / NetSurveillance: ch00_0 -> ch00_1 or _stream=0.sdp -> _stream=1.sdp
        url = re.sub(r"(ch\d{2}_)0\b", r"\g<1>1", url, flags=re.IGNORECASE)
        url = re.sub(r"(_stream=)0(\.sdp)", r"\g<1>1\g<2>", url, flags=re.IGNORECASE)
        # Reolink: _main -> _sub
        url = re.sub(r"(_\d+_)main\b", r"\g<1>sub", url, flags=re.IGNORECASE)
        # Foscam: videoMain -> videoSub
        url = url.replace("videoMain", "videoSub")
    else:
        url = re.sub(r"(/Streaming/Channels/\d+)02\b", r"\g<1>01", url, flags=re.IGNORECASE)
        url = re.sub(r"([?&]subtype=)1\b", r"\g<1>0", url, flags=re.IGNORECASE)
        url = re.sub(r"(/stream)2\b", r"\g<1>1", url, flags=re.IGNORECASE)
        url = re.sub(r"(ch\d{2}_)1\b", r"\g<1>0", url, flags=re.IGNORECASE)
        url = re.sub(r"(_stream=)1(\.sdp)", r"\g<1>0\g<2>", url, flags=re.IGNORECASE)
        url = re.sub(r"(_\d+_)sub\b", r"\g<1>main", url, flags=re.IGNORECASE)
        url = url.replace("videoSub", "videoMain")
    return url


def _parse_digest_params(header_val: str) -> Dict[str, str]:
    params: Dict[str, str] = {}
    for m in re.finditer(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', header_val):
        key = m.group(1).lower()
        val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        params[key] = val
    return params


def _build_digest_header(username: str, password: str, method: str, uri: str, www_auth: str) -> str:
    params = _parse_digest_params(www_auth)
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    qop = params.get("qop", "")
    opaque = params.get("opaque", "")
    algo = params.get("algorithm", "MD5").upper()

    ha1_raw = f"{username}:{realm}:{password}".encode("utf-8")
    ha1 = hashlib.md5(ha1_raw).hexdigest()
    if algo == "MD5-SESS":
        cnonce_init = "0a4f113b"
        ha1 = hashlib.md5(f"{ha1}:{nonce}:{cnonce_init}".encode("utf-8")).hexdigest()

    ha2 = hashlib.md5(f"{method}:{uri}".encode("utf-8")).hexdigest()

    if qop:
        nc = "00000001"
        cnonce = "ipscanigt01"
        qop_val = "auth" if "auth" in qop.lower() else qop.split(",")[0].strip()
        resp_hash = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop_val}:{ha2}".encode("utf-8")).hexdigest()
        parts = [
            f'username="{username}"',
            f'realm="{realm}"',
            f'nonce="{nonce}"',
            f'uri="{uri}"',
            f'qop={qop_val}',
            f'nc={nc}',
            f'cnonce="{cnonce}"',
            f'response="{resp_hash}"',
        ]
    else:
        resp_hash = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode("utf-8")).hexdigest()
        parts = [
            f'username="{username}"',
            f'realm="{realm}"',
            f'nonce="{nonce}"',
            f'uri="{uri}"',
            f'response="{resp_hash}"',
        ]
    if opaque:
        parts.append(f'opaque="{opaque}"')
    return "Digest " + ", ".join(parts)


def _recv_rtsp_response(sock: socket.socket) -> str:
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", errors="ignore")


def test_rtsp_auth(
    rtsp_url: str,
    username: str = "",
    password: str = "",
    timeout: float = 1.5,
) -> Tuple[bool, int, str]:
    """
    Tests an RTSP URL with optional credentials using RFC 2326 DESCRIBE + Basic / MD5 Digest auth.
    Returns (authenticated_ok, rtsp_status_code, detail_message).
    """
    clean_url = strip_rtsp_credentials(rtsp_url)
    parsed = urllib.parse.urlsplit(clean_url)
    host = parsed.hostname
    port = parsed.port or 554
    if not host:
        return False, 0, "URL RTSP inválida"

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            req1 = (
                f"DESCRIBE {clean_url} RTSP/1.0\r\n"
                f"CSeq: 1\r\n"
                f"Accept: application/sdp\r\n"
                f"User-Agent: IPScanIGT/2.15\r\n\r\n"
            ).encode("utf-8")
            sock.sendall(req1)
            resp1 = _recv_rtsp_response(sock)
            if not resp1:
                return False, 0, "Sem resposta RTSP"

            status_m = re.match(r"RTSP/\d+\.\d+\s+(\d+)", resp1)
            code1 = int(status_m.group(1)) if status_m else 0
            if code1 == 200:
                return True, 200, "Acesso liberado (200 OK)"

            if code1 != 401:
                return False, code1, f"Resposta RTSP {code1}"

            if not username and not password:
                return False, 401, "Autenticação exigida (401 Unauthorized)"

            www_headers = re.findall(r"^WWW-Authenticate:\s*([^\r\n]+)", resp1, re.IGNORECASE | re.MULTILINE)
            if not www_headers:
                return False, 401, "401 sem cabeçalho WWW-Authenticate"

            # Prefer Digest if offered
            chosen_hdr = next((h for h in www_headers if "digest" in h.lower()), www_headers[0])
            if "digest" in chosen_hdr.lower():
                auth_val = _build_digest_header(username, password, "DESCRIBE", clean_url, chosen_hdr)
            else:
                token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                auth_val = f"Basic {token}"

            req2 = (
                f"DESCRIBE {clean_url} RTSP/1.0\r\n"
                f"CSeq: 2\r\n"
                f"Authorization: {auth_val}\r\n"
                f"Accept: application/sdp\r\n"
                f"User-Agent: IPScanIGT/2.15\r\n\r\n"
            ).encode("utf-8")
            sock.sendall(req2)
            resp2 = _recv_rtsp_response(sock)
            status_m2 = re.match(r"RTSP/\d+\.\d+\s+(\d+)", resp2)
            code2 = int(status_m2.group(1)) if status_m2 else 0
            if code2 == 200:
                return True, 200, "Autenticado com sucesso (200 OK)"
            if code2 == 401:
                return False, 401, "Usuário ou senha incorretos (401)"
            return False, code2, f"Resposta RTSP {code2}"
    except socket.timeout:
        return False, 0, "Timeout RTSP"
    except OSError as e:
        return False, 0, f"Erro de conexão: {e}"
    except Exception as e:
        return False, 0, str(e)


class RtspCredentialsDB:
    """Thread-safe SQLite manager for RTSP credential profiles and camera bindings."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or RTSP_DB_FILE
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
        except Exception:
            pass
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS credential_profiles (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        label TEXT NOT NULL,
                        client_group TEXT DEFAULT '',
                        vendor_hint TEXT DEFAULT 'Genérico',
                        username TEXT NOT NULL DEFAULT '',
                        password TEXT NOT NULL DEFAULT '',
                        rtsp_path TEXT DEFAULT '',
                        priority INTEGER NOT NULL DEFAULT 50,
                        enabled INTEGER NOT NULL DEFAULT 1,
                        notes TEXT DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS camera_bindings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac TEXT DEFAULT '',
                        ip TEXT DEFAULT '',
                        label TEXT DEFAULT '',
                        vendor TEXT DEFAULT '',
                        profile_id INTEGER REFERENCES credential_profiles(id) ON DELETE SET NULL,
                        custom_username TEXT DEFAULT '',
                        custom_password TEXT DEFAULT '',
                        rtsp_url TEXT DEFAULT '',
                        rtsp_port INTEGER NOT NULL DEFAULT 554,
                        last_verified_at TEXT DEFAULT '',
                        notes TEXT DEFAULT '',
                        updated_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_bindings_mac ON camera_bindings(mac);
                    CREATE INDEX IF NOT EXISTS idx_bindings_ip ON camera_bindings(ip);
                    """
                )
                row = conn.execute("SELECT COUNT(*) AS cnt FROM credential_profiles").fetchone()
                if row and row["cnt"] == 0:
                    now = time.strftime("%Y-%m-%d %H:%M:%S")
                    for p in DEFAULT_SEED_PROFILES:
                        conn.execute(
                            """
                            INSERT INTO credential_profiles
                            (label, client_group, vendor_hint, username, password, rtsp_path, priority, enabled, notes, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                            """,
                            (
                                p["label"],
                                p["client_group"],
                                p["vendor_hint"],
                                p["username"],
                                p["password"],
                                p["rtsp_path"],
                                p["priority"],
                                p["notes"],
                                now,
                                now,
                            ),
                        )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Profiles CRUD
    # ------------------------------------------------------------------
    def list_profiles(self, enabled_only: bool = False) -> List[Dict]:
        with self._lock:
            conn = self._connect()
            try:
                sql = "SELECT * FROM credential_profiles"
                if enabled_only:
                    sql += " WHERE enabled = 1"
                sql += " ORDER BY priority ASC, id ASC"
                return [dict(r) for r in conn.execute(sql).fetchall()]
            finally:
                conn.close()

    def get_profile(self, profile_id: int) -> Optional[Dict]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM credential_profiles WHERE id = ?", (int(profile_id),)).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def add_profile(
        self,
        label: str,
        username: str,
        password: str,
        client_group: str = "",
        vendor_hint: str = "Genérico",
        rtsp_path: str = "",
        priority: int = 10,
        enabled: bool = True,
        notes: str = "",
    ) -> int:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO credential_profiles
                    (label, client_group, vendor_hint, username, password, rtsp_path, priority, enabled, notes, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        (label or username or "Perfil RTSP").strip(),
                        client_group.strip(),
                        (vendor_hint or "Genérico").strip(),
                        username,
                        password,
                        rtsp_path.strip(),
                        int(priority),
                        1 if enabled else 0,
                        notes.strip(),
                        now,
                        now,
                    ),
                )
                conn.commit()
                return int(cur.lastrowid)
            finally:
                conn.close()

    def update_profile(
        self,
        profile_id: int,
        label: str,
        username: str,
        password: str,
        client_group: str = "",
        vendor_hint: str = "Genérico",
        rtsp_path: str = "",
        priority: int = 10,
        enabled: bool = True,
        notes: str = "",
    ) -> bool:
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    UPDATE credential_profiles
                    SET label=?, client_group=?, vendor_hint=?, username=?, password=?,
                        rtsp_path=?, priority=?, enabled=?, notes=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        (label or username or "Perfil RTSP").strip(),
                        client_group.strip(),
                        (vendor_hint or "Genérico").strip(),
                        username,
                        password,
                        rtsp_path.strip(),
                        int(priority),
                        1 if enabled else 0,
                        notes.strip(),
                        now,
                        int(profile_id),
                    ),
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def delete_profile(self, profile_id: int) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM credential_profiles WHERE id = ?", (int(profile_id),))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def move_profile_priority(self, profile_id: int, delta: int) -> bool:
        """Adjusts priority of a profile cleanly (-10 moves up, +10 moves down)."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT priority FROM credential_profiles WHERE id = ?", (int(profile_id),)).fetchone()
                if not row:
                    return False
                new_prio = max(1, int(row["priority"]) + int(delta))
                conn.execute(
                    "UPDATE credential_profiles SET priority = ?, updated_at = ? WHERE id = ?",
                    (new_prio, time.strftime("%Y-%m-%d %H:%M:%S"), int(profile_id)),
                )
                conn.commit()
                return True
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Camera Bindings CRUD
    # ------------------------------------------------------------------
    def list_bindings(self) -> List[Dict]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT b.*,
                           p.label AS profile_label,
                           p.username AS profile_username,
                           p.password AS profile_password,
                           p.client_group AS profile_group
                    FROM camera_bindings b
                    LEFT JOIN credential_profiles p ON b.profile_id = p.id
                    ORDER BY b.updated_at DESC, b.id DESC
                    """
                ).fetchall()
                result = []
                for r in rows:
                    d = dict(r)
                    if d.get("profile_id") and d.get("profile_username") is not None:
                        d["effective_username"] = d["profile_username"]
                        d["effective_password"] = d["profile_password"] or ""
                    else:
                        d["effective_username"] = d.get("custom_username") or ""
                        d["effective_password"] = d.get("custom_password") or ""
                    result.append(d)
                return result
            finally:
                conn.close()

    def get_binding(self, ip: str = "", mac: str = "") -> Optional[Dict]:
        """Looks up binding prioritizing normalized MAC address, then IP."""
        nmac = normalize_mac(mac)
        ip_clean = (ip or "").strip()
        with self._lock:
            conn = self._connect()
            try:
                row = None
                if nmac and nmac not in ("N/D", ""):
                    row = conn.execute(
                        """
                        SELECT b.*,
                               p.label AS profile_label,
                               p.username AS profile_username,
                               p.password AS profile_password
                        FROM camera_bindings b
                        LEFT JOIN credential_profiles p ON b.profile_id = p.id
                        WHERE UPPER(b.mac) = ?
                        ORDER BY b.id DESC LIMIT 1
                        """,
                        (nmac,),
                    ).fetchone()
                if row is None and ip_clean:
                    row = conn.execute(
                        """
                        SELECT b.*,
                               p.label AS profile_label,
                               p.username AS profile_username,
                               p.password AS profile_password
                        FROM camera_bindings b
                        LEFT JOIN credential_profiles p ON b.profile_id = p.id
                        WHERE b.ip = ?
                        ORDER BY b.id DESC LIMIT 1
                        """,
                        (ip_clean,),
                    ).fetchone()
                if row is None:
                    return None
                d = dict(row)
                if d.get("profile_id") and d.get("profile_username") is not None:
                    d["effective_username"] = d["profile_username"]
                    d["effective_password"] = d["profile_password"] or ""
                else:
                    d["effective_username"] = d.get("custom_username") or ""
                    d["effective_password"] = d.get("custom_password") or ""
                return d
            finally:
                conn.close()

    def upsert_binding(
        self,
        ip: str = "",
        mac: str = "",
        label: str = "",
        vendor: str = "",
        profile_id: Optional[int] = None,
        custom_username: str = "",
        custom_password: str = "",
        rtsp_url: str = "",
        rtsp_port: int = 554,
        verified: bool = False,
        notes: str = "",
    ) -> int:
        nmac = normalize_mac(mac)
        if nmac == "N/D":
            nmac = ""
        ip_clean = (ip or "").strip()
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        clean_url = strip_rtsp_credentials(rtsp_url) if rtsp_url else ""

        with self._lock:
            conn = self._connect()
            try:
                existing = None
                if nmac:
                    existing = conn.execute(
                        "SELECT * FROM camera_bindings WHERE UPPER(mac) = ? LIMIT 1", (nmac,)
                    ).fetchone()
                if existing is None and ip_clean:
                    existing = conn.execute(
                        "SELECT * FROM camera_bindings WHERE ip = ? LIMIT 1", (ip_clean,)
                    ).fetchone()

                ver_at = now if verified else (existing["last_verified_at"] if existing else "")

                if existing:
                    conn.execute(
                        """
                        UPDATE camera_bindings
                        SET mac=?, ip=?, label=?, vendor=?, profile_id=?,
                            custom_username=?, custom_password=?, rtsp_url=?, rtsp_port=?,
                            last_verified_at=?, notes=?, updated_at=?
                        WHERE id=?
                        """,
                        (
                            nmac or existing["mac"],
                            ip_clean or existing["ip"],
                            label or existing["label"],
                            vendor or existing["vendor"],
                            profile_id,
                            custom_username,
                            custom_password,
                            clean_url or existing["rtsp_url"],
                            int(rtsp_port or existing["rtsp_port"] or 554),
                            ver_at,
                            notes if notes else existing["notes"],
                            now,
                            existing["id"],
                        ),
                    )
                    conn.commit()
                    return int(existing["id"])
                else:
                    cur = conn.execute(
                        """
                        INSERT INTO camera_bindings
                        (mac, ip, label, vendor, profile_id, custom_username, custom_password,
                         rtsp_url, rtsp_port, last_verified_at, notes, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            nmac,
                            ip_clean,
                            label,
                            vendor,
                            profile_id,
                            custom_username,
                            custom_password,
                            clean_url,
                            int(rtsp_port or 554),
                            ver_at,
                            notes,
                            now,
                        ),
                    )
                    conn.commit()
                    return int(cur.lastrowid)
            finally:
                conn.close()

    def delete_binding(self, binding_id: int) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM camera_bindings WHERE id = ?", (int(binding_id),))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # JSON Backup Export / Import
    # ------------------------------------------------------------------
    def export_to_dict(self) -> Dict:
        return {
            "version": 1,
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "profiles": self.list_profiles(enabled_only=False),
            "bindings": self.list_bindings(),
        }

    def import_from_dict(self, data: Dict) -> Tuple[int, int]:
        """Imports profiles and camera bindings from a JSON dict. Returns (profiles_added, bindings_added)."""
        p_added = 0
        b_added = 0
        existing_profiles = self.list_profiles(enabled_only=False)
        existing_keys = {(p["label"], p["username"], p["password"]): p["id"] for p in existing_profiles}
        old_to_new_id: Dict[int, int] = {}

        for p in data.get("profiles", []):
            key = (p.get("label", ""), p.get("username", ""), p.get("password", ""))
            old_id = p.get("id")
            if key in existing_keys:
                if old_id is not None:
                    old_to_new_id[int(old_id)] = existing_keys[key]
                continue
            new_id = self.add_profile(
                label=p.get("label", "Perfil Importado"),
                username=p.get("username", ""),
                password=p.get("password", ""),
                client_group=p.get("client_group", ""),
                vendor_hint=p.get("vendor_hint", "Genérico"),
                rtsp_path=p.get("rtsp_path", ""),
                priority=int(p.get("priority", 20)),
                enabled=bool(p.get("enabled", 1)),
                notes=p.get("notes", ""),
            )
            p_added += 1
            if old_id is not None:
                old_to_new_id[int(old_id)] = new_id

        for b in data.get("bindings", []):
            if not b.get("ip") and not b.get("mac"):
                continue
            pid = b.get("profile_id")
            mapped_pid = old_to_new_id.get(int(pid)) if pid is not None else None
            self.upsert_binding(
                ip=b.get("ip", ""),
                mac=b.get("mac", ""),
                label=b.get("label", ""),
                vendor=b.get("vendor", ""),
                profile_id=mapped_pid,
                custom_username=b.get("custom_username", ""),
                custom_password=b.get("custom_password", ""),
                rtsp_url=b.get("rtsp_url", ""),
                rtsp_port=int(b.get("rtsp_port", 554)),
                verified=bool(b.get("last_verified_at")),
                notes=b.get("notes", ""),
            )
            b_added += 1

        return p_added, b_added


_DB_SINGLETON: Optional[RtspCredentialsDB] = None
_DB_LOCK = threading.Lock()


def get_rtsp_db() -> RtspCredentialsDB:
    global _DB_SINGLETON
    with _DB_LOCK:
        if _DB_SINGLETON is None:
            _DB_SINGLETON = RtspCredentialsDB()
        return _DB_SINGLETON


def _candidate_paths_for_vendor(base_url: str, vendor: str, profile_path: str = "") -> List[str]:
    parsed = urllib.parse.urlsplit(strip_rtsp_credentials(base_url))
    paths: List[str] = []
    if profile_path:
        p = profile_path if profile_path.startswith("/") else f"/{profile_path}"
        paths.append(p)
    if parsed.path and parsed.path != "/":
        full_p = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        if full_p not in paths:
            paths.append(full_p)

    v_low = (vendor or "").lower()
    for key, plist in VENDOR_RTSP_PATHS.items():
        if key != "generic" and key in v_low:
            for p in plist:
                if p not in paths:
                    paths.append(p)

    for p in VENDOR_RTSP_PATHS["generic"]:
        if p not in paths:
            paths.append(p)
    return paths


def _build_url_with_path(ip: str, port: int, path: str) -> str:
    p = path if path.startswith("/") else f"/{path}"
    return f"rtsp://{ip}:{port}{p}"


def resolve_authenticated_rtsp(
    ip: str,
    base_url: str = "",
    mac: str = "",
    vendor: str = "",
    auto_probe: bool = True,
    preferred_profile_id: Optional[int] = None,
    substream: bool = False,
    timeout: float = 1.1,
    db: Optional[RtspCredentialsDB] = None,
) -> Dict:
    """
    Resolves the best authenticated RTSP URL for a camera:
    1. If preferred_profile_id is provided, applies/tests it.
    2. Checks saved camera_bindings by MAC or IP.
    3. Probes open access and enabled credential profiles (vendor-prioritized) via RTSP DESCRIBE.
    4. Auto-saves successful match to camera_bindings for instant future access.
    """
    store = db or get_rtsp_db()
    target_ip = (ip or "").strip()
    if not target_ip and base_url:
        try:
            target_ip = urllib.parse.urlsplit(base_url).hostname or ""
        except Exception:
            pass

    parsed_base = urllib.parse.urlsplit(base_url) if base_url else None
    port = (parsed_base.port if parsed_base and parsed_base.port else None) or 554
    clean_base = strip_rtsp_credentials(base_url) if base_url else f"rtsp://{target_ip}:{port}/"

    def _finalize(url_raw: str, user: str, pwd: str, ok: bool, code: int, pid: Optional[int], plabel: str, source: str) -> Dict:
        final_url = convert_rtsp_stream_quality(url_raw, substream=substream)
        authed_url = inject_rtsp_credentials(final_url, user, pwd) if (user or pwd) else final_url
        return {
            "url": authed_url,
            "clean_url": strip_rtsp_credentials(authed_url),
            "masked_url": strip_rtsp_credentials(authed_url, mask=True),
            "authenticated": ok,
            "status_code": code,
            "username": user,
            "password": pwd,
            "profile_id": pid,
            "profile_label": plabel,
            "source": source,
        }

    # 1. Forced profile selected by operator
    if preferred_profile_id is not None:
        prof = store.get_profile(preferred_profile_id)
        if prof:
            cand_url = clean_base
            if prof.get("rtsp_path"):
                cand_url = _build_url_with_path(target_ip, port, prof["rtsp_path"])
            if auto_probe and target_ip:
                ok, code, _ = test_rtsp_auth(cand_url, prof["username"], prof["password"], timeout=timeout)
                if ok:
                    store.upsert_binding(
                        ip=target_ip,
                        mac=mac,
                        vendor=vendor,
                        profile_id=prof["id"],
                        rtsp_url=cand_url,
                        rtsp_port=port,
                        verified=True,
                    )
                return _finalize(cand_url, prof["username"], prof["password"], ok, code, prof["id"], prof["label"], "forced_profile")
            return _finalize(cand_url, prof["username"], prof["password"], True, 200, prof["id"], prof["label"], "forced_profile")

    # 2. Check existing binding by MAC / IP
    binding = store.get_binding(ip=target_ip, mac=mac)
    if binding:
        b_user = binding.get("effective_username", "")
        b_pass = binding.get("effective_password", "")
        b_url = binding.get("rtsp_url") or clean_base
        if not auto_probe:
            return _finalize(
                b_url,
                b_user,
                b_pass,
                True,
                200,
                binding.get("profile_id"),
                binding.get("profile_label") or "Vinculada",
                "binding",
            )
        if target_ip:
            ok, code, _ = test_rtsp_auth(b_url, b_user, b_pass, timeout=timeout)
            if ok:
                return _finalize(
                    b_url,
                    b_user,
                    b_pass,
                    True,
                    code,
                    binding.get("profile_id"),
                    binding.get("profile_label") or "Vinculada",
                    "binding",
                )
            # If camera unreachable (code == 0), still return the saved binding URL
            if code == 0:
                return _finalize(
                    b_url,
                    b_user,
                    b_pass,
                    False,
                    0,
                    binding.get("profile_id"),
                    binding.get("profile_label") or "Vinculada",
                    "binding",
                )

    # 3. Respect explicit credentials already embedded in base_url
    emb_user, emb_pass = extract_rtsp_credentials(base_url)
    if emb_user or emb_pass:
        if not auto_probe:
            return _finalize(clean_base, emb_user, emb_pass, True, 200, None, "URL", "embedded")
        ok, code, _ = test_rtsp_auth(clean_base, emb_user, emb_pass, timeout=timeout)
        if ok:
            return _finalize(clean_base, emb_user, emb_pass, True, code, None, "URL", "embedded")

    if not auto_probe or not target_ip:
        return _finalize(clean_base, "", "", False, 0, None, "", "unauthenticated")

    # 4. Probe if stream is open without auth (200 OK)
    ok_open, code_open, _ = test_rtsp_auth(clean_base, "", "", timeout=timeout)
    if ok_open:
        return _finalize(clean_base, "", "", True, 200, None, "Acesso Aberto", "open")
    if code_open == 0:
        return _finalize(clean_base, "", "", False, 0, None, "", "unreachable")

    # 5. Auto-probe enabled profiles from SQLite (vendor-matching hints first, then priority)
    profiles = store.list_profiles(enabled_only=True)
    v_low = (vendor or "").lower()

    def _prof_sort_key(p: Dict) -> Tuple[int, int, int]:
        hint = (p.get("vendor_hint") or "").lower()
        vendor_match = 0 if (v_low and hint and any(w in hint for w in v_low.split() if len(w) >= 3)) else 1
        return (vendor_match, int(p.get("priority", 50)), int(p.get("id", 0)))

    ordered_profiles = sorted(profiles, key=_prof_sort_key)

    # First check clean_base across all profiles (fast path when ONVIF/SADP gave exact path)
    last_code = code_open
    for prof in ordered_profiles:
        u = prof.get("username", "")
        pw = prof.get("password", "")
        test_url = clean_base
        if prof.get("rtsp_path") and (parsed_base is None or not parsed_base.path or parsed_base.path == "/"):
            test_url = _build_url_with_path(target_ip, port, prof["rtsp_path"])
        ok, code, _ = test_rtsp_auth(test_url, u, pw, timeout=timeout)
        last_code = code or last_code
        if ok:
            store.upsert_binding(
                ip=target_ip,
                mac=mac,
                vendor=vendor,
                profile_id=prof["id"],
                rtsp_url=test_url,
                rtsp_port=port,
                verified=True,
            )
            return _finalize(test_url, u, pw, True, code, prof["id"], prof["label"], "auto_match")

    # If URL was generic (e.g. rtsp://ip:554/) or returned 404, also probe common vendor paths with top 4 profiles
    if (parsed_base is None or not parsed_base.path or parsed_base.path == "/") or last_code == 404:
        cand_paths = _candidate_paths_for_vendor(clean_base, vendor)[:4]
        for path in cand_paths:
            test_url = _build_url_with_path(target_ip, port, path)
            if test_url == clean_base:
                continue
            for prof in ordered_profiles[:4]:
                u = prof.get("username", "")
                pw = prof.get("password", "")
                ok, code, _ = test_rtsp_auth(test_url, u, pw, timeout=timeout)
                last_code = code or last_code
                if ok:
                    store.upsert_binding(
                        ip=target_ip,
                        mac=mac,
                        vendor=vendor,
                        profile_id=prof["id"],
                        rtsp_url=test_url,
                        rtsp_port=port,
                        verified=True,
                    )
                    return _finalize(test_url, u, pw, True, code, prof["id"], prof["label"], "auto_match")

    return _finalize(clean_base, "", "", False, last_code, None, "", "unauthenticated")


def compute_grid_geometry(
    count: int,
    screen_rect: Tuple[int, int, int, int] = (0, 0, 1920, 1080),
) -> List[Tuple[int, int, int, int]]:
    """
    Computes (x, y, width, height) cell rectangles for `count` camera windows
    arranged in an optimal grid within `screen_rect` (x0, y0, total_w, total_h).
    """
    if count <= 0:
        return []
    x0, y0, total_w, total_h = screen_rect
    cols = max(1, math.ceil(math.sqrt(count)))
    rows = max(1, math.ceil(count / cols))

    cell_w = max(240, total_w // cols)
    cell_h = max(180, total_h // rows)

    rects: List[Tuple[int, int, int, int]] = []
    for idx in range(count):
        r = idx // cols
        c = idx % cols
        rects.append((x0 + c * cell_w, y0 + r * cell_h, cell_w, cell_h))
    return rects


def build_m3u_playlist(entries: List[Tuple[str, str]]) -> str:
    """
    Builds an M3U playlist string from [(label, rtsp_url), ...].
    VLC opens this directly as a playlist with named camera channels.
    """
    lines = ["#EXTM3U"]
    for label, url in entries:
        clean_label = (label or "Câmera IP").replace("\n", " ").replace("\r", " ").strip()
        lines.append(f"#EXTINF:-1,{clean_label}")
        lines.append(url.strip())
    return "\n".join(lines) + "\n"


def write_temp_m3u_playlist(entries: List[Tuple[str, str]]) -> str:
    """Writes a temporary .m3u playlist file and returns its path."""
    content = build_m3u_playlist(entries)
    fd, path = tempfile.mkstemp(prefix="ipscan_cameras_", suffix=".m3u")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
    return path
