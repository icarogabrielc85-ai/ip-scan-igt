import json
import os
import re
import threading
import urllib.request

from core.config_paths import get_config_file, get_resource_path
from core.i18n import tr
from core.version import APP_VERSION

ONLINE_CACHE_FILE = get_config_file("oui_online_cache.json")


class OuiDatabase:
    def __init__(self, online_cache_file: str = ONLINE_CACHE_FILE):
        self.vendors = {}
        self.online_cache = {}
        self.online_cache_file = online_cache_file
        self._loaded = False
        self._online_loaded = False
        self._lock = threading.Lock()

    def _ensure_online_cache_loaded_locked(self):
        if self._online_loaded:
            return
        self._online_loaded = True
        try:
            if os.path.exists(self.online_cache_file):
                with open(self.online_cache_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        self.online_cache = loaded
        except Exception:
            self.online_cache = {}

    def _save_online_cache_locked(self):
        try:
            cache_dir = os.path.dirname(self.online_cache_file)
            if cache_dir:
                os.makedirs(cache_dir, exist_ok=True)
            tmp_path = f"{self.online_cache_file}.tmp.{os.getpid()}.{threading.get_ident()}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self.online_cache, f, indent=2, ensure_ascii=False)
            os.replace(tmp_path, self.online_cache_file)
        except Exception:
            pass

    def ensure_loaded(self):
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            db_path = get_resource_path("mac-vendors.txt")
            if not os.path.exists(db_path):
                self._loaded = True
                return
            try:
                with open(db_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if len(line) > 6:
                            prefix = line[:6].upper()
                            vendor = line[6:].strip()
                            self.vendors[prefix] = vendor
            except Exception:
                pass
            self._loaded = True

    def lookup(self, mac: str) -> str:
        if not mac:
            return ""
        self.ensure_loaded()
        clean = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(clean) >= 6:
            prefix = clean[:6]
            v = self.vendors.get(prefix, "")
            if v:
                return v

            # Check locally administered / randomized or virtual MAC prefixes
            first_byte = int(clean[:2], 16)
            if first_byte & 0x02:
                return tr("mac_local_private", "MAC Local / Virtual (Privado)")

            # Check persistent online cache (thread-safe)
            with self._lock:
                self._ensure_online_cache_loaded_locked()
                cached = self.online_cache.get(prefix)
                if cached:
                    return cached
        return ""

    def lookup_online(self, mac: str) -> str:
        """
        Consulta online leve para fabricantes desconhecidos com cache local permanente thread-safe.
        """
        if not mac:
            return ""
        clean = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(clean) < 6:
            return ""
        prefix = clean[:6]

        with self._lock:
            self._ensure_online_cache_loaded_locked()
            cached = self.online_cache.get(prefix)
            if cached:
                return cached

        try:
            from core.scanner_engine import robust_urlopen
            urlopen_fn = robust_urlopen
        except Exception:
            urlopen_fn = urllib.request.urlopen

        try:
            url = f"https://api.maclookup.app/v2/macs/{prefix}/company/name"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": f"IPScanIGT/{APP_VERSION}"}
            )
            with urlopen_fn(req, timeout=1.5) as resp:
                if resp.status == 200:
                    data = resp.read().decode("utf-8").strip()
                    if data and not data.startswith("{") and len(data) < 60:
                        with self._lock:
                            self._ensure_online_cache_loaded_locked()
                            self.online_cache[prefix] = data
                            self._save_online_cache_locked()
                        return data
        except Exception:
            pass

        return ""


OUI_DB = OuiDatabase()
