"""
Bezpieczne linki do haseł (wtyczka aplikacji „Bezpieczny link do hasła”, odpowiednik OneTimeSecretShare).

Serwer nie zna treści: aplikacja szyfruje ją (AES-256-GCM) kluczem, który jest tylko w części linku po „#” –
przeglądarka nie wysyła jej do serwera. Serwer przechowuje szyfrogram i „dowód” (SHA-256 z klucza), żeby wydać
szyfrogram tylko komuś, kto ma pełny link (i ewentualne dodatkowe hasło), a nie każdemu, kto zna sam identyfikator.
Serwer nie dostaje też nazwy wpisu – listę wysłanych linków z nazwami aplikacja trzyma w zaszyfrowanym sejfie.

Link jest jednorazowy: wydanie szyfrogramu usuwa go z serwera. Samo otwarcie strony (np. podgląd linku w Teams
lub Outlooku) niczego nie zużywa – treść pobiera dopiero kliknięcie „Pokaż”. Po 5 błędnych hasłach link znika.
"""

import base64
import hmac
import os
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from server.accounts import JsonFile

MAX_CIPHERTEXT = 16 * 1024          # zaszyfrowana treść (login, hasło, adres, notatka)
MAX_ACTIVE_PER_USER = 50
MAX_ACTIVE_TOTAL = 5000
MAX_PASSWORD_FAILURES = 5
EXPIRY_CHOICES_HOURS = (1, 24, 72, 168)
USED_KEEP_SECONDS = 7 * 24 * 3600   # ślad „otwarto / odwołano” (bez treści) widoczny dla nadawcy przez tydzień
SHARE_ID = re.compile(r"^[A-Za-z0-9_-]{8,32}$")


class ShareError(Exception):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code, self.status = code, status


def _b64(value: str, limit: int) -> bytes:
    try:
        raw = base64.b64decode(value or "", validate=True)
    except (ValueError, TypeError):
        raise ShareError("bad-encoding")
    if not raw:
        raise ShareError("bad-size")
    if len(raw) > limit:
        raise ShareError("too-large", 413)
    return raw


class ShareStore:
    def __init__(self, data_dir: str):
        self.file = JsonFile(os.path.join(data_dir, "shares.json"), {})

    # ----------------------------------------------------------------- pomocnicze
    @staticmethod
    def _used(item: Dict[str, Any]) -> bool:
        return bool(item.get("opened_at") or item.get("revoked_at") or item.get("burned_at"))

    @classmethod
    def _purge(cls, data: Dict[str, Any], now: float) -> bool:
        changed = False
        for share_id, item in list(data.items()):
            limit = item["expires"] + (USED_KEEP_SECONDS if cls._used(item) else 0)
            if limit < now:
                del data[share_id]
                changed = True
        return changed

    @classmethod
    def _public(cls, share_id: str, item: Dict[str, Any]) -> Dict[str, Any]:
        state = ("opened" if item.get("opened_at") else "revoked" if item.get("revoked_at") else
                 "burned" if item.get("burned_at") else "expired" if item["expires"] < time.time() else "active")
        return {"id": share_id, "created": item["created"], "expires": item["expires"],
                "has_password": item.get("has_password", False), "state": state, "opened_at": item.get("opened_at")}

    @staticmethod
    def _wipe(item: Dict[str, Any]) -> None:
        for key in ("ciphertext", "iv", "proof"):
            item.pop(key, None)

    # ----------------------------------------------------------------- nadawca (urządzenie)
    def create(self, user_id: str, device: str, ciphertext: str, iv: str, proof: str, hours: int,
               has_password: bool) -> Tuple[str, Dict[str, Any]]:
        if hours not in EXPIRY_CHOICES_HOURS:
            raise ShareError("bad-expiry")
        _b64(ciphertext, MAX_CIPHERTEXT)
        if len(_b64(iv, 64)) != 12:
            raise ShareError("bad-iv")
        if not re.fullmatch(r"[0-9a-f]{64}", proof or ""):
            raise ShareError("bad-proof")
        now = time.time()
        with self.file.lock:
            data = self.file.load()
            self._purge(data, now)
            active = [i for i in data.values() if not self._used(i)]
            if len(active) >= MAX_ACTIVE_TOTAL or sum(1 for i in active if i["user_id"] == user_id) >= MAX_ACTIVE_PER_USER:
                raise ShareError("too-many", 429)
            share_id = secrets.token_urlsafe(12)
            data[share_id] = {"user_id": user_id, "device": (device or "")[:64], "created": now,
                              "expires": now + hours * 3600, "ciphertext": ciphertext, "iv": iv, "proof": proof,
                              "has_password": bool(has_password), "failures": 0}
            self.file.save(data)
            return share_id, self._public(share_id, data[share_id])

    def list(self, user_id: str) -> List[Dict[str, Any]]:
        with self.file.lock:
            data = self.file.load()
            if self._purge(data, time.time()):
                self.file.save(data)
        items = [self._public(k, v) for k, v in data.items() if v["user_id"] == user_id]
        return sorted(items, key=lambda i: i["created"], reverse=True)

    def revoke(self, user_id: str, share_id: str) -> bool:
        with self.file.lock:
            data = self.file.load()
            item = data.get(share_id)
            if not item or item["user_id"] != user_id or self._used(item):
                return False
            self._wipe(item)
            item["revoked_at"] = time.time()
            self.file.save(data)
            return True

    # ----------------------------------------------------------------- odbiorca (strona bez logowania)
    def info(self, share_id: str) -> Optional[Dict[str, Any]]:
        """Czy link działa i czy wymaga hasła – bez zużywania go."""
        with self.file.lock:
            item = self.file.load().get(share_id)
        if not item or self._used(item) or item["expires"] < time.time():
            return None
        return {"has_password": item.get("has_password", False), "expires": item["expires"]}

    def open(self, share_id: str, proof: str) -> Dict[str, Any]:
        """Wydaje szyfrogram (jeden raz) – tylko z poprawnym dowodem znajomości klucza z linku."""
        with self.file.lock:
            data = self.file.load()
            item = data.get(share_id)
            now = time.time()
            if not item or self._used(item) or item["expires"] < now:
                raise ShareError("gone", 404)
            if not hmac.compare_digest(str(proof or "").encode(), item["proof"].encode()):
                item["failures"] = item.get("failures", 0) + 1
                burned = item["failures"] >= MAX_PASSWORD_FAILURES
                if burned:
                    self._wipe(item)
                    item["burned_at"] = now
                self.file.save(data)
                raise ShareError("burned" if burned else "wrong-password", 410 if burned else 403)
            payload = {"ciphertext": item["ciphertext"], "iv": item["iv"]}
            self._wipe(item)
            item["opened_at"] = now
            self.file.save(data)
            return {**payload, "owner": item["user_id"]}
