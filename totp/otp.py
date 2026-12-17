"""TOTP/HOTP üretimi ve doğrulaması — RFC 4226 ve RFC 6238.

Sıfır bağımlılık: yalnızca Python standart kütüphanesi.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import struct
import time

ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}
VALID_DIGITS = (6, 7, 8)


def normalize_secret(secret: str) -> str:
    """Boşluk/tireleri at, büyük harfe çevir, base32 hizasını tamamla."""
    cleaned = "".join(secret.split()).replace("-", "").upper()
    if not cleaned:
        raise ValueError("boş gizli anahtar")
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return cleaned + padding


def decode_secret(secret: str) -> bytes:
    """Base32 gizli anahtarını baytlara çevir."""
    try:
        return base64.b32decode(normalize_secret(secret), casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"geçersiz base32 gizli anahtar: {secret!r}") from exc


def generate_secret(num_bytes: int = 20) -> str:
    """Rastgele base32 gizli anahtar üret (20 bayt = 160 bit, RFC önerisi)."""
    if not 10 <= num_bytes <= 64:
        raise ValueError("num_bytes 10 ile 64 arasında olmalı")
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def hotp(secret: str, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    """RFC 4226 HOTP değeri."""
    if digits not in VALID_DIGITS:
        raise ValueError("digits 6, 7 veya 8 olmalı")
    if counter < 0:
        raise ValueError("counter negatif olamaz")
    algo_name = algorithm.upper()
    if algo_name not in ALGORITHMS:
        raise ValueError(f"desteklenmeyen algoritma: {algorithm}")

    key = decode_secret(secret)
    digest = hmac.new(key, struct.pack(">Q", counter), ALGORITHMS[algo_name]).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def totp(
    secret: str,
    at: float | None = None,
    step: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
) -> str:
    """Zamana dayalı tek kullanımlık kod (RFC 6238)."""
    if step <= 0:
        raise ValueError("step pozitif olmalı")
    instant = time.time() if at is None else float(at)
    counter = int(instant // step)
    return hotp(secret, counter, digits=digits, algorithm=algorithm)


def verify(
    secret: str,
    code: str,
    at: float | None = None,
    step: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
    window: int = 1,
) -> bool:
    """Kodu doğrula; ±window adım tolerans tanır (saat kayması için)."""
    if not code or not code.isdigit():
        return False
    instant = time.time() if at is None else float(at)
    counter = int(instant // step)
    for offset in range(-window, window + 1):
        if counter + offset < 0:
            continue
        candidate = hotp(secret, counter + offset, digits=digits, algorithm=algorithm)
        if hmac.compare_digest(candidate, code):
            return True
    return False


def seconds_remaining(step: int = 30, at: float | None = None) -> int:
    """Mevcut kodun geçerliliğinin bitmesine kalan saniye."""
    instant = time.time() if at is None else float(at)
    return step - int(instant % step)
