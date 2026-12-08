"""
Keyfold envelope encryption engine (format v2).

A random 256-bit data key (DEK) encrypts the file. The DEK is stored "wrapped" (encrypted) twice:
  * password slot - wrapped with a key derived from the password (PBKDF2 or scrypt)
  * recovery slot - wrapped with a key made from a random Recovery Key shown once at encryption time

Either credential unlocks the DEK, so a lost password can be reset with the recovery key,
and the password can be changed without re-encrypting the file. Nothing secret is stored.

Algorithms: AES-256-GCM, ChaCha20-Poly1305, AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC).

Layout: prefix(12) | salt(16) | password slot(60) | [recovery slot(60)] | iv | ciphertext
"""
import base64
import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC, VERSION = b"FENC", 2
ALGS = {1: "aes-256-gcm", 2: "chacha20-poly1305", 3: "aes-256-cbc-hmac-sha256"}
KDFS = {1: "pbkdf2-sha256", 2: "scrypt"}
KDF_DEFAULT = {1: 600_000, 2: 15}              # PBKDF2 rounds / scrypt log2(N)
KDF_RANGE = {1: (100_000, 5_000_000), 2: (14, 17)}  # bounds stop crafted files from hanging the server
IV_LEN = {1: 12, 2: 12, 3: 16}
RECOVERY_FLAG = 1
_PRE, PRE_LEN, SALT_LEN, SLOT_LEN = ">4sBBBBI", 12, 16, 60


class DecryptionError(Exception):
    """Message is safe to show to the user."""


def _id(table, name):
    for key, value in table.items():
        if value == name:
            return key
    raise ValueError(f"Unknown option: {name}")


def _sub(dek, info):
    return HKDF(hashes.SHA256(), 32, None, info).derive(dek)


def _pw_kek(password, salt, kdf, param):
    pw = password.encode("utf-8")
    if kdf == 1:
        return PBKDF2HMAC(hashes.SHA256(), 32, salt, param).derive(pw)
    return Scrypt(salt, 32, 2 ** param, 8, 1).derive(pw)


def _rk_kek(raw):
    return HKDF(hashes.SHA256(), 32, None, b"FENC recovery kek").derive(raw)


def format_recovery_key(raw):
    s = base64.b32encode(raw).decode().rstrip("=")
    return "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def _parse_rk(text):
    s = text.replace("-", "").replace(" ", "").upper()
    try:
        raw = base64.b32decode(s + "=" * (-len(s) % 8))
    except Exception:
        raw = b""
    if len(raw) != 32:
        raise DecryptionError("That recovery key isn't valid. Check it and try again.")
    return raw


def _wrap(kek, dek, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(kek).encrypt(nonce, dek, aad)


def _id_aad(alg):
    return MAGIC + bytes([VERSION, alg])


def _seal(alg, dek, iv, data, aad):
    enc = _sub(dek, b"FENC enc")
    if alg == 1:
        return AESGCM(enc).encrypt(iv, data, aad)
    if alg == 2:
        return ChaCha20Poly1305(enc).encrypt(iv, data, aad)
    p = padding.PKCS7(128).padder()
    c = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
    ct = c.update(p.update(data) + p.finalize()) + c.finalize()
    return ct + hmac.new(_sub(dek, b"FENC mac"), aad + iv + ct, hashlib.sha256).digest()


def _open(alg, dek, iv, body, aad):
    enc, bad = _sub(dek, b"FENC enc"), DecryptionError("The file is damaged or has been changed.")
    try:
        if alg == 1:
            return AESGCM(enc).decrypt(iv, body, aad)
        if alg == 2:
            return ChaCha20Poly1305(enc).decrypt(iv, body, aad)
        ct, tag = body[:-32], body[-32:]
        good = hmac.new(_sub(dek, b"FENC mac"), aad + iv + ct, hashlib.sha256).digest()
        if len(ct) < 16 or len(ct) % 16 or not hmac.compare_digest(tag, good):  # check MAC before decrypting
            raise bad
        d = Cipher(algorithms.AES(enc), modes.CBC(iv)).decryptor()
        u = padding.PKCS7(128).unpadder()
        return u.update(d.update(ct) + d.finalize()) + u.finalize()
    except (InvalidTag, ValueError):
        raise bad from None


class _Header:
    def __init__(self, blob):
        if len(blob) < PRE_LEN + SALT_LEN + SLOT_LEN + 12 + 16:
            raise DecryptionError("This file was not encrypted by this tool.")
        magic, ver, self.alg, self.kdf, self.flags, self.param = struct.unpack(_PRE, blob[:PRE_LEN])
        if magic != MAGIC:
            raise DecryptionError("This file was not encrypted by this tool.")
        if ver != VERSION or self.alg not in ALGS or self.kdf not in KDFS or \
                not KDF_RANGE[self.kdf][0] <= self.param <= KDF_RANGE[self.kdf][1]:
            raise DecryptionError("This file has an unsupported or damaged header.")
        self.prefix = blob[:PRE_LEN]
        p = PRE_LEN
        self.salt, p = blob[p:p + SALT_LEN], p + SALT_LEN
        self.pw, p = blob[p:p + SLOT_LEN], p + SLOT_LEN
        self.rk = None
        if self.flags & RECOVERY_FLAG:
            self.rk, p = blob[p:p + SLOT_LEN], p + SLOT_LEN
        self.iv, p = blob[p:p + IV_LEN[self.alg]], p + IV_LEN[self.alg]
        self.body = blob[p:]
        if len(self.iv) != IV_LEN[self.alg] or len(self.body) < 16:
            raise DecryptionError("This file is damaged.")


def _unlock(h, password, recovery_key):
    if recovery_key:
        if not h.rk:
            raise DecryptionError("This file was encrypted without a recovery key.")
        kek, slot, aad, who = _rk_kek(_parse_rk(recovery_key)), h.rk, _id_aad(h.alg), "recovery key"
    elif password:
        kek, slot, aad, who = _pw_kek(password, h.salt, h.kdf, h.param), h.pw, h.prefix + h.salt, "password"
    else:
        raise DecryptionError("Enter the password or the recovery key.")
    try:
        return AESGCM(kek).decrypt(slot[:12], slot[12:], aad)
    except InvalidTag:
        raise DecryptionError(f"Wrong {who}, or the file has been changed.") from None


def encrypt_bytes(data, password, algorithm="aes-256-gcm", kdf="pbkdf2-sha256", recovery=True):
    """Returns (encrypted_bytes, recovery_key_text or None)."""
    alg, k = _id(ALGS, algorithm), _id(KDFS, kdf)
    param, salt, iv, dek = KDF_DEFAULT[k], os.urandom(SALT_LEN), os.urandom(IV_LEN[alg]), os.urandom(32)
    prefix = struct.pack(_PRE, MAGIC, VERSION, alg, k, RECOVERY_FLAG if recovery else 0, param)
    pw_slot = _wrap(_pw_kek(password, salt, k, param), dek, prefix + salt)
    raw = os.urandom(32) if recovery else None
    rk_slot = _wrap(_rk_kek(raw), dek, _id_aad(alg)) if recovery else b""
    body = _seal(alg, dek, iv, data, _id_aad(alg) + iv)
    return prefix + salt + pw_slot + rk_slot + iv + body, (format_recovery_key(raw) if raw else None)


def decrypt_bytes(blob, password=None, recovery_key=None):
    h = _Header(blob)
    return _open(h.alg, _unlock(h, password, recovery_key), h.iv, h.body, _id_aad(h.alg) + h.iv)


def rewrap(blob, new_password, password=None, recovery_key=None):
    """Set a new password using the old password or the recovery key. The ciphertext is untouched."""
    h = _Header(blob)
    dek, salt = _unlock(h, password, recovery_key), os.urandom(SALT_LEN)
    pw_slot = _wrap(_pw_kek(new_password, salt, h.kdf, h.param), dek, h.prefix + salt)
    return h.prefix + salt + pw_slot + (h.rk or b"") + h.iv + h.body


def inspect_bytes(blob):
    """Header details, readable without any password."""
    h = _Header(blob)
    return {"format_version": VERSION, "algorithm": ALGS[h.alg], "key_derivation": KDFS[h.kdf],
            "has_recovery_key": bool(h.rk), "encrypted_size": len(blob)}
