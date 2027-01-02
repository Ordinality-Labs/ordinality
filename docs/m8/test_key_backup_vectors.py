#!/usr/bin/env python3
"""Independent pure-Python reference decoder for `pqvcs/key-backup/v1`.

Implements the format documented in `docs/m2/format.md` (Section 10) using only
the Python standard library (PBKDF2-HMAC-SHA256 via `hashlib.pbkdf2_hmac` plus a
self-contained AES-256-GCM implementation verified against NIST SP 800-38D).
Validates every positive and negative golden vector in
`crates/pqvcs-kernel/vectors/keys/key-backup.txt`.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VECTORS_PATH = REPO / "crates/pqvcs-kernel/vectors/keys/key-backup.txt"

KEY_BACKUP_SCHEMA = "pqvcs/key-backup/v1"
BACKUP_KDF_ID = "pbkdf2-hmac-sha256"
BACKUP_AEAD_ID = "aes-256-gcm"
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 5_000_000
SALT_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
MAX_BACKUP_FILE_LEN = 4096
MAX_KEY_FILE_LEN = 4096
MAX_CIPHERTEXT_LEN = MAX_KEY_FILE_LEN + 64
ALLOWED_HEADER_KEYS = frozenset(
    {"schema", "kdf", "iterations", "aead", "salt_hex", "nonce_hex", "ciphertext_hex"}
)
LOWERCASE_HEX_BYTES = frozenset(b"0123456789abcdef")

# --- Pure-Python AES-256-GCM (NIST FIPS 197 + SP 800-38D) ---

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w: list[list[int]] = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 8 - 1], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [[b for word in w[r * 4 : (r + 1) * 4] for b in word] for r in range(15)]


def _aes256_encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd < 14:
            # MixColumns
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = round_keys[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h_int: int, aad: bytes, ciphertext: bytes) -> bytes:
    y = 0
    for data in (aad, ciphertext):
        for off in range(0, len(data), 16):
            blk = data[off : off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h_int)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)
    y = _gf128_mul(y ^ int.from_bytes(lengths, "big"), h_int)
    return y.to_bytes(16, "big")


def _aes256_gcm_decrypt(key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes | None:
    if len(nonce) != NONCE_LEN or len(ciphertext_and_tag) < TAG_LEN:
        return None
    ct = ciphertext_and_tag[:-TAG_LEN]
    tag = ciphertext_and_tag[-TAG_LEN:]
    rk = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s_tag = _ghash(h_int, aad, ct)
    j0_mask = _aes256_encrypt_block(rk, j0)
    expected_tag = bytes(a ^ b for a, b in zip(j0_mask, s_tag, strict=True))
    if not hmac.compare_digest(expected_tag, tag):
        return None
    out = bytearray()
    counter = 2
    for off in range(0, len(ct), 16):
        chunk = ct[off : off + 16]
        ks = _aes256_encrypt_block(rk, nonce + struct.pack(">I", counter & 0xFFFFFFFF))
        out.extend(a ^ b for a, b in zip(chunk, ks[: len(chunk)], strict=True))
        counter += 1
    return bytes(out)


# --- Independent pqvcs/key-backup/v1 reference decoder ---


class BackupInvalidError(ValueError):
    """Envelope failed structural, bounds, or canonical lowercase-hex validation."""


class BackupDecryptError(ValueError):
    """AES-256-GCM authentication tag verification failed."""


def build_aad(iterations: int, salt: bytes, nonce: bytes) -> bytes:
    aad = (
        KEY_BACKUP_SCHEMA.encode("ascii")
        + b"\x00"
        + BACKUP_KDF_ID.encode("ascii")
        + b"\x00"
        + struct.pack(">I", iterations)
        + BACKUP_AEAD_ID.encode("ascii")
        + b"\x00"
        + salt
        + nonce
    )
    assert len(aad) == 99
    return aad


def _decode_lowercase_hex(value: str, field: str) -> bytes:
    raw = value.encode("ascii", errors="strict")
    if len(raw) % 2 != 0 or any(b not in LOWERCASE_HEX_BYTES for b in raw):
        raise BackupInvalidError(f"invalid `{field}`: must be even-length lowercase hex")
    return bytes.fromhex(value)


def decrypt_backup_envelope(backup_bytes: bytes, passphrase: bytes) -> bytes:
    if not passphrase:
        raise BackupInvalidError("passphrase must not be empty")
    if len(backup_bytes) > MAX_BACKUP_FILE_LEN:
        raise BackupInvalidError("backup file exceeds maximum size")
    try:
        text = backup_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BackupInvalidError("backup file is not valid UTF-8") from exc

    fields: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise BackupInvalidError("malformed backup header line")
        key, value = (part.strip() for part in line.split("=", 1))
        if key not in ALLOWED_HEADER_KEYS:
            raise BackupInvalidError("unknown key in backup header")
        if key in fields:
            raise BackupInvalidError("duplicate key in backup header")
        fields[key] = value

    for req_key in ALLOWED_HEADER_KEYS:
        if req_key not in fields:
            raise BackupInvalidError(f"missing `{req_key}` field in backup header")

    if fields["schema"] != KEY_BACKUP_SCHEMA:
        raise BackupInvalidError("unsupported backup schema")
    if fields["kdf"] != BACKUP_KDF_ID:
        raise BackupInvalidError("unsupported backup KDF")
    if fields["aead"] != BACKUP_AEAD_ID:
        raise BackupInvalidError("unsupported backup AEAD cipher")

    iter_str = fields["iterations"]
    if not iter_str or not iter_str.isascii() or not iter_str.isdigit():
        raise BackupInvalidError("invalid `iterations` value")
    iterations = int(iter_str)
    if not (MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS):
        raise BackupInvalidError("`iterations` out of allowed range")

    salt = _decode_lowercase_hex(fields["salt_hex"], "salt_hex")
    if len(salt) != SALT_LEN:
        raise BackupInvalidError("unexpected salt length")
    nonce = _decode_lowercase_hex(fields["nonce_hex"], "nonce_hex")
    if len(nonce) != NONCE_LEN:
        raise BackupInvalidError("unexpected nonce length")
    ciphertext = _decode_lowercase_hex(fields["ciphertext_hex"], "ciphertext_hex")
    if len(ciphertext) <= TAG_LEN or len(ciphertext) > MAX_CIPHERTEXT_LEN:
        raise BackupInvalidError("unexpected ciphertext length")

    derived = hashlib.pbkdf2_hmac("sha256", passphrase, salt, iterations, dklen=32)
    aad = build_aad(iterations, salt, nonce)
    plaintext = _aes256_gcm_decrypt(derived, nonce, ciphertext, aad)
    if plaintext is None:
        raise BackupDecryptError("AES-256-GCM authentication failed")
    return plaintext


def parse_vector_file(path: Path) -> list[tuple[str, dict[str, bytes]]]:
    cases: list[tuple[str, dict[str, bytes]]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key == "tcId":
            cases.append((value, {}))
        else:
            cases[-1][1][key] = bytes.fromhex(value)
    return cases


class KeyBackupReferenceDecoderTests(unittest.TestCase):
    def test_aes256_gcm_nist_sp_800_38d_tc16(self) -> None:
        # NIST SP 800-38D Test Case 16 (AES-256-GCM with AAD)
        key = bytes.fromhex(
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
        )
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        ct = bytes.fromhex(
            "522dc1f099567d07f47f37a32a84427d"
            "643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838"
            "c5f61e6393ba7a0abcc9f662"
        )
        tag = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")
        expected_pt = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        )
        self.assertEqual(_aes256_gcm_decrypt(key, nonce, ct + tag, aad), expected_pt)
        bad_tag = tag[:-1] + bytes([tag[-1] ^ 1])
        self.assertIsNone(_aes256_gcm_decrypt(key, nonce, ct + bad_tag, aad))

    def test_positive_golden_vectors_decrypt_byte_exact(self) -> None:
        cases = parse_vector_file(VECTORS_PATH)
        positive = [(tc_id, f) for tc_id, f in cases if "expect_error" not in f]
        self.assertGreaterEqual(len(positive), 2)
        for tc_id, fields in positive:
            with self.subTest(tcId=tc_id):
                iterations = struct.unpack(">I", fields["iterations"])[0]
                aad = build_aad(iterations, fields["salt"], fields["nonce"])
                self.assertEqual(aad, fields["aad"])
                plaintext = decrypt_backup_envelope(fields["envelope"], fields["passphrase"])
                self.assertEqual(plaintext, fields["plaintext"])
                secret_text = plaintext.decode("ascii")
                self.assertTrue(secret_text.startswith("pqvcs-secret-key-v1:"))
                secret_bin = bytes.fromhex(secret_text.removeprefix("pqvcs-secret-key-v1:"))
                self.assertTrue(secret_bin.startswith(b"pqvcs/secretkey/v1\x00"))
                self.assertTrue(secret_bin.endswith(fields["key_id"]))

    def test_negative_golden_vectors_are_rejected(self) -> None:
        cases = parse_vector_file(VECTORS_PATH)
        negative = [(tc_id, f) for tc_id, f in cases if "expect_error" in f]
        self.assertGreaterEqual(len(negative), 9)
        for tc_id, fields in negative:
            with self.subTest(tcId=tc_id):
                expected = fields["expect_error"].decode("ascii")
                exc_type = BackupInvalidError if expected == "backup_invalid" else BackupDecryptError
                with self.assertRaises(exc_type):
                    decrypt_backup_envelope(fields["envelope"], fields["passphrase"])


if __name__ == "__main__":
    unittest.main()
