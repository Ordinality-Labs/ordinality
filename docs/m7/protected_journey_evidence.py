#!/usr/bin/env python3
"""Generate synthetic, dynamically chained M7 protected-proof evidence.

This helper is test tooling only.  It binds the portable witness request to the
exact Git publication evidence bytes supplied by the caller, then produces a
v2 protected PCC and a content-addressed object root for the offline verifier.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

HERE = Path(__file__).resolve().parent
try:
    from docs.m7 import m7_mldsa_boundary as mldsa_boundary, m7_wire as wire
except ModuleNotFoundError:
    import m7_mldsa_boundary as mldsa_boundary
    import m7_wire as wire

# ---------------------------------------------------------------------------
# Minimal stdlib-only RFC 8032 Ed25519 and FIPS 204 ML-DSA-87 test signers.
# Test fixture tooling only: avoids third-party Python dependencies on CI
# runners while producing real signatures verified by aws-lc-rs in Rust.
# ---------------------------------------------------------------------------

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = point
    while scalar > 0:
        if scalar & 1:
            acc = _ed_add(acc, cur)
        cur = _ed_add(cur, cur)
        scalar >>= 1
    return acc


def _ed_encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, -1, _ED_P)
    x = (x * zi) % _ED_P
    y = (y * zi) % _ED_P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


class Ed25519PrivateKey:
    """Minimal deterministic RFC 8032 Ed25519 signer using Python stdlib."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        digest = hashlib.sha512(seed).digest()
        scalar_bytes = bytearray(digest[:32])
        scalar_bytes[0] &= 248
        scalar_bytes[31] &= 127
        scalar_bytes[31] |= 64
        self._scalar = int.from_bytes(scalar_bytes, "little")
        self._prefix = digest[32:]
        self._public = _ed_encode_point(_ed_scalarmult(_ED_B, self._scalar))

    @classmethod
    def from_private_bytes(cls, seed: bytes) -> Ed25519PrivateKey:
        return cls(seed)

    def public_bytes_raw(self) -> bytes:
        return self._public

    def sign(self, message: bytes) -> bytes:
        r = int.from_bytes(hashlib.sha512(self._prefix + message).digest(), "little") % _ED_L
        r_enc = _ed_encode_point(_ed_scalarmult(_ED_B, r))
        k = int.from_bytes(hashlib.sha512(r_enc + self._public + message).digest(), "little") % _ED_L
        s = (r + k * self._scalar) % _ED_L
        return r_enc + s.to_bytes(32, "little")


# FIPS 204 ML-DSA-87 parameters.
_ML_Q = 8380417
_ML_N = 256
_ML_D = 13
_ML_TAU = 60
_ML_GAMMA1 = 1 << 19
_ML_GAMMA2 = (_ML_Q - 1) // 32  # 261888
_ML_K = 8
_ML_L = 7
_ML_ETA = 2
_ML_BETA = _ML_TAU * _ML_ETA  # 120
_ML_OMEGA = 75
_ML_F_INV_N = 8347681  # 256^-1 mod q
_ML_HALF_Q = (_ML_Q - 1) // 2


def _bitrev8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


_ML_ZETAS = [pow(1753, _bitrev8(i), _ML_Q) for i in range(_ML_N)]


def _ml_ntt(poly: list[int]) -> list[int]:
    w = list(poly)
    q = _ML_Q
    zetas = _ML_ZETAS
    m = 0
    length = 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = zetas[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % q
                wj = w[j]
                w[j + length] = (wj - t) % q
                w[j] = (wj + t) % q
        length >>= 1
    return w


def _ml_inv_ntt(poly: list[int]) -> list[int]:
    w = list(poly)
    q = _ML_Q
    zetas = _ML_ZETAS
    m = 256
    length = 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = q - zetas[m]
            for j in range(start, start + length):
                t = w[j]
                wjl = w[j + length]
                w[j] = (t + wjl) % q
                w[j + length] = (z * (t - wjl)) % q
        length <<= 1
    f = _ML_F_INV_N
    return [(c * f) % q for c in w]


def _ml_poly_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    q = _ML_Q
    return [(x * y) % q for x, y in zip(a, b, strict=False)]


def _ml_poly_add(a: list[int], b: list[int]) -> list[int]:
    q = _ML_Q
    return [(x + y) % q for x, y in zip(a, b, strict=False)]


def _ml_poly_sub(a: list[int], b: list[int]) -> list[int]:
    q = _ML_Q
    return [(x - y) % q for x, y in zip(a, b, strict=False)]


def _ml_mat_vec_mul_ntt(mat: list[list[list[int]]], vec: list[list[int]]) -> list[list[int]]:
    q = _ML_Q
    out: list[list[int]] = []
    for row in mat:
        acc = [0] * _ML_N
        for a_ij, v_j in zip(row, vec, strict=False):
            for idx in range(_ML_N):
                acc[idx] = (acc[idx] + a_ij[idx] * v_j[idx]) % q
        out.append(acc)
    return out


def _ml_rej_ntt_poly(rho: bytes, s: int, r: int) -> list[int]:
    # Sample 256 uniform coefficients in [0, q-1] via SHAKE128.
    # 256 * 3 * (2^23 / q) ~= 769 bytes on average; 1024 bytes is almost always enough.
    xof = hashlib.shake_128(rho + bytes([s, r]))
    size = 1024
    while True:
        buf = xof.digest(size)
        coeffs: list[int] = []
        for off in range(0, len(buf) - 2, 3):
            val = buf[off] | (buf[off + 1] << 8) | ((buf[off + 2] & 0x7F) << 16)
            if val < _ML_Q:
                coeffs.append(val)
                if len(coeffs) == _ML_N:
                    return coeffs
        size *= 2


def _ml_rej_bounded_poly(rho_prime: bytes, nonce: int) -> list[int]:
    # eta = 2: accept nibbles < 15, map to 2 - (z mod 5) mod q.
    xof = hashlib.shake_256(rho_prime + nonce.to_bytes(2, "little"))
    size = 256
    while True:
        buf = xof.digest(size)
        coeffs: list[int] = []
        for byte in buf:
            z0 = byte & 0x0F
            if z0 < 15:
                coeffs.append((2 - (z0 % 5)) % _ML_Q)
                if len(coeffs) == _ML_N:
                    return coeffs
            z1 = byte >> 4
            if z1 < 15:
                coeffs.append((2 - (z1 % 5)) % _ML_Q)
                if len(coeffs) == _ML_N:
                    return coeffs
        size *= 2


def _ml_power2round(poly: list[int]) -> tuple[list[int], list[int]]:
    t1: list[int] = []
    t0: list[int] = []
    mask = (1 << _ML_D) - 1
    half = 1 << (_ML_D - 1)
    for r in poly:
        r0 = r & mask
        if r0 > half:
            r0 -= 1 << _ML_D
        t1.append((r - r0) >> _ML_D)
        t0.append(r0 % _ML_Q)
    return t1, t0


def _ml_pack_t1(t1: list[list[int]]) -> bytes:
    # 10 bits per coefficient -> 4 coefficients into 5 bytes.
    out = bytearray()
    for poly in t1:
        for i in range(0, _ML_N, 4):
            a, b, c, d = poly[i], poly[i + 1], poly[i + 2], poly[i + 3]
            out.append(a & 0xFF)
            out.append(((a >> 8) | (b << 2)) & 0xFF)
            out.append(((b >> 6) | (c << 4)) & 0xFF)
            out.append(((c >> 4) | (d << 6)) & 0xFF)
            out.append((d >> 2) & 0xFF)
    return bytes(out)


def _ml_expand_mask(rho_pp: bytes, kappa: int) -> list[list[int]]:
    # gamma1 = 2^19 -> 20 bits per coefficient -> 2 coefficients per 5 bytes (640 bytes/poly).
    vec: list[list[int]] = []
    for r in range(_ML_L):
        buf = hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(640)
        poly: list[int] = []
        for off in range(0, 640, 5):
            b0, b1, b2, b3, b4 = buf[off : off + 5]
            v0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
            v1 = (b2 >> 4) | (b3 << 4) | (b4 << 12)
            poly.append((_ML_GAMMA1 - v0) % _ML_Q)
            poly.append((_ML_GAMMA1 - v1) % _ML_Q)
        vec.append(poly)
    return vec


def _ml_decompose(r: int) -> tuple[int, int]:
    r_plus = r % _ML_Q
    two_g2 = 2 * _ML_GAMMA2
    r0 = r_plus % two_g2
    if r0 > _ML_GAMMA2:
        r0 -= two_g2
    if r_plus - r0 == _ML_Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // two_g2, r0


def _ml_w1_encode(w1: list[list[int]]) -> bytes:
    # gamma2 = (q-1)/32 -> r1 in [0, 15] -> 4 bits per coefficient (128 bytes/poly).
    out = bytearray()
    for poly in w1:
        for i in range(0, _ML_N, 2):
            out.append((poly[i] & 0x0F) | ((poly[i + 1] & 0x0F) << 4))
    return bytes(out)


def _ml_sample_in_ball(c_tilde: bytes) -> list[int]:
    xof = hashlib.shake_256(c_tilde)
    size = 256
    while True:
        buf = xof.digest(size)
        signs = int.from_bytes(buf[:8], "little")
        c = [0] * _ML_N
        pos = 8
        ok = True
        for i in range(_ML_N - _ML_TAU, _ML_N):
            while pos < len(buf) and buf[pos] > i:
                pos += 1
            if pos >= len(buf):
                ok = False
                break
            j = buf[pos]
            pos += 1
            c[i] = c[j]
            c[j] = (_ML_Q - 1) if (signs & 1) else 1
            signs >>= 1
        if ok:
            return c
        size *= 2


def _ml_center(val: int) -> int:
    v = val % _ML_Q
    return v - _ML_Q if v > _ML_HALF_Q else v


def _ml_max_inf(vec: list[list[int]]) -> int:
    return max(abs(_ml_center(c)) for poly in vec for c in poly)


def _ml_pack_z(z_vec: list[list[int]]) -> bytes:
    out = bytearray()
    for poly in z_vec:
        for i in range(0, _ML_N, 2):
            v0 = _ML_GAMMA1 - _ml_center(poly[i])
            v1 = _ML_GAMMA1 - _ml_center(poly[i + 1])
            out.append(v0 & 0xFF)
            out.append((v0 >> 8) & 0xFF)
            out.append(((v0 >> 16) & 0x0F) | ((v1 & 0x0F) << 4))
            out.append((v1 >> 4) & 0xFF)
            out.append((v1 >> 12) & 0xFF)
    return bytes(out)


def _ml_pack_hint(h_vec: list[list[int]]) -> bytes:
    out = bytearray(_ML_OMEGA + _ML_K)
    idx = 0
    for i, poly in enumerate(h_vec):
        for j, bit in enumerate(poly):
            if bit:
                out[idx] = j
                idx += 1
        out[_ML_OMEGA + i] = idx
    return bytes(out)


class MLDSA87PrivateKey:
    """FIPS 204 ML-DSA-87 signer delegating to aws_lc_primitive_boundary with stdlib fallback."""

    def __init__(self, seed: bytes, *, allow_native: bool = True) -> None:
        if len(seed) != 32:
            raise ValueError("ML-DSA-87 seed must be 32 bytes")
        self._seed = bytes(seed)
        self._native_key_id: str | None = None
        self._py_initialized = False
        if allow_native:
            native = mldsa_boundary.generate_seed_key(self._seed)
            if native is not None:
                self._native_key_id, self._public = native
                return
        self._init_pure_python()

    def _init_pure_python(self) -> None:
        if self._py_initialized:
            return
        expanded = hashlib.shake_256(self._seed + bytes([_ML_K, _ML_L])).digest(128)
        rho = expanded[:32]
        rho_prime = expanded[32:96]
        self._k_seed = expanded[96:128]
        self._a_hat = [
            [_ml_rej_ntt_poly(rho, s, r) for s in range(_ML_L)]
            for r in range(_ML_K)
        ]
        s1 = [_ml_rej_bounded_poly(rho_prime, r) for r in range(_ML_L)]
        s2 = [_ml_rej_bounded_poly(rho_prime, _ML_L + r) for r in range(_ML_K)]
        self._s1_hat = [_ml_ntt(p) for p in s1]
        self._s2_hat = [_ml_ntt(p) for p in s2]
        as1_hat = _ml_mat_vec_mul_ntt(self._a_hat, self._s1_hat)
        t = [_ml_poly_add(_ml_inv_ntt(p), s2_i) for p, s2_i in zip(as1_hat, s2, strict=False)]
        t1_vec: list[list[int]] = []
        t0_vec: list[list[int]] = []
        for poly in t:
            p1, p0 = _ml_power2round(poly)
            t1_vec.append(p1)
            t0_vec.append(p0)
        self._t0_vec = t0_vec
        self._t0_hat = None
        self._public = rho + _ml_pack_t1(t1_vec)
        self._tr = None
        self._py_initialized = True

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> MLDSA87PrivateKey:
        return cls(seed)

    def public_bytes_raw(self) -> bytes:
        return self._public

    def sign(self, message: bytes) -> bytes:
        if self._native_key_id is not None:
            sig = mldsa_boundary.sign_with_key(self._native_key_id, message)
            if sig is not None:
                return sig
            self._native_key_id = None
        self._init_pure_python()
        # Pure ML-DSA-87 (FIPS 204 Algorithm 2 with empty context string).
        if self._tr is None:
            self._tr = hashlib.shake_256(self._public).digest(64)
        if self._t0_hat is None:
            assert self._t0_vec is not None
            self._t0_hat = [_ml_ntt(p) for p in self._t0_vec]
            self._t0_vec = None
        m_prime = b"\x00\x00" + message
        mu = hashlib.shake_256(self._tr + m_prime).digest(64)
        rho_pp = hashlib.shake_256(self._k_seed + bytes(32) + mu).digest(64)
        kappa = 0
        while True:
            y = _ml_expand_mask(rho_pp, kappa)
            kappa += _ML_L
            y_hat = [_ml_ntt(p) for p in y]
            w = [_ml_inv_ntt(p) for p in _ml_mat_vec_mul_ntt(self._a_hat, y_hat)]
            w1 = [[_ml_decompose(c)[0] for c in poly] for poly in w]
            c_tilde = hashlib.shake_256(mu + _ml_w1_encode(w1)).digest(64)
            c_hat = _ml_ntt(_ml_sample_in_ball(c_tilde))
            cs1 = [_ml_inv_ntt(_ml_poly_mul_ntt(c_hat, p)) for p in self._s1_hat]
            z = [_ml_poly_add(y_i, cs1_i) for y_i, cs1_i in zip(y, cs1, strict=False)]
            if _ml_max_inf(z) >= _ML_GAMMA1 - _ML_BETA:
                continue
            cs2 = [_ml_inv_ntt(_ml_poly_mul_ntt(c_hat, p)) for p in self._s2_hat]
            w_minus_cs2 = [_ml_poly_sub(w_i, cs2_i) for w_i, cs2_i in zip(w, cs2, strict=False)]
            r0_max = max(abs(_ml_decompose(c)[1]) for poly in w_minus_cs2 for c in poly)
            if r0_max >= _ML_GAMMA2 - _ML_BETA:
                continue
            ct0 = [_ml_inv_ntt(_ml_poly_mul_ntt(c_hat, p)) for p in self._t0_hat]
            if _ml_max_inf(ct0) >= _ML_GAMMA2:
                continue
            h_vec: list[list[int]] = []
            hint_weight = 0
            for wm_i, ct0_i in zip(w_minus_cs2, ct0, strict=False):
                h_poly: list[int] = []
                for r_val, ct0_val in zip(wm_i, ct0_i, strict=False):
                    r1, _ = _ml_decompose((r_val + ct0_val) % _ML_Q)
                    v1, _ = _ml_decompose(r_val)
                    bit = 1 if r1 != v1 else 0
                    h_poly.append(bit)
                    hint_weight += bit
                h_vec.append(h_poly)
            if hint_weight > _ML_OMEGA:
                continue
            return c_tilde + _ml_pack_z(z) + _ml_pack_hint(h_vec)


ZERO = bytes(48)
PROFILE = wire.PROFILE_STRICT
ALG = b"ML-DSA-87"
DOMAIN = bytes([0xD0]) * 16
JOURNAL = bytes([0x33]) * 16
REPOSITORY = bytes([0x44]) * 16
TEAM = bytes([0x55]) * 16
TARGET = b"refs/heads/main"
PUBLICATION_LOG = bytes([0x77]) * 16
ORIGIN = b"m7-protected-journey/publication-log"
POLICY_ID = bytes([31]) * 48
POLICY_BYTES = b"m7 protected journey policy: witness evidence required\n"
POLICY_DIGEST = wire.canonical_policy_digest(POLICY_BYTES)
ANCHOR_BYTES = b"pqvcs/m7-journey-anchor/v1\x00pinned"
PUBLISHER_NOTE_KEY_NAME = b"m7-journey-publisher"
WITNESS_TRUST_ANCHORS_TAG = b"pqvcs/witness-trust-anchors/v1\x00"
STRICT_WITNESS_TAG = b"pqvcs/strict-witness/v1\x00"
NOTE_ALG_ED25519 = 1


def seed32(label: str) -> bytes:
    return hashlib.sha256(b"pqvcs/m7-journey-key-seed/v1\x00" + label.encode("ascii")).digest()


_MLDSA_KEY_CACHE: dict[str, tuple[MLDSA87PrivateKey, bytes]] = {}
_ED25519_KEY_CACHE: dict[str, tuple[Ed25519PrivateKey, bytes]] = {}


def mldsa_keypair(label: str) -> tuple[MLDSA87PrivateKey, bytes]:
    cached = _MLDSA_KEY_CACHE.get(label)
    if cached is not None:
        return cached
    sk = MLDSA87PrivateKey.from_seed_bytes(seed32(label))
    pk = sk.public_bytes_raw()
    _MLDSA_KEY_CACHE[label] = (sk, pk)
    return sk, pk


def ed25519_keypair(label: str) -> tuple[Ed25519PrivateKey, bytes]:
    cached = _ED25519_KEY_CACHE.get(label)
    if cached is not None:
        return cached
    sk = Ed25519PrivateKey.from_private_bytes(seed32(label))
    pk = sk.public_bytes_raw()
    _ED25519_KEY_CACHE[label] = (sk, pk)
    return sk, pk


def component_key_id(alg: bytes, pk: bytes) -> bytes:
    return wire.sha384(wire.b_bytes(alg) + wire.b_bytes(pk))


def typed_pk(alg: bytes, pk: bytes) -> bytes:
    return wire.b_bytes(alg) + wire.b_bytes(pk)


def policy_publisher_keys() -> tuple[MLDSA87PrivateKey, bytes]:
    return mldsa_keypair("policy-publisher")


def policy_publisher_signer() -> bytes:
    _, pk = policy_publisher_keys()
    return component_key_id(ALG, pk)


def publisher_note_keys() -> tuple[Ed25519PrivateKey, bytes]:
    return ed25519_keypair("publisher-note")


def put_obj(root: Path, data: bytes) -> str:
    name = wire.sha384(data).hex()
    path = root / name
    if not path.exists():
        path.write_bytes(data)
    elif path.read_bytes() != data:
        raise ValueError(f"object root collision at {name}")
    return name


def operator_version(index: int, epoch: int) -> int:
    # Rotate operator 4 at epoch 1 and operator 2 at epoch 2.
    if index == 4 and epoch >= 1:
        return 1
    if index == 2 and epoch >= 2:
        return 1
    return 0


def operator_note_key_name(index: int, version: int) -> bytes:
    return f"note-op{index}-v{version}".encode("ascii")


def operator_keys(index: int, version: int) -> tuple[MLDSA87PrivateKey, bytes, bytes, Ed25519PrivateKey, bytes]:
    strict_sk, strict_pk = mldsa_keypair(f"op{index}-strict-v{version}")
    _, monitor_pk = mldsa_keypair(f"op{index}-monitor-v{version}")
    note_sk, note_pk = ed25519_keypair(f"op{index}-note-v{version}")
    return strict_sk, strict_pk, monitor_pk, note_sk, note_pk


def operators(epoch: int) -> list[dict[str, object]]:
    out = []
    for index in range(1, 5):
        version = operator_version(index, epoch)
        operator_id = bytes([0xA0 + index]) + bytes(15)
        _, strict_pk, monitor_pk, _, _ = operator_keys(index, version)
        out.append(
            {
                "operatorID": operator_id,
                "strictTypedPK": typed_pk(ALG, strict_pk),
                "monitorTypedPK": typed_pk(ALG, monitor_pk),
                "c2spNoteKeys": [operator_note_key_name(index, version)],
                "quorum": 3,
                "faultF": 1,
            }
        )
    return out


def operator_ids() -> list[bytes]:
    return [bytes([0xA0 + index]) + bytes(15) for index in range(1, 5)]


def sign_c2sp_note(
    origin: bytes,
    tree_size: int,
    tree_root: bytes,
    signers: list[tuple[bytes, Ed25519PrivateKey, bytes]],
) -> tuple[bytes, bytes]:
    root_b64 = base64.b64encode(tree_root).decode("ascii")
    note_text = f"{origin.decode('ascii')}\n{tree_size}\n{root_b64}\n".encode("utf-8")
    out = bytearray(note_text)
    out += b"\n"
    for key_name, sk, pk in signers:
        key_hash = hashlib.sha256(key_name + b"\n\x01" + pk).digest()[:4]
        sig = sk.sign(note_text)
        sig_b64 = base64.b64encode(key_hash + sig).decode("ascii")
        out += f"\u2014 {key_name.decode('ascii')} {sig_b64}\n".encode("utf-8")
    return note_text, bytes(out)


def encode_strict_item(
    *,
    operator_id: bytes,
    strict_sk: MLDSA87PrivateKey,
    strict_pk: bytes,
    roster_epoch: int,
    tree_size: int,
    strict_head: bytes,
    note_text: bytes,
) -> bytes:
    key_id = component_key_id(ALG, strict_pk)
    payload = bytearray(STRICT_WITNESS_TAG)
    payload += wire.signed_header(PROFILE, ALG, [key_id])
    payload += wire.d16(operator_id)
    payload += wire.u64(roster_epoch)
    payload += wire.d16(DOMAIN)
    payload += wire.d16(PUBLICATION_LOG)
    payload += wire.u64(1)
    payload += wire.u64(tree_size)
    payload += wire.id384(wire.SHA384_ALG, strict_head)
    payload += wire.u64(0)
    payload += wire.id384(wire.SHA384_ALG, ZERO)
    payload += wire.id384(wire.SHA384_ALG, strict_head)
    payload += wire.b_bytes(ORIGIN)
    payload += wire.u64(tree_size)
    payload += wire.b_bytes(wire.sha384(note_text))
    payload_bytes = bytes(payload)
    signature = strict_sk.sign(payload_bytes)
    return wire.signature_carrier(payload_bytes, ALG, signature)


def encode_witness_trust_anchors(genesis_roster_digest: bytes) -> bytes:
    _, policy_publisher_pk = policy_publisher_keys()
    _, publisher_note_pk = publisher_note_keys()
    note_keys: dict[bytes, bytes] = {PUBLISHER_NOTE_KEY_NAME: publisher_note_pk}
    for index in range(1, 5):
        for version in (0, 1):
            _, note_pk = ed25519_keypair(f"op{index}-note-v{version}")
            note_keys[operator_note_key_name(index, version)] = note_pk

    out = bytearray(WITNESS_TRUST_ANCHORS_TAG)
    out += wire.k48(genesis_roster_digest)
    out += wire.k48(wire.sha384(ANCHOR_BYTES))
    out += wire.u64(2)  # Profile::Strict
    out += wire.n32(1)
    out += wire.b_bytes(ALG) + wire.b_bytes(policy_publisher_pk)
    out += wire.b_bytes(PUBLISHER_NOTE_KEY_NAME)
    sorted_names = sorted(note_keys.keys())
    out += wire.n32(len(sorted_names))
    for name in sorted_names:
        out += wire.b_bytes(name)
        out += wire.u64(NOTE_ALG_ED25519)
        out += wire.b_bytes(note_keys[name])
    return bytes(out)


def build(args: argparse.Namespace) -> dict[str, object]:
    epoch = args.epoch
    if not 0 <= epoch <= 2:
        raise ValueError("this journey helper supports epochs 0, 1 and 2")
    if len(args.prior_receipt or []) != epoch:
        raise ValueError("exactly one final prior receipt is required per prior epoch")
    v1_proof = Path(args.v1_proof).read_bytes()
    git_evidence = Path(args.git_evidence).read_bytes()
    prior_receipts = [Path(x).read_bytes() for x in (args.prior_receipt or [])]

    outdir = Path(args.output_dir)
    objects = outdir / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    if args.object_source:
        source = Path(args.object_source)
        for fanout in sorted(source.iterdir()):
            if not fanout.is_dir():
                continue
            for leaf in sorted(fanout.iterdir()):
                if not leaf.is_file():
                    continue
                object_id = fanout.name + leaf.name
                data = leaf.read_bytes()
                if len(object_id) != 96 or wire.sha384(data).hex() != object_id:
                    raise ValueError(f"source object digest mismatch: {leaf}")
                put_obj(objects, data)

    rosters = [wire.encode_roster(x, operators(x), publication_log=PUBLICATION_LOG, origin=ORIGIN) for x in range(epoch + 1)]
    roster_digests = [wire.sha384(x) for x in rosters]
    policy_publisher_sk, _ = policy_publisher_keys()
    signer = policy_publisher_signer()
    publisher_note_sk, publisher_note_pk = publisher_note_keys()

    transition_payloads: list[bytes] = []
    transition_ids = [ZERO]
    previous_transition = ZERO
    for to_epoch in range(1, epoch + 1):
        final_receipt = prior_receipts[to_epoch - 1]
        payload = wire.encode_transition_payload(
            team=TEAM,
            target=TARGET,
            publication_log=PUBLICATION_LOG,
            origin=ORIGIN,
            prior_policy_digest=POLICY_DIGEST,
            from_epoch=to_epoch - 1,
            from_roster_digest=roster_digests[to_epoch - 1],
            previous_transition=previous_transition,
            to_epoch=to_epoch,
            to_roster_digest=roster_digests[to_epoch],
            next_roster_bytes=rosters[to_epoch],
            last_old_size=args.cut_sizes[to_epoch - 1],
            last_old_root=wire.sha384(final_receipt),
            last_old_receipt=wire.sha384(final_receipt),
            profile=PROFILE,
            algorithm=ALG,
            component_key_ids=[signer],
            domain=DOMAIN,
            journal=JOURNAL,
            repository=REPOSITORY,
            target_log=PUBLICATION_LOG,
        )
        transition_payloads.append(payload)
        previous_transition = wire.sha384(payload)
        transition_ids.append(previous_transition)

    policy_releases: list[bytes] = []
    predecessor = ZERO
    for policy_epoch in range(epoch + 1):
        payload = wire.encode_policy_release_payload(
            team=TEAM,
            target=TARGET,
            policy_id=POLICY_ID,
            policy_digest=POLICY_DIGEST,
            policy_epoch=policy_epoch,
            policy_version=policy_epoch + 1,
            predecessor_policy_digest=predecessor,
            policy_bytes=POLICY_BYTES,
            transition_id=transition_ids[policy_epoch],
            to_roster_digest=roster_digests[policy_epoch],
            effective_cut=0 if policy_epoch == 0 else args.cut_sizes[policy_epoch - 1],
            profile=PROFILE,
            algorithm=ALG,
            component_key_ids=[signer],
            domain=DOMAIN,
            journal=JOURNAL,
            repository=REPOSITORY,
            target_log=PUBLICATION_LOG,
        )
        policy_sig = policy_publisher_sk.sign(payload)
        policy_releases.append(wire.encode_policy_release_package(payload, ALG, policy_sig))
        predecessor = POLICY_DIGEST

    transitions: list[bytes] = []
    for to_epoch in range(1, epoch + 1):
        payload = transition_payloads[to_epoch - 1]
        transition_sig = policy_publisher_sk.sign(payload)
        package = wire.encode_transition_package(
            payload,
            ALG,
            transition_sig,
            prior_receipts[to_epoch - 1],
            policy_releases[to_epoch],
        )
        transitions.append(package)

    ids = operator_ids()
    policy_pin = {"policyID": POLICY_ID, "policyDigest": POLICY_DIGEST, "epoch": epoch, "version": epoch + 1}
    roster_pin = {"rosterDigest": roster_digests[epoch], "epoch": epoch, "quorum": 3, "faultF": 1, "operators": ids}
    strict_head = wire.sha384(b"strict-head-" + git_evidence)
    tree_root = wire.sha256(git_evidence)
    publication_pin = {
        "origin": ORIGIN,
        "treeSize": args.tree_size,
        "treeRoot": tree_root,
        "strictHeads": [strict_head],
    }
    request = wire.encode_witness_request(
        request_id=f"m7-journey-e{epoch}-s{args.tree_size}".encode("ascii"),
        policy_pin=policy_pin,
        roster_pin=roster_pin,
        publication_pin=publication_pin,
    )
    note_signers: list[tuple[bytes, Ed25519PrivateKey, bytes]] = [
        (PUBLISHER_NOTE_KEY_NAME, publisher_note_sk, publisher_note_pk)
    ]
    strict_items: list[bytes] = []
    for index in range(1, 4):
        version = operator_version(index, epoch)
        _, _, _, note_sk, note_pk = operator_keys(index, version)
        note_signers.append((operator_note_key_name(index, version), note_sk, note_pk))
    note_text, signed_note = sign_c2sp_note(ORIGIN, args.tree_size, tree_root, note_signers)
    for index in range(1, 4):
        version = operator_version(index, epoch)
        strict_sk, strict_pk, _, _, _ = operator_keys(index, version)
        strict_items.append(
            encode_strict_item(
                operator_id=ids[index - 1],
                strict_sk=strict_sk,
                strict_pk=strict_pk,
                roster_epoch=epoch,
                tree_size=args.tree_size,
                strict_head=strict_head,
                note_text=note_text,
            )
        )
    chain_links = prior_receipts[-1:] if epoch else []
    receipt = wire.encode_witness_receipt(
        request_bytes=request,
        policy_pin=policy_pin,
        roster_pin=roster_pin,
        publication_pin=publication_pin,
        counted_operators=ids[:3],
        signed_note=signed_note,
        strict_items=strict_items,
        chain_link_evidence=chain_links,
    )

    def external(kind: str, index: int, data: bytes) -> dict[str, object]:
        if args.self_contained:
            return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": data}
        put_obj(objects, data)
        return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": b""}

    def inline(kind: str, index: int, data: bytes) -> dict[str, object]:
        return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": data}

    entries = [
        inline("anchor", 0, ANCHOR_BYTES),
        inline("checkpoint", 0, signed_note),
        inline("git-mapping", 0, git_evidence),
        inline("live-check", 0, b"journey live check " + git_evidence),
        external("request", 0, request),
        external("receipt", 0, receipt),
    ]
    for index, item in enumerate(strict_items):
        entries.append(inline("strict-item", index, item))
    for index, data in enumerate(policy_releases):
        entries.append(external("policy-chain", index, data))
    for index, data in enumerate(rosters):
        entries.append(external("roster", index, data))
    for index, data in enumerate(transitions):
        entries.append(external("transition", index, data))
    # The descriptor carries the final receipt of every closed epoch.  For the
    # active receipt the portable replay accepts the immediate predecessor as
    # the receipt's chain-link evidence.
    for index, data in enumerate(prior_receipts):
        entries.append(external("chain-link", index, data))

    descriptor = wire.encode_evidence_descriptor(
        epoch=epoch,
        roster_digest=roster_digests[epoch],
        transition_id=transition_ids[epoch],
        policy_digest=POLICY_DIGEST,
        request_digest=wire.sha384(request),
        receipt_digest=wire.sha384(receipt),
        entries=entries,
    )
    reconciliation = wire.encode_reconciliation_state(
        roster_digest=roster_digests[epoch],
        roster_epoch=epoch,
        operators=ids,
        origin=ORIGIN,
        git_evidence=git_evidence,
        tree_size=args.tree_size,
        evaluation_time=args.evaluation_time,
    )
    proof, digests = wire.make_protected_v2(
        v1_proof,
        descriptor,
        required=True,
        strict=True,
        reconciliation=reconciliation,
    )
    trust_anchors = encode_witness_trust_anchors(roster_digests[0])
    (outdir / "proof.ocp").write_bytes(proof)
    (outdir / "descriptor.bin").write_bytes(descriptor)
    (outdir / "reconciliation.bin").write_bytes(reconciliation)
    (outdir / "request.bin").write_bytes(request)
    (outdir / "receipt.bin").write_bytes(receipt)
    (outdir / "trust-anchors.bin").write_bytes(trust_anchors)
    metadata = {
        "epoch": epoch,
        "treeSize": args.tree_size,
        "requestDigest": wire.sha384(request).hex(),
        "receiptDigest": wire.sha384(receipt).hex(),
        "publicationDigest": digests["publicationDigest"].hex(),
        "envelopeDigest": digests["envelopeDigest"].hex(),
        "gitEvidenceDigest": wire.sha384(git_evidence).hex(),
        "trustAnchorsDigest": wire.sha384(trust_anchors).hex(),
        "evaluationTimeMs": args.evaluation_time,
        "objectCount": len(list(objects.iterdir())),
    }
    (outdir / "metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def build_substituted(args: argparse.Namespace) -> dict[str, object]:
    """Bind donor request/receipt evidence into a base proof with coherent outer pins."""
    v1_proof = Path(args.v1_proof).read_bytes()
    base_descriptor = Path(args.base_descriptor).read_bytes()
    donor_request = Path(args.donor_request).read_bytes()
    donor_receipt = Path(args.donor_receipt).read_bytes()
    decoded = wire.decode_evidence_descriptor(base_descriptor)
    entries = []
    for entry in decoded["entries"]:
        item = {"kind": int(entry["kind"]), "index": int(entry["index"]), "contentID": bytes(entry["contentID"]), "inline": bytes(entry.get("inline", b""))}
        if item["kind"] == wire.EVIDENCE_KIND["request"] and item["index"] == 0:
            item["contentID"] = wire.sha384(donor_request)
            item["inline"] = b""
        if item["kind"] == wire.EVIDENCE_KIND["receipt"] and item["index"] == 0:
            item["contentID"] = wire.sha384(donor_receipt)
            item["inline"] = b""
        entries.append(item)
    descriptor = wire.encode_evidence_descriptor(
        epoch=int(decoded["epoch"]),
        roster_digest=bytes(decoded["rosterDigest"]),
        transition_id=bytes(decoded["transitionID"]),
        policy_digest=bytes(decoded["policyDigest"]),
        request_digest=wire.sha384(donor_request),
        receipt_digest=wire.sha384(donor_receipt),
        entries=entries,
    )
    reconciliation = Path(args.base_reconciliation).read_bytes()
    proof, digests = wire.make_protected_v2(
        v1_proof,
        descriptor,
        required=True,
        strict=True,
        reconciliation=reconciliation,
    )
    outdir = Path(args.output_dir)
    objects = outdir / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    if args.source_objects:
        for leaf in sorted(Path(args.source_objects).iterdir()):
            if leaf.is_file():
                data = leaf.read_bytes()
                if leaf.name != wire.sha384(data).hex():
                    raise ValueError(f"source object digest mismatch: {leaf}")
                put_obj(objects, data)
    put_obj(objects, donor_request)
    put_obj(objects, donor_receipt)
    (outdir / "proof.ocp").write_bytes(proof)
    (outdir / "descriptor.bin").write_bytes(descriptor)
    base_trust_anchors = Path(args.base_descriptor).parent / "trust-anchors.bin"
    if base_trust_anchors.is_file():
        shutil.copy2(base_trust_anchors, outdir / "trust-anchors.bin")
    metadata = {
        "substituted": True,
        "evaluationTimeMs": args.evaluation_time,
        "requestDigest": wire.sha384(donor_request).hex(),
        "receiptDigest": wire.sha384(donor_receipt).hex(),
        "publicationDigest": digests["publicationDigest"].hex(),
        "envelopeDigest": digests["envelopeDigest"].hex(),
    }
    (outdir / "metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--v1-proof", required=True)
    parser.add_argument("--git-evidence", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--tree-size", type=int, required=True)
    parser.add_argument("--evaluation-time", type=int, default=150)
    parser.add_argument("--object-source")
    parser.add_argument("--self-contained", action="store_true")
    parser.add_argument("--substitute", action="store_true")
    parser.add_argument("--base-descriptor")
    parser.add_argument("--base-reconciliation")
    parser.add_argument("--donor-request")
    parser.add_argument("--donor-receipt")
    parser.add_argument("--source-objects")
    parser.add_argument("--cut-size", dest="cut_sizes", type=int, action="append", default=[])
    parser.add_argument("--prior-receipt", action="append", default=[])
    args = parser.parse_args(argv)
    while len(args.cut_sizes) < 2:
        args.cut_sizes.append(0)
    try:
        if args.substitute:
            for required in (args.base_descriptor, args.base_reconciliation, args.donor_request, args.donor_receipt, args.source_objects):
                if not required:
                    raise ValueError("substitute mode requires base descriptor, base reconciliation, donor evidence and source objects")
            metadata = build_substituted(args)
        else:
            metadata = build(args)
    except Exception as error:  # noqa: BLE001 - test helper reports exact failure text
        print(f"protected journey evidence: {error}", file=sys.stderr)
        return 1
    print(json.dumps(metadata, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
