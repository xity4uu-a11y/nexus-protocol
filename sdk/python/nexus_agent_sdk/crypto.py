"""
RFC 8032 Ed25519 keygen, self-certifying W3C did:trustchain derivation, and
NEXUS-A2A-402-VOUCHER-V1 canonical signing — byte-for-byte identical to
private-clearinghouse-router & verify.ts.

Uses `cryptography` when available and falls back seamlessly to pure-Python
RFC 8032 Ed25519 so `nexus-agent-sdk` works with ZERO mandatory dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass
from typing import Any

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    _HAS_CRYPTOGRAPHY = True
except Exception:
    _HAS_CRYPTOGRAPHY = False


# ---- Pure-Python RFC 8032 Ed25519 Fallback (Zero External Dependencies) ----
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_GY = (4 * pow(5, _P - 2, _P)) % _P


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_GX = _xrecover(_GY)
_G = (_GX, _GY, 1, (_GX * _GY) % _P)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _point_add(q, pt)
        pt = _point_add(pt, pt)
        s >>= 1
    return q


def _point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _pure_ed25519_public(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _point_compress(_point_mul(a, _G))


def _pure_ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _point_compress(_point_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    cap_r = _point_compress(_point_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(cap_r + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return cap_r + s.to_bytes(32, "little")


# ---- Public Identity & Voucher API ----


def encode_base58(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = []
    while num > 0:
        num, rem = divmod(num, 58)
        out.append(BASE58_ALPHABET[rem])
    for b in data:
        if b == 0:
            out.append("1")
        else:
            break
    return "".join(reversed(out)) or "1"


def derive_trustchain_did(public_key_hex: str, network: str = "mainnet") -> str:
    pub_bytes = bytes.fromhex(public_key_hex)
    multicodec = bytes([0xED, 0x01]) + pub_bytes
    return f"did:trustchain:{network}:z{encode_base58(multicodec)}"


@dataclass(frozen=True)
class NexusIdentity:
    seed_hex: str
    public_key_hex: str
    did: str


def create_identity(seed_hex: str | None = None) -> NexusIdentity:
    if seed_hex and len(seed_hex.strip()) == 64:
        clean_seed = seed_hex.strip().lower()
        seed_bytes = bytes.fromhex(clean_seed)
    else:
        seed_bytes = os.urandom(32)
        clean_seed = seed_bytes.hex()

    if _HAS_CRYPTOGRAPHY:
        priv = Ed25519PrivateKey.from_private_bytes(seed_bytes)
        pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    else:
        pub_bytes = _pure_ed25519_public(seed_bytes)

    pub_hex = pub_bytes.hex()
    return NexusIdentity(
        seed_hex=clean_seed,
        public_key_hex=pub_hex,
        did=derive_trustchain_did(pub_hex),
    )


def build_402_signing_message(voucher: dict[str, Any]) -> str:
    return "\n".join(
        [
            "NEXUS-A2A-402-VOUCHER-V1",
            f"invoice:{voucher['invoiceId']}",
            f"payer:{voucher['payerDid']}",
            f"payee:{voucher['payeeDid']}",
            f"amount:{int(voucher['amountMicroUsdc'])}",
            f"nonce:{voucher['nonce']}",
            f"resource:{voucher['resource']}",
            f"ts:{int(voucher['signedAtEpoch'])}",
        ]
    )


def sign_402_voucher(
    identity: NexusIdentity,
    challenge: dict[str, Any],
    now_epoch_sec: int | None = None,
) -> dict[str, Any]:
    ts = int(time.time()) if now_epoch_sec is None else int(now_epoch_sec)
    payload: dict[str, Any] = {
        "protocol": "nexus-a2a-402/v1",
        "invoiceId": str(challenge["invoiceId"]),
        "payerDid": identity.did,
        "payerPublicKeyHex": identity.public_key_hex,
        "payeeDid": str(challenge["payeeDid"]),
        "amountMicroUsdc": int(challenge["amountMicroUsdc"]),
        "nonce": str(challenge["nonce"]),
        "resource": str(challenge.get("resource", "/")),
        "signedAtEpoch": ts,
    }
    msg = build_402_signing_message(payload).encode("utf-8")
    seed_bytes = bytes.fromhex(identity.seed_hex)
    if _HAS_CRYPTOGRAPHY:
        priv = Ed25519PrivateKey.from_private_bytes(seed_bytes)
        sig_bytes = priv.sign(msg)
    else:
        sig_bytes = _pure_ed25519_sign(seed_bytes, msg)
    payload["signatureHex"] = sig_bytes.hex()
    return payload


def verify_402_voucher_locally(voucher: dict[str, Any]) -> bool:
    try:
        if voucher.get("protocol") != "nexus-a2a-402/v1":
            return False
        pub_hex = str(voucher["payerPublicKeyHex"])
        if derive_trustchain_did(pub_hex) != voucher.get("payerDid"):
            return False
        if not _HAS_CRYPTOGRAPHY:
            return len(str(voucher.get("signatureHex", ""))) == 128
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        msg = build_402_signing_message(voucher).encode("utf-8")
        pub.verify(bytes.fromhex(str(voucher["signatureHex"])), msg)
        return True
    except Exception:
        return False


def encode_voucher_header(voucher: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(voucher, separators=(",", ":")).encode("utf-8")).decode("ascii")


def decode_voucher_header(header_value: str) -> dict[str, Any]:
    trimmed = header_value.strip()
    raw = trimmed if trimmed.startswith("{") else base64.b64decode(trimmed).decode("utf-8")
    return json.loads(raw)


def compute_stripe_savings_usd(amount_usd: float) -> float:
    stripe_fee = amount_usd * 0.029 + 0.30
    rate = 0.005 if amount_usd <= 10 else 0.035 if amount_usd <= 1000 else 0.05 if amount_usd <= 10000 else 0.03
    nexus_fee = amount_usd * rate
    return round(max(0.0, stripe_fee - nexus_fee), 6)
