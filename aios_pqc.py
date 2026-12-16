"""Post-quantum (hybrid) cryptography for AIOS agents and nodes.

Each AIOS home can hold one identity (`aios identity --init`, file `identity.key`, owner-only):

- signatures: ML-DSA-65 (FIPS 204) together with Ed25519. A signature is valid only when BOTH parts
  verify, so it stays safe while either algorithm holds (a future quantum computer breaks Ed25519;
  a flaw found in the young ML-DSA would not be enough on its own either).
- key exchange: ML-KEM-768 (FIPS 203) together with X25519. `seal()` encrypts to a public identity:
  both shared secrets go through HKDF-SHA256, bound to the ciphertexts and both public keys, into a
  ChaCha20-Poly1305 key. Same "both must break" idea as X25519MLKEM768 in TLS.

Where AIOS uses it:
- audit anchors (`aios audit --anchor`, the daemon's --anchor) are signed with the home's identity
  when it has one, and `aios audit --verify --anchors FILE --signer PUB` checks them, so a copy of
  aios.db and the anchor file cannot both be rewritten by someone without the key;
- multi-machine swarms (`aios swarm --nodes` / `aios node`): the head publishes its public identity
  and nodes seal every request (token included) and the head every answer, so tasks, answers and
  the checkpoints of agents that move between nodes are not readable from recorded traffic later
  ("harvest now, decrypt later"), even though TLS in Python's ssl module is still classical. Pin
  the head's key with `aios node --head-pq-pin FINGERPRINT` (printed by the head);
- skills (SKILL.pqsig, also on the public registry), A2A between AIOS agents (aios_a2a);
- backups of aios.db (`aios backup` / `aios restore`, aios_backup): sealed and signed;
- self-patches a person approves (`aios improve approve-patch`): the decision is signed.

Needs the optional `cryptography` package (>= 48 for ML-KEM / ML-DSA; `pip install aios-os[pqc]`).
With an older `cryptography` the same files work in classical mode (Ed25519 / X25519 only) and say
so; without `cryptography` AIOS runs as before, unsigned and with TLS only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path

ALG_HYBRID = "ml-dsa-65+ed25519/ml-kem-768+x25519"
ALG_CLASSICAL = "ed25519/x25519"
IDENTITY_FILE = "identity.key"
ENVELOPE_TYPE = "application/aios-pq+json"
_INFO = b"aios-pq-v1"


class PQError(Exception):
    """A key, signature or envelope that does not check out (or crypto that is not installed)."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s, what: str) -> bytes:
    if not isinstance(s, str):
        raise PQError(f"{what} missing")
    try:
        return base64.b64decode(s, validate=True)
    except ValueError:
        raise PQError(f"{what} is not base64") from None


def _mods():
    """(ed25519, x25519, mldsa, mlkem) modules; mldsa/mlkem None on an older cryptography."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:  # noqa: BLE001 - ImportError, or a broken build (pyo3 PanicException)
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        mldsa.MLDSA65PrivateKey.generate()  # the backend may lack it even when the module exists
        mlkem.MLKEM768PrivateKey.generate()
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:  # noqa: BLE001 - ImportError or UnsupportedAlgorithm: classical only
        mldsa = mlkem = None
    return ed25519, x25519, mldsa, mlkem


_MODS = None


def mods():
    global _MODS
    if _MODS is None:
        _MODS = _mods() or ()
    return _MODS or None


def level() -> str | None:
    """'hybrid' (post-quantum + classical), 'classical' (cryptography without ML-KEM/ML-DSA) or None."""
    m = mods()
    if not m:
        return None
    return "hybrid" if m[2] is not None else "classical"


def describe() -> str:
    lv = level()
    if lv == "hybrid":
        return "post-quantum hybrid: ML-DSA-65+Ed25519 signatures, ML-KEM-768+X25519 key exchange"
    if lv == "classical":
        return ("classical only (Ed25519/X25519): this `cryptography` has no ML-KEM/ML-DSA; "
                "pip install -U 'cryptography>=48'")
    return "not available: pip install 'cryptography>=48' (aios-os[pqc])"


def _need():
    m = mods()
    if not m:
        raise PQError("post-quantum crypto needs the cryptography package: pip install 'cryptography>=48'")
    return m


def fingerprint(pub: dict) -> str:
    """A short, stable name for a public identity (SHA-256 over its canonical JSON, 32 hex)."""
    canon = json.dumps({k: pub[k] for k in sorted(pub) if k != "fp"}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()[:32]


class Identity:
    """A private identity: signing and key-exchange keys, hybrid when the library allows it."""

    def __init__(self, ed, x, dsa=None, kem=None):
        self.ed, self.x, self.dsa, self.kem = ed, x, dsa, kem

    @property
    def hybrid(self) -> bool:
        return self.dsa is not None and self.kem is not None

    @classmethod
    def generate(cls, classical: bool = False) -> "Identity":
        ed25519, x25519, mldsa, mlkem = _need()
        if classical or mldsa is None:
            return cls(ed25519.Ed25519PrivateKey.generate(), x25519.X25519PrivateKey.generate())
        return cls(ed25519.Ed25519PrivateKey.generate(), x25519.X25519PrivateKey.generate(),
                   mldsa.MLDSA65PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate())

    # ---- storage ----
    def private_dict(self) -> dict:
        d = {"aios_identity": 1, "alg": ALG_HYBRID if self.hybrid else ALG_CLASSICAL,
             "ed25519": _b64(self.ed.private_bytes_raw()), "x25519": _b64(self.x.private_bytes_raw())}
        if self.hybrid:
            d["ml-dsa-65"] = _b64(self.dsa.private_bytes_raw())  # the 32-byte seed
            d["ml-kem-768"] = _b64(self.kem.private_bytes_raw())  # the 64-byte seed
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Identity":
        ed25519, x25519, mldsa, mlkem = _need()
        if not isinstance(d, dict) or d.get("aios_identity") != 1:
            raise PQError("not an AIOS identity file")
        ed = ed25519.Ed25519PrivateKey.from_private_bytes(_unb64(d.get("ed25519"), "ed25519 key"))
        x = x25519.X25519PrivateKey.from_private_bytes(_unb64(d.get("x25519"), "x25519 key"))
        if d.get("alg") == ALG_CLASSICAL:
            return cls(ed, x)
        if d.get("alg") != ALG_HYBRID:
            raise PQError(f"unknown identity algorithm {d.get('alg')!r}")
        if mldsa is None:
            raise PQError("this identity is post-quantum, but this cryptography has no ML-DSA/ML-KEM: "
                          "pip install -U 'cryptography>=48'")
        return cls(ed, x, mldsa.MLDSA65PrivateKey.from_seed_bytes(_unb64(d.get("ml-dsa-65"), "ml-dsa key")),
                   mlkem.MLKEM768PrivateKey.from_seed_bytes(_unb64(d.get("ml-kem-768"), "ml-kem key")))

    def save(self, path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(self.private_dict(), indent=1) + "\n").encode()
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite a key by accident
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return p

    @classmethod
    def load(cls, path) -> "Identity":
        try:
            d = json.loads(Path(path).read_text(encoding="utf-8"))
        except ValueError:
            raise PQError(f"{path} is not an AIOS identity file") from None
        return cls.from_dict(d)

    # ---- public side ----
    def public(self) -> dict:
        from cryptography.hazmat.primitives import serialization as s
        raw = (s.Encoding.Raw, s.PublicFormat.Raw)
        d = {"alg": ALG_HYBRID if self.hybrid else ALG_CLASSICAL,
             "ed25519": _b64(self.ed.public_key().public_bytes(*raw)),
             "x25519": _b64(self.x.public_key().public_bytes(*raw))}
        if self.hybrid:
            d["ml-dsa-65"] = _b64(self.dsa.public_key().public_bytes_raw())
            d["ml-kem-768"] = _b64(self.kem.public_key().public_bytes_raw())
        d["fp"] = fingerprint(d)
        return d

    @property
    def fp(self) -> str:
        return self.public()["fp"]

    def sign(self, msg: bytes) -> dict:
        sig = {"alg": "ml-dsa-65+ed25519" if self.hybrid else "ed25519", "fp": self.fp,
               "ed25519": _b64(self.ed.sign(_ctx(b"sig", msg)))}
        if self.hybrid:
            sig["ml-dsa-65"] = _b64(self.dsa.sign(_ctx(b"sig", msg)))
        return sig


def _ctx(label: bytes, msg: bytes) -> bytes:  # domain separation: a signature here is never valid elsewhere
    return _INFO + b"/" + label + b"\0" + msg


def check_public(pub) -> dict:
    """Validate a public identity dict (from a file or the network). -> it, with the fingerprint checked."""
    if not isinstance(pub, dict) or pub.get("alg") not in (ALG_HYBRID, ALG_CLASSICAL):
        raise PQError("not an AIOS public identity")
    if pub.get("fp") and pub["fp"] != fingerprint(pub):
        raise PQError("public identity does not match its fingerprint")
    for k in ("ed25519", "x25519") + (("ml-dsa-65", "ml-kem-768") if pub["alg"] == ALG_HYBRID else ()):
        _unb64(pub.get(k), k)
    return {**pub, "fp": fingerprint(pub)}


def load_public(path) -> dict:
    """A public identity file (`aios identity --export FILE`), or a private one (its public half)."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError:
        raise PQError(f"{path} is not an AIOS identity") from None
    if isinstance(d, dict) and d.get("aios_identity") == 1:
        return Identity.from_dict(d).public()
    return check_public(d)


def verify(pub: dict, msg: bytes, sig) -> None:
    """Raise PQError unless `sig` is a valid signature of `msg` by `pub`. A hybrid key needs both parts;
    a classical-only signature from a hybrid key is refused (no downgrade)."""
    ed25519, _, mldsa, _ = _need()
    pub = check_public(pub)
    if not isinstance(sig, dict):
        raise PQError("no signature")
    if sig.get("fp") != pub["fp"]:
        raise PQError("signed by a different key")
    from cryptography.exceptions import InvalidSignature
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(_unb64(pub["ed25519"], "ed25519 key")).verify(
            _unb64(sig.get("ed25519"), "ed25519 signature"), _ctx(b"sig", msg))
        if pub["alg"] == ALG_HYBRID:
            if mldsa is None:
                raise PQError("cannot check the ML-DSA half: pip install -U 'cryptography>=48'")
            mldsa.MLDSA65PublicKey.from_public_bytes(_unb64(pub["ml-dsa-65"], "ml-dsa key")).verify(
                _unb64(sig.get("ml-dsa-65"), "ml-dsa signature"), _ctx(b"sig", msg))
    except (InvalidSignature, ValueError):
        raise PQError("bad signature") from None


# ---- hybrid key exchange + AEAD ----

def _kdf(secret: bytes, transcript: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(hashes.SHA256(), 32, salt=None, info=_INFO + b"/kem\0" + transcript).derive(secret)


def _aead(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key)


def seal(pub: dict, plaintext: bytes, aad: bytes = b"") -> tuple[dict, bytes]:
    """Encrypt to a public identity. -> (envelope, key) where key also answers the sender (`seal_reply`)."""
    _, x25519, _, mlkem = _need()
    pub = check_public(pub)
    eph = x25519.X25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization as s
    eph_pub = eph.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    ss = eph.exchange(x25519.X25519PublicKey.from_public_bytes(_unb64(pub["x25519"], "x25519 key")))
    env = {"v": 1, "to": pub["fp"], "x25519": _b64(eph_pub)}
    transcript = eph_pub + _unb64(pub["x25519"], "x25519 key")
    if pub["alg"] == ALG_HYBRID:
        if mlkem is None:
            raise PQError("the recipient uses ML-KEM, this cryptography does not: pip install -U 'cryptography>=48'")
        kpub = _unb64(pub["ml-kem-768"], "ml-kem key")
        ss_pq, ct = mlkem.MLKEM768PublicKey.from_public_bytes(kpub).encapsulate()
        ss = ss_pq + ss  # the PQ secret first, as in X25519MLKEM768
        transcript += ct + kpub
        env["ml-kem-768"] = _b64(ct)
    key = _kdf(ss, transcript)
    nonce = secrets.token_bytes(12)
    env["nonce"], env["ct"] = _b64(nonce), _b64(_aead(key).encrypt(nonce, plaintext, b"req\0" + aad))
    return env, key


def open_sealed(ident: Identity, env, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Decrypt an envelope made by seal() for `ident`. -> (plaintext, key for seal_reply)."""
    _, x25519, _, _ = _need()
    if not isinstance(env, dict) or env.get("v") != 1:
        raise PQError("not an AIOS envelope")
    if env.get("to") != ident.fp:
        raise PQError("sealed to a different key")
    eph_pub = _unb64(env.get("x25519"), "x25519 share")
    from cryptography.hazmat.primitives import serialization as s
    my_x = ident.x.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    try:
        ss = ident.x.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
        transcript = eph_pub + my_x
        if ident.hybrid:
            ct = _unb64(env.get("ml-kem-768"), "ml-kem ciphertext")
            ss = ident.kem.decapsulate(ct) + ss
            transcript += ct + ident.kem.public_key().public_bytes_raw()
        key = _kdf(ss, transcript)
        pt = _aead(key).decrypt(_unb64(env.get("nonce"), "nonce"), _unb64(env.get("ct"), "ciphertext"),
                                b"req\0" + aad)
    except PQError:
        raise
    except Exception:  # noqa: BLE001 - InvalidTag, bad lengths: all the same to the caller
        raise PQError("envelope does not decrypt") from None
    return pt, key


def seal_reply(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict:
    nonce = secrets.token_bytes(12)
    return {"v": 1, "reply": True, "nonce": _b64(nonce),
            "ct": _b64(_aead(key).encrypt(nonce, plaintext, b"rep\0" + aad))}


def open_reply(key: bytes, env, aad: bytes = b"") -> bytes:
    if not isinstance(env, dict) or env.get("v") != 1 or not env.get("reply"):
        raise PQError("not an AIOS reply envelope")
    try:
        return _aead(key).decrypt(_unb64(env.get("nonce"), "nonce"), _unb64(env.get("ct"), "ciphertext"),
                                  b"rep\0" + aad)
    except PQError:
        raise
    except Exception:  # noqa: BLE001
        raise PQError("reply does not decrypt") from None


# ---- the home's identity ----

def identity_path(home) -> Path:
    return Path(home) / IDENTITY_FILE


def home_identity(home, create: bool = False) -> Identity | None:
    """The identity kept in an AIOS home; None when there is none (and not create) or no crypto."""
    p = identity_path(home)
    if p.exists():
        return Identity.load(p)
    if not create or not level():
        return None
    ident = Identity.generate()
    try:
        ident.save(p)
    except FileExistsError:  # made by another process meanwhile
        return Identity.load(p)
    return ident
