"""Sealed, signed backups of an AIOS home's database (memory, conversations, audit, approvals, ...).

    python aios.py backup --home ~/aios-data --out /mnt/offsite/aios-2026-12-16.aiosbak [--to friend.pub]
    python aios.py restore /mnt/offsite/aios-2026-12-16.aiosbak --home ~/aios-data [--dry-run] [--force]

aios.db holds everything an agent remembers and did: notes, saved conversations, the audit log,
approvals, file versions kept for `aios undo`. A backup is usually stored somewhere else (a NAS, a
cloud drive), which is exactly where "harvest now, decrypt later" applies: a copy taken today can
be kept until a quantum computer breaks today's public-key crypto. So a backup is:

- a consistent snapshot (SQLite's online backup, safe while the daemon runs), compressed;
- encrypted with a fresh random 256-bit file key (ChaCha20-Poly1305, in 1 MiB chunks whose nonces
  count up and mark the last one, so chunks cannot be dropped, reordered or cut off);
- that file key sealed with ML-KEM-768+X25519 (aios_pqc.seal) to this home's identity and to every
  --to public identity (a second machine, a recovery key kept offline);
- signed with this home's identity (ML-DSA-65+Ed25519): the header, the envelopes and the SHA-256
  of the database inside. `restore` checks the signature before it decrypts anything, then the
  digest and SQLite's integrity check before it puts the file in place.

The identity key (identity.key) is never put in a backup: without it (or the --to recipient's key)
the backup cannot be opened, so keep a copy of identity.key somewhere safe and separate.

Needs the optional `cryptography` package (aios-os[pqc]); with cryptography older than 48 the same
format works with a classical (Ed25519/X25519) identity. Without it, `backup` refuses rather than
writing the database out in the clear.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import struct
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

import aios_pqc

FORMAT = 1
MAGIC = "aios_backup"
CHUNK = 1 << 20  # plaintext bytes per encrypted chunk
MAX_HEADER = 1 << 20  # a header line longer than this is not ours
_AAD = b"aios-backup-v1"
SUFFIX = ".aiosbak"


class BackupError(Exception):
    pass


def _canon(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def statement(header: dict) -> bytes:
    """What the signature covers: the whole header except the signature itself."""
    return b"aios-backup\0" + _canon({k: v for k, v in header.items() if k != "sig"})


def _nonce(i: int, last: bool) -> bytes:
    return i.to_bytes(11, "big") + (b"\1" if last else b"\0")


def _snapshot(db_path: Path, dest: Path):
    src = sqlite3.connect(db_path)
    try:
        out = sqlite3.connect(dest)
        try:
            src.backup(out)
        finally:
            out.close()
    finally:
        src.close()


def _sha256(path: Path) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while b := f.read(CHUNK):
            h.update(b)
            n += len(b)
    return h.hexdigest(), n


def _identity(home: Path) -> aios_pqc.Identity:
    if not aios_pqc.level():
        raise BackupError("sealed backups need the cryptography package (" + aios_pqc.describe() + "); "
                          "AIOS does not write aios.db out in the clear")
    ident = aios_pqc.home_identity(home)
    if ident is None:
        raise BackupError(f"no identity in {home}: run `aios identity --init --home {home}` first, and keep "
                          "a copy of identity.key apart from the backups (it is what opens them)")
    return ident


def create(home, out, recipients: list[dict] | None = None, now: datetime | None = None) -> dict:
    """Write a sealed, signed backup of HOME/aios.db to `out`. -> the header."""
    home = Path(home).resolve()
    db_path = home / "aios.db"
    if not db_path.is_file():
        raise BackupError(f"no aios.db in {home}")
    ident = _identity(home)
    pubs = {ident.fp: ident.public()}
    for p in recipients or []:
        p = aios_pqc.check_public(p)
        pubs.setdefault(p["fp"], p)
    out = Path(out)
    file_key = os.urandom(32)
    with tempfile.TemporaryDirectory(prefix="aios-backup-") as tmp:  # owner-only (0700)
        snap = Path(tmp) / "aios.db"
        _snapshot(db_path, snap)
        digest, size = _sha256(snap)
        header = {MAGIC: FORMAT, "alg": "chacha20-poly1305/zlib", "chunk": CHUNK,
                  "created": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
                  "db_sha256": digest, "db_size": size,
                  "keys": [aios_pqc.seal(p, file_key, _AAD)[0] for p in pubs.values()],
                  "signer": ident.public()}
        header["sig"] = ident.sign(statement(header))
        head = _canon(header) + b"\n"
        aad = hashlib.sha256(head).digest()  # every chunk is bound to this header
        aead = aios_pqc._aead(file_key)
        part = out.with_name(out.name + ".part")
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f, open(snap, "rb") as src:
                f.write(head)
                i, block = 0, src.read(CHUNK)
                while True:
                    nxt = src.read(CHUNK)
                    ct = aead.encrypt(_nonce(i, not nxt), zlib.compress(block, 6), aad)
                    f.write(struct.pack(">I", len(ct)) + ct)
                    if not nxt:
                        break
                    i, block = i + 1, nxt
            os.replace(part, out)
        except BaseException:
            part.unlink(missing_ok=True)
            raise
    return header


def read_header(f) -> tuple[dict, bytes]:
    line = f.readline(MAX_HEADER)
    if not line.endswith(b"\n"):
        raise BackupError("not an AIOS backup (no header)")
    try:
        header = json.loads(line)
    except ValueError:
        raise BackupError("not an AIOS backup (bad header)") from None
    if not isinstance(header, dict) or header.get(MAGIC) != FORMAT:
        raise BackupError("not an AIOS backup (or a newer format)")
    return header, line


def _chunks(f, aead, aad: bytes):
    i, last = 0, False
    while not last:
        n = f.read(4)
        if len(n) != 4:
            raise BackupError("backup is cut off")
        (length,) = struct.unpack(">I", n)
        if length > 2 * CHUNK:
            raise BackupError("backup is damaged (oversized chunk)")
        ct = f.read(length)
        if len(ct) != length:
            raise BackupError("backup is cut off")
        for flag in (False, True):  # the writer marks the last chunk in its nonce
            try:
                pt = aead.decrypt(_nonce(i, flag), ct, aad)
                last = flag
                break
            except Exception:  # noqa: BLE001 - InvalidTag
                pt = None
        if pt is None:
            raise BackupError(f"chunk {i} does not decrypt: the backup was changed or damaged")
        yield zlib.decompress(pt)
        i += 1
    if f.read(1):
        raise BackupError("backup has data after its last chunk")


def restore(path, home, signer: dict | None = None, force: bool = False, dry_run: bool = False) -> dict:
    """Check and open the backup at `path` with HOME's identity and put it in place as HOME/aios.db.
    signer: the public identity that must have made it (default: HOME's own identity).
    -> {"header", "restored" (path or None), "kept" (the previous aios.db moved aside, or None)}."""
    home = Path(home).resolve()
    ident = _identity(home)
    with open(path, "rb") as f:
        header, line = read_header(f)
        want = aios_pqc.check_public(signer) if signer else ident.public()
        try:
            got = aios_pqc.check_public(header.get("signer"))
        except aios_pqc.PQError:
            raise BackupError("backup names no valid signer") from None
        if got["fp"] != want["fp"]:
            raise BackupError(f"backup was signed by {got['fp']}, not {want['fp']}"
                              + ("" if signer else " (pass --signer with its public identity if you trust it)"))
        try:
            aios_pqc.verify(want, statement(header), header.get("sig"))
        except aios_pqc.PQError as e:
            raise BackupError(f"signature: {e}") from None
        env = next((k for k in header.get("keys") or [] if isinstance(k, dict) and k.get("to") == ident.fp), None)
        if env is None:
            raise BackupError(f"backup is not sealed to this home's identity ({ident.fp})")
        try:
            file_key, _ = aios_pqc.open_sealed(ident, env, _AAD)
        except aios_pqc.PQError as e:
            raise BackupError(str(e)) from None
        aead = aios_pqc._aead(file_key)
        aad = hashlib.sha256(line).digest()
        target = home / "aios.db"
        if target.exists() and not (force or dry_run):
            raise BackupError(f"{target} exists: restore with --force (it is kept beside as aios.db.before-restore-*)")
        home.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".aios-restore-", dir=home)  # 0600, same disk for the rename
        tmp = Path(tmp)
        try:
            h = hashlib.sha256()
            with os.fdopen(fd, "wb") as out:
                for block in _chunks(f, aead, aad):
                    h.update(block)
                    out.write(block)
            if h.hexdigest() != header.get("db_sha256"):
                raise BackupError("database inside does not match the signed digest")
            con = sqlite3.connect(tmp)
            try:
                ok = con.execute("PRAGMA integrity_check").fetchone()[0]
            finally:
                con.close()
            if ok != "ok":
                raise BackupError(f"database inside fails SQLite's integrity check: {ok}")
            if dry_run:
                return {"header": header, "restored": None, "kept": None}
            kept = None
            if target.exists():
                kept = home / f"aios.db.before-restore-{datetime.now():%Y%m%d-%H%M%S}"
                os.replace(target, kept)
                for side in ("-wal", "-shm"):  # stale WAL files must not be replayed into the restored db
                    Path(str(target) + side).unlink(missing_ok=True)
            os.replace(tmp, target)
            return {"header": header, "restored": target, "kept": kept}
        finally:
            tmp.unlink(missing_ok=True)


# ---- command line ----

def add_parser(sub):
    b = sub.add_parser("backup", help="sealed, signed backup of aios.db (post-quantum: ML-KEM-768+X25519, "
                                      "ML-DSA-65+Ed25519)")
    b.add_argument("--home", default=".", help="folder holding aios.db and identity.key")
    b.add_argument("--out", help=f"backup file (default: aios-YYYYmmdd-HHMMSS{SUFFIX} in the current folder)")
    b.add_argument("--to", action="append", default=[], metavar="PUB",
                   help="also seal it to this public identity (`aios identity --export`), e.g. a second "
                        "machine or an offline recovery key; repeatable")
    r = sub.add_parser("restore", help="check and restore a backup made by `aios backup`")
    r.add_argument("file", help="the backup file")
    r.add_argument("--home", default=".", help="folder to restore aios.db into (its identity opens the backup)")
    r.add_argument("--signer", metavar="PUB", help="public identity that must have made the backup "
                   "(default: this home's own)")
    r.add_argument("--force", action="store_true", help="replace an existing aios.db (kept beside it)")
    r.add_argument("--dry-run", action="store_true", help="check signature, decryption and integrity only")


def main(a) -> int:
    try:
        if a.cmd == "backup":
            out = a.out or f"aios-{datetime.now():%Y%m%d-%H%M%S}{SUFFIX}"
            h = create(a.home, out, [aios_pqc.load_public(p) for p in a.to])
            print(f"backup written to {out}: {h['db_size']} bytes of aios.db, signed by {h['signer']['fp']}, "
                  f"sealed to {len(h['keys'])} key(s) ({h['signer']['alg']})")
            print("keep identity.key apart from the backups: it is what opens them")
            return 0
        res = restore(a.file, a.home, aios_pqc.load_public(a.signer) if a.signer else None, a.force, a.dry_run)
        h = res["header"]
        if a.dry_run:
            print(f"ok: signed by {h['signer']['fp']} on {h['created']}, {h['db_size']} bytes, integrity ok")
        else:
            print(f"restored {res['restored']} from the backup of {h['created']}"
                  + (f"; the previous one is kept as {res['kept']}" if res["kept"] else ""))
        return 0
    except (OSError, BackupError, aios_pqc.PQError, sqlite3.Error) as e:
        print(f"{a.cmd}: {e}")
        return 2
