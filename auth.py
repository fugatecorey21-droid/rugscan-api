"""Tiered API-key authentication for RugScan Solana Token Safety API.

Supports:
- Hashed keys (SHA-256) in /workspace/rugscan-api/data/api_keys.json (mode 0600)
- Stateless env-var keys via RUGSCAN_API_KEYS="label:tier:rawkey,label2:tier2:rawkey2"
- Constant-time comparison via hmac.compare_digest
- X-API-Key header (primary, wired to Swagger /docs Authorize) and Authorization: Bearer <key>
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_KEYS_FILE = os.path.join(HERE, "data", "api_keys.json")
DEFAULT_ISSUED_DIR = os.path.join(HERE, "data", "issued_keys")

TIERS: dict[str, dict[str, int]] = {
    "free": {"per_minute": 10, "per_day": 200},
    "partner": {"per_minute": 60, "per_day": 5_000},
    "admin": {"per_minute": 120, "per_day": 50_000},
}

_file_lock = threading.Lock()

api_key_header_scheme = APIKeyHeader(
    name="X-API-Key",
    scheme_name="X-API-Key",
    description="RugScan API key (obtain via manage_keys.py or partner onboarding).",
    auto_error=False,
)
bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class KeyPrincipal:
    key_id: str
    label: str
    tier: str
    per_minute: int
    per_day: int
    source: str  # "file" | "env"


def get_keys_file_path() -> str:
    return os.environ.get("RUGSCAN_API_KEYS_FILE", DEFAULT_KEYS_FILE)


def get_issued_dir_path() -> str:
    return os.environ.get("RUGSCAN_ISSUED_KEYS_DIR", DEFAULT_ISSUED_DIR)


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _chmod_600(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _load_file_records(keys_file: Optional[str] = None) -> list[dict[str, Any]]:
    path = keys_file or get_keys_file_path()
    try:
        if not os.path.isfile(path):
            return []
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("keys"), list):
            return data["keys"]
    except Exception:
        pass
    return []


def _save_file_records(records: list[dict[str, Any]], keys_file: Optional[str] = None) -> None:
    path = keys_file or get_keys_file_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"keys": records}, f, indent=2, ensure_ascii=False)
    _chmod_600(tmp)
    os.replace(tmp, path)
    _chmod_600(path)


def _load_env_records() -> list[dict[str, Any]]:
    raw_env = os.environ.get("RUGSCAN_API_KEYS", "").strip()
    if not raw_env:
        return []
    out: list[dict[str, Any]] = []
    for idx, chunk in enumerate(raw_env.split(","), 1):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split(":", 2)
        if len(parts) != 3:
            continue
        label, tier, raw_key = parts[0].strip(), parts[1].strip().lower(), parts[2].strip()
        if tier not in TIERS or not raw_key:
            continue
        out.append({
            "id": f"env-{idx}-{label}",
            "label": label or f"env-{idx}",
            "tier": tier,
            "sha256": hash_api_key(raw_key),
            "active": True,
            "source": "env",
        })
    return out


def verify_api_key(raw_key: str, keys_file: Optional[str] = None) -> Optional[KeyPrincipal]:
    """Constant-time verification against hashed file keys and RUGSCAN_API_KEYS env var."""
    if not raw_key or not isinstance(raw_key, str):
        return None
    candidate_hash = hash_api_key(raw_key.strip())

    # Check file-backed keys
    with _file_lock:
        file_recs = _load_file_records(keys_file)
    for rec in file_recs:
        if not rec.get("active", True):
            continue
        stored_hash = str(rec.get("sha256") or "")
        if stored_hash and hmac.compare_digest(candidate_hash, stored_hash):
            tier = str(rec.get("tier") or "free").lower()
            limits = TIERS.get(tier, TIERS["free"])
            return KeyPrincipal(
                key_id=str(rec.get("id") or "unknown"),
                label=str(rec.get("label") or ""),
                tier=tier if tier in TIERS else "free",
                per_minute=limits["per_minute"],
                per_day=limits["per_day"],
                source="file",
            )

    # Check stateless env-var keys
    for rec in _load_env_records():
        stored_hash = str(rec.get("sha256") or "")
        if stored_hash and hmac.compare_digest(candidate_hash, stored_hash):
            tier = rec["tier"]
            limits = TIERS[tier]
            return KeyPrincipal(
                key_id=rec["id"],
                label=rec["label"],
                tier=tier,
                per_minute=limits["per_minute"],
                per_day=limits["per_day"],
                source="env",
            )

    return None


def create_api_key(
    label: str,
    tier: str = "partner",
    *,
    keys_file: Optional[str] = None,
    issued_dir: Optional[str] = None,
) -> tuple[dict[str, Any], str]:
    """Create a new API key, store only SHA-256 in api_keys.json, write raw key to chmod-0600 file.

    Returns (metadata_dict, raw_key_file_path). Never returns or logs the raw key.
    """
    tier = tier.lower().strip()
    if tier not in TIERS:
        raise ValueError(f"Invalid tier {tier!r}. Must be one of {sorted(TIERS)}")
    label = label.strip()
    if not label:
        raise ValueError("label must be non-empty")

    key_id = f"key_{secrets.token_hex(6)}"
    raw_key = f"rgs_{tier}_{secrets.token_urlsafe(32)}"
    digest = hash_api_key(raw_key)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

    record = {
        "id": key_id,
        "label": label,
        "tier": tier,
        "sha256": digest,
        "active": True,
        "created_at_utc": now_iso,
    }

    with _file_lock:
        records = _load_file_records(keys_file)
        records.append(record)
        _save_file_records(records, keys_file)

    out_dir = issued_dir or get_issued_dir_path()
    os.makedirs(out_dir, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass

    key_path = os.path.join(out_dir, f"{key_id}.key")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(raw_key + "\n")
    _chmod_600(key_path)

    meta = {
        "id": key_id,
        "label": label,
        "tier": tier,
        "active": True,
        "created_at_utc": now_iso,
        "limits": TIERS[tier],
    }
    return meta, key_path


def list_api_keys(keys_file: Optional[str] = None) -> list[dict[str, Any]]:
    with _file_lock:
        records = _load_file_records(keys_file)
    return [
        {
            "id": r.get("id"),
            "label": r.get("label"),
            "tier": r.get("tier"),
            "active": bool(r.get("active", True)),
            "created_at_utc": r.get("created_at_utc"),
        }
        for r in records
    ]


def revoke_api_key(key_id: str, keys_file: Optional[str] = None) -> bool:
    with _file_lock:
        records = _load_file_records(keys_file)
        found = False
        for r in records:
            if r.get("id") == key_id:
                r["active"] = False
                r["revoked_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
                found = True
                break
        if found:
            _save_file_records(records, keys_file)
        return found


def extract_api_key(
    x_api_key: Optional[str] = Security(api_key_header_scheme),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> Optional[str]:
    if x_api_key:
        return x_api_key.strip()
    if bearer and bearer.credentials:
        return bearer.credentials.strip()
    return None


def require_api_key(
    raw_key: Optional[str] = Depends(extract_api_key),
) -> KeyPrincipal:
    if not raw_key:
        raise HTTPException(
            status_code=401,
            detail="Missing API key. Provide X-API-Key header or Authorization: Bearer <key>.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    principal = verify_api_key(raw_key)
    if principal is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal
