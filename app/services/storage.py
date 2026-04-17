from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
SCANS_FILE = DATA_DIR / "scans.json"
SNMP_PROFILES_FILE = DATA_DIR / "snmp_profiles.json"
MAX_SCANS = 25


def save_scan(payload: dict) -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    scans = load_scans()

    record = {
        "timestamp": datetime.now(UTC).isoformat(),
        "network": payload["network"],
        "device_count": len(payload.get("devices", [])),
        "edge_count": len(payload.get("topology", {}).get("edges", [])),
        "mode": payload.get("topology", {}).get("summary", {}).get("mode", "inferred"),
        "snmp_enabled": payload.get("metadata", {}).get("snmp", {}).get("enabled", False),
        "devices": [_device_snapshot(device) for device in payload.get("devices", [])],
        "metadata": {
            "scanner": payload.get("metadata", {}).get("scanner"),
            "snmp": payload.get("metadata", {}).get("snmp", {}),
        },
    }

    scans.insert(0, record)
    trimmed = scans[:MAX_SCANS]
    SCANS_FILE.write_text(json.dumps(trimmed, indent=2), encoding="utf-8")
    return record


def load_scans() -> list[dict]:
    if not SCANS_FILE.exists():
        return []

    try:
        data = json.loads(SCANS_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []

    return data if isinstance(data, list) else []


def build_inventory(scans: list[dict]) -> dict:
    latest = scans[0] if scans else None
    devices = latest.get("devices", []) if latest else []
    type_counts = Counter(device.get("device_type", "device") for device in devices)
    vendor_counts = Counter(device.get("vendor") or "Unknown" for device in devices)

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "total_scans": len(scans),
        "latest_scan": {
            "timestamp": latest.get("timestamp"),
            "network": latest.get("network"),
            "device_count": latest.get("device_count"),
            "edge_count": latest.get("edge_count"),
            "mode": latest.get("mode"),
        }
        if latest
        else None,
        "device_type_counts": dict(sorted(type_counts.items())),
        "top_vendors": dict(vendor_counts.most_common(8)),
        "devices": devices,
    }


def load_snmp_profiles() -> list[dict]:
    if not SNMP_PROFILES_FILE.exists():
        return [{"name": "default-public", "communities": "public"}]

    try:
        data = json.loads(SNMP_PROFILES_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return [{"name": "default-public", "communities": "public"}]

    if not isinstance(data, list):
        return [{"name": "default-public", "communities": "public"}]

    profiles = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        communities = str(item.get("communities", "")).strip()
        if name and communities:
            profiles.append({"name": name, "communities": communities})

    return profiles or [{"name": "default-public", "communities": "public"}]


def save_snmp_profile(name: str, communities: str) -> list[dict]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    profiles = load_snmp_profiles()
    filtered = [profile for profile in profiles if profile["name"] != name]
    filtered.insert(0, {"name": name, "communities": communities})
    SNMP_PROFILES_FILE.write_text(json.dumps(filtered, indent=2), encoding="utf-8")
    return filtered


def _device_snapshot(device: dict) -> dict:
    return {
        "id": device.get("id"),
        "label": device.get("label"),
        "ip": device.get("ip"),
        "mac": device.get("mac"),
        "vendor": device.get("vendor"),
        "device_type": device.get("device_type"),
        "source": device.get("source"),
        "hostname": device.get("hostname"),
        "snmp_responsive": device.get("snmp", {}).get("responsive", False),
    }
