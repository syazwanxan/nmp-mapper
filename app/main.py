from pathlib import Path

from pydantic import BaseModel
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.services.scanner import parse_communities, scan_network, test_snmp_profile
from app.services.storage import (
    build_inventory,
    load_scans,
    load_snmp_profiles,
    save_scan,
    save_snmp_profile,
)
from app.services.topology import build_topology

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="Py Network Mapper Xanderia", version="0.1.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class SnmpProfileIn(BaseModel):
    name: str
    communities: str


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/scan")
def api_scan(
    network: str = "192.168.1.0/24",
    snmp: bool = False,
    communities: str = "public",
    profile: str | None = None,
) -> dict:
    selected_communities = communities
    if profile:
        for saved_profile in load_snmp_profiles():
            if saved_profile["name"] == profile:
                selected_communities = saved_profile["communities"]
                break

    devices, metadata = scan_network(
        network=network,
        enable_snmp=snmp,
        communities=parse_communities(selected_communities),
    )
    topology = build_topology(devices)
    payload = {
        "network": network,
        "devices": devices,
        "topology": topology,
        "metadata": metadata,
    }
    saved = save_scan(payload)
    payload["saved_scan"] = {
        "timestamp": saved["timestamp"],
        "device_count": saved["device_count"],
        "edge_count": saved["edge_count"],
    }
    payload["selected_profile"] = profile
    return payload


@app.get("/api/history")
def api_history(limit: int = 10) -> dict:
    scans = load_scans()
    bounded_limit = max(1, min(limit, 25))
    return {"history": scans[:bounded_limit]}


@app.get("/api/inventory")
def api_inventory() -> dict:
    return build_inventory(load_scans())


@app.get("/api/snmp-profiles")
def api_snmp_profiles() -> dict:
    return {"profiles": load_snmp_profiles()}


@app.post("/api/snmp-profiles")
def api_save_snmp_profile(profile: SnmpProfileIn) -> dict:
    return {"profiles": save_snmp_profile(profile.name.strip(), profile.communities.strip())}


@app.get("/api/snmp-test")
def api_snmp_test(
    network: str = "192.168.1.0/24",
    communities: str = "public",
    profile: str | None = None,
) -> dict:
    selected_communities = communities
    if profile:
        for saved_profile in load_snmp_profiles():
            if saved_profile["name"] == profile:
                selected_communities = saved_profile["communities"]
                break

    result = test_snmp_profile(
        network=network,
        communities=parse_communities(selected_communities),
    )
    result["selected_profile"] = profile
    return result


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")
