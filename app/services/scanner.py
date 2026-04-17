from __future__ import annotations

import os
import shutil
import socket
import subprocess
from functools import lru_cache
from pathlib import Path


SNMP_OIDS = {
    "sys_name": "1.3.6.1.2.1.1.5.0",
    "sys_descr": "1.3.6.1.2.1.1.1.0",
    "sys_object_id": "1.3.6.1.2.1.1.2.0",
    "lldp_rem_sys_name": "1.0.8802.1.1.2.1.4.1.1.9",
    "lldp_rem_port_desc": "1.0.8802.1.1.2.1.4.1.1.8",
    "lldp_rem_port_id": "1.0.8802.1.1.2.1.4.1.1.7",
    "cdp_cache_device_id": "1.3.6.1.4.1.9.9.23.1.2.1.1.6",
    "cdp_cache_device_port": "1.3.6.1.4.1.9.9.23.1.2.1.1.7",
    "cdp_cache_platform": "1.3.6.1.4.1.9.9.23.1.2.1.1.8",
    "bridge_fdb_port": "1.3.6.1.2.1.17.4.3.1.2",
    "bridge_base_port_ifindex": "1.3.6.1.2.1.17.1.4.1.2",
    "if_name": "1.3.6.1.2.1.31.1.1.1.1",
    "if_descr": "1.3.6.1.2.1.2.2.1.2",
}


def scan_network(
    network: str,
    enable_snmp: bool = False,
    communities: list[str] | None = None,
) -> tuple[list[dict], dict]:
    if shutil.which("nmap"):
        devices = _scan_with_nmap(network)
        _merge_arp_cache_details(devices)
        _enrich_discovered_names(devices)
        metadata = {"scanner": "nmap", "nmap_installed": True}
    else:
        devices = _scan_from_arp_cache()
        metadata = {
            "scanner": "arp-cache",
            "nmap_installed": False,
            "warning": "nmap is not installed yet; showing devices from the local ARP cache only.",
        }

    selected_communities = communities or parse_communities(os.getenv("XANDERIA_SNMP_COMMUNITIES", "public"))
    snmp_metadata = {
        "enabled": enable_snmp,
        "configured_communities": len(selected_communities),
        "package_available": _snmp_package_available(),
        "responsive_devices": 0,
        "lldp_capable_devices": 0,
        "lldp_neighbors": 0,
        "cdp_capable_devices": 0,
        "cdp_neighbors": 0,
        "bridge_capable_devices": 0,
        "bridge_mac_entries": 0,
    }

    if enable_snmp and snmp_metadata["package_available"]:
        _enrich_devices_with_snmp(devices, selected_communities, snmp_metadata)
    elif enable_snmp and not snmp_metadata["package_available"]:
        metadata["warning"] = "SNMP was requested, but pysnmp is not installed in the active environment."

    metadata["snmp"] = snmp_metadata
    return devices, metadata


def test_snmp_profile(network: str, communities: list[str]) -> dict:
    devices, _ = scan_network(network=network, enable_snmp=True, communities=communities)
    results = []

    for device in devices:
        snmp = device.get("snmp", {})
        if snmp.get("responsive"):
            status = "working"
        elif device.get("hostname") and device.get("name_source") != "ip-fallback":
            status = "resolved-name-only"
        else:
            status = "no-response"

        results.append(
            {
                "ip": device.get("ip"),
                "label": device.get("label"),
                "device_type": device.get("device_type"),
                "status": status,
                "sys_name": snmp.get("sys_name"),
                "sys_descr": snmp.get("sys_descr"),
                "community": snmp.get("community"),
            }
        )

    return {
        "network": network,
        "results": results,
        "working": sum(1 for result in results if result["status"] == "working"),
        "tested": len(results),
    }


def parse_communities(raw_value: str | None) -> list[str]:
    if not raw_value:
        return ["public"]

    values = [value.strip() for value in raw_value.split(",")]
    return [value for value in values if value] or ["public"]


def _scan_with_nmap(network: str) -> list[dict]:
    command = ["nmap", "-sn", "-oX", "-", network]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)

    if completed.returncode != 0:
        raise RuntimeError(f"nmap scan failed: {completed.stderr.strip()}")

    return _parse_nmap_xml(completed.stdout)


def _parse_nmap_xml(xml_payload: str) -> list[dict]:
    import xml.etree.ElementTree as xml

    root = xml.fromstring(xml_payload)
    devices: list[dict] = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.attrib.get("state") != "up":
            continue

        ip_address = None
        mac_address = None
        vendor = None

        for address in host.findall("address"):
            addr_type = address.attrib.get("addrtype")
            if addr_type == "ipv4":
                ip_address = address.attrib.get("addr")
            elif addr_type == "mac":
                mac_address = address.attrib.get("addr")
                vendor = address.attrib.get("vendor")

        hostname = ""
        hostname_node = host.find("hostnames/hostname")
        if hostname_node is not None:
            hostname = hostname_node.attrib.get("name", "")

        if not ip_address:
            continue

        devices.append(
            {
                "id": ip_address,
                "ip": ip_address,
                "hostname": hostname,
                "label": hostname or ip_address,
                "name_source": "nmap" if hostname else "ip-fallback",
                "mac": _normalize_mac(mac_address),
                "vendor": vendor or _lookup_vendor_from_mac(mac_address),
                "mac_details": _describe_mac(mac_address),
                "device_type": _infer_device_type(hostname, vendor),
                "source": "nmap",
                "snmp": {"enabled": False, "responsive": False},
            }
        )
        devices[-1]["mobility"] = _infer_mobile_hint(devices[-1])

    return devices


def _scan_from_arp_cache() -> list[dict]:
    devices: list[dict] = []

    for ip_address, entry in _read_arp_cache().items():
        mac_address = entry.get("mac")
        interface = entry.get("interface")
        hostname = _discover_best_name(ip_address)
        devices.append(
            {
                "id": ip_address,
                "ip": ip_address,
                "hostname": hostname,
                "label": hostname or ip_address,
                "name_source": "resolver" if hostname else "ip-fallback",
                "mac": mac_address,
                "vendor": _lookup_vendor_from_mac(mac_address),
                "mac_details": _describe_mac(mac_address),
                "device_type": _infer_device_type(hostname, interface),
                "source": "arp-cache",
                "snmp": {"enabled": False, "responsive": False},
            }
        )
        devices[-1]["mobility"] = _infer_mobile_hint(devices[-1])

    return devices


def _merge_arp_cache_details(devices: list[dict]) -> None:
    arp_entries = _read_arp_cache()
    for device in devices:
        entry = arp_entries.get(device["ip"])
        if not entry:
            continue

        mac_was_missing = not device.get("mac")
        if not device.get("mac"):
            device["mac"] = entry.get("mac")
        if mac_was_missing or not device.get("mac_details"):
            device["mac_details"] = _describe_mac(device.get("mac"))
        if not device.get("vendor") and entry.get("vendor"):
            device["vendor"] = entry.get("vendor")
        if not device.get("vendor"):
            device["vendor"] = _lookup_vendor_from_mac(device.get("mac"))
        if device.get("device_type") == "device":
            device["device_type"] = _infer_device_type(device.get("hostname"), entry.get("interface"))
        device["mobility"] = _infer_mobile_hint(device)


def _read_arp_cache() -> dict[str, dict]:
    arp_path = Path("/proc/net/arp")
    if not arp_path.exists():
        return {}

    entries: dict[str, dict] = {}
    rows = arp_path.read_text(encoding="utf-8").splitlines()[1:]
    for row in rows:
        columns = row.split()
        if len(columns) < 6:
            continue

        ip_address, _, _, mac_address, _, interface = columns[:6]
        if not mac_address or mac_address == "00:00:00:00:00:00":
            continue

        entries[ip_address] = {
            "mac": mac_address.lower(),
            "interface": interface,
            "vendor": _lookup_vendor_from_mac(mac_address),
        }

    return entries


def _safe_reverse_lookup(ip_address: str) -> str:
    try:
        return socket.gethostbyaddr(ip_address)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _safe_getent_lookup(ip_address: str) -> str:
    if not shutil.which("getent"):
        return ""

    completed = subprocess.run(
        ["getent", "hosts", ip_address],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return ""

    parts = completed.stdout.strip().split()
    if len(parts) < 2:
        return ""
    return parts[1]


def _safe_avahi_lookup(ip_address: str) -> str:
    if not shutil.which("avahi-resolve-address"):
        return ""

    completed = subprocess.run(
        ["avahi-resolve-address", ip_address],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return ""

    parts = completed.stdout.strip().split(maxsplit=1)
    if len(parts) != 2:
        return ""
    return parts[1]


def _discover_best_name(ip_address: str) -> str:
    for resolver in (_safe_reverse_lookup, _safe_getent_lookup, _safe_avahi_lookup):
        candidate = resolver(ip_address).strip()
        if candidate:
            return candidate
    return ""


def _enrich_discovered_names(devices: list[dict]) -> None:
    dhcp_hints = _load_dhcp_name_hints()
    for device in devices:
        discovered_name = dhcp_hints.get(device["ip"]) or _discover_best_name(device["ip"])
        if not discovered_name:
            continue

        if not device.get("hostname"):
            device["hostname"] = discovered_name
            device["name_source"] = "dhcp" if device["ip"] in dhcp_hints else "resolver"
        if not device.get("label") or device.get("label") == device.get("ip"):
            device["label"] = discovered_name
            device["name_source"] = "dhcp" if device["ip"] in dhcp_hints else "resolver"


def _load_dhcp_name_hints() -> dict[str, str]:
    hints: dict[str, str] = {}
    for lease_path in _candidate_dhcp_lease_files():
        if not lease_path.exists() or not lease_path.is_file():
            continue

        try:
            text = lease_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if lease_path.name.endswith(".leases") and "dnsmasq" in str(lease_path).lower():
            hints.update(_parse_dnsmasq_leases(text))
        elif lease_path.name == "dnsmasq.leases":
            hints.update(_parse_dnsmasq_leases(text))

    return hints


def _candidate_dhcp_lease_files() -> list[Path]:
    candidates = [
        Path("/var/lib/misc/dnsmasq.leases"),
        Path("/var/lib/NetworkManager/dnsmasq.leases"),
    ]
    candidates.extend(Path("/var/lib/NetworkManager").glob("dnsmasq-*.leases"))
    return candidates


def _parse_dnsmasq_leases(text: str) -> dict[str, str]:
    hints: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue

        parts = line.split()
        if len(parts) < 4:
            continue

        ip_address = parts[2]
        hostname = parts[3]
        if hostname and hostname != "*":
            hints[ip_address] = hostname
    return hints


def _normalize_mac(mac_address: str | None) -> str | None:
    if not mac_address:
        return None
    return mac_address.strip().lower().replace("-", ":")


def _describe_mac(mac_address: str | None) -> dict:
    normalized = _normalize_mac(mac_address)
    if not normalized:
        return {"is_private": False, "is_multicast": False, "is_randomized": False}

    try:
        first_octet = int(normalized.split(":")[0], 16)
    except (ValueError, IndexError):
        return {"is_private": False, "is_multicast": False, "is_randomized": False}

    is_multicast = bool(first_octet & 1)
    is_private = bool(first_octet & 2)
    return {
        "is_private": is_private,
        "is_multicast": is_multicast,
        "is_randomized": is_private and not is_multicast,
    }


def _lookup_vendor_from_mac(mac_address: str | None) -> str | None:
    normalized = _normalize_mac(mac_address)
    if not normalized:
        return None

    if _describe_mac(normalized)["is_randomized"]:
        return "Private or randomized MAC"

    prefix = normalized.replace(":", "").upper()[:6]
    return _mac_vendor_map().get(prefix)


@lru_cache(maxsize=1)
def _mac_vendor_map() -> dict[str, str]:
    possible_paths = [
        Path("/usr/share/nmap/nmap-mac-prefixes"),
        Path("/usr/local/share/nmap/nmap-mac-prefixes"),
    ]

    for path in possible_paths:
        if not path.exists():
            continue

        vendors: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            parts = line.split(maxsplit=1)
            if len(parts) != 2:
                continue

            prefix, vendor = parts
            vendors[prefix.upper()] = vendor.strip()
        return vendors

    return {}


def _enrich_devices_with_snmp(devices: list[dict], communities: list[str], metadata: dict) -> None:
    for device in devices:
        snmp_data = _probe_snmp(device["ip"], communities)
        device["snmp"] = snmp_data

        if not snmp_data["responsive"]:
            continue

        metadata["responsive_devices"] += 1
        if snmp_data.get("sys_name"):
            device["hostname"] = snmp_data["sys_name"]
            device["label"] = snmp_data["sys_name"]

        sys_descr = snmp_data.get("sys_descr")
        if sys_descr and not device.get("vendor"):
            device["vendor"] = _infer_vendor_from_descr(sys_descr)

        device["device_type"] = _infer_device_type(
            device.get("hostname"),
            device.get("vendor"),
            sys_descr,
            snmp_data.get("sys_object_id"),
        )
        device["mobility"] = _infer_mobile_hint(device)
        if snmp_data.get("neighbors"):
            metadata["lldp_capable_devices"] += 1
            metadata["lldp_neighbors"] += len(snmp_data["neighbors"])
        if snmp_data.get("cdp_neighbors"):
            metadata["cdp_capable_devices"] += 1
            metadata["cdp_neighbors"] += len(snmp_data["cdp_neighbors"])
        if snmp_data.get("bridge_fdb"):
            metadata["bridge_capable_devices"] += 1
            metadata["bridge_mac_entries"] += len(snmp_data["bridge_fdb"])


def _infer_mobile_hint(device: dict) -> dict:
    hostname = (device.get("hostname") or "").lower()
    label = (device.get("label") or "").lower()
    vendor = (device.get("vendor") or "").lower()
    combined = f"{hostname} {label} {vendor}"
    mac_details = device.get("mac_details") or {}
    device_type = device.get("device_type") or "device"

    if device_type in {"router", "switch", "server", "printer", "nas"}:
        return {"likely_mobile": False, "confidence": "low", "reason": None}

    if any(token in combined for token in ("iphone", "android", "samsung", "pixel", "galaxy", "ipad", "redmi", "xiaomi")):
        return {"likely_mobile": True, "confidence": "high", "reason": "mobile hostname or vendor hint"}

    if mac_details.get("is_randomized") and device_type == "device":
        return {"likely_mobile": True, "confidence": "medium", "reason": "randomized wifi mac"}

    return {"likely_mobile": False, "confidence": "low", "reason": None}


def _probe_snmp(ip_address: str, communities: list[str], timeout: float = 1.0) -> dict:
    result = {
        "enabled": True,
        "responsive": False,
        "community": None,
        "sys_name": None,
        "sys_descr": None,
        "sys_object_id": None,
        "neighbors": [],
        "cdp_neighbors": [],
        "bridge_fdb": [],
    }

    try:
        from pysnmp.hlapi.v3arch.asyncio import (
            CommunityData,
            ContextData,
            ObjectIdentity,
            ObjectType,
            SnmpEngine,
            UdpTransportTarget,
            get_cmd,
            next_cmd,
        )
    except ImportError:
        result["enabled"] = False
        return result

    import asyncio

    async def walk_subtree(community: str, base_oid: str) -> dict[str, str]:
        rows: dict[str, str] = {}
        async for error_indication, error_status, _, var_binds in next_cmd(
            SnmpEngine(),
            CommunityData(community),
            await UdpTransportTarget.create((ip_address, 161), timeout=timeout, retries=0),
            ContextData(),
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
        ):
            if error_indication or error_status:
                break

            for var_bind in var_binds:
                oid = str(var_bind[0])
                if not oid.startswith(base_oid + "."):
                    return rows
                rows[oid] = str(var_bind[1])

        return rows

    async def fetch_neighbors(community: str) -> list[dict]:
        sys_names = await walk_subtree(community, SNMP_OIDS["lldp_rem_sys_name"])
        port_descs = await walk_subtree(community, SNMP_OIDS["lldp_rem_port_desc"])
        port_ids = await walk_subtree(community, SNMP_OIDS["lldp_rem_port_id"])

        neighbors = []
        for oid, remote_name in sys_names.items():
            suffix = oid.removeprefix(SNMP_OIDS["lldp_rem_sys_name"] + ".")
            neighbors.append(
                {
                    "remote_sys_name": remote_name,
                    "remote_port_desc": port_descs.get(f'{SNMP_OIDS["lldp_rem_port_desc"]}.{suffix}'),
                    "remote_port_id": port_ids.get(f'{SNMP_OIDS["lldp_rem_port_id"]}.{suffix}'),
                    "local_port_num": _parse_lldp_index(suffix).get("local_port_num"),
                }
            )

        return neighbors

    async def fetch_cdp_neighbors(community: str) -> list[dict]:
        device_ids = await walk_subtree(community, SNMP_OIDS["cdp_cache_device_id"])
        ports = await walk_subtree(community, SNMP_OIDS["cdp_cache_device_port"])
        platforms = await walk_subtree(community, SNMP_OIDS["cdp_cache_platform"])

        neighbors = []
        for oid, remote_name in device_ids.items():
            suffix = oid.removeprefix(SNMP_OIDS["cdp_cache_device_id"] + ".")
            neighbors.append(
                {
                    "remote_sys_name": remote_name,
                    "remote_port_desc": ports.get(f'{SNMP_OIDS["cdp_cache_device_port"]}.{suffix}'),
                    "platform": platforms.get(f'{SNMP_OIDS["cdp_cache_platform"]}.{suffix}'),
                }
            )

        return neighbors

    async def fetch_bridge_fdb(community: str) -> list[dict]:
        fdb_ports = await walk_subtree(community, SNMP_OIDS["bridge_fdb_port"])
        base_port_to_ifindex = await walk_subtree(community, SNMP_OIDS["bridge_base_port_ifindex"])
        if_names = await walk_subtree(community, SNMP_OIDS["if_name"])
        if_descrs = await walk_subtree(community, SNMP_OIDS["if_descr"])

        entries = []
        for oid, bridge_port in fdb_ports.items():
            suffix = oid.removeprefix(SNMP_OIDS["bridge_fdb_port"] + ".")
            mac_address = _mac_suffix_to_string(suffix)
            if not mac_address:
                continue

            ifindex = base_port_to_ifindex.get(f'{SNMP_OIDS["bridge_base_port_ifindex"]}.{bridge_port}')
            interface_name = None
            if ifindex:
                interface_name = if_names.get(f'{SNMP_OIDS["if_name"]}.{ifindex}') or if_descrs.get(
                    f'{SNMP_OIDS["if_descr"]}.{ifindex}'
                )

            entries.append(
                {
                    "mac": mac_address,
                    "bridge_port": bridge_port,
                    "ifindex": ifindex,
                    "interface_name": interface_name,
                }
            )

        return entries

    async def fetch(community: str) -> tuple[bool, dict]:
        iterator = await get_cmd(
            SnmpEngine(),
            CommunityData(community),
            await UdpTransportTarget.create((ip_address, 161), timeout=timeout, retries=0),
            ContextData(),
            ObjectType(ObjectIdentity(SNMP_OIDS["sys_name"])),
            ObjectType(ObjectIdentity(SNMP_OIDS["sys_descr"])),
            ObjectType(ObjectIdentity(SNMP_OIDS["sys_object_id"])),
        )

        error_indication, error_status, _, var_binds = iterator
        if error_indication or error_status:
            return False, {}

        values = [str(var_bind[1]) for var_bind in var_binds]
        neighbors = await fetch_neighbors(community)
        cdp_neighbors = await fetch_cdp_neighbors(community)
        bridge_fdb = await fetch_bridge_fdb(community)
        return True, {
            "community": community,
            "sys_name": values[0] if len(values) > 0 else None,
            "sys_descr": values[1] if len(values) > 1 else None,
            "sys_object_id": values[2] if len(values) > 2 else None,
            "neighbors": neighbors,
            "cdp_neighbors": cdp_neighbors,
            "bridge_fdb": bridge_fdb,
        }

    for community in communities:
        try:
            success, data = asyncio.run(fetch(community))
        except Exception:
            continue

        if success:
            result.update(data)
            result["responsive"] = True
            return result

    return result


def _parse_lldp_index(index_suffix: str) -> dict:
    parts = [part for part in index_suffix.split(".") if part]
    return {"local_port_num": parts[1] if len(parts) >= 2 else None}


def _mac_suffix_to_string(index_suffix: str) -> str | None:
    parts = [part for part in index_suffix.split(".") if part]
    if len(parts) != 6:
        return None

    try:
        octets = [f"{int(part):02x}" for part in parts]
    except ValueError:
        return None

    return ":".join(octets)


def _snmp_package_available() -> bool:
    try:
        import pysnmp  # noqa: F401
    except ImportError:
        return False
    return True


def _infer_vendor_from_descr(sys_descr: str) -> str | None:
    mapping = {
        "synology": "Synology",
        "qnap": "QNAP",
        "ubiquiti": "Ubiquiti",
        "mikrotik": "MikroTik",
        "cisco": "Cisco",
        "hp": "HP",
        "hewlett-packard": "HP",
        "brother": "Brother",
        "epson": "Epson",
        "canon": "Canon",
    }

    text = sys_descr.lower()
    for token, vendor in mapping.items():
        if token in text:
            return vendor
    return None


def _infer_device_type(
    hostname: str | None,
    hint: str | None,
    sys_descr: str | None = None,
    sys_object_id: str | None = None,
) -> str:
    combined = f"{hostname or ''} {hint or ''} {sys_descr or ''} {sys_object_id or ''}".lower()

    if any(token in combined for token in ("switch", "cisco", "mikrotik")):
        return "switch"
    if any(token in combined for token in ("router", "gateway", "edge")):
        return "router"
    if any(token in combined for token in ("printer", "laserjet", "epson", "brother")):
        return "printer"
    if any(token in combined for token in ("nas", "synology", "qnap")):
        return "nas"
    if any(token in combined for token in ("wifi", "ap", "access-point", "ubiquiti")):
        return "wifi"
    if any(token in combined for token in ("server", "proxmox", "ubuntu", "debian")):
        return "server"
    return "device"
