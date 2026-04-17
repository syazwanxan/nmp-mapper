from __future__ import annotations

import ipaddress


def build_topology(devices: list[dict]) -> dict:
    nodes = []
    lldp_edges = _build_lldp_edges(devices)
    cdp_edges = _build_cdp_edges(devices, lldp_edges)
    infra_edges = lldp_edges + cdp_edges
    bridge_edges = _build_bridge_attachment_edges(devices, infra_edges)
    inferred_edges = [] if (infra_edges or bridge_edges) else _build_inferred_edges(devices)
    edges = infra_edges + bridge_edges if (infra_edges or bridge_edges) else inferred_edges

    for device in devices:
        nodes.append(
            {
                "id": device["id"],
                "label": device.get("label") or device["ip"],
                "device_type": device.get("device_type", "device"),
                "ip": device["ip"],
                "mac": device.get("mac"),
                "vendor": device.get("vendor"),
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "mode": _topology_mode(lldp_edges, cdp_edges, bridge_edges),
            "real_edges": len(lldp_edges) + len(cdp_edges),
            "lldp_edges": len(lldp_edges),
            "cdp_edges": len(cdp_edges),
            "attachment_edges": len(bridge_edges),
            "inferred_edges": len(inferred_edges),
        },
    }


def _build_lldp_edges(devices: list[dict]) -> list[dict]:
    lookup = {}
    for device in devices:
        for candidate in (device.get("hostname"), device.get("label"), device.get("ip")):
            normalized = _normalize_name(candidate)
            if normalized:
                lookup[normalized] = device["id"]

    edges = []
    seen_pairs = set()

    for device in devices:
        for neighbor in device.get("snmp", {}).get("neighbors", []):
            remote_id = lookup.get(_normalize_name(neighbor.get("remote_sys_name")))
            if not remote_id or remote_id == device["id"]:
                continue

            pair = tuple(sorted((device["id"], remote_id)))
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)

            edges.append(
                {
                    "id": f"{pair[0]}-{pair[1]}",
                    "source": device["id"],
                    "target": remote_id,
                    "relationship": "lldp",
                    "local_port_num": neighbor.get("local_port_num"),
                    "remote_port_desc": neighbor.get("remote_port_desc"),
                    "remote_port_id": neighbor.get("remote_port_id"),
                }
            )

    return edges


def _build_inferred_edges(devices: list[dict]) -> list[dict]:
    edges = []
    router = _select_router(devices)

    if router:
        for device in devices:
            if device["id"] == router["id"]:
                continue
            edges.append(
                {
                    "id": f'{router["id"]}-{device["id"]}',
                    "source": router["id"],
                    "target": device["id"],
                    "relationship": "discovered-on-network",
                }
            )
        return edges

    for left, right in zip(devices, devices[1:]):
        edges.append(
            {
                "id": f'{left["id"]}-{right["id"]}',
                "source": left["id"],
                "target": right["id"],
                "relationship": "adjacent-discovery",
            }
        )

    return edges


def _build_cdp_edges(devices: list[dict], existing_edges: list[dict]) -> list[dict]:
    lookup = {}
    for device in devices:
        for candidate in (device.get("hostname"), device.get("label"), device.get("ip")):
            normalized = _normalize_name(candidate)
            if normalized:
                lookup[normalized] = device["id"]

    seen_pairs = {
        tuple(sorted((edge["source"], edge["target"])))
        for edge in existing_edges
    }
    edges = []

    for device in devices:
        for neighbor in device.get("snmp", {}).get("cdp_neighbors", []):
            remote_id = lookup.get(_normalize_name(neighbor.get("remote_sys_name")))
            if not remote_id or remote_id == device["id"]:
                continue

            pair = tuple(sorted((device["id"], remote_id)))
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)

            edges.append(
                {
                    "id": f"{pair[0]}-{pair[1]}-cdp",
                    "source": device["id"],
                    "target": remote_id,
                    "relationship": "cdp",
                    "remote_port_desc": neighbor.get("remote_port_desc"),
                    "platform": neighbor.get("platform"),
                }
            )

    return edges


def _build_bridge_attachment_edges(devices: list[dict], existing_edges: list[dict]) -> list[dict]:
    devices_by_mac = {}
    for device in devices:
        normalized_mac = _normalize_mac(device.get("mac"))
        if normalized_mac:
            devices_by_mac[normalized_mac] = device

    linked_pairs = {
        tuple(sorted((edge["source"], edge["target"])))
        for edge in existing_edges
    }
    edges = []
    seen_pairs = set(linked_pairs)

    for switch in devices:
        if switch.get("device_type") != "switch":
            continue

        for entry in switch.get("snmp", {}).get("bridge_fdb", []):
            endpoint = devices_by_mac.get(_normalize_mac(entry.get("mac")))
            if not endpoint or endpoint["id"] == switch["id"]:
                continue
            if endpoint.get("device_type") == "switch":
                continue

            pair = tuple(sorted((switch["id"], endpoint["id"])))
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)

            edges.append(
                {
                    "id": f"{pair[0]}-{pair[1]}-bridge",
                    "source": switch["id"],
                    "target": endpoint["id"],
                    "relationship": "bridge-fdb",
                    "interface_name": entry.get("interface_name"),
                    "bridge_port": entry.get("bridge_port"),
                    "mac": entry.get("mac"),
                }
            )

    return edges


def _normalize_name(value: str | None) -> str:
    if not value:
        return ""
    return value.strip().lower()


def _normalize_mac(value: str | None) -> str:
    if not value:
        return ""
    return value.strip().lower().replace("-", ":")


def _topology_mode(lldp_edges: list[dict], cdp_edges: list[dict], bridge_edges: list[dict]) -> str:
    if (lldp_edges or cdp_edges) and bridge_edges:
        return "hybrid"
    if lldp_edges:
        return "lldp"
    if cdp_edges:
        return "cdp"
    if bridge_edges:
        return "bridge-fdb"
    return "inferred"


def _select_router(devices: list[dict]) -> dict | None:
    for device in devices:
        if device.get("device_type") == "router":
            return device

    for device in devices:
        try:
            ip_address = ipaddress.ip_address(device["ip"])
        except ValueError:
            continue
        if int(str(ip_address).split(".")[-1]) in {1, 254}:
            return device

    return devices[0] if devices else None
