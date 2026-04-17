# Py Network Mapper Xanderia

`Py Network Mapper Xanderia` is a Python-first network discovery dashboard designed to run on a Linux server and be opened through that server's IP address.

This first version gives you:

- A FastAPI backend you can bind to `0.0.0.0`
- A left-sidebar dashboard UI served by the same backend
- Automatic network scan with `nmap` when available
- Fallback discovery from the local ARP cache when `nmap` is not installed yet
- A generated topology view with device filtering and detail panels

## Project Layout

```text
xanderia-pro-ui/
├── app/
│   ├── main.py
│   ├── services/
│   │   ├── scanner.py
│   │   └── topology.py
│   └── static/
│       ├── app.js
│       ├── index.html
│       └── styles.css
├── requirements.txt
└── README.md
```

## Phase 1: Prepare the Linux server

Install Python dependencies and discovery tools on the server:

```bash
sudo apt update
sudo apt install -y python3-pip python3-venv nmap net-tools
```

Create a virtual environment and install the app packages:

```bash
cd /home/admin/xanderia-pro-ui
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Phase 2: Run the app locally

Start the API and dashboard:

```bash
cd /home/admin/xanderia-pro-ui
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open it from any machine on your LAN:

```text
http://YOUR_SERVER_IP:8000
```

## Optional: Run it as a service

You can use the bundled helper script:

```bash
cd /home/admin/xanderia-pro-ui
chmod +x scripts/run-xanderia.sh
./scripts/run-xanderia.sh
```

Or install the included `systemd` service:

```bash
sudo cp /home/admin/xanderia-pro-ui/deploy/xanderia.service /etc/systemd/system/xanderia.service
sudo systemctl daemon-reload
sudo systemctl enable --now xanderia
```

## Phase 3: Use the dashboard

1. Enter the subnet you want to scan, for example `192.168.1.0/24`
2. Click `Scan Network`
3. Review discovered devices in the left sidebar
4. Click a device in the list or map to inspect its details

## Phase 4: Enable SNMP enrichment

If your routers, switches, printers, APs, or NAS devices have SNMP enabled, Xanderia can enrich each discovered host with:

- `sysName`
- `sysDescr`
- `sysObjectID`
- Better device-type classification

Use the dashboard controls:

1. Turn on `Enable SNMP`
2. Enter one or more community strings, for example `public,private`
3. Run the scan again

You can also call the API directly:

```bash
curl "http://127.0.0.1:8000/api/scan?network=192.168.0.0/24&snmp=true&communities=public,private"
```

Or set default communities through an environment variable before launch:

```bash
export XANDERIA_SNMP_COMMUNITIES="public,private"
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Phase 5: LLDP-based topology edges

When SNMP is enabled, Xanderia now also checks LLDP neighbor tables on responsive devices.

What this gives you:

- Real topology edges when a device exposes LLDP neighbors and the remote device is also discovered by Xanderia
- LLDP counts in the sidebar reports
- Device detail panels that show how many LLDP neighbors each device exposed
- Automatic fallback to inferred edges when LLDP is unavailable

Current limitation:

- The first LLDP version matches neighbors primarily by remote system name
- It does not yet perform full bridge-table or MAC-table port correlation
- CDP is not implemented yet

## Phase 6: Bridge-table endpoint attachments

Xanderia now also reads standard bridge MAC tables from SNMP-capable switches.

What this adds:

- Endpoint attachment edges from a switch to a discovered PC, printer, NAS, or AP when their MAC address is learned on a switch port
- Switch interface names when the device exposes them through SNMP
- A `hybrid` map mode when Xanderia combines LLDP infrastructure links with bridge-table endpoint links

Current limitation:

- This phase uses standard bridge MIB data and works best on flat or lightly segmented LANs
- VLAN-aware forwarding databases and vendor-specific tables are not implemented yet
- If a device's MAC address is not discovered by `nmap`, it cannot be attached through the bridge table

## Phase 7: Saved scan history and inventory reporting

Xanderia now saves recent scan results locally in:

```text
/home/admin/xanderia-pro-ui/data/scans.json
```

What this adds:

- Recent scan history in the left sidebar
- Inventory snapshot panel with device-type and vendor counts
- New API endpoints:

```text
GET /api/history
GET /api/inventory
```

Example calls:

```bash
curl "http://127.0.0.1:8000/api/history?limit=5"
curl "http://127.0.0.1:8000/api/inventory"
```

## Important notes

- If `nmap` is missing, the UI still opens, but discovery is limited to devices already present in the server's ARP cache.
- Real topology edges require SNMP to be enabled on your network equipment and LLDP to be exposed through SNMP.
- Endpoint-to-switch attachments require the switch to expose its bridge forwarding database through SNMP.
- If LLDP data is unavailable, the map falls back to inferred topology so the dashboard still stays usable.

## Planned next phase

The next upgrade for Xanderia is:

- MAC-address bridge table collection
- Switch-port correlation for endpoint attachment
- CDP parsing for Cisco-heavy networks
- Saved scan history and inventory reports
