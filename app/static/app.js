const canvas = document.getElementById("topology-canvas");
const emptyState = document.getElementById("empty-state");
const deviceList = document.getElementById("device-list");
const details = document.getElementById("device-details");
const notes = document.getElementById("scanner-notes");
const reportSummary = document.getElementById("report-summary");
const historyList = document.getElementById("history-list");
const inventorySummary = document.getElementById("inventory-summary");
const snmpTestSummary = document.getElementById("snmp-test-summary");
const snmpTestList = document.getElementById("snmp-test-list");
const statusText = document.getElementById("scan-status");
const networkInput = document.getElementById("network-input");
const snmpEnabledInput = document.getElementById("snmp-enabled");
const snmpProfileInput = document.getElementById("snmp-profile");
const snmpProfileNameInput = document.getElementById("snmp-profile-name");
const snmpCommunitiesInput = document.getElementById("snmp-communities");
const chips = document.getElementById("filter-chips");
const fitButton = document.getElementById("fit-button");
const zoomInButton = document.getElementById("zoom-in-button");
const zoomOutButton = document.getElementById("zoom-out-button");
const exportButton = document.getElementById("export-button");
const exportMenuPanel = document.getElementById("export-menu-panel");
const exportSvgButton = document.getElementById("export-svg-button");
const exportJpgButton = document.getElementById("export-jpg-button");
const exportPdfButton = document.getElementById("export-pdf-button");

const DEFAULT_VIEWBOX = { x: 0, y: 0, width: 1200, height: 720 };
const MIN_VIEWBOX_WIDTH = 320;
const MAX_VIEWBOX_WIDTH = 3600;
const EXPORT_BACKGROUND = "#08111f";
let currentViewBox = { ...DEFAULT_VIEWBOX };

let currentPayload = { devices: [], topology: { nodes: [], edges: [] }, metadata: {} };
let activeFilter = "all";

document.getElementById("scan-button").addEventListener("click", scanNetwork);
document.getElementById("save-profile-button").addEventListener("click", saveSnmpProfile);
document.getElementById("snmp-test-button").addEventListener("click", runSnmpTest);
document.getElementById("refresh-button").addEventListener("click", scanNetwork);
fitButton.addEventListener("click", fitTopology);
zoomInButton.addEventListener("click", () => zoomTopology(0.82));
zoomOutButton.addEventListener("click", () => zoomTopology(1.22));
exportButton.addEventListener("click", toggleExportMenu);
exportSvgButton.addEventListener("click", () => exportTopology("svg"));
exportJpgButton.addEventListener("click", () => exportTopology("jpg"));
exportPdfButton.addEventListener("click", () => exportTopology("pdf"));
chips.addEventListener("click", handleFilterClick);
snmpProfileInput.addEventListener("change", applySelectedProfile);
document.addEventListener("click", handleDocumentClick);

loadReporting();
loadSnmpProfiles();

async function scanNetwork() {
  const network = networkInput.value.trim() || "192.168.1.0/24";
  const snmp = snmpEnabledInput.checked;
  const communities = snmpCommunitiesInput.value.trim() || "public";
  const profile = snmpProfileInput.value.trim();
  statusText.textContent = `Scanning ${network}${snmp ? " with SNMP" : ""}...`;

  try {
    const response = await fetch(
      `/api/scan?network=${encodeURIComponent(network)}&snmp=${snmp}&communities=${encodeURIComponent(communities)}&profile=${encodeURIComponent(profile)}`
    );
    const payload = await response.json();
    currentPayload = payload;

    renderDeviceList();
    renderTopology();
    renderReports();
    renderNotes();
    await loadReporting();

    statusText.textContent = `Scan completed for ${payload.network}.`;
  } catch (error) {
    statusText.textContent = "Scan failed. Check the backend logs.";
    notes.innerHTML = `<p>${error.message}</p>`;
  }
}

async function loadSnmpProfiles() {
  try {
    const response = await fetch("/api/snmp-profiles");
    const payload = await response.json();
    renderSnmpProfiles(payload.profiles || []);
  } catch (error) {
    statusText.textContent = "Unable to load SNMP profiles.";
  }
}

function renderSnmpProfiles(profiles) {
  snmpProfileInput.innerHTML = "";
  profiles.forEach((profile) => {
    const option = document.createElement("option");
    option.value = profile.name;
    option.textContent = profile.name;
    option.dataset.communities = profile.communities;
    snmpProfileInput.appendChild(option);
  });
  applySelectedProfile();
}

function applySelectedProfile() {
  const option = snmpProfileInput.selectedOptions[0];
  if (!option) {
    return;
  }
  snmpProfileNameInput.value = option.value;
  snmpCommunitiesInput.value = option.dataset.communities || "";
}

async function saveSnmpProfile() {
  const name = snmpProfileNameInput.value.trim();
  const communities = snmpCommunitiesInput.value.trim();
  if (!name || !communities) {
    statusText.textContent = "Profile name and communities are required.";
    return;
  }

  const response = await fetch("/api/snmp-profiles", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, communities }),
  });
  const payload = await response.json();
  renderSnmpProfiles(payload.profiles || []);
  snmpProfileInput.value = name;
  applySelectedProfile();
  statusText.textContent = `Saved SNMP profile ${name}.`;
}

async function runSnmpTest() {
  const network = networkInput.value.trim() || "192.168.1.0/24";
  const communities = snmpCommunitiesInput.value.trim() || "public";
  const profile = snmpProfileInput.value.trim();
  statusText.textContent = `Testing SNMP profile ${profile || communities}...`;

  try {
    const response = await fetch(
      `/api/snmp-test?network=${encodeURIComponent(network)}&communities=${encodeURIComponent(communities)}&profile=${encodeURIComponent(profile)}`
    );
    const payload = await response.json();
    renderSnmpTest(payload);
    statusText.textContent = `SNMP test completed for ${payload.network}.`;
  } catch (error) {
    statusText.textContent = "SNMP test failed.";
    snmpTestSummary.innerHTML = `<p>${escapeHtml(error.message)}</p>`;
  }
}

async function loadReporting() {
  try {
    const [historyResponse, inventoryResponse] = await Promise.all([
      fetch("/api/history?limit=8"),
      fetch("/api/inventory"),
    ]);
    const historyPayload = await historyResponse.json();
    const inventoryPayload = await inventoryResponse.json();
    renderHistory(historyPayload.history || []);
    renderInventory(inventoryPayload);
  } catch (error) {
    historyList.innerHTML = "<p class='muted'>Unable to load saved scans.</p>";
    inventorySummary.innerHTML = `<p>${escapeHtml(error.message)}</p>`;
  }
}

function handleFilterClick(event) {
  const target = event.target.closest(".chip");
  if (!target) {
    return;
  }

  activeFilter = target.dataset.filter;
  [...chips.querySelectorAll(".chip")].forEach((chip) => chip.classList.remove("active"));
  target.classList.add("active");
  renderDeviceList();
  renderTopology();
}

function getFilteredDevices() {
  if (activeFilter === "all") {
    return currentPayload.devices;
  }
  if (activeFilter === "mobile") {
    return currentPayload.devices.filter((device) => device.mobility?.likely_mobile);
  }
  return currentPayload.devices.filter((device) => device.device_type === activeFilter);
}

function renderDeviceList() {
  const devices = getFilteredDevices();
  deviceList.innerHTML = "";

  if (!devices.length) {
    deviceList.innerHTML = "<p class='muted'>No devices in this filter yet.</p>";
    return;
  }

  devices.forEach((device) => {
    const item = document.createElement("button");
    item.className = "device-item";
    const mobileBadge = device.mobility?.likely_mobile
      ? `<em class="device-badge">${escapeHtml(mobileBadgeText(device.mobility))}</em>`
      : "";
    const macBadge = device.mac_details?.is_randomized
      ? `<em class="device-badge random-mac-badge">Randomized MAC</em>`
      : "";
    item.innerHTML = `
      <strong>${escapeHtml(device.label)} ${mobileBadge} ${macBadge}</strong>
      <span>${escapeHtml(device.ip)} • ${escapeHtml(device.device_type)}</span>
    `;
    item.addEventListener("click", () => renderDetails(device));
    deviceList.appendChild(item);
  });
}

function renderReports() {
  const scanner = currentPayload.metadata.scanner || "idle";
  const totalDevices = currentPayload.devices.length;
  const totalLinks = currentPayload.topology.edges.length;
  const snmp = currentPayload.metadata.snmp || {};
  const summary = currentPayload.topology.summary || {};
  reportSummary.innerHTML = `
    <p>Total devices: ${totalDevices}</p>
    <p>Topology links: ${totalLinks}</p>
    <p>Scanner: ${escapeHtml(scanner)}</p>
    <p>SNMP hits: ${snmp.responsive_devices || 0}</p>
    <p>LLDP neighbors: ${snmp.lldp_neighbors || 0}</p>
    <p>CDP neighbors: ${snmp.cdp_neighbors || 0}</p>
    <p>Bridge MACs: ${snmp.bridge_mac_entries || 0}</p>
    <p>Map mode: ${escapeHtml(summary.mode || "inferred")}</p>
    <p>Saved at: ${escapeHtml(currentPayload.saved_scan?.timestamp || "-")}</p>
  `;
}

function renderSnmpTest(payload) {
  snmpTestSummary.innerHTML = `
    <p>Tested devices: ${payload.tested || 0}</p>
    <p>Working SNMP: ${payload.working || 0}</p>
    <p>Profile: ${escapeHtml(payload.selected_profile || snmpProfileInput.value || "-")}</p>
  `;

  snmpTestList.innerHTML = "";
  const results = payload.results || [];
  if (!results.length) {
    snmpTestList.innerHTML = "<p class='muted'>No devices were tested.</p>";
    return;
  }

  results.forEach((result) => {
    const item = document.createElement("div");
    item.className = "history-item";
    item.innerHTML = `
      <strong>${escapeHtml(result.label || result.ip || "Unknown")}</strong>
      <span>${escapeHtml(result.ip || "-")} • ${escapeHtml(result.device_type || "device")}</span>
      <span>Status: ${escapeHtml(result.status || "-")} • Community: ${escapeHtml(result.community || "-")}</span>
      <span>${escapeHtml(result.sys_name || result.sys_descr || "")}</span>
    `;
    snmpTestList.appendChild(item);
  });
}

function renderHistory(history) {
  historyList.innerHTML = "";
  if (!history.length) {
    historyList.innerHTML = "<p class='muted'>No saved scans yet.</p>";
    return;
  }

  history.forEach((scan) => {
    const item = document.createElement("div");
    item.className = "history-item";
    item.innerHTML = `
      <strong>${escapeHtml(scan.network || "Unknown network")}</strong>
      <span>${escapeHtml(formatTimestamp(scan.timestamp))}</span>
      <span>${scan.device_count || 0} devices • ${scan.edge_count || 0} links • ${escapeHtml(scan.mode || "inferred")}</span>
    `;
    historyList.appendChild(item);
  });
}

function renderInventory(inventory) {
  if (!inventory || !inventory.latest_scan) {
    inventorySummary.innerHTML = "<p>No inventory data yet.</p>";
    return;
  }

  const typeCounts = formatCounts(inventory.device_type_counts || {});
  const vendors = formatCounts(inventory.top_vendors || {});
  inventorySummary.innerHTML = `
    <p><strong>Latest network:</strong> ${escapeHtml(inventory.latest_scan.network || "-")}</p>
    <p><strong>Last scan:</strong> ${escapeHtml(formatTimestamp(inventory.latest_scan.timestamp))}</p>
    <p><strong>Devices:</strong> ${inventory.latest_scan.device_count || 0}</p>
    <p><strong>Links:</strong> ${inventory.latest_scan.edge_count || 0}</p>
    <p><strong>Mode:</strong> ${escapeHtml(inventory.latest_scan.mode || "inferred")}</p>
    <p><strong>Types:</strong> ${escapeHtml(typeCounts || "-")}</p>
    <p><strong>Vendors:</strong> ${escapeHtml(vendors || "-")}</p>
  `;
}

function renderNotes() {
  const warning = currentPayload.metadata.warning;
  const snmp = currentPayload.metadata.snmp || {};
  if (warning) {
    notes.innerHTML = `
      <p>${escapeHtml(warning)}</p>
      <p>SNMP package available: ${snmp.package_available ? "yes" : "no"}</p>
    `;
    return;
  }

  notes.innerHTML = `
    <p>The scan completed successfully.</p>
    <p>SNMP enabled: ${snmp.enabled ? "yes" : "no"} | Responsive devices: ${snmp.responsive_devices || 0}</p>
    <p>LLDP-capable devices: ${snmp.lldp_capable_devices || 0} | LLDP neighbors discovered: ${snmp.lldp_neighbors || 0}</p>
    <p>CDP-capable devices: ${snmp.cdp_capable_devices || 0} | CDP neighbors discovered: ${snmp.cdp_neighbors || 0}</p>
    <p>Bridge-capable devices: ${snmp.bridge_capable_devices || 0} | Learned MAC entries: ${snmp.bridge_mac_entries || 0}</p>
    <p>The map now combines LLDP links with bridge-table endpoint attachments, and falls back to inferred topology only when real SNMP link data is missing.</p>
  `;
}

function renderDetails(device) {
  const macDetails = device.mac_details || {};
  const mobility = device.mobility || {};
  details.innerHTML = `
    <p><strong>Name:</strong> ${escapeHtml(device.label || "Unknown")}</p>
    <p><strong>Name source:</strong> ${escapeHtml(device.name_source || "ip-fallback")}</p>
    <p><strong>IP:</strong> ${escapeHtml(device.ip || "-")}</p>
    <p><strong>MAC:</strong> ${escapeHtml(device.mac || "-")}</p>
    <p><strong>Vendor:</strong> ${escapeHtml(device.vendor || "-")}</p>
    <p><strong>MAC note:</strong> ${escapeHtml(describeMac(device.mac, macDetails))}</p>
    <p><strong>Mobile hint:</strong> ${escapeHtml(mobility.likely_mobile ? mobileBadgeText(mobility) : "no")}</p>
    <p><strong>Mobile reason:</strong> ${escapeHtml(mobility.reason || "-")}</p>
    <p><strong>Type:</strong> ${escapeHtml(device.device_type || "device")}</p>
    <p><strong>Source:</strong> ${escapeHtml(device.source || "-")}</p>
    <p><strong>SNMP:</strong> ${device.snmp?.responsive ? "responsive" : "no response"}</p>
    <p><strong>SNMP name:</strong> ${escapeHtml(device.snmp?.sys_name || "-")}</p>
    <p><strong>SNMP description:</strong> ${escapeHtml(device.snmp?.sys_descr || "-")}</p>
    <p><strong>SNMP object ID:</strong> ${escapeHtml(device.snmp?.sys_object_id || "-")}</p>
    <p><strong>LLDP neighbors:</strong> ${device.snmp?.neighbors?.length || 0}</p>
    <p><strong>CDP neighbors:</strong> ${device.snmp?.cdp_neighbors?.length || 0}</p>
    <p><strong>Bridge MAC entries:</strong> ${device.snmp?.bridge_fdb?.length || 0}</p>
  `;
}

function renderTopology() {
  const devices = getFilteredDevices();
  const allowedIds = new Set(devices.map((device) => device.id));
  const edges = currentPayload.topology.edges.filter(
    (edge) => allowedIds.has(edge.source) && allowedIds.has(edge.target)
  );

  canvas.innerHTML = "";

  if (!devices.length) {
    emptyState.style.display = "grid";
    setCanvasViewBox(DEFAULT_VIEWBOX);
    return;
  }

  emptyState.style.display = "none";
  const positions = createHierarchicalLayout(devices, edges, 1200, 720);

  edges.forEach((edge) => {
    const source = positions[edge.source];
    const target = positions[edge.target];
    if (!source || !target) {
      return;
    }

    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", source.x);
    line.setAttribute("y1", source.y);
    line.setAttribute("x2", target.x);
    line.setAttribute("y2", target.y);
    line.setAttribute("class", "edge-line");
    if (edge.relationship === "bridge-fdb") {
      line.setAttribute("stroke-dasharray", "7 5");
    }
    line.addEventListener("click", () => renderEdgeDetails(edge));
    canvas.appendChild(line);
  });

  devices.forEach((device) => {
    const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
    const position = positions[device.id];
    const mobileClass = device.mobility?.likely_mobile ? " mobile-node" : "";
    group.setAttribute("class", `map-node device-${device.device_type || "device"}${mobileClass}`);
    group.setAttribute("transform", `translate(${position.x}, ${position.y})`);
    group.addEventListener("click", () => renderDetails(device));

    group.appendChild(createNodeShape(device));

    const icon = document.createElementNS("http://www.w3.org/2000/svg", "text");
    const glyph = deviceGlyph(device);
    icon.setAttribute("text-anchor", "middle");
    icon.setAttribute("dominant-baseline", "middle");
    icon.setAttribute("fill", "#03131d");
    icon.setAttribute("font-size", glyph.length > 2 ? "12" : "16");
    icon.textContent = glyph;
    group.appendChild(icon);

    const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
    label.setAttribute("class", "node-label");
    label.setAttribute("y", "54");
    label.textContent = trimText(device.label, 18);
    group.appendChild(label);

    const subtitle = document.createElementNS("http://www.w3.org/2000/svg", "text");
    subtitle.setAttribute("class", "node-subtitle");
    subtitle.setAttribute("y", "70");
    subtitle.textContent = device.ip;
    group.appendChild(subtitle);

    canvas.appendChild(group);
  });

  fitTopology();
}

function toggleExportMenu(event) {
  event.stopPropagation();
  const isOpen = !exportMenuPanel.hidden;
  exportMenuPanel.hidden = isOpen;
  exportButton.setAttribute("aria-expanded", String(!isOpen));
}

function handleDocumentClick(event) {
  if (!event.target.closest(".export-menu")) {
    closeExportMenu();
  }
}

function closeExportMenu() {
  exportMenuPanel.hidden = true;
  exportButton.setAttribute("aria-expanded", "false");
}

async function exportTopology(format) {
  closeExportMenu();

  if (!canvas.childNodes.length) {
    statusText.textContent = "Run a scan before exporting the topology.";
    return;
  }

  try {
    const filename = buildExportFilename();
    if (format === "svg") {
      const svgMarkup = buildExportSvgMarkup();
      downloadBlob(new Blob([svgMarkup], { type: "image/svg+xml;charset=utf-8" }), `${filename}.svg`);
      statusText.textContent = `Exported ${filename}.svg`;
      return;
    }

    const { canvas: exportCanvas, jpegDataUrl } = await renderTopologyToCanvas();
    if (format === "jpg") {
      exportCanvas.toBlob((blob) => {
        if (!blob) {
          statusText.textContent = "Unable to export JPG.";
          return;
        }
        downloadBlob(blob, `${filename}.jpg`);
        statusText.textContent = `Exported ${filename}.jpg`;
      }, "image/jpeg", 0.92);
      return;
    }

    const pdfBytes = buildPdfFromJpeg(jpegDataUrl, exportCanvas.width, exportCanvas.height);
    downloadBlob(new Blob([pdfBytes], { type: "application/pdf" }), `${filename}.pdf`);
    statusText.textContent = `Exported ${filename}.pdf`;
  } catch (error) {
    statusText.textContent = `Export failed: ${error.message}`;
  }
}

function buildExportFilename() {
  const network = networkInput.value.trim() || currentPayload.network || "network";
  const safeNetwork = network.replace(/[^a-z0-9]+/gi, "-").replace(/^-+|-+$/g, "").toLowerCase() || "network";
  const suffix = activeFilter === "all" ? "topology" : `${activeFilter}-topology`;
  return `${safeNetwork}-${suffix}`;
}

function buildExportSvgMarkup() {
  const clone = canvas.cloneNode(true);
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("xmlns:xlink", "http://www.w3.org/1999/xlink");
  clone.setAttribute("width", String(DEFAULT_VIEWBOX.width));
  clone.setAttribute("height", String(DEFAULT_VIEWBOX.height));
  clone.setAttribute("viewBox", `${currentViewBox.x} ${currentViewBox.y} ${currentViewBox.width} ${currentViewBox.height}`);
  inlineExportStyles(clone);

  const background = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  background.setAttribute("x", String(currentViewBox.x));
  background.setAttribute("y", String(currentViewBox.y));
  background.setAttribute("width", String(currentViewBox.width));
  background.setAttribute("height", String(currentViewBox.height));
  background.setAttribute("fill", EXPORT_BACKGROUND);
  clone.insertBefore(background, clone.firstChild);

  return new XMLSerializer().serializeToString(clone);
}

function inlineExportStyles(svgRoot) {
  svgRoot.querySelectorAll(".edge-line").forEach((line) => {
    line.setAttribute("stroke", "rgba(148, 163, 184, 0.35)");
    line.setAttribute("stroke-width", "2");
  });

  svgRoot.querySelectorAll(".node-label").forEach((label) => {
    label.setAttribute("fill", "#e5eefb");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("font-size", "13");
  });

  svgRoot.querySelectorAll(".node-subtitle").forEach((subtitle) => {
    subtitle.setAttribute("fill", "#9fb0c9");
    subtitle.setAttribute("text-anchor", "middle");
    subtitle.setAttribute("font-size", "11");
  });

  svgRoot.querySelectorAll(".node-shape").forEach((shape) => {
    shape.setAttribute("stroke", "rgba(255, 255, 255, 0.12)");
    shape.setAttribute("stroke-width", "2");

    const group = shape.closest(".map-node");
    if (!group) {
      return;
    }

    if (group.classList.contains("mobile-node")) {
      shape.setAttribute("fill", "#f59e0b");
      return;
    }
    if (group.classList.contains("device-router")) {
      shape.setAttribute("fill", "#38bdf8");
      return;
    }
    if (group.classList.contains("device-switch")) {
      shape.setAttribute("fill", "#22c55e");
      return;
    }
    if (group.classList.contains("device-server")) {
      shape.setAttribute("fill", "#f59e0b");
      return;
    }
    if (group.classList.contains("device-printer")) {
      shape.setAttribute("fill", "#f97316");
      return;
    }
    if (group.classList.contains("device-nas")) {
      shape.setAttribute("fill", "#a78bfa");
      return;
    }
    if (group.classList.contains("device-wifi")) {
      shape.setAttribute("fill", "#ec4899");
      return;
    }
    shape.setAttribute("fill", "#64748b");
  });
}

async function renderTopologyToCanvas() {
  const svgMarkup = buildExportSvgMarkup();
  const svgBlob = new Blob([svgMarkup], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(svgBlob);

  try {
    const image = await loadImage(url);
    const exportCanvas = document.createElement("canvas");
    exportCanvas.width = DEFAULT_VIEWBOX.width * 2;
    exportCanvas.height = DEFAULT_VIEWBOX.height * 2;
    const context = exportCanvas.getContext("2d");
    context.fillStyle = EXPORT_BACKGROUND;
    context.fillRect(0, 0, exportCanvas.width, exportCanvas.height);
    context.drawImage(image, 0, 0, exportCanvas.width, exportCanvas.height);
    return { canvas: exportCanvas, jpegDataUrl: exportCanvas.toDataURL("image/jpeg", 0.92) };
  } finally {
    URL.revokeObjectURL(url);
  }
}

function loadImage(url) {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("Unable to render topology image."));
    image.src = url;
  });
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function buildPdfFromJpeg(jpegDataUrl, imageWidth, imageHeight) {
  const jpegBase64 = jpegDataUrl.split(",")[1];
  const jpegBytes = base64ToUint8Array(jpegBase64);
  const pageWidth = 842;
  const pageHeight = 595;
  const margin = 24;
  const availableWidth = pageWidth - margin * 2;
  const availableHeight = pageHeight - margin * 2;
  const scale = Math.min(availableWidth / imageWidth, availableHeight / imageHeight);
  const drawWidth = Math.round(imageWidth * scale);
  const drawHeight = Math.round(imageHeight * scale);
  const offsetX = Math.round((pageWidth - drawWidth) / 2);
  const offsetY = Math.round((pageHeight - drawHeight) / 2);

  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>`,
    `<< /Type /XObject /Subtype /Image /Width ${imageWidth} /Height ${imageHeight} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpegBytes.length} >>\nstream\n${bytesToBinaryString(jpegBytes)}\nendstream`,
    `<< /Length ${`q\n${drawWidth} 0 0 ${drawHeight} ${offsetX} ${offsetY} cm\n/Im0 Do\nQ`.length} >>\nstream\nq\n${drawWidth} 0 0 ${drawHeight} ${offsetX} ${offsetY} cm\n/Im0 Do\nQ\nendstream`,
  ];

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  objects.forEach((object, index) => {
    offsets.push(pdf.length);
    pdf += `${index + 1} 0 obj\n${object}\nendobj\n`;
  });

  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  offsets.slice(1).forEach((offset) => {
    pdf += `${String(offset).padStart(10, "0")} 00000 n \n`;
  });
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;

  const bytes = new Uint8Array(pdf.length);
  for (let index = 0; index < pdf.length; index += 1) {
    bytes[index] = pdf.charCodeAt(index) & 0xff;
  }
  return bytes;
}

function zoomTopology(multiplier) {
  const aspectRatio = DEFAULT_VIEWBOX.width / DEFAULT_VIEWBOX.height;
  const nextWidth = clamp(currentViewBox.width * multiplier, MIN_VIEWBOX_WIDTH, MAX_VIEWBOX_WIDTH);
  const nextHeight = nextWidth / aspectRatio;
  const centerX = currentViewBox.x + currentViewBox.width / 2;
  const centerY = currentViewBox.y + currentViewBox.height / 2;

  setCanvasViewBox({
    x: centerX - nextWidth / 2,
    y: centerY - nextHeight / 2,
    width: nextWidth,
    height: nextHeight,
  });
}

function fitTopology() {
  if (!canvas.childNodes.length) {
    setCanvasViewBox(DEFAULT_VIEWBOX);
    return;
  }

  const bounds = canvas.getBBox();
  if (!Number.isFinite(bounds.width) || !Number.isFinite(bounds.height) || (!bounds.width && !bounds.height)) {
    setCanvasViewBox(DEFAULT_VIEWBOX);
    return;
  }

  const padding = 72;
  const aspectRatio = DEFAULT_VIEWBOX.width / DEFAULT_VIEWBOX.height;
  let width = Math.max(bounds.width + padding * 2, MIN_VIEWBOX_WIDTH);
  let height = Math.max(bounds.height + padding * 2, width / aspectRatio);

  if (width / height > aspectRatio) {
    height = width / aspectRatio;
  } else {
    width = height * aspectRatio;
  }

  setCanvasViewBox({
    x: bounds.x + bounds.width / 2 - width / 2,
    y: bounds.y + bounds.height / 2 - height / 2,
    width,
    height,
  });
}

function setCanvasViewBox(viewBox) {
  currentViewBox = { ...viewBox };
  canvas.setAttribute(
    "viewBox",
    `${currentViewBox.x} ${currentViewBox.y} ${currentViewBox.width} ${currentViewBox.height}`
  );
}

function createNodeShape(device) {
  const shape = normalizedDeviceShape(device);
  const node = document.createElementNS(
    "http://www.w3.org/2000/svg",
    shape.tag
  );
  node.setAttribute("class", "node-shape");

  if (shape.tag === "circle") {
    node.setAttribute("r", "28");
  }
  if (shape.tag === "rect") {
    node.setAttribute("x", "-28");
    node.setAttribute("y", "-22");
    node.setAttribute("width", "56");
    node.setAttribute("height", "44");
    node.setAttribute("rx", shape.rx || "12");
  }
  if (shape.tag === "polygon") {
    node.setAttribute("points", shape.points);
  }

  return node;
}

function renderEdgeDetails(edge) {
  details.innerHTML = `
    <p><strong>Link type:</strong> ${escapeHtml(edge.relationship || "-")}</p>
    <p><strong>Source:</strong> ${escapeHtml(edge.source || "-")}</p>
    <p><strong>Target:</strong> ${escapeHtml(edge.target || "-")}</p>
    <p><strong>Switch port:</strong> ${escapeHtml(edge.interface_name || edge.local_port_num || edge.bridge_port || "-")}</p>
    <p><strong>Remote port:</strong> ${escapeHtml(edge.remote_port_desc || edge.remote_port_id || "-")}</p>
    <p><strong>Platform:</strong> ${escapeHtml(edge.platform || "-")}</p>
    <p><strong>Matched MAC:</strong> ${escapeHtml(edge.mac || "-")}</p>
  `;
}

function createHierarchicalLayout(devices, edges, width, height) {
  const positions = {};
  const byId = Object.fromEntries(devices.map((device) => [device.id, device]));
  const childIds = new Set(edges.map((edge) => edge.target));

  const roots = devices.filter((device) => {
    if (device.device_type === "router") {
      return true;
    }
    return !childIds.has(device.id);
  });
  const fallbackRoot = roots.length ? roots : devices.slice(0, 1);

  const rootIds = new Set(fallbackRoot.map((device) => device.id));
  const switchLayer = devices.filter(
    (device) => !rootIds.has(device.id) && ["switch", "wifi", "server"].includes(device.device_type)
  );
  const endpointLayer = devices.filter(
    (device) => !rootIds.has(device.id) && !switchLayer.find((candidate) => candidate.id === device.id)
  );

  placeLayer(fallbackRoot, width / 2, 110, width - 120, positions);
  placeLayer(switchLayer, width / 2, 300, width - 180, positions);
  placeLayer(endpointLayer, width / 2, 520, width - 120, positions);

  for (const device of devices) {
    if (!positions[device.id]) {
      positions[device.id] = { x: width / 2, y: height / 2 };
    }
  }

  nudgeChildrenTowardParents(edges, positions, byId);
  return positions;
}

function placeLayer(devices, centerX, y, spread, positions) {
  if (!devices.length) {
    return;
  }

  if (devices.length === 1) {
    positions[devices[0].id] = { x: centerX, y };
    return;
  }

  const left = centerX - spread / 2;
  const step = spread / (devices.length - 1);
  devices.forEach((device, index) => {
    positions[device.id] = { x: left + step * index, y };
  });
}

function nudgeChildrenTowardParents(edges, positions, byId) {
  const grouped = new Map();
  edges.forEach((edge) => {
    if (!positions[edge.source] || !positions[edge.target]) {
      return;
    }
    if (!grouped.has(edge.source)) {
      grouped.set(edge.source, []);
    }
    grouped.get(edge.source).push(edge.target);
  });

  grouped.forEach((targets, sourceId) => {
    const parent = positions[sourceId];
    if (!parent || targets.length < 2) {
      return;
    }

    const sourceType = byId[sourceId]?.device_type || "device";
    const spread = sourceType === "router" ? 420 : 280;
    const left = parent.x - spread / 2;
    const step = spread / Math.max(targets.length - 1, 1);
    targets.forEach((targetId, index) => {
      if (!positions[targetId]) {
        return;
      }
      positions[targetId].x = left + step * index;
    });
  });
}

function normalizedDeviceShape(device) {
  if (device.mobility?.likely_mobile) {
    return { tag: "rect", rx: "16" };
  }

  const shapes = {
    router: { tag: "polygon", points: "0,-32 26,-16 26,16 0,32 -26,16 -26,-16" },
    switch: { tag: "rect", rx: "8" },
    wifi: { tag: "polygon", points: "0,-32 28,0 0,32 -28,0" },
    server: { tag: "rect", rx: "6" },
    printer: { tag: "polygon", points: "-28,-8 -16,-28 16,-28 28,-8 20,24 -20,24" },
    nas: { tag: "polygon", points: "-24,-26 24,-26 30,0 24,26 -24,26 -30,0" },
    device: { tag: "circle" },
  };

  return shapes[device.device_type] || shapes.device;
}

function deviceGlyph(device) {
  if (device.mobility?.likely_mobile) {
    return "MOB";
  }

  const icons = {
    router: "RTR",
    switch: "SW",
    wifi: "AP",
    server: "SRV",
    printer: "PRN",
    nas: "NAS",
    device: "CLI",
  };
  return icons[device.device_type] || "CLI";
}

function trimText(text, limit) {
  if (!text) {
    return "";
  }
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

function base64ToUint8Array(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function bytesToBinaryString(bytes) {
  let result = "";
  for (let index = 0; index < bytes.length; index += 1) {
    result += String.fromCharCode(bytes[index]);
  }
  return result;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatTimestamp(value) {
  if (!value) {
    return "-";
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function formatCounts(counts) {
  return Object.entries(counts)
    .map(([key, value]) => `${key}: ${value}`)
    .join(", ");
}

function describeMac(mac, macDetails) {
  if (!mac) {
    return "Not seen in scan or ARP cache yet";
  }
  if (macDetails.is_randomized) {
    return "Locally administered or randomized device MAC";
  }
  if (macDetails.is_private) {
    return "Locally administered MAC";
  }
  return "Globally unique MAC";
}

function mobileBadgeText(mobility) {
  const confidence = mobility?.confidence || "low";
  return confidence === "high" ? "Likely Mobile" : "Possible Mobile";
}
