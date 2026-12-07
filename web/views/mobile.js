import { h, api, panel, empty, seal, fmtDate, toast, copyText, formDialog, confirmDialog, errorBox } from "../lib.js";

const SVG_NS = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v != null && v !== false) el.setAttribute(k, String(v));
  }
  for (const c of kids) {
    if (c == null || c === false) continue;
    if (Array.isArray(c)) c.forEach((x) => x && el.append(x instanceof Node ? x : document.createTextNode(String(x))));
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// Evita que element.replaceChildren(null) pinte el texto literal "null" en el DOM
function setChildren(el, ...nodes) {
  el.replaceChildren(...nodes.flat(Infinity).filter((n) => n != null && n !== false));
}

const PROFILE_LABEL = {
  web_triage: "Vínculo Web en Vivo",
  agent_root: "Agente PC / Root en Vivo",
  agent_standard: "Agente Estándar (API)",
  dns_gateway: "DNS Privado (DoT/DoH)",
  webadb: "Puente Android ADB (Sin Root)",
};
const SEV_TONE = { critical: "bad", high: "bad", medium: "warn", low: "mute", info: "mute" };
const CMD_TONE = { done: "ok", pending: "warn", failed: "bad", unsupported: "mute" };

const isPrivateIp = (ip) => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|fc|fd|fe80)/i.test(String(ip || ""));

function computePostureScore(p = {}, n = {}, detections = []) {
  let score = 100;
  if (p.hardware_backed_keystore === false) score -= 18;
  if (p.emulator_suspected) score -= 25;
  if (p.firewall_enabled === false) score -= 22;
  if (p.selinux_status === "Permissive") score -= 25;
  if (n.webrtc_leak_detected) score -= 8;
  for (const d of detections) {
    if (d.severity === "critical") score -= 30;
    else if (d.severity === "high") score -= 18;
    else if (d.severity === "medium") score -= 7;
  }
  score = Math.max(0, Math.min(100, score));
  const label = score >= 85 ? "Postura Sólida" : score >= 60 ? "Postura Aceptable" : "Riesgo Elevado";
  const tone = score >= 85 ? "ok" : score >= 60 ? "warn" : "bad";
  return { score, label, tone };
}

function renderScoreRing(score, tone) {
  const r = 36;
  const circ = 2 * Math.PI * r;
  const dash = Math.max(0, Math.min(circ, (score / 100) * circ));
  return svg("svg", { viewBox: "0 0 92 92", class: "score-ring", "aria-label": `Puntaje ${score} de 100` },
    svg("circle", { cx: 46, cy: 46, r, class: "ring-track" }),
    svg("circle", { cx: 46, cy: 46, r, class: `ring-fill ${tone}`, "stroke-dasharray": `${dash.toFixed(1)} ${circ.toFixed(1)}` }),
    svg("text", { x: 46, y: 49, class: "ring-num" }, String(score)),
    svg("text", { x: 46, y: 63, class: "ring-sub" }, "/ 100"));
}

function renderMeterBar(pct, tone = "ok") {
  const clamped = Math.max(2, Math.min(100, Number(pct) || 0));
  return svg("svg", { viewBox: "0 0 100 8", preserveAspectRatio: "none", class: "meter-svg" },
    svg("rect", { x: 0, y: 0, width: 100, height: 8, rx: 4, class: "meter-bg" }),
    svg("rect", { x: 0, y: 0, width: clamped, height: 8, rx: 4, class: `meter-fg ${tone}` }));
}

function projectCoord(lat, lon, w = 560, hgt = 250) {
  const x = ((Number(lon) + 180) / 360) * w;
  const y = ((90 - Number(lat)) / 180) * hgt;
  return { x: Math.max(14, Math.min(w - 14, x)), y: Math.max(14, Math.min(hgt - 14, y)) };
}

function renderWorldRadarSvg(points, repTone = "ok") {
  const W = 560, H = 250;
  const grid = [];
  for (let lon = -120; lon <= 120; lon += 60) {
    const { x } = projectCoord(0, lon, W, H);
    grid.push(svg("line", { x1: x, y1: 0, x2: x, y2: H, class: "map-grid-line" }));
  }
  for (const lat of [-60, -30, 30, 60]) {
    const { y } = projectCoord(lat, 0, W, H);
    grid.push(svg("line", { x1: 0, y1: y, x2: W, y2: y, class: "map-grid-line" }));
  }
  const eq = projectCoord(0, 0, W, H);
  grid.push(svg("line", { x1: 0, y1: eq.y, x2: W, y2: eq.y, class: "map-eq-line" }));

  const continents = [
    "M 62,38 L 150,35 L 176,78 L 146,112 L 122,122 L 95,95 Z",
    "M 142,124 L 194,136 L 208,168 L 182,226 L 158,220 L 148,166 Z",
    "M 258,44 L 325,38 L 336,76 L 296,88 L 262,80 Z",
    "M 255,92 L 326,94 L 344,142 L 316,204 L 284,198 L 260,138 Z",
    "M 332,40 L 484,44 L 502,98 L 452,132 L 382,124 L 340,86 Z",
    "M 436,166 L 498,166 L 504,206 L 446,208 Z",
  ];

  const trailPts = points.map((pt) => ({ ...pt, ...projectCoord(pt.lat, pt.lon, W, H) }));
  const current = trailPts[0] || null;
  const polylinePoints = trailPts.length > 1 ? trailPts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ") : "";

  return svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "mtd-map-svg", role: "img", "aria-label": "Mapa de geolocalización de red" },
    ...grid,
    ...continents.map((d) => svg("path", { d, class: "map-land" })),
    polylinePoints ? svg("polyline", { points: polylinePoints, class: "map-trail" }) : null,
    ...trailPts.slice(1).map((p) => svg("circle", { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: 3.5, class: "map-prev-dot" })),
    current ? [
      svg("circle", { cx: current.x.toFixed(1), cy: current.y.toFixed(1), r: 22, class: "map-pulse-outer" }),
      svg("circle", { cx: current.x.toFixed(1), cy: current.y.toFixed(1), r: 11, class: "map-pulse-mid" }),
      svg("circle", { cx: current.x.toFixed(1), cy: current.y.toFixed(1), r: 5, class: `map-pin ${repTone}` }),
      svg("text", { x: Math.min(W - 130, current.x + 12).toFixed(1), y: Math.max(18, current.y - 8).toFixed(1), class: "map-label" }, current.title || "Ubicación activa"),
      svg("text", { x: Math.min(W - 130, current.x + 12).toFixed(1), y: Math.max(31, current.y + 6).toFixed(1), class: "map-coords" }, `${Number(current.lat).toFixed(3)}, ${Number(current.lon).toFixed(3)}`),
    ] : svg("text", { x: W / 2, y: H / 2, "text-anchor": "middle", class: "map-coords" }, "Sin coordenadas públicas (IP local o privada)"));
}

function isOnlineRecently(iso) {
  if (!iso) return false;
  return Date.now() - new Date(iso).getTime() < 45_000;
}

export async function mobileView(ctx) {
  let devices = [];
  try { devices = await api("GET", "/api/mobile/devices"); }
  catch (e) { return { crumb: "Defensa Móvil", node: errorBox(e) }; }

  let selectedId = devices[0]?.id ?? null;
  let activeSubTab = "overview";
  let liveTimer = null;
  const knownIds = new Set(devices.map((d) => d.id));

  const detailSlot = h("div", { class: "stack" });
  const devicesPanelSlot = h("div", {});

  const stopLiveTimer = () => {
    if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
  };
  window.addEventListener("hashchange", () => {
    if (!location.hash.startsWith("#/movil")) stopLiveTimer();
  }, { once: true });

  const reload = () => { stopLiveTimer(); ctx.go("#/movil", true); };

  const inspectIpDialog = async (ip) => {
    if (!ip || isPrivateIp(ip)) {
      toast("Esta dirección IP pertenece a una red local/privada (LAN o CGNAT).");
      return;
    }
    toast(`Consultando inteligencia para ${ip}…`);
    try {
      const r = await api("POST", "/api/prevention/enrich", { ips: [ip], domains: [], urls: [] });
      const item = r.items?.[0];
      await confirmDialog({
        title: `Inteligencia de IP: ${ip}`,
        confirm: "Cerrar",
        body: item
          ? h("div", { class: "stack-sm" },
              h("div", { class: "row" },
                seal(item.verdict === "malicious" ? "Maliciosa" : item.verdict === "suspicious" ? "Sospechosa" : "Sin reportes maliciosos",
                  item.verdict === "malicious" ? "bad" : item.verdict === "suspicious" ? "warn" : "ok"),
                h("span", { class: "mono muted" }, item.indicator)),
              h("ul", {}, (item.details?.length ? item.details : ["Sin alertas en listas públicas (URLhaus / Spamhaus / RDAP)."]).map((d) => h("li", {}, d))))
          : h("p", { class: "muted" }, "No se encontraron registros adicionales para esta IP."),
      });
    } catch (e) { toast(e.message, true); }
  };

  const generateTriageLink = async () => {
    const isGlobal = !ctx.me?.user?.organization;
    const fields = [
      ...(isGlobal ? [{ name: "organization", label: "Cliente / Organización", required: true }] : []),
      { name: "label", label: "Nombre de la persona o equipo", required: true, placeholder: "Ej. Hamilton - Celular Xiaomi" },
    ];
    const v = await formDialog({
      title: "Generar Vínculo Web en Tiempo Real (sin instalar apps)",
      intro: "Al autorizar el enlace, el dispositivo quedará vinculado de forma continua enviando red, batería, permisos y ubicación cada 10s hasta que se desvincule.",
      submit: "Crear enlace en vivo",
      fields,
    });
    if (!v) return;
    try {
      const r = await api("POST", "/api/mobile/enroll-tokens", { ...v, profile: "web_triage" });
      const triageUrl = `${window.location.origin}/app/mobile-check.html?token=${encodeURIComponent(r.token)}`;
      await confirmDialog({
        title: "Enlace listo (esta pantalla detectará la conexión sola)",
        confirm: "Cerrar",
        body: h("div", { class: "stack" },
          h("p", { class: "muted" }, "Envía este enlace al dispositivo. Apenas el usuario pulse «Autorizar y vincular», aparecerá automáticamente aquí en tiempo real:"),
          h("pre", { class: "report" }, triageUrl),
          h("div", { class: "row" },
            h("button", { type: "button", class: "btn small primary", onclick: () => copyText(triageUrl, "Enlace copiado.") }, "Copiar enlace"),
            h("a", { class: "btn small", href: triageUrl, target: "_blank" }, "Abrir aquí"))),
      });
    } catch (e) { toast(e.message, true); }
  };

  const generateAgentToken = async (defaultMode = "host") => {
    const isGlobal = !ctx.me?.user?.organization;
    const fields = [
      ...(isGlobal ? [{ name: "organization", label: "Cliente / Organización", required: true }] : []),
      { name: "label", label: "Etiqueta del equipo", required: true, placeholder: defaultMode === "adb" ? "Ej. Xiaomi 13 Pro (ADB)" : "Ej. Laptop Windows jojama" },
      {
        name: "mode",
        label: "Qué deseas monitorear en vivo (cada 6s)",
        type: "select",
        value: defaultMode,
        options: [
          ["host", "Esta PC / Servidor (apps abiertas, red, puertos y cámara/mic)"],
          ["adb", "Celular Android por cable USB / Wi-Fi ADB (apps que abres en pantalla, permisos y red — SIN ROOT)"],
        ],
      },
    ];
    const v = await formDialog({
      title: "Conectar Agente en Tiempo Real (PC o Android ADB)",
      intro: "Muestra en tiempo real cada aplicación que se abre en pantalla, conexiones de red, puertos, cámara/micrófono y permisos críticos.",
      submit: "Generar comando",
      fields,
    });
    if (!v) return;
    try {
      const isAdb = v.mode === "adb";
      const r = await api("POST", "/api/mobile/enroll-tokens", {
        organization: v.organization,
        label: v.label,
        profile: isAdb ? "webadb" : "agent_root",
      });
      const flagAdb = isAdb ? "--adb " : "";
      const cmdEnroll = `node integrations/mobile/audit-agent.mjs ${flagAdb}--url ${window.location.origin} --enroll ${r.token} --watch`;
      const cmdNext = `node integrations/mobile/audit-agent.mjs ${flagAdb}--watch`;
      await confirmDialog({
        title: isAdb ? "Comando para Celular Android por ADB (Sin Root)" : "Comando para PC / Servidor en Vivo",
        confirm: "Cerrar",
        body: h("div", { class: "stack-sm" },
          isAdb ? h("p", { class: "wizard-note" }, "Conecta el celular por cable USB (con Depuración USB activa en Opciones de desarrollador) y pega este comando en la terminal de tu PC:") : h("p", { class: "muted" }, "Pega este comando en PowerShell dentro de la carpeta del proyecto:"),
          h("pre", { class: "report" }, cmdEnroll),
          h("div", { class: "row" },
            h("button", { type: "button", class: "btn small primary", onclick: () => copyText(cmdEnroll, "Comando copiado.") }, "Copiar comando en vivo")),
          h("p", { class: "hint" }, `El dispositivo quedará vinculado permanentemente. Las próximas veces solo ejecuta: ${cmdNext}`)),
      });
    } catch (e) { toast(e.message, true); }
  };

  const renderDevicesPanel = () => {
    setChildren(devicesPanelSlot, panel(`Dispositivos vinculados (${devices.length})`,
      devices.length
        ? h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Dispositivo", "App / Actividad actual", "Perfil", "Ubicación / Red", "Estado", "Última señal"].map((t) => h("th", {}, t)))),
            h("tbody", {}, devices.map((d) => {
              const online = isOnlineRecently(d.lastSeen);
              const ii = d.network?.ip_intel ?? {};
              const loc = [ii.city, ii.country].filter(Boolean).join(", ") || d.network?.public_ip || "—";
              const fg = d.posture?.foreground_app || (d.posture?.open_ports_count != null ? `${d.posture.active_connections_count ?? 0} conex.` : "—");
              return h("tr", {
                class: `link ${d.id === selectedId ? "tr-selected" : ""}`,
                tabindex: "0",
                onclick: () => { selectedId = d.id; renderDevicesPanel(); loadDetail(d.id); },
              },
                h("td", {}, h("span", { class: `live-dot ${online ? "" : "idle"}`, title: online ? "Transmitiendo en vivo" : "Sin latido en los últimos 45s" }), h("strong", {}, d.label)),
                h("td", { class: "mono" }, fg),
                h("td", {}, PROFILE_LABEL[d.profile] ?? d.profile),
                h("td", {}, loc),
                h("td", {}, d.killSwitch ? seal("Kill switch", "bad") : online ? seal("En línea (vivo)", "ok") : seal("Vinculado", "mute")),
                h("td", {}, d.lastSeen ? fmtDate(d.lastSeen) : "—"));
            }))))
        : empty("Esperando primer dispositivo…", "Esta pantalla escucha en tiempo real cada 6s. Genera un Vínculo Web o ejecuta el Agente CLI y aparecerá aquí automáticamente.")));
  };

  const loadDetail = async (id, silent = false) => {
    if (!id) { setChildren(detailSlot); return; }
    // No interrumpir si el usuario está escribiendo dentro de un filtro del detalle durante un refresco silencioso
    if (silent && detailSlot.contains(document.activeElement) && document.activeElement?.tagName === "INPUT") return;

    selectedId = id;
    try {
      const d = await api("GET", `/api/mobile/devices/${id}`);
      const latest = d.telemetry?.[0];
      const detections = latest?.detections ?? [];
      const drift = latest?.drift ?? [];
      const events = latest?.payload?.events ?? [];
      const p = d.posture ?? {};
      const n = d.network ?? {};
      const ii = n.ip_intel ?? {};
      const canOps = ctx.can("openIncident");

      const ports = events.filter((e) => e.category === "listening_port");
      const flows = events.filter((e) => e.category === "network_flow");
      const pkgs = events.filter((e) => e.category === "package_audit" || e.category === "process_audit");
      const appTimeline = events.filter((e) => e.category === "app_activity");
      const sensors = events.filter((e) => e.category === "sensor_audit");
      const riskyPkgs = events.filter((e) => e.category === "package_audit" && Array.isArray(e.dangerous_permissions) && e.dangerous_permissions.length > 0);
      const { score, label: scoreLabel, tone: scoreTone } = computePostureScore(p, n, detections);
      const online = isOnlineRecently(d.lastSeen);

      const sendCmd = async (command, extra = {}) => {
        try {
          await api("POST", `/api/mobile/devices/${d.id}/commands`, { command, params: extra });
          toast(`Orden «${command}» enviada al dispositivo.`);
          await loadDetail(d.id, false);
        } catch (e) { toast(e.message, true); }
      };

      const toggleKill = async () => {
        const next = !d.killSwitch;
        if (next && !(await confirmDialog({ title: `Activar Kill Switch en ${d.label}`, danger: true, confirm: "Bloquear dispositivo", body: h("p", { class: "muted" }, "Rechazará cualquier conexión del dispositivo de inmediato.") }))) return;
        try {
          await api("POST", `/api/mobile/devices/${d.id}/kill`, { active: next });
          toast(next ? "Kill switch activado." : "Dispositivo reactivado.");
          reload();
        } catch (e) { toast(e.message, true); }
      };

      const removeDevice = async () => {
        if (!(await confirmDialog({ title: `Desvincular y eliminar «${d.label}»`, danger: true, confirm: "Desvincular y eliminar", body: h("p", { class: "muted" }, "Se cerrará su vínculo permanente y se revocarán sus llaves de inmediato.") }))) return;
        try {
          await api("POST", `/api/mobile/devices/${d.id}/delete`);
          toast("Dispositivo desvinculado y eliminado.");
          reload();
        } catch (e) { toast(e.message, true); }
      };

      const geoPoints = [];
      for (const t of d.telemetry ?? []) {
        const tnc = t.payload?.network_context ?? {};
        const tii = tnc.ip_intel ?? {};
        const tg = tnc.authorized_geo;
        if (tg?.lat != null && tg?.lon != null) {
          geoPoints.push({ lat: tg.lat, lon: tg.lon, title: `GPS (±${tg.accuracy_m ?? "?"}m)` });
        } else if (tii.lat != null && tii.lon != null) {
          geoPoints.push({ lat: tii.lat, lon: tii.lon, title: [tii.city, tii.countryCode || tii.country].filter(Boolean).join(", ") });
        }
      }

      const tabBody = h("div", { class: "stack" });
      const tabsDef = [
        ["overview", "Resumen y Mapa IP"],
        ["processes", `Apps Abiertas y Procesos (${pkgs.length})`],
        ["privacy", `Escudo Anti-Espionaje (${sensors.length + riskyPkgs.length})`],
        ["network", `Red y Puertos (${flows.length + ports.length})`],
        ["history", `Movimientos y Órdenes (${d.telemetry?.length ?? 0})`],
      ];

      const renderSubTab = () => {
        if (activeSubTab === "overview") {
          const curGeo = geoPoints[0];
          const osmUrl = curGeo ? `https://www.openstreetmap.org/?mlat=${encodeURIComponent(curGeo.lat)}&mlon=${encodeURIComponent(curGeo.lon)}#map=11/${encodeURIComponent(curGeo.lat)}/${encodeURIComponent(curGeo.lon)}` : null;
          const repTone = ii.reputation === "malicious" ? "bad" : ii.reputation === "suspicious" ? "warn" : "ok";

          setChildren(tabBody,
            h("div", { class: "mtd-kpis" },
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "App en Pantalla / CPU"),
                h("strong", { class: "k-val" }, p.foreground_app || p.os_version || "—"),
                h("span", { class: "k-sub" }, `${p.os_version || "SO"} · ${p.cpu_cores ? `${p.cpu_cores} núcleos` : (p.model || "—")}`)),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Batería y Memoria"),
                h("strong", { class: "k-val" }, p.battery_pct != null
                  ? `${p.battery_pct}%${p.battery_charging ? " ⚡" : ""}`
                  : (p.memory_used_pct != null ? `${p.memory_used_pct}% RAM` : (p.memory_gb ? `~${p.memory_gb} GB` : "—"))),
                p.memory_used_pct != null ? renderMeterBar(p.memory_used_pct, p.memory_used_pct > 88 ? "bad" : p.memory_used_pct > 75 ? "warn" : "ok") : (p.battery_pct != null ? renderMeterBar(p.battery_pct, p.battery_pct < 20 ? "bad" : "ok") : null),
                h("span", { class: "k-sub" }, `${p.memory_gb ? `${p.memory_gb} GB RAM` : ""}${p.storage_quota_gb != null ? ` · Cuota ${p.storage_quota_gb} GB` : ""}${p.uptime_hours != null ? ` · Uptime ${p.uptime_hours}h` : ""}`)),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Superficie de Red"),
                h("strong", { class: "k-val" }, `${flows.length} flujos · ${ports.length} puertos`),
                h("span", { class: "k-sub" }, `${p.connection_type || "IP"}${p.downlink_mbps ? ` ${p.downlink_mbps} Mbps` : ""}${p.rtt_ms ? ` · TLS ${p.rtt_ms} ms` : ""}`)),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Defensas y Sensores"),
                h("strong", { class: "k-val" }, p.firewall_enabled === true ? "Firewall ON" : p.firewall_enabled === false ? "Firewall OFF" : (p.hardware_backed_keystore === true ? "TEE Activo" : "Estándar")),
                h("span", { class: "k-sub" }, p.cameras_count != null ? `${p.cameras_count} Cám · ${p.microphones_count ?? 0} Mic detectados` : `CAs usuario: ${p.user_ca_certs_count ?? 0} · ${p.emulator_suspected ? "Emulador" : "Físico"}`))),

            h("div", { class: "mtd-geo-grid" },
              h("div", { class: "mtd-map-card" },
                h("div", { class: "mtd-map-head" },
                  h("strong", {}, "Radar Geográfico y Nodo de Salida IP"),
                  h("span", {}, curGeo ? `${curGeo.title} (${Number(curGeo.lat).toFixed(3)}, ${Number(curGeo.lon).toFixed(3)})` : "Sin coordenadas públicas")),
                renderWorldRadarSvg(geoPoints, repTone),
                h("div", { class: "mtd-map-head" },
                  h("span", {}, geoPoints.length > 1 ? `Puntos trazados en historial: ${geoPoints.length}` : "Sincronización continua en tiempo real"),
                  osmUrl ? h("a", { class: "btn small", href: osmUrl, target: "_blank", rel: "noopener noreferrer" }, "Abrir en OpenStreetMap ↗") : null)),

              h("div", { class: "mtd-intel-card" },
                h("div", { class: "stack-sm" },
                  h("div", { class: "row" },
                    h("strong", { class: "grow" }, "Identidad de Red, Pantalla e ISP"),
                    ii.reputation ? seal(ii.reputation === "clean" ? "IP Limpia" : String(ii.reputation), repTone) : seal("Verificada", "ok")),
                  h("dl", { class: "facts" },
                    h("dt", {}, "IP Pública"), h("dd", { class: "mono" }, n.public_ip || "—"),
                    h("dt", {}, "Operador / ASN"), h("dd", {}, `${ii.isp || "—"}${ii.asn ? ` (${ii.asn})` : ""}`),
                    h("dt", {}, "Ciudad / País"), h("dd", {}, [ii.city, ii.region, ii.country].filter(Boolean).join(", ") || "—"),
                    h("dt", {}, "Pantalla / Orientación"), h("dd", {}, `${p.screen_res || "—"}${p.screen_orientation ? ` (${p.screen_orientation})` : ""}`),
                    h("dt", {}, "Zona horaria"), h("dd", {}, `${p.timezone || "—"}${ii.timezone && p.timezone && ii.timezone !== p.timezone ? ` (IP: ${ii.timezone})` : ""}`),
                    h("dt", {}, "WebRTC"), h("dd", {}, n.webrtc_leak_detected ? `Visible (${(n.webrtc_candidates ?? []).join(", ")})` : "Sin exposición"),
                    h("dt", {}, "Modelo / GPU"), h("dd", {}, p.webgl_renderer || p.model || "—"))),
                h("div", { class: "row" },
                  n.public_ip && !isPrivateIp(n.public_ip)
                    ? h("button", { type: "button", class: "btn small", onclick: () => inspectIpDialog(n.public_ip) }, "Investigar IP en Threat Intel")
                    : null))),

            Array.isArray(p.interfaces) && p.interfaces.length
              ? h("div", { class: "stack-xs" },
                  h("strong", {}, `Interfaces de red locales detectadas (${p.interfaces.length})`),
                  h("div", { class: "mtd-chip-list" }, p.interfaces.map((iface) =>
                    h("span", { class: "mtd-chip mono" }, `${iface.name}: ${iface.ip}`))))
              : null,

            detections.length
              ? h("div", { class: "stack-sm" },
                  h("h3", {}, `Reglas MITRE ATT&CK / Postura activadas (${detections.length})`),
                  ...detections.map((x) => h("div", { class: "finding" },
                    h("div", { class: "row" }, h("strong", { class: "grow" }, x.rule), seal(x.technique, "mute"), seal(x.severity, SEV_TONE[x.severity] ?? "warn")),
                    h("p", { class: "muted" }, x.detail))))
              : h("p", {}, seal("Sin amenazas MITRE ATT&CK activas en el último corte", "ok")),

            drift.length
              ? h("div", { class: "stack-xs" },
                  h("h3", {}, `Desviaciones respecto al Baseline (${drift.length})`),
                  h("ul", {}, drift.map((dr) => h("li", {}, seal(dr.severity, SEV_TONE[dr.severity] ?? "warn"), " ", dr.detail))))
              : null);
          return;
        }

        if (activeSubTab === "processes") {
          const webSandboxBanner = d.profile === "web_triage"
            ? h("div", { class: "wizard-note" },
                h("div", { class: "row" },
                  h("span", { class: "grow" },
                    h("strong", {}, "¿Quieres ver todas las apps instaladas y qué app abres en tiempo real en este celular Android? "),
                    "Por seguridad de Android, una página web solo ve su propia pestaña. Conecta el celular por cable USB (Depuración USB activa, sin Root) y usa el Puente Android ADB:"),
                  canOps ? h("button", { type: "button", class: "btn small primary", onclick: () => generateAgentToken("adb") }, "Conectar este Android por ADB (Sin Root)") : null))
            : null;

          if (!pkgs.length && !appTimeline.length) {
            setChildren(tabBody,
              webSandboxBanner,
              empty("Sin procesos ni apps reportadas aún", "Ejecuta el Agente CLI (--watch) o el Puente Android ADB (--adb --watch) para ver cada aplicación que se abre en tiempo real."));
            return;
          }

          const qIn = h("input", { type: "text", placeholder: "Buscar app abierta, paquete Android o proceso…" });
          const procBody = h("tbody", {});
          const maxMem = Math.max(1, ...pkgs.map((x) => Number(x.memory_kb) || 0));

          const drawProcs = () => {
            const q = qIn.value.trim().toLowerCase();
            const list = pkgs.filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
            setChildren(procBody, ...(list.length ? list.map((ev) => {
              const memMb = ev.memory_kb ? Math.round((Number(ev.memory_kb) / 1024) * 10) / 10 : null;
              const pct = ev.memory_kb ? Math.round((Number(ev.memory_kb) / maxMem) * 100) : 0;
              return h("tr", { class: ev.in_foreground ? "tr-selected" : "" },
                h("td", {},
                  ev.in_foreground ? seal("En pantalla ahora", "ok") : (ev.open_window ? seal("Ventana abierta", "warn") : (ev.category === "package_audit" ? seal("App instalada", "mute") : seal("Fondo", "mute")))),
                h("td", {}, h("strong", {}, ev.package_name || ev.process || "—"), ev.pid ? h("span", { class: "mono muted" }, ` · PID ${ev.pid}`) : null),
                h("td", {}, memMb != null
                  ? h("div", { class: "stack-xs" }, h("span", { class: "mono" }, `${memMb} MB`), renderMeterBar(pct, memMb > 600 ? "warn" : "ok"))
                  : (ev.installer || "Activa")),
                h("td", { class: "mono" }, ev.apk_sha256 ? `${String(ev.apk_sha256).slice(0, 20)}…` : (Array.isArray(ev.dangerous_permissions) && ev.dangerous_permissions.length ? ev.dangerous_permissions.join(", ") : "Normal")));
            }) : [h("tr", {}, h("td", { colspan: "4", class: "muted" }, "Sin coincidencias."))]));
          };
          qIn.addEventListener("input", drawProcs);
          drawProcs();

          setChildren(tabBody,
            webSandboxBanner,
            appTimeline.length
              ? h("div", { class: "stack-xs" },
                  h("h3", {}, `Secuencia en tiempo real de aplicaciones abiertas (${appTimeline.length})`),
                  h("div", { class: "mtd-chip-list" }, appTimeline.map((a, idx) =>
                    h("span", { class: "mtd-chip" },
                      idx === 0 ? seal("Actual", "ok") : null,
                      h("strong", { class: "mono" }, a.app),
                      h("span", { class: "muted" }, new Date(a.switched_at_utc).toLocaleTimeString("es-CO"))))))
              : null,
            h("div", { class: "mtd-filter-bar" },
              qIn,
              canOps && d.profile !== "web_triage" ? h("button", {
                type: "button",
                class: "btn small",
                onclick: async () => {
                  const v = await formDialog({ title: "Aislar / inhabilitar paquete Android", submit: "Enviar orden", fields: [{ name: "package_name", label: "Nombre del paquete", required: true, placeholder: "com.ejemplo.sospechoso" }] });
                  if (v) sendCmd("disable_package", v);
                },
              }, "Aislar paquete Android") : null),
            h("div", { class: "table-wrap" }, h("table", {},
              h("thead", {}, h("tr", {}, ["Estado en Vivo", "Aplicación / Proceso", "RAM / Origen", "Permisos / Integridad"].map((t) => h("th", {}, t)))),
              procBody)));
          return;
        }

        if (activeSubTab === "privacy") {
          const bp = p.browser_permissions ?? {};
          const activeCamApps = sensors.filter((s) => s.sensor === "webcam" && s.active_now).map((s) => s.app);
          const activeMicApps = sensors.filter((s) => s.sensor === "microphone" && s.active_now).map((s) => s.app);

          const openRevokePermDialog = async (defaultPkg = "", defaultPerm = "CAMERA") => {
            const v = await formDialog({
              title: "Revocar permiso sensible en Android",
              intro: "Envía la orden pm revoke al agente Android (ADB o Root) para quitarle acceso al sensor.",
              submit: "Revocar permiso",
              fields: [
                { name: "package_name", label: "Paquete Android", required: true, value: defaultPkg, placeholder: "com.ejemplo.sospechoso" },
                {
                  name: "permission",
                  label: "Permiso a revocar",
                  type: "select",
                  value: defaultPerm,
                  options: [
                    ["CAMERA", "CAMERA (Cámara)"],
                    ["RECORD_AUDIO", "RECORD_AUDIO (Micrófono)"],
                    ["READ_SMS", "READ_SMS (Lectura de SMS)"],
                    ["RECEIVE_SMS", "RECEIVE_SMS (Recepción de SMS)"],
                    ["READ_CALL_LOG", "READ_CALL_LOG (Registro de llamadas)"],
                    ["ACCESS_FINE_LOCATION", "ACCESS_FINE_LOCATION (Ubicación GPS)"],
                  ],
                },
              ],
            });
            if (v) sendCmd("revoke_permission", v);
          };

          setChildren(tabBody,
            h("div", { class: "mtd-kpis" },
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Estado de Cámara"),
                h("strong", { class: "k-val" }, p.camera_active_now ? "EN USO AHORA" : (bp.camera ? `Permiso: ${bp.camera}` : "Libre / Inactiva")),
                h("span", { class: "k-sub" }, activeCamApps.length ? `Abierta por: ${activeCamApps.join(", ")}` : (p.cameras_count != null ? `${p.cameras_count} cámara(s) detectadas` : "Sin captura activa"))),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Estado de Micrófono"),
                h("strong", { class: "k-val" }, p.mic_active_now ? "EN USO AHORA" : (bp.microphone ? `Permiso: ${bp.microphone}` : "Libre / Inactivo")),
                h("span", { class: "k-sub" }, activeMicApps.length ? `Abierto por: ${activeMicApps.join(", ")}` : (p.microphones_count != null ? `${p.microphones_count} micrófono(s) detectados` : "Sin captura de audio"))),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Apps con Permisos Críticos"),
                h("strong", { class: "k-val" }, String(riskyPkgs.length)),
                h("span", { class: "k-sub" }, "Cámara, Mic, SMS, Llamadas o Accesibilidad")),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Modo de Auditoría"),
                h("strong", { class: "k-val" }, "Defensivo Puro"),
                h("span", { class: "k-sub" }, "Detecta abusos sin leer chats ni encender cámara"))),

            Object.keys(bp).length
              ? h("div", { class: "stack-xs" },
                  h("strong", {}, "Estado en vivo de permisos del navegador"),
                  h("div", { class: "mtd-chip-list" }, Object.entries(bp).map(([k, val]) =>
                    h("span", { class: "mtd-chip" }, h("strong", {}, k), " ", seal(String(val), val === "granted" ? "warn" : "ok")))))
              : null,

            h("div", { class: "stack-sm" },
              h("h3", {}, `Registro forense de acceso a Cámara y Micrófono (${sensors.length})`),
              sensors.length
                ? h("div", { class: "table-wrap" }, h("table", {},
                    h("thead", {}, h("tr", {}, ["Sensor", "Aplicación / Ejecutable", "Estado Actual", "Último Uso Registrado", "Ruta / Detalle"].map((t) => h("th", {}, t)))),
                    h("tbody", {}, sensors.map((s) => h("tr", {},
                      h("td", {}, s.sensor === "webcam" ? seal("Cámara", s.active_now ? "bad" : "mute") : seal("Micrófono", s.active_now ? "bad" : "mute")),
                      h("td", {}, h("strong", {}, s.app || "—")),
                      h("td", {}, s.active_now ? seal("ACTIVO AHORA", "bad") : seal("Inactivo", "ok")),
                      h("td", {}, s.last_used_utc ? fmtDate(s.last_used_utc) : "—"),
                      h("td", { class: "mono muted" }, s.app_path || s.consent || "App del sistema"))))))
                : h("p", { class: "muted" }, d.profile === "web_triage"
                    ? "En Vínculo Web se auditan los permisos del navegador. Para auditar el registro global de cámara/micrófono de todas las apps del teléfono, conéctalo con el botón «Conectar Android por ADB»."
                    : "Ningún ejecutable registra accesos activos o recientes a cámara/micrófono.")),

            h("div", { class: "stack-sm" },
              h("div", { class: "row" },
                h("h3", { class: "grow" }, `Auditoría Anti-Stalkerware de permisos sensibles (${riskyPkgs.length})`),
                canOps && d.profile !== "web_triage"
                  ? h("button", { type: "button", class: "btn small", onclick: () => openRevokePermDialog() }, "Revocar permiso Android")
                  : null),
              riskyPkgs.length
                ? h("div", { class: "table-wrap" }, h("table", {},
                    h("thead", {}, h("tr", {}, ["Paquete / APK", "Origen de Instalación", "Permisos de Espionaje Detectados", "Contención"].map((t) => h("th", {}, t)))),
                    h("tbody", {}, riskyPkgs.map((pk) => {
                      const perms = pk.dangerous_permissions || [];
                      const sideload = pk.installer === "unknown_sideload";
                      return h("tr", {},
                        h("td", {}, h("strong", {}, pk.package_name || "—")),
                        h("td", {}, seal(sideload ? "Sideload / Fuera de tienda" : String(pk.installer || "Instalada"), sideload ? "bad" : "mute")),
                        h("td", { class: "mono" }, perms.join(", ")),
                        h("td", {}, canOps && d.profile !== "web_triage"
                          ? h("div", { class: "row" },
                              h("button", { type: "button", class: "btn small", onclick: () => openRevokePermDialog(pk.package_name, perms[0] || "CAMERA") }, "Quitar permiso"),
                              h("button", { type: "button", class: "btn small danger", onclick: () => sendCmd("disable_package", { package_name: pk.package_name }) }, "Aislar app"))
                          : "Desinstalar manualmente si no se reconoce"));
                    }))))
                : h("p", { class: "muted" }, "No se detectaron aplicaciones o APKs con combinación de permisos de espionaje en este corte.")),

            h("div", { class: "wizard-note" },
              h("strong", {}, "Protocolo rápido de contención ante sospecha de espionaje: "),
              "1) En Android revisa Ajustes → Seguridad y privacidad → Administrador de permisos (Cámara, Micrófono, SMS, Registro de llamadas) y desactiva cualquier app desconocida en Ajustes → Accesibilidad. ",
              "2) Revisa WhatsApp / Telegram → Dispositivos vinculados y cierra sesiones desconocidas. ",
              "3) En Windows ve a Configuración → Privacidad y seguridad → Cámara / Micrófono para bloquear ejecutables no autorizados."));
          return;
        }

        if (activeSubTab === "network") {
          if (!flows.length && !ports.length) {
            setChildren(tabBody, empty(
              "Sin flujos de red registrados aún",
              "Abre de nuevo el enlace en el dispositivo (para activar el latido continuo cada 10s) o conecta el Agente CLI / ADB (--watch).",
            ));
            return;
          }

          let mode = "all";
          const qIn = h("input", { type: "text", placeholder: "Filtrar por proceso, IP o puerto…" });
          const netRowsSlot = h("tbody", {});
          const externalCount = flows.filter((f) => !isPrivateIp(f.dst_ip)).length;

          const drawNetRows = () => {
            const q = qIn.value.trim().toLowerCase();
            const combined = [
              ...flows.map((f) => ({ kind: "flow", proc: f.process || `PID:${f.pid ?? "?"}`, pid: f.pid, local: `${f.src_ip || "*"}:${f.src_port || "*"}`, remote: `${f.dst_ip}:${f.dst_port}`, dstIp: f.dst_ip, state: f.state || "ESTABLISHED", external: !isPrivateIp(f.dst_ip) })),
              ...ports.map((pt) => ({ kind: "listen", proc: pt.process || `PID:${pt.pid ?? "?"}`, pid: pt.pid, local: `${pt.bind_ip || "*"}:${pt.port}`, remote: "En escucha (entrante)", dstIp: pt.bind_ip, state: "LISTENING", external: pt.bind_ip === "0.0.0.0" || pt.bind_ip === "::" || pt.bind_ip === "*" })),
            ].filter((row) => {
              if (mode === "external" && !(row.kind === "flow" && row.external)) return false;
              if (mode === "listen" && row.kind !== "listen") return false;
              if (!q) return true;
              return `${row.proc} ${row.local} ${row.remote} ${row.state}`.toLowerCase().includes(q);
            });

            setChildren(netRowsSlot, ...(combined.length ? combined.map((r) => h("tr", {},
              h("td", {}, r.kind === "flow" ? seal("Conexión", r.external ? "warn" : "mute") : seal("Puerto Escucha", r.external ? "warn" : "ok")),
              h("td", {}, h("strong", {}, r.proc), r.pid ? h("span", { class: "muted mono" }, ` (${r.pid})`) : null),
              h("td", { class: "mono" }, r.local),
              h("td", { class: "mono" }, r.remote, " ", r.kind === "flow" ? seal(r.external ? "Externa" : "LAN", r.external ? "ok" : "mute") : (r.external ? seal("Todas las IPs", "warn") : seal("Local", "mute"))),
              h("td", { class: "mono" }, r.state),
              h("td", {}, r.kind === "flow" && r.external && /^\d+\.\d+\.\d+\.\d+$/.test(String(r.dstIp || ""))
                ? h("button", { type: "button", class: "btn small", onclick: () => inspectIpDialog(r.dstIp) }, "Analizar IP")
                : "—"))) : [h("tr", {}, h("td", { colspan: "6", class: "muted" }, "Ninguna conexión coincide con el filtro."))]));
          };

          qIn.addEventListener("input", drawNetRows);
          const mkModeBtn = (id, label) => h("button", { type: "button", class: "btn small", onclick: () => { mode = id; drawNetRows(); } }, label);

          drawNetRows();
          setChildren(tabBody,
            h("div", { class: "mtd-kpis" },
              h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Destinos Externos"), h("strong", { class: "k-val" }, String(externalCount)), h("span", { class: "k-sub" }, "Conexiones hacia fuera de la LAN")),
              h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Flujos Activos"), h("strong", { class: "k-val" }, String(flows.length)), h("span", { class: "k-sub" }, "Sesiones de red activas")),
              h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Puertos en Escucha"), h("strong", { class: "k-val" }, String(ports.length)), h("span", { class: "k-sub" }, "Servicios locales abiertos"))),
            h("div", { class: "mtd-filter-bar" },
              qIn,
              mkModeBtn("all", `Todos (${flows.length + ports.length})`),
              mkModeBtn("external", `Externas (${externalCount})`),
              mkModeBtn("listen", `Puertos (${ports.length})`)),
            h("div", { class: "table-wrap" }, h("table", {},
              h("thead", {}, h("tr", {}, ["Tipo", "Proceso / Origen", "Endpoint Local", "Destino / Exposición", "Estado", "Threat Intel"].map((t) => h("th", {}, t)))),
              netRowsSlot)));
          return;
        }

        const telemetryRows = (d.telemetry ?? []).map((t, idx, arr) => {
          const nc = t.payload?.network_context ?? {};
          const tp = t.payload?.posture ?? {};
          const info = nc.ip_intel ?? {};
          const prevIp = arr[idx + 1]?.payload?.network_context?.public_ip;
          const ipChanged = prevIp && nc.public_ip && prevIp !== nc.public_ip;
          const g = nc.authorized_geo;
          return h("tr", {},
            h("td", {}, fmtDate(t.receivedAt)),
            h("td", { class: "mono" }, nc.public_ip || "—", ipChanged ? [" ", seal("Cambio de IP", "warn")] : null),
            h("td", {}, [info.isp, [info.city, info.country].filter(Boolean).join(", ")].filter(Boolean).join(" · ") || "—"),
            h("td", { class: "mono" }, tp.foreground_app || (g ? `${Number(g.lat).toFixed(4)}, ${Number(g.lon).toFixed(4)}` : "—")),
            h("td", {}, seal(t.type || "snapshot", "mute"), " ", h("span", { class: "muted" }, t.source)));
        });

        const cmdRows = (d.commands ?? []).map((c) => h("tr", {},
          h("td", { class: "mono" }, h("strong", {}, c.command)),
          h("td", {}, seal(c.status, CMD_TONE[c.status] ?? "mute")),
          h("td", {}, fmtDate(c.createdAt)),
          h("td", {}, c.ackedAt ? fmtDate(c.ackedAt) : "Pendiente del próximo latido"),
          h("td", {}, c.result?.message || (c.result && Object.keys(c.result).length ? JSON.stringify(c.result) : "—"))));

        setChildren(tabBody,
          h("div", { class: "stack-sm" },
            h("h3", {}, `Historial de latidos, red y actividad (${d.telemetry?.length ?? 0})`),
            telemetryRows.length
              ? h("div", { class: "table-wrap" }, h("table", {},
                  h("thead", {}, h("tr", {}, ["Fecha", "IP Pública", "Operador / Ciudad", "App / GPS", "Origen"].map((t) => h("th", {}, t)))),
                  h("tbody", {}, telemetryRows)))
              : h("p", { class: "muted" }, "Sin reportes registrados.")),
          h("div", { class: "stack-sm" },
            h("h3", {}, `Cola e historial de órdenes remotas (${d.commands?.length ?? 0})`),
            cmdRows.length
              ? h("div", { class: "table-wrap" }, h("table", {},
                  h("thead", {}, h("tr", {}, ["Orden", "Estado", "Creada", "Confirmada (ACK)", "Resultado"].map((t) => h("th", {}, t)))),
                  h("tbody", {}, cmdRows)))
              : h("p", { class: "muted" }, "No se han enviado órdenes a este dispositivo.")));
      };

      const tabNav = h("div", { class: "tabs", role: "tablist" });
      const rebuildTabs = () => {
        setChildren(tabNav, ...tabsDef.map(([id, title]) => h("button", {
          type: "button",
          role: "tab",
          "aria-selected": String(activeSubTab === id),
          onclick: () => { activeSubTab = id; rebuildTabs(); renderSubTab(); },
        }, title)));
      };
      rebuildTabs();
      renderSubTab();

      setChildren(detailSlot, panel(`Dispositivo: ${d.label} (${d.organization})`, h("div", { class: "body stack" },
        h("div", { class: "score-hero" },
          renderScoreRing(score, scoreTone),
          h("div", { class: "stack-xs grow" },
            h("div", { class: "row" },
              seal(scoreLabel, scoreTone),
              seal(PROFILE_LABEL[d.profile] ?? d.profile, "mute"),
              d.killSwitch ? seal("Kill switch activo", "bad") : online ? seal("Transmitiendo en vivo", "ok") : seal("Vinculado", "mute"),
              p.foreground_app ? seal(`App activa: ${p.foreground_app}`, "ok") : null,
              p.battery_pct != null ? seal(`Batería ${p.battery_pct}%${p.battery_charging ? " ⚡" : ""}`, p.battery_pct < 20 ? "warn" : "mute") : null,
              p.camera_active_now === true ? seal("¡Cámara en uso!", "bad") : (p.camera_active_now === false ? seal("Cámara libre", "ok") : null),
              p.mic_active_now === true ? seal("¡Micrófono en uso!", "bad") : (p.mic_active_now === false ? seal("Mic libre", "ok") : null)),
            h("p", { class: "muted" }, `${p.os_version || "SO"} · ${p.model || d.id} · Última señal: ${d.lastSeen ? fmtDate(d.lastSeen) : "—"}`)),
          h("div", { class: "row" },
            h("button", { type: "button", class: "btn small", onclick: () => loadDetail(d.id, false) }, "Refrescar"),
            h("a", { class: "btn small", href: `/api/mobile/devices/${encodeURIComponent(d.id)}/report?format=pdf`, target: "_blank" }, "Descargar PDF"),
            canOps ? h("button", { type: "button", class: "btn small primary", onclick: () => sendCmd("audit_now") }, "Auditar ahora") : null,
            canOps ? h("button", { type: "button", class: "btn small danger", onclick: () => sendCmd("conditional_access_revoke") }, "Desconectar sesión") : null,
            canOps ? h("button", { type: "button", class: `btn small ${d.killSwitch ? "" : "danger"}`, onclick: toggleKill }, d.killSwitch ? "Reactivar" : "Kill switch") : null,
            canOps ? h("button", { type: "button", class: "btn small danger", onclick: removeDevice }, "Eliminar") : null)),
        tabNav,
        tabBody)));
    } catch (e) {
      if (!silent) setChildren(detailSlot, errorBox(e));
    }
  };

  renderDevicesPanel();
  if (selectedId) loadDetail(selectedId);

  const pollNow = async () => {
    try {
      const fresh = await api("GET", "/api/mobile/devices");
      let newlyConnected = null;
      for (const item of fresh) {
        if (!knownIds.has(item.id)) {
          knownIds.add(item.id);
          newlyConnected = item;
        }
      }
      devices = fresh;
      if (newlyConnected) {
        selectedId = newlyConnected.id;
        toast(`📡 Dispositivo detectado y vinculado en vivo: ${newlyConnected.label}`);
      } else if (!selectedId && devices[0]) {
        selectedId = devices[0].id;
      }
      renderDevicesPanel();
      if (selectedId) await loadDetail(selectedId, !newlyConnected);
    } catch {}
  };

  const liveBtn = h("button", {
    type: "button",
    class: "btn small primary",
    onclick: () => {
      if (liveTimer) {
        stopLiveTimer();
        liveBtn.textContent = "Escucha en vivo: PAUSADA";
        liveBtn.classList.remove("primary");
      } else {
        liveBtn.textContent = "Escucha en vivo: CADA 6s";
        liveBtn.classList.add("primary");
        liveTimer = setInterval(pollNow, 6_000);
      }
    },
  }, "Escucha en vivo: CADA 6s");

  // Activo por defecto para detectar al instante cuando alguien autoriza el enlace o inicia el agente
  liveTimer = setInterval(pollNow, 6_000);

  return {
    crumb: "Defensa Móvil",
    title: "Defensa Móvil",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {}, h("h1", {}, "Defensa Móvil y Monitoreo en Tiempo Real"),
          h("p", {}, "Detección instantánea de dispositivos vinculados, aplicaciones abiertas en pantalla, red, puertos y escudo anti-espionaje (Zero-Content).")),
        h("div", { class: "row" },
          liveBtn,
          ...(ctx.can("openIncident") ? [
            h("button", { class: "btn primary", onclick: generateTriageLink }, "Vínculo Web en Vivo"),
            h("button", { class: "btn", onclick: () => generateAgentToken("adb") }, "Android por ADB (Sin Root)"),
            h("button", { class: "btn", onclick: () => generateAgentToken("host") }, "Agente PC en Vivo"),
          ] : []))),
      devicesPanelSlot,
      detailSlot),
  };
}
