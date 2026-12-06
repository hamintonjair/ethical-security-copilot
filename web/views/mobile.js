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

const PROFILE_LABEL = {
  web_triage: "Triaje Web (Zero-Install)",
  agent_root: "Agente CLI / Root",
  agent_standard: "Agente Estándar (API)",
  dns_gateway: "DNS Privado (DoT/DoH)",
  webadb: "Auditoría USB (WebADB)",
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

  // Siluetas continentales esquemáticas (proyección equirectangular 560x250)
  const continents = [
    "M 62,38 L 150,35 L 176,78 L 146,112 L 122,122 L 95,95 Z", // Norteamérica
    "M 142,124 L 194,136 L 208,168 L 182,226 L 158,220 L 148,166 Z", // Sudamérica
    "M 258,44 L 325,38 L 336,76 L 296,88 L 262,80 Z", // Europa
    "M 255,92 L 326,94 L 344,142 L 316,204 L 284,198 L 260,138 Z", // África
    "M 332,40 L 484,44 L 502,98 L 452,132 L 382,124 L 340,86 Z", // Asia
    "M 436,166 L 498,166 L 504,206 L 446,208 Z", // Oceanía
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
  return Date.now() - new Date(iso).getTime() < 90_000;
}

export async function mobileView(ctx) {
  let devices = [];
  try { devices = await api("GET", "/api/mobile/devices"); }
  catch (e) { return { crumb: "Defensa Móvil", node: errorBox(e) }; }

  let selectedId = devices[0]?.id ?? null;
  let activeSubTab = "overview";
  let liveTimer = null;

  const detailSlot = h("div", { class: "stack" });
  const tableBodySlot = h("tbody", {});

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
      { name: "label", label: "Nombre de la persona o equipo", required: true, placeholder: "Ej. Hamilton - Celular corporativo" },
    ];
    const v = await formDialog({
      title: "Generar enlace de Triaje Web (sin instalar nada)",
      intro: "Crea un enlace único (15 min) para diagnosticar un celular o PC desde el navegador con política Zero-Content.",
      submit: "Crear enlace",
      fields,
    });
    if (!v) return;
    try {
      const r = await api("POST", "/api/mobile/enroll-tokens", { ...v, profile: "web_triage" });
      const triageUrl = `${window.location.origin}/app/mobile-check.html?token=${encodeURIComponent(r.token)}`;
      await confirmDialog({
        title: "Enlace listo para enviar",
        confirm: "Cerrar",
        body: h("div", { class: "stack" },
          h("p", { class: "muted" }, "Envía este enlace por WhatsApp, correo o chat. Solo funciona una vez y nunca lee fotos ni mensajes:"),
          h("pre", { class: "report" }, triageUrl),
          h("div", { class: "row" },
            h("button", { type: "button", class: "btn small primary", onclick: () => copyText(triageUrl, "Enlace copiado.") }, "Copiar enlace"),
            h("a", { class: "btn small", href: triageUrl, target: "_blank" }, "Abrir aquí"))),
      });
    } catch (e) { toast(e.message, true); }
  };

  const generateAgentToken = async () => {
    const isGlobal = !ctx.me?.user?.organization;
    const fields = [
      ...(isGlobal ? [{ name: "organization", label: "Cliente / Organización", required: true }] : []),
      { name: "label", label: "Etiqueta del equipo", required: true, placeholder: "Ej. Laptop Windows / Android Lab" },
      { name: "profile", label: "Tipo de agente", type: "select", value: "agent_root", options: [["agent_root", "Agente en Vivo CLI / Root (audit-agent.mjs)"], ["agent_standard", "Agente Estándar / API"]] },
    ];
    const v = await formDialog({
      title: "Conectar Agente CLI en Tiempo Real",
      intro: "Recolecta puertos en escucha, conexiones TCP activas, procesos, firewall, RAM/CPU y responde órdenes como «Auditar ahora».",
      submit: "Generar comando",
      fields,
    });
    if (!v) return;
    try {
      const r = await api("POST", "/api/mobile/enroll-tokens", v);
      const cmdEnroll = `node integrations/mobile/audit-agent.mjs --url ${window.location.origin} --enroll ${r.token} --watch`;
      const cmdNext = `node integrations/mobile/audit-agent.mjs --watch`;
      await confirmDialog({
        title: "Comando listo (enrolamiento + monitoreo en vivo)",
        confirm: "Cerrar",
        body: h("div", { class: "stack-sm" },
          h("p", { class: "muted" }, "1. Pega este comando en la terminal dentro de la carpeta del proyecto (enrola y queda conectado cada 15s):"),
          h("pre", { class: "report" }, cmdEnroll),
          h("div", { class: "row" },
            h("button", { type: "button", class: "btn small primary", onclick: () => copyText(cmdEnroll, "Comando copiado.") }, "Copiar comando en vivo")),
          h("p", { class: "hint" }, `2. Para futuras sesiones en ese mismo equipo ya no necesitas otro token: basta ejecutar «${cmdNext}».`)),
      });
    } catch (e) { toast(e.message, true); }
  };

  const renderDevicesRows = () => {
    tableBodySlot.replaceChildren(...devices.map((d) => {
      const online = isOnlineRecently(d.lastSeen);
      const ii = d.network?.ip_intel ?? {};
      const loc = [ii.city, ii.country].filter(Boolean).join(", ") || d.network?.public_ip || "—";
      return h("tr", {
        class: `link ${d.id === selectedId ? "tr-selected" : ""}`,
        tabindex: "0",
        onclick: () => { selectedId = d.id; renderDevicesRows(); loadDetail(d.id); },
      },
        h("td", {}, h("span", { class: `live-dot ${online ? "" : "idle"}`, title: online ? "Señal reciente (<90s)" : "Inactivo / puntual" }), h("strong", {}, d.label)),
        h("td", {}, d.organization),
        h("td", {}, PROFILE_LABEL[d.profile] ?? d.profile),
        h("td", {}, loc),
        h("td", {}, d.killSwitch ? seal("Kill switch", "bad") : online ? seal("En línea", "ok") : seal("Registrado", "mute")),
        h("td", {}, d.lastSeen ? fmtDate(d.lastSeen) : "—"));
    }));
  };

  const loadDetail = async (id, silent = false) => {
    if (!id) { detailSlot.replaceChildren(); return; }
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
      const sensors = events.filter((e) => e.category === "sensor_audit");
      const riskyPkgs = events.filter((e) => e.category === "package_audit" && Array.isArray(e.dangerous_permissions) && e.dangerous_permissions.length > 0);
      const { score, label: scoreLabel, tone: scoreTone } = computePostureScore(p, n, detections);
      const online = isOnlineRecently(d.lastSeen);

      const sendCmd = async (command, extra = {}) => {
        try {
          await api("POST", `/api/mobile/devices/${d.id}/commands`, { command, params: extra });
          toast(`Orden «${command}» enviada. Si el agente está en modo --watch responderá en unos segundos.`);
          await loadDetail(d.id, true);
          let polls = 0;
          const pollId = setInterval(async () => {
            polls++;
            if (polls > 4 || selectedId !== d.id) { clearInterval(pollId); return; }
            await loadDetail(d.id, true);
          }, 5000);
        } catch (e) { toast(e.message, true); }
      };

      const toggleKill = async () => {
        const next = !d.killSwitch;
        if (next && !(await confirmDialog({ title: `Activar Kill Switch en ${d.label}`, danger: true, confirm: "Detener dispositivo", body: h("p", { class: "muted" }, "El dispositivo rechazará cualquier envío de telemetría de inmediato.") }))) return;
        try {
          await api("POST", `/api/mobile/devices/${d.id}/kill`, { active: next });
          toast(next ? "Kill switch activado." : "Dispositivo reactivado.");
          reload();
        } catch (e) { toast(e.message, true); }
      };

      const removeDevice = async () => {
        if (!(await confirmDialog({ title: `Desconectar y eliminar «${d.label}»`, danger: true, confirm: "Desconectar y eliminar", body: h("p", { class: "muted" }, "Se revocará su token de inmediato y se eliminará de esta lista (quedando registro en Auditoría).") }))) return;
        try {
          await api("POST", `/api/mobile/devices/${d.id}/delete`);
          toast("Dispositivo desconectado y eliminado.");
          reload();
        } catch (e) { toast(e.message, true); }
      };

      // Coordenadas del historial para el radar SVG (GPS autorizado tiene prioridad sobre IP ciudad)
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
        ["privacy", `Escudo Anti-Espionaje (${sensors.length + riskyPkgs.length})`],
        ["network", `Red y Puertos (${flows.length + ports.length})`],
        ["processes", `Procesos y Apps (${pkgs.length})`],
        ["history", `Movimientos y Órdenes (${d.telemetry?.length ?? 0})`],
      ];

      const renderSubTab = () => {
        if (activeSubTab === "overview") {
          const curGeo = geoPoints[0];
          const osmUrl = curGeo ? `https://www.openstreetmap.org/?mlat=${encodeURIComponent(curGeo.lat)}&mlon=${encodeURIComponent(curGeo.lon)}#map=11/${encodeURIComponent(curGeo.lat)}/${encodeURIComponent(curGeo.lon)}` : null;
          const repTone = ii.reputation === "malicious" ? "bad" : ii.reputation === "suspicious" ? "warn" : "ok";

          tabBody.replaceChildren(
            h("div", { class: "mtd-kpis" },
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Sistema y CPU"),
                h("strong", { class: "k-val" }, p.os_version || "—"),
                h("span", { class: "k-sub" }, `${p.cpu_cores ? `${p.cpu_cores} núcleos · ` : ""}${p.architecture || p.model || "—"}`)),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Memoria y Actividad"),
                h("strong", { class: "k-val" }, p.memory_used_pct != null ? `${p.memory_used_pct}% RAM` : (p.memory_gb ? `~${p.memory_gb} GB` : "—")),
                p.memory_used_pct != null ? renderMeterBar(p.memory_used_pct, p.memory_used_pct > 88 ? "bad" : p.memory_used_pct > 75 ? "warn" : "ok") : null,
                h("span", { class: "k-sub" }, `${p.memory_gb ? `${p.memory_gb} GB total` : "Navegador"}${p.uptime_hours != null ? ` · Uptime ${p.uptime_hours}h` : ""}`)),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Superficie de Red"),
                h("strong", { class: "k-val" }, `${flows.length} activas · ${ports.length} puertos`),
                h("span", { class: "k-sub" }, p.rtt_ms ? `Latencia TLS ${p.rtt_ms} ms (${p.connection_type || "HTTPS"})` : `Procesos/Apps: ${p.processes_count ?? pkgs.length}`)),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Defensas del Equipo"),
                h("strong", { class: "k-val" }, p.firewall_enabled === true ? "Firewall ON" : p.firewall_enabled === false ? "Firewall OFF" : (p.hardware_backed_keystore === true ? "TEE Activo" : "Estándar")),
                h("span", { class: "k-sub" }, `CAs usuario: ${p.user_ca_certs_count ?? 0} · ${p.emulator_suspected ? "Emulador" : "Hardware físico"}`))),

            h("div", { class: "mtd-geo-grid" },
              h("div", { class: "mtd-map-card" },
                h("div", { class: "mtd-map-head" },
                  h("strong", {}, "Radar Geográfico y Nodo de Salida IP"),
                  h("span", {}, curGeo ? `${curGeo.title} (${Number(curGeo.lat).toFixed(3)}, ${Number(curGeo.lon).toFixed(3)})` : "Sin coordenadas públicas")),
                renderWorldRadarSvg(geoPoints, repTone),
                h("div", { class: "mtd-map-head" },
                  h("span", {}, geoPoints.length > 1 ? `Puntos trazados en historial: ${geoPoints.length}` : " Monitoreo pasivo Zero-Content"),
                  osmUrl ? h("a", { class: "btn small", href: osmUrl, target: "_blank", rel: "noopener noreferrer" }, "Abrir en OpenStreetMap ↗") : null)),

              h("div", { class: "mtd-intel-card" },
                h("div", { class: "stack-sm" },
                  h("div", { class: "row" },
                    h("strong", { class: "grow" }, "Identidad de Red e ISP"),
                    ii.reputation ? seal(ii.reputation === "clean" ? "IP Limpia" : String(ii.reputation), repTone) : seal("Verificada", "ok")),
                  h("dl", { class: "facts" },
                    h("dt", {}, "IP Pública"), h("dd", { class: "mono" }, n.public_ip || "—"),
                    h("dt", {}, "Operador / ASN"), h("dd", {}, `${ii.isp || "—"}${ii.asn ? ` (${ii.asn})` : ""}`),
                    h("dt", {}, "Ciudad / País"), h("dd", {}, [ii.city, ii.region, ii.country].filter(Boolean).join(", ") || "—"),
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

        if (activeSubTab === "privacy") {
          const bp = p.browser_permissions ?? {};
          const activeCamApps = sensors.filter((s) => s.sensor === "webcam" && s.active_now).map((s) => s.app);
          const activeMicApps = sensors.filter((s) => s.sensor === "microphone" && s.active_now).map((s) => s.app);

          const openRevokePermDialog = async (defaultPkg = "", defaultPerm = "CAMERA") => {
            const v = await formDialog({
              title: "Revocar permiso sensible en Android",
              intro: "Envía la orden pm revoke al agente Android privilegiado para quitarle acceso al sensor o registro.",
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

          tabBody.replaceChildren(
            h("div", { class: "mtd-kpis" },
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Estado de Cámara"),
                h("strong", { class: "k-val" }, p.camera_active_now ? "EN USO AHORA" : (bp.camera ? `Permiso: ${bp.camera}` : "Libre / Inactiva")),
                h("span", { class: "k-sub" }, activeCamApps.length ? `Abierta por: ${activeCamApps.join(", ")}` : "Sin captura activa detectada")),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Estado de Micrófono"),
                h("strong", { class: "k-val" }, p.mic_active_now ? "EN USO AHORA" : (bp.microphone ? `Permiso: ${bp.microphone}` : "Libre / Inactivo")),
                h("span", { class: "k-sub" }, activeMicApps.length ? `Abierto por: ${activeMicApps.join(", ")}` : "Sin captura de audio activa")),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Apps con Permisos Críticos"),
                h("strong", { class: "k-val" }, String(riskyPkgs.length)),
                h("span", { class: "k-sub" }, "Cámara, Mic, SMS, Llamadas o Accesibilidad")),
              h("div", { class: "mtd-kpi" },
                h("span", { class: "k-label" }, "Modo de Auditoría"),
                h("strong", { class: "k-val" }, "Defensivo Puro"),
                h("span", { class: "k-sub" }, "Detecta intrusos sin leer chats ni encender cámara"))),

            Object.keys(bp).length
              ? h("div", { class: "stack-xs" },
                  h("strong", {}, "Permisos pasivos consultados en el navegador"),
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
                    ? "El navegador web no expone el historial global de cámara de otras apps. Ejecuta el Agente CLI (--watch) en PC o Android para ver qué ejecutables accedieron a cámara y micrófono."
                    : "Ningún ejecutable registra accesos recientes a cámara o micrófono en ConsentStore.")),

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
              "1) En Android revisa Ajustes → Seguridad y privacidad → Administrador de permisos (Cámara, Micrófono, SMS, Registro de llamadas) y desactiva cualquier app en Ajustes → Accesibilidad que no reconozcas. ",
              "2) Revisa WhatsApp / Telegram → Dispositivos vinculados y cierra sesiones desconocidas. ",
              "3) En Windows ve a Configuración → Privacidad y seguridad → Cámara / Micrófono para cortar el acceso a ejecutables sospechosos."));
          return;
        }

        if (activeSubTab === "network") {
          if (!flows.length && !ports.length) {
            tabBody.replaceChildren(empty(
              "Sin telemetría de sockets en este perfil",
              d.profile === "web_triage"
                ? "El navegador móvil (Triaje Web) aísla la tabla de sockets del sistema por sandbox. Para inspeccionar puertos en escucha y conexiones TCP por proceso en vivo, conecta el Agente CLI (audit-agent.mjs --watch)."
                : "Ejecuta «node integrations/mobile/audit-agent.mjs --watch» o pulsa «Auditar ahora» para recibir las conexiones y puertos activos del equipo.",
            ));
            return;
          }

          let mode = "all";
          const qIn = h("input", { type: "text", placeholder: "Filtrar por proceso (ej. chrome, svchost), IP o puerto (ej. 443)…" });
          const netRowsSlot = h("tbody", {});
          const externalCount = flows.filter((f) => !isPrivateIp(f.dst_ip)).length;

          const drawNetRows = () => {
            const q = qIn.value.trim().toLowerCase();
            const combined = [
              ...flows.map((f) => ({ kind: "flow", proc: f.process || `PID:${f.pid ?? "?"}`, pid: f.pid, local: `${f.src_ip || "*"}:${f.src_port || "*"}`, remote: `${f.dst_ip}:${f.dst_port}`, dstIp: f.dst_ip, port: f.dst_port, state: f.state || "ESTABLISHED", external: !isPrivateIp(f.dst_ip) })),
              ...ports.map((pt) => ({ kind: "listen", proc: pt.process || `PID:${pt.pid ?? "?"}`, pid: pt.pid, local: `${pt.bind_ip || "*"}:${pt.port}`, remote: "En escucha (entrante)", dstIp: pt.bind_ip, port: pt.port, state: "LISTENING", external: pt.bind_ip === "0.0.0.0" || pt.bind_ip === "::" || pt.bind_ip === "*" })),
            ].filter((row) => {
              if (mode === "external" && !(row.kind === "flow" && row.external)) return false;
              if (mode === "listen" && row.kind !== "listen") return false;
              if (!q) return true;
              return `${row.proc} ${row.local} ${row.remote} ${row.state}`.toLowerCase().includes(q);
            });

            netRowsSlot.replaceChildren(...(combined.length ? combined.map((r) => h("tr", {},
              h("td", {}, r.kind === "flow" ? seal("Conexión TCP", r.external ? "warn" : "mute") : seal("Puerto Escucha", r.external ? "warn" : "ok")),
              h("td", {}, h("strong", {}, r.proc), r.pid ? h("span", { class: "muted mono" }, ` (${r.pid})`) : null),
              h("td", { class: "mono" }, r.local),
              h("td", { class: "mono" }, r.remote, " ", r.kind === "flow" ? seal(r.external ? "IP Pública" : "LAN", r.external ? "ok" : "mute") : (r.external ? seal("Todas las IPs", "warn") : seal("Localhost", "mute"))),
              h("td", { class: "mono" }, r.state),
              h("td", {}, r.kind === "flow" && r.external
                ? h("button", { type: "button", class: "btn small", onclick: () => inspectIpDialog(r.dstIp) }, "Analizar IP")
                : "—"))) : [h("tr", {}, h("td", { colspan: "6", class: "muted" }, "Ninguna conexión coincide con el filtro."))]));
          };

          qIn.addEventListener("input", drawNetRows);
          const mkModeBtn = (id, label) => h("button", {
            type: "button",
            class: "btn small",
            onclick: () => { mode = id; drawNetRows(); },
          }, label);

          drawNetRows();
          tabBody.replaceChildren(
            h("div", { class: "mtd-kpis" },
              h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Conexiones hacia Internet"), h("strong", { class: "k-val" }, String(externalCount)), h("span", { class: "k-sub" }, "IPs públicas externas activas")),
              h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Conexiones totales"), h("strong", { class: "k-val" }, String(flows.length)), h("span", { class: "k-sub" }, "Sesiones TCP establecidas")),
              h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Puertos abiertos"), h("strong", { class: "k-val" }, String(ports.length)), h("span", { class: "k-sub" }, "Servicios locales en LISTENING"))),
            h("div", { class: "mtd-filter-bar" },
              qIn,
              mkModeBtn("all", `Todos (${flows.length + ports.length})`),
              mkModeBtn("external", `Solo IPs Públicas (${externalCount})`),
              mkModeBtn("listen", `Solo Puertos (${ports.length})`)),
            h("div", { class: "table-wrap" }, h("table", {},
              h("thead", {}, h("tr", {}, ["Tipo", "Proceso (PID)", "Origen Local", "Destino / Exposición", "Estado", "Threat Intel"].map((t) => h("th", {}, t)))),
              netRowsSlot)));
          return;
        }

        if (activeSubTab === "processes") {
          if (!pkgs.length) {
            tabBody.replaceChildren(empty("Sin procesos ni APKs en este reporte", "Adjunta un archivo .apk en el Triaje Web o ejecuta el Agente CLI para listar procesos y paquetes instalados."));
            return;
          }
          const qIn = h("input", { type: "text", placeholder: "Buscar proceso, paquete Android o permiso…" });
          const procBody = h("tbody", {});
          const maxMem = Math.max(1, ...pkgs.map((x) => Number(x.memory_kb) || 0));

          const drawProcs = () => {
            const q = qIn.value.trim().toLowerCase();
            const list = pkgs.filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q));
            procBody.replaceChildren(...(list.length ? list.map((ev) => {
              const memMb = ev.memory_kb ? Math.round((Number(ev.memory_kb) / 1024) * 10) / 10 : null;
              const pct = ev.memory_kb ? Math.round((Number(ev.memory_kb) / maxMem) * 100) : 0;
              return h("tr", {},
                h("td", {}, ev.category === "package_audit" ? seal("Paquete / APK", "ok") : seal("Proceso", "mute")),
                h("td", {}, h("strong", {}, ev.package_name || ev.process || "—"), ev.pid ? h("span", { class: "mono muted" }, ` · PID ${ev.pid}`) : null),
                h("td", {}, memMb != null
                  ? h("div", { class: "stack-xs" }, h("span", { class: "mono" }, `${memMb} MB`), renderMeterBar(pct, memMb > 600 ? "warn" : "ok"))
                  : (ev.installer || "—")),
                h("td", { class: "mono" }, ev.apk_sha256 ? `${String(ev.apk_sha256).slice(0, 20)}…` : (Array.isArray(ev.dangerous_permissions) && ev.dangerous_permissions.length ? ev.dangerous_permissions.join(", ") : "Normal")));
            }) : [h("tr", {}, h("td", { colspan: "4", class: "muted" }, "Sin coincidencias."))]));
          };
          qIn.addEventListener("input", drawProcs);
          drawProcs();

          tabBody.replaceChildren(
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
              h("thead", {}, h("tr", {}, ["Categoría", "Nombre / Identificador", "Uso de RAM / Origen", "Integridad / Permisos"].map((t) => h("th", {}, t)))),
              procBody)));
          return;
        }

        // Pestaña: Movimientos y Órdenes
        const telemetryRows = (d.telemetry ?? []).map((t, idx, arr) => {
          const nc = t.payload?.network_context ?? {};
          const info = nc.ip_intel ?? {};
          const prevIp = arr[idx + 1]?.payload?.network_context?.public_ip;
          const ipChanged = prevIp && nc.public_ip && prevIp !== nc.public_ip;
          const g = nc.authorized_geo;
          return h("tr", {},
            h("td", {}, fmtDate(t.receivedAt)),
            h("td", { class: "mono" }, nc.public_ip || "—", ipChanged ? [" ", seal("Cambio de IP", "warn")] : null),
            h("td", {}, [info.isp, [info.city, info.country].filter(Boolean).join(", ")].filter(Boolean).join(" · ") || "—"),
            h("td", { class: "mono" }, g ? `${Number(g.lat).toFixed(4)}, ${Number(g.lon).toFixed(4)}` : (info.lat != null ? `${Number(info.lat).toFixed(2)}, ${Number(info.lon).toFixed(2)} (IP)` : "—")),
            h("td", {}, seal(t.type || "snapshot", "mute"), " ", h("span", { class: "muted" }, t.source)));
        });

        const cmdRows = (d.commands ?? []).map((c) => h("tr", {},
          h("td", { class: "mono" }, h("strong", {}, c.command)),
          h("td", {}, seal(c.status, CMD_TONE[c.status] ?? "mute")),
          h("td", {}, fmtDate(c.createdAt)),
          h("td", {}, c.ackedAt ? fmtDate(c.ackedAt) : "En espera del agente (--watch)"),
          h("td", {}, c.result?.message || (c.result && Object.keys(c.result).length ? JSON.stringify(c.result) : "—"))));

        tabBody.replaceChildren(
          h("div", { class: "stack-sm" },
            h("h3", {}, `Historial de movimientos de red (${d.telemetry?.length ?? 0})`),
            telemetryRows.length
              ? h("div", { class: "table-wrap" }, h("table", {},
                  h("thead", {}, h("tr", {}, ["Fecha", "IP Pública", "Operador / Ciudad", "Coordenadas", "Tipo"].map((t) => h("th", {}, t)))),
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
        tabNav.replaceChildren(...tabsDef.map(([id, title]) => h("button", {
          type: "button",
          role: "tab",
          "aria-selected": String(activeSubTab === id),
          onclick: () => { activeSubTab = id; rebuildTabs(); renderSubTab(); },
        }, title)));
      };
      rebuildTabs();
      renderSubTab();

      detailSlot.replaceChildren(panel(`Dispositivo: ${d.label} (${d.organization})`, h("div", { class: "body stack" },
        h("div", { class: "score-hero" },
          renderScoreRing(score, scoreTone),
          h("div", { class: "stack-xs grow" },
            h("div", { class: "row" },
              seal(scoreLabel, scoreTone),
              seal(PROFILE_LABEL[d.profile] ?? d.profile, "mute"),
              d.killSwitch ? seal("Kill switch activo", "bad") : online ? seal("En línea (vivo)", "ok") : seal("Activo", "ok"),
              p.camera_active_now === true ? seal("¡Cámara en uso!", "bad") : (p.camera_active_now === false ? seal("Cámara libre", "ok") : null),
              p.mic_active_now === true ? seal("¡Micrófono en uso!", "bad") : (p.mic_active_now === false ? seal("Mic libre", "ok") : null)),
            h("p", { class: "muted" }, `${p.os_version || "SO"} · ${p.model || d.id} · Última señal: ${d.lastSeen ? fmtDate(d.lastSeen) : "—"}`)),
          h("div", { class: "row" },
            h("button", { type: "button", class: "btn small", onclick: () => loadDetail(d.id) }, "Refrescar"),
            h("a", { class: "btn small", href: `/api/mobile/devices/${encodeURIComponent(d.id)}/report?format=pdf`, target: "_blank" }, "Descargar PDF"),
            canOps && d.profile !== "web_triage"
              ? h("button", { type: "button", class: "btn small primary", onclick: () => sendCmd("audit_now") }, "Auditar ahora")
              : null,
            canOps && d.profile !== "web_triage"
              ? h("button", { type: "button", class: "btn small danger", onclick: () => sendCmd("conditional_access_revoke") }, "Cerrar sesión agente")
              : null,
            canOps ? h("button", { type: "button", class: `btn small ${d.killSwitch ? "" : "danger"}`, onclick: toggleKill }, d.killSwitch ? "Reactivar" : "Kill switch") : null,
            canOps ? h("button", { type: "button", class: "btn small danger", onclick: removeDevice }, "Eliminar") : null)),
        tabNav,
        tabBody)));
    } catch (e) {
      if (!silent) detailSlot.replaceChildren(errorBox(e));
    }
  };

  renderDevicesRows();
  if (selectedId) loadDetail(selectedId);

  const liveBtn = h("button", {
    type: "button",
    class: "btn small",
    onclick: () => {
      if (liveTimer) {
        stopLiveTimer();
        liveBtn.textContent = "Auto-refresco: OFF";
        liveBtn.classList.remove("primary");
      } else {
        liveBtn.textContent = "Auto-refresco: CADA 12s";
        liveBtn.classList.add("primary");
        liveTimer = setInterval(async () => {
          try {
            devices = await api("GET", "/api/mobile/devices");
            renderDevicesRows();
            if (selectedId) await loadDetail(selectedId, true);
          } catch {}
        }, 12_000);
      }
    },
  }, "Auto-refresco: OFF");

  const webUsbOut = h("p", { class: "muted" }, "Conecta un teléfono Android por cable USB (con Depuración USB activa) en Chrome o Edge para verificar inventario por hardware WebUSB.");
  const testWebUsb = async () => {
    if (!navigator.usb) { webUsbOut.textContent = "Este navegador no soporta WebUSB (usa Chrome o Edge de escritorio)."; return; }
    try {
      const dev = await navigator.usb.requestDevice({ filters: [{ classCode: 255, subclassCode: 66, protocolCode: 1 }] });
      webUsbOut.textContent = `✓ Dispositivo ADB autorizado por USB: ${dev.productName || "Android"} (VID: 0x${dev.vendorId.toString(16)}, PID: 0x${dev.productId.toString(16)}).`;
    } catch (e) { webUsbOut.textContent = `Conexión USB cancelada o sin dispositivo ADB (${e.message}).`; }
  };

  const onlineCount = devices.filter((d) => isOnlineRecently(d.lastSeen)).length;
  const agentCount = devices.filter((d) => d.profile !== "web_triage").length;

  return {
    crumb: "Defensa Móvil",
    title: "Defensa Móvil",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {}, h("h1", {}, "Defensa Móvil y Telemetría de Endpoints"),
          h("p", {}, "Visualiza postura, mapa de red, puertos abiertos, conexiones activas y procesos en vivo bajo política estricta Zero-Content.")),
        h("div", { class: "row" },
          liveBtn,
          ...(ctx.can("openIncident") ? [
            h("button", { class: "btn primary", onclick: generateTriageLink }, "Enlace de Triaje Web"),
            h("button", { class: "btn", onclick: generateAgentToken }, "Conectar Agente en Vivo"),
          ] : []))),
      devices.length ? h("div", { class: "mtd-kpis" },
        h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Flota Registrada"), h("strong", { class: "k-val" }, String(devices.length)), h("span", { class: "k-sub" }, `${onlineCount} transmitiendo en vivo (<90s)`)),
        h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Agentes Continuos"), h("strong", { class: "k-val" }, String(agentCount)), h("span", { class: "k-sub" }, `${devices.length - agentCount} vía Triaje Web sin instalación`)),
        h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Privacidad Garantizada"), h("strong", { class: "k-val" }, "Zero-Content"), h("span", { class: "k-sub" }, "Solo metadatos técnicos y sockets"))) : null,
      panel(`Dispositivos registrados (${devices.length})`,
        devices.length
          ? h("div", { class: "table-wrap" }, h("table", {},
              h("thead", {}, h("tr", {}, ["Dispositivo", "Organización", "Perfil", "Ubicación / Red", "Estado", "Última señal"].map((t) => h("th", {}, t)))),
              tableBodySlot))
          : empty("Sin dispositivos", "Genera un enlace de Triaje Web o conecta el Agente CLI en vivo para visualizar el primer equipo.")),
      detailSlot,
      panel("Auditoría USB puntual (WebUSB / ADB)", h("div", { class: "body stack" },
        webUsbOut,
        h("div", {}, h("button", { type: "button", class: "btn small", onclick: testWebUsb }, "Detectar dispositivo Android por USB"))))),
  };
}
