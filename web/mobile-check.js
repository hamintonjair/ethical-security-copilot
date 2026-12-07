import { h, panel, seal, copyText } from "./lib.js";

const root = document.getElementById("triage-root");
const urlToken = new URLSearchParams(location.search).get("token") ?? "";
const STORAGE_KEY = "esc_mobile_live_v1";
const SVG_NS = "http://www.w3.org/2000/svg";

function svg(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v != null && v !== false) el.setAttribute(k, String(v));
  }
  for (const c of kids) {
    if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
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

function loadSavedSession() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const s = JSON.parse(raw);
    return s?.deviceId && s?.deviceToken && s?.hmacSecret ? s : null;
  } catch { return null; }
}

function saveSession(s) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(s)); } catch {}
}

function clearSavedSession() {
  try { localStorage.removeItem(STORAGE_KEY); } catch {}
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sigBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function signedDevicePost(path, session, bodyObj) {
  const rawBody = JSON.stringify(bodyObj);
  const ts = new Date().toISOString();
  const sig = await hmacSha256Hex(session.hmacSecret, ts + rawBody);
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${session.deviceToken}`,
      "X-Timestamp": ts,
      "X-Signature": sig,
    },
    body: rawBody,
  });
  let data = {};
  try { data = await res.json(); } catch {}
  return { res, data };
}

async function detectWebRtcLeak() {
  if (typeof RTCPeerConnection === "undefined") return { leak: false, candidates: [] };
  return new Promise((resolve) => {
    const ips = new Set();
    let done = false;
    const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    pc.createDataChannel("probe");
    pc.onicecandidate = (e) => {
      if (e.candidate?.candidate) {
        const m = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/.exec(e.candidate.candidate);
        if (m) ips.add(m[1]);
      } else if (!done) { done = true; pc.close(); resolve({ leak: ips.size > 0, candidates: [...ips] }); }
    };
    pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(() => { if (!done) { done = true; resolve({ leak: false, candidates: [] }); } });
    setTimeout(() => { if (!done) { done = true; try { pc.close(); } catch {} resolve({ leak: ips.size > 0, candidates: [...ips] }); } }, 2000);
  });
}

async function measureHttpsRtt() {
  try {
    const t0 = performance.now();
    await fetch("/readyz", { cache: "no-store" });
    return Math.max(1, Math.round(performance.now() - t0));
  } catch { return undefined; }
}

function getWebGlRenderer() {
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return "";
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    return ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) ?? "") : "";
  } catch { return ""; }
}

async function queryBrowserPermissionsPassive() {
  const out = {};
  if (!navigator.permissions?.query) return out;
  for (const name of ["camera", "microphone", "geolocation", "notifications"]) {
    try {
      const st = await navigator.permissions.query({ name });
      if (st?.state) out[name] = st.state;
    } catch {}
  }
  return out;
}

async function collectBatteryAndStorage() {
  let batteryPct = undefined;
  let batteryCharging = undefined;
  if (navigator.getBattery) {
    try {
      const b = await navigator.getBattery();
      if (typeof b.level === "number") batteryPct = Math.round(b.level * 100);
      if (typeof b.charging === "boolean") batteryCharging = b.charging;
    } catch {}
  }
  let storageUsedGb = undefined;
  let storageQuotaGb = undefined;
  if (navigator.storage?.estimate) {
    try {
      const est = await navigator.storage.estimate();
      if (typeof est.usage === "number") storageUsedGb = Math.round((est.usage / (1024 ** 3)) * 100) / 100;
      if (typeof est.quota === "number") storageQuotaGb = Math.round((est.quota / (1024 ** 3)) * 10) / 10;
    } catch {}
  }
  let camerasCount = undefined;
  let microphonesCount = undefined;
  if (navigator.mediaDevices?.enumerateDevices) {
    try {
      const devs = await navigator.mediaDevices.enumerateDevices();
      camerasCount = devs.filter((d) => d.kind === "videoinput").length;
      microphonesCount = devs.filter((d) => d.kind === "audioinput").length;
    } catch {}
  }
  return { batteryPct, batteryCharging, storageUsedGb, storageQuotaGb, camerasCount, microphonesCount };
}

async function analyzeApkLocally(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  const sha = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const bytes = new Uint8Array(buf);
  const isZip = bytes[0] === 0x50 && bytes[1] === 0x4b;
  const textSample = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 768_000)));
  const perms = [];
  const STALKERWARE_PERMS = [
    "CAMERA", "RECORD_AUDIO", "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
    "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "READ_CONTACTS",
    "ACCESS_FINE_LOCATION", "BIND_ACCESSIBILITY_SERVICE",
    "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_DEVICE_ADMIN",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
  ];
  for (const p of STALKERWARE_PERMS) {
    if (textSample.includes(`android.permission.${p}`) || (p.startsWith("BIND_") && textSample.includes(p))) perms.push(p);
  }
  return { fileName: file.name, sizeBytes: file.size, sha256: sha, isZip, dangerousPermissions: perms };
}

function computeClientScore({ tee, emulator, webrtcLeak, detections }) {
  let score = 100;
  if (tee === false) score -= 18;
  if (emulator) score -= 25;
  if (webrtcLeak) score -= 8;
  for (const d of detections ?? []) {
    if (d.severity === "critical") score -= 30;
    else if (d.severity === "high") score -= 18;
  }
  score = Math.max(0, Math.min(100, score));
  const label = score >= 85 ? "Postura Sólida" : score >= 60 ? "Postura Aceptable" : "Riesgo Elevado";
  const tone = score >= 85 ? "ok" : score >= 60 ? "warn" : "bad";
  return { score, label, tone };
}

async function collectFullWebSnapshot({ includeGeo = false, apkMeta = null, cachedWebrtc = null } = {}) {
  let hints = {};
  if (navigator.userAgentData?.getHighEntropyValues) {
    try { hints = await navigator.userAgentData.getHighEntropyValues(["platformVersion", "model", "architecture", "fullVersionList"]); } catch {}
  }
  let tee = undefined;
  if (window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) {
    try { tee = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch {}
  }
  const webgl = getWebGlRenderer();
  const emulator = /swiftshader|llvmpipe|emulator|genymotion/i.test(webgl);
  const [webrtc, rttMs, browserPerms, hw] = await Promise.all([
    cachedWebrtc ? Promise.resolve(cachedWebrtc) : detectWebRtcLeak(),
    measureHttpsRtt(),
    queryBrowserPermissionsPassive(),
    collectBatteryAndStorage(),
  ]);

  let geo = undefined;
  if (includeGeo && navigator.geolocation) {
    geo = await new Promise((resolve) => {
      navigator.geolocation.getCurrentPosition(
        (p) => resolve({ lat: p.coords.latitude, lon: p.coords.longitude, accuracy_m: Math.round(p.coords.accuracy) }),
        () => resolve(undefined),
        { timeout: 4500, maximumAge: 15_000 },
      );
    });
  }

  const cpuCores = typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : undefined;
  const memoryGb = typeof navigator.deviceMemory === "number" ? navigator.deviceMemory : undefined;
  const screenRes = window.screen ? `${window.screen.width}x${window.screen.height} (@${Math.round((window.devicePixelRatio || 1) * 10) / 10}x)` : undefined;
  const orientation = screen.orientation?.type ? String(screen.orientation.type).slice(0, 32) : undefined;
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;
  const language = navigator.language || undefined;
  const connType = navigator.connection?.effectiveType ? String(navigator.connection.effectiveType).toUpperCase() : undefined;
  const downlinkMbps = typeof navigator.connection?.downlink === "number" ? navigator.connection.downlink : undefined;
  const visState = document.visibilityState === "visible" ? "Monitor Web Activo (Primer plano)" : "Monitor Web (Segundo plano)";

  const events = [
    {
      category: "network_flow",
      protocol: "tcp",
      src_ip: webrtc.candidates[0] || "dispositivo",
      src_port: 0,
      dst_ip: location.hostname,
      dst_port: location.protocol === "https:" ? 443 : (Number(location.port) || 80),
      state: "ESTABLISHED",
      process: "Navegador TLS (Sesión ESC)",
    },
    {
      category: "process_audit",
      process: visState,
      pid: 1,
    },
  ];
  for (const candIp of webrtc.candidates) {
    events.push({
      category: "network_flow",
      protocol: "udp/ice",
      src_ip: candIp,
      src_port: 0,
      dst_ip: "stun.l.google.com",
      dst_port: 19302,
      state: "ICE_CANDIDATE",
      process: "WebRTC Interface",
    });
  }
  if (apkMeta) {
    events.push({
      category: "package_audit",
      action: "local_apk_triage",
      package_name: apkMeta.fileName,
      apk_sha256: apkMeta.sha256,
      installer: "unknown_sideload",
      dangerous_permissions: apkMeta.dangerousPermissions,
    });
  }

  const posture = {
    os_version: hints.platformVersion || navigator.platform || "unknown",
    model: hints.model || navigator.userAgent.slice(0, 80),
    architecture: hints.architecture || "",
    hardware_backed_keystore: tee,
    webgl_renderer: webgl.slice(0, 200),
    emulator_suspected: emulator,
    cpu_cores: cpuCores,
    memory_gb: memoryGb,
    screen_res: screenRes,
    screen_orientation: orientation,
    timezone,
    language,
    connection_type: connType,
    downlink_mbps: downlinkMbps,
    rtt_ms: rttMs,
    battery_pct: hw.batteryPct,
    battery_charging: hw.batteryCharging,
    storage_used_gb: hw.storageUsedGb,
    storage_quota_gb: hw.storageQuotaGb,
    cameras_count: hw.camerasCount,
    microphones_count: hw.microphonesCount,
    foreground_app: visState,
    open_apps_count: 1,
    browser_permissions: Object.keys(browserPerms).length ? browserPerms : undefined,
  };

  return {
    posture,
    network_context: {
      webrtc_leak_detected: webrtc.leak,
      webrtc_candidates: webrtc.candidates,
      authorized_geo: geo,
    },
    events,
    webrtc,
    tee,
    emulator,
  };
}

let liveInterval = null;

function startLiveConnectedView(session, initialResult, initialSnap, apkMetaInitial = null) {
  if (liveInterval) clearInterval(liveInterval);
  let currentApk = apkMetaInitial;
  let lastSnap = initialSnap;
  let lastServerData = initialResult;
  let heartbeatCount = 1;

  const statusLine = h("span", { class: "muted" }, `Latidos enviados: 1 · Última sincronización: ${new Date().toLocaleTimeString("es-CO")}`);
  const apkLiveIn = h("input", { type: "file", accept: ".apk", class: "sr-hide" });
  const apkLiveMsg = h("span", { class: "hint" }, currentApk ? `APK auditado: ${currentApk.fileName}` : "Puedes escanear un .apk sospechoso en cualquier momento.");

  const sendHeartbeat = async (reason = "heartbeat") => {
    try {
      const snap = await collectFullWebSnapshot({
        includeGeo: !!session.includeGeo,
        apkMeta: currentApk,
        cachedWebrtc: lastSnap?.webrtc,
      });
      lastSnap = snap;
      const payload = {
        schema_version: "1.1.0",
        device_id: session.deviceId,
        telemetry_source: "web_triage",
        timestamp_utc: new Date().toISOString(),
        telemetry_type: "snapshot",
        posture: snap.posture,
        network_context: snap.network_context,
        events: snap.events,
      };
      const { res, data } = await signedDevicePost("/api/ingest/device", session, payload);
      if (res.status === 401 || res.status === 403) {
        clearInterval(liveInterval);
        clearSavedSession();
        root.replaceChildren(panel("Dispositivo desvinculado", h("div", { class: "body stack" },
          h("p", { class: "muted" }, res.status === 403
            ? "La consola de seguridad activó el Kill Switch sobre este dispositivo."
            : "Este dispositivo fue desconectado desde la plataforma de seguridad."))));
        return;
      }
      if (res.ok) {
        heartbeatCount++;
        lastServerData = { ...lastServerData, ...data };
        statusLine.textContent = `Conectado en tiempo real (${heartbeatCount} envíos · ${new Date().toLocaleTimeString("es-CO")}${reason !== "heartbeat" ? ` · ${reason}` : ""})`;

        for (const cmd of data.pendingCommands || []) {
          if (cmd.command === "conditional_access_revoke") {
            await signedDevicePost("/api/devices/commands/ack", session, {
              device_id: session.deviceId,
              command_id: cmd.id,
              status: "done",
              result: { message: "Sesión web desvinculada remotamente." },
            });
            clearInterval(liveInterval);
            clearSavedSession();
            root.replaceChildren(panel("Sesión cerrada por seguridad", h("div", { class: "body stack" },
              h("p", { class: "err" }, "El equipo de seguridad revocó el acceso de esta sesión."))));
            return;
          }
          await signedDevicePost("/api/devices/commands/ack", session, {
            device_id: session.deviceId,
            command_id: cmd.id,
            status: cmd.command === "audit_now" ? "done" : "unsupported",
            result: { message: cmd.command === "audit_now" ? "Snapshot en vivo actualizado desde el dispositivo." : "No aplicable en navegador." },
          });
        }
        drawCard();
      }
    } catch {}
  };

  apkLiveIn.addEventListener("change", async () => {
    const f = apkLiveIn.files?.[0];
    if (!f) return;
    apkLiveMsg.textContent = "Analizando APK en memoria…";
    currentApk = await analyzeApkLocally(f);
    apkLiveMsg.textContent = `✓ ${currentApk.fileName} enviado a consola`;
    await sendHeartbeat("APK analizado");
  });

  const unlinkNow = async () => {
    clearInterval(liveInterval);
    try { await signedDevicePost("/api/devices/unlink", session, { device_id: session.deviceId }); } catch {}
    clearSavedSession();
    root.replaceChildren(panel("Dispositivo desvinculado", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Se cerró el vínculo permanente con la plataforma y se borraron las credenciales locales de este navegador."))));
  };

  const drawCard = () => {
    const p = lastSnap.posture;
    const detections = lastServerData?.detections ?? [];
    const ipIntel = lastServerData?.ipIntel;
    const assessment = computeClientScore({ tee: lastSnap.tee, emulator: lastSnap.emulator, webrtcLeak: lastSnap.webrtc.leak, detections });

    root.replaceChildren(panel(`Vinculado a ${session.organization} · ${assessment.score}/100`, h("div", { class: "body stack" },
      h("div", { class: "score-hero" },
        renderScoreRing(assessment.score, assessment.tone),
        h("div", { class: "stack-xs grow" },
          h("div", { class: "row" },
            seal("En línea (persistente)", "ok"),
            seal(assessment.label, assessment.tone)),
          statusLine,
          h("p", { class: "hint" }, "Este dispositivo seguirá reportando cambios de red, batería, permisos y postura cada 10s mientras esta pestaña esté abierta (y recordará su vínculo si vuelves a abrirla) hasta que pulses «Desvincular»."))),

      h("div", { class: "mtd-kpis" },
        h("div", { class: "mtd-kpi" },
          h("span", { class: "k-label" }, "Hardware"),
          h("strong", { class: "k-val" }, p.cpu_cores ? `${p.cpu_cores} núcleos` : "Físico"),
          h("span", { class: "k-sub" }, `${p.memory_gb ? `~${p.memory_gb} GB RAM · ` : ""}${p.screen_res || "—"}`)),
        h("div", { class: "mtd-kpi" },
          h("span", { class: "k-label" }, "Batería y Almacenamiento"),
          h("strong", { class: "k-val" }, p.battery_pct != null ? `${p.battery_pct}%${p.battery_charging ? " ⚡" : ""}` : "Protegida"),
          h("span", { class: "k-sub" }, p.storage_quota_gb != null ? `Cuota nav: ${p.storage_used_gb ?? 0}/${p.storage_quota_gb} GB` : "Zero-Content activo")),
        h("div", { class: "mtd-kpi" },
          h("span", { class: "k-label" }, "Red y Velocidad"),
          h("strong", { class: "k-val" }, `${p.connection_type || "HTTPS"}${p.downlink_mbps ? ` · ${p.downlink_mbps} Mbps` : ""}`),
          h("span", { class: "k-sub" }, p.rtt_ms ? `Latencia TLS ${p.rtt_ms} ms` : (p.timezone || "—"))),
        h("div", { class: "mtd-kpi" },
          h("span", { class: "k-label" }, "Sensores Detectados"),
          h("strong", { class: "k-val" }, p.cameras_count != null ? `${p.cameras_count} Cám · ${p.microphones_count ?? 0} Mic` : (lastSnap.tee ? "TEE Activo" : "Estándar")),
          h("span", { class: "k-sub" }, `Cámara: ${p.browser_permissions?.camera || "protegida"}`))),

      h("dl", { class: "facts" },
        h("dt", {}, "ID de Vínculo"), h("dd", { class: "mono" }, session.deviceId),
        h("dt", {}, "SO / Modelo / GPU"), h("dd", {}, `${p.os_version} · ${p.model} · ${p.webgl_renderer || "—"}`),
        ipIntel ? [
          h("dt", {}, "IP Pública / Operador"),
          h("dd", {}, `${ipIntel.ip} · ${ipIntel.isp || "—"} (${[ipIntel.city, ipIntel.country].filter(Boolean).join(", ")})`),
        ] : null,
        h("dt", {}, "Exposición WebRTC"), h("dd", {}, lastSnap.webrtc.leak ? lastSnap.webrtc.candidates.join(", ") : "Sin exposición")),

      detections.length
        ? h("div", { class: "stack-sm" },
            h("strong", {}, `Alertas técnicas activas (${detections.length}):`),
            ...detections.map((d) => h("div", { class: "finding" },
              h("div", { class: "row" }, h("strong", { class: "grow" }, d.rule), seal(d.technique, "mute"), seal(d.severity, d.severity === "critical" || d.severity === "high" ? "bad" : "warn")),
              h("p", { class: "muted" }, d.detail))))
        : h("p", {}, seal("Sin anomalías críticas detectadas", "ok")),

      h("div", { class: "mtd-filter-bar" },
        apkLiveIn,
        h("button", { type: "button", class: "btn small", onclick: () => apkLiveIn.click() }, "Escanear APK sospechoso"),
        apkLiveMsg),

      h("div", { class: "row" },
        h("button", { type: "button", class: "btn small primary", onclick: () => sendHeartbeat("envío manual") }, "Actualizar ahora"),
        h("button", { type: "button", class: "btn small danger", onclick: unlinkNow }, "Desvincular este dispositivo")))));
  };

  drawCard();
  liveInterval = setInterval(() => sendHeartbeat("heartbeat"), 10_000);
  document.addEventListener("visibilitychange", () => sendHeartbeat("cambio de foco"));
  window.addEventListener("online", () => sendHeartbeat("red reconectada"));
  if (navigator.connection?.addEventListener) {
    navigator.connection.addEventListener("change", () => sendHeartbeat("cambio de red"));
  }
}

async function init() {
  // Si el dispositivo ya fue autorizado previamente en este navegador (y no hay un token nuevo distinto), reconectar automáticamente
  const saved = loadSavedSession();
  if (saved && (!urlToken || saved.enrolledWithToken === urlToken)) {
    root.replaceChildren(panel("Reconectando dispositivo vinculado…", h("div", { class: "body" },
      h("p", { class: "muted" }, `Restaurando conexión permanente con ${saved.organization} (${saved.deviceId.slice(0, 8)}…)…`))));
    const snap = await collectFullWebSnapshot({ includeGeo: !!saved.includeGeo });
    const { res, data } = await signedDevicePost("/api/ingest/device", saved, {
      schema_version: "1.1.0",
      device_id: saved.deviceId,
      telemetry_source: "web_triage",
      timestamp_utc: new Date().toISOString(),
      telemetry_type: "snapshot",
      posture: snap.posture,
      network_context: snap.network_context,
      events: snap.events,
    });
    if (res.ok) {
      startLiveConnectedView(saved, data, snap);
      return;
    }
    clearSavedSession();
  }

  if (!urlToken) {
    root.replaceChildren(panel("Sin sesión vinculada", h("div", { class: "body stack" },
      h("p", { class: "err" }, "Este navegador no tiene un vínculo activo y falta ?token=… en el enlace. Genera un enlace de Triaje Web desde Defensa Móvil."))));
    return;
  }

  const consent = h("input", { type: "checkbox", required: true });
  const labelIn = h("input", { type: "text", placeholder: "Ej. Celular de Hamilton / Xiaomi 13 Pro" });
  const geoCb = h("input", { type: "checkbox", checked: true });
  const apkIn = h("input", { type: "file", accept: ".apk", class: "sr-hide" });
  const apkBtn = h("button", { type: "button", class: "btn small", onclick: () => apkIn.click() }, "Seleccionar archivo .apk");
  const apkInfo = h("p", { class: "hint" }, "Opcional: analiza un .apk sospechoso en memoria (SHA-256 y permisos de espionaje) sin subirlo.");
  let apkMeta = null;

  apkIn.addEventListener("change", async () => {
    const f = apkIn.files?.[0];
    if (!f) { apkMeta = null; return; }
    apkInfo.textContent = "Calculando SHA-256 e inspeccionando permisos del APK…";
    apkMeta = await analyzeApkLocally(f);
    apkInfo.textContent = `✓ ${apkMeta.fileName} (${Math.round(apkMeta.sizeBytes / 1024)} KB) · Permisos críticos: ${apkMeta.dangerousPermissions.join(", ") || "ninguno"}`;
  });

  const out = h("div", { class: "stack" });
  const btn = h("button", { type: "submit", class: "btn primary full" }, "Autorizar y vincular en tiempo real");

  const checklistBox = h("div", { class: "wizard-checklist" },
    h("label", {}, geoCb, h("span", {}, "Incluir monitoreo de ubicación aproximada (pedirá permiso del navegador)")),
    h("label", {}, consent, h("span", {}, "Autorizo vincular este dispositivo para reportar telemetría técnica continua hasta que lo desvincule.")));

  const formEl = h("form", { class: "body stack", onsubmit: async (e) => {
    e.preventDefault();
    if (!consent.checked) return;
    btn.disabled = true;

    out.replaceChildren(panel("Vinculando dispositivo y recolectando telemetría…", h("div", { class: "body" },
      h("p", { class: "muted" }, "Verificando hardware, batería, red, WebRTC y permisos pasivos…"))));

    try {
      const snap = await collectFullWebSnapshot({ includeGeo: geoCb.checked, apkMeta });
      const res = await fetch("/api/mobile/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: urlToken,
          label: labelIn.value.trim() || undefined,
          posture: snap.posture,
          network_context: snap.network_context,
          events: snap.events,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || "Error al vincular el dispositivo.");

      const session = {
        deviceId: data.deviceId,
        deviceToken: data.deviceToken,
        hmacSecret: data.hmacSecret,
        organization: data.organization,
        label: data.label,
        includeGeo: geoCb.checked,
        enrolledWithToken: urlToken,
      };
      saveSession(session);
      startLiveConnectedView(session, data, snap, apkMeta);
    } catch (ex) {
      out.replaceChildren(panel("Error al vincular", h("div", { class: "body" }, h("p", { class: "err" }, ex.message))));
      btn.disabled = false;
    }
  } },
    h("h1", { class: "triage-title" }, "Vinculación y Postura Móvil en Vivo"),
    h("p", { class: "muted" }, "Al autorizar, el dispositivo quedará conectado en tiempo real a la consola de seguridad hasta que decidas desvincularlo (Política Zero-Content: nunca lee mensajes, llamadas ni fotos)."),
    h("div", { class: "field" }, h("label", {}, "Nombre del dispositivo (opcional)"), labelIn),
    h("div", { class: "field" }, h("label", {}, "Analizar APK sospechoso localmente (opcional)"), h("div", { class: "row" }, apkIn, apkBtn), apkInfo),
    checklistBox,
    btn);

  root.replaceChildren(h("div", { class: "panel" }, formEl), out);
}

init();
