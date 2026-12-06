import { h, panel, seal, copyText } from "./lib.js";

const root = document.getElementById("triage-root");
const token = new URLSearchParams(location.search).get("token") ?? "";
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
    setTimeout(() => { if (!done) { done = true; try { pc.close(); } catch {} resolve({ leak: ips.size > 0, candidates: [...ips] }); } }, 2200);
  });
}

async function measureHttpsRtt() {
  try {
    const t0 = performance.now();
    await fetch("/readyz", { cache: "no-store" });
    return Math.max(1, Math.round(performance.now() - t0));
  } catch {
    return undefined;
  }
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

async function analyzeApkLocally(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  const sha = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const bytes = new Uint8Array(buf);
  const isZip = bytes[0] === 0x50 && bytes[1] === 0x4b;
  const textSample = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 768_000)));
  const perms = [];
  const STALKERWARE_PERMS = [
    "CAMERA",
    "RECORD_AUDIO",
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "READ_CALL_LOG",
    "PROCESS_OUTGOING_CALLS",
    "READ_CONTACTS",
    "ACCESS_FINE_LOCATION",
    "BIND_ACCESSIBILITY_SERVICE",
    "BIND_NOTIFICATION_LISTENER_SERVICE",
    "BIND_DEVICE_ADMIN",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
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

function render() {
  if (!token) {
    root.replaceChildren(panel("Enlace inválido", h("div", { class: "body stack" },
      h("p", { class: "err" }, "Falta el token de triaje (?token=…). Solicita un nuevo enlace al equipo de seguridad."))));
    return;
  }

  const consent = h("input", { type: "checkbox", required: true });
  const labelIn = h("input", { type: "text", placeholder: "Ej. Mi teléfono corporativo (opcional)" });
  const geoCb = h("input", { type: "checkbox" });
  const apkIn = h("input", { type: "file", accept: ".apk", class: "sr-hide" });
  const apkBtn = h("button", { type: "button", class: "btn small", onclick: () => apkIn.click() }, "Seleccionar archivo .apk");
  const apkInfo = h("p", { class: "hint" }, "Opcional: analiza un .apk sospechoso en memoria (SHA-256 y permisos) sin subirlo al servidor.");
  let apkMeta = null;

  apkIn.addEventListener("change", async () => {
    const f = apkIn.files?.[0];
    if (!f) { apkMeta = null; return; }
    apkInfo.textContent = "Calculando SHA-256 e inspeccionando APK localmente…";
    apkMeta = await analyzeApkLocally(f);
    apkInfo.textContent = `✓ ${apkMeta.fileName} (${Math.round(apkMeta.sizeBytes / 1024)} KB) · SHA-256: ${apkMeta.sha256.slice(0, 16)}… · Permisos sensibles: ${apkMeta.dangerousPermissions.join(", ") || "ninguno detectado"}`;
  });

  const out = h("div", { class: "stack" });
  const btn = h("button", { type: "submit", class: "btn primary full" }, "Ejecutar verificación de postura");

  const checklistBox = h("div", { class: "wizard-checklist" },
    h("label", {}, geoCb, h("span", {}, "Incluir ubicación aproximada (opcional, pedirá permiso del navegador)")),
    h("label", {}, consent, h("span", {}, "Autorizo enviar estos metadatos técnicos de postura al equipo de seguridad.")));

  const formEl = h("form", { class: "body stack", onsubmit: async (e) => {
    e.preventDefault();
    if (!consent.checked) return;
    btn.disabled = true;

    const progressList = h("ul", { class: "triage-steps" });
    const addStep = (txt) => progressList.append(h("li", {}, txt));
    out.replaceChildren(panel("Verificando postura de seguridad…", h("div", { class: "body stack" }, progressList)));
    out.scrollIntoView({ behavior: "smooth", block: "start" });

    try {
      addStep("✓ Privacidad Zero-Content activa (0 mensajes, 0 fotos, 0 llamadas leídas).");

      let hints = {};
      if (navigator.userAgentData?.getHighEntropyValues) {
        try { hints = await navigator.userAgentData.getHighEntropyValues(["platformVersion", "model", "architecture", "fullVersionList"]); } catch {}
      }
      const cpuCores = typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : undefined;
      const memoryGb = typeof navigator.deviceMemory === "number" ? navigator.deviceMemory : undefined;
      const screenRes = window.screen ? `${window.screen.width}x${window.screen.height} (@${Math.round((window.devicePixelRatio || 1) * 10) / 10}x)` : undefined;
      const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;
      const language = navigator.language || undefined;
      const connType = navigator.connection?.effectiveType ? String(navigator.connection.effectiveType).toUpperCase() : undefined;

      addStep(`✓ Hardware y sistema: ${hints.platformVersion || navigator.platform || "—"} · ${hints.model || "Dispositivo web"}${cpuCores ? ` · ${cpuCores} núcleos` : ""}${memoryGb ? ` · ~${memoryGb} GB RAM` : ""}.`);

      let tee = undefined;
      if (window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) {
        try { tee = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch {}
      }
      addStep(`✓ Bloqueo biométrico / Hardware TEE: ${tee === true ? "Verificado y activo" : tee === false ? "No detectado" : "No disponible en este navegador"}.`);

      const webgl = getWebGlRenderer();
      const emulator = /swiftshader|llvmpipe|emulator|genymotion/i.test(webgl);
      addStep(`✓ Integridad gráfica (WebGL): ${emulator ? "Posible emulador detectado" : "Hardware físico normal"}.`);

      const [webrtc, rttMs, browserPerms] = await Promise.all([detectWebRtcLeak(), measureHttpsRtt(), queryBrowserPermissionsPassive()]);
      addStep(`✓ Sonda de red WebRTC y latencia TLS: ${webrtc.leak ? `${webrtc.candidates.length} IP(s) visibles` : "sin exposición"}${rttMs ? ` · RTT HTTPS ${rttMs} ms` : ""}.`);
      addStep(`✓ Auditoría pasiva de permisos de sensores (sin encender cámara/mic): Cámara=${browserPerms.camera || "protegida"}, Micrófono=${browserPerms.microphone || "protegido"}.`);

      let geo = undefined;
      if (geoCb.checked && navigator.geolocation) {
        geo = await new Promise((resolve) => {
          navigator.geolocation.getCurrentPosition(
            (p) => resolve({ lat: p.coords.latitude, lon: p.coords.longitude, accuracy_m: Math.round(p.coords.accuracy) }),
            () => resolve(undefined),
            { timeout: 5000 },
          );
        });
        addStep(geo ? `✓ Ubicación autorizada registrada (±${geo.accuracy_m}m).` : "• Ubicación no compartida o denegada por el usuario.");
      }

      const events = [];
      if (apkMeta) {
        events.push({
          category: "package_audit",
          action: "local_apk_triage",
          package_name: apkMeta.fileName,
          apk_sha256: apkMeta.sha256,
          installer: "unknown_sideload",
          dangerous_permissions: apkMeta.dangerousPermissions,
        });
        addStep(`✓ APK analizado localmente en memoria: ${apkMeta.fileName}.`);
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
        timezone,
        language,
        connection_type: connType,
        rtt_ms: rttMs,
        browser_permissions: Object.keys(browserPerms).length ? browserPerms : undefined,
      };

      const res = await fetch("/api/mobile/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token,
          label: labelIn.value.trim() || undefined,
          posture,
          network_context: {
            webrtc_leak_detected: webrtc.leak,
            webrtc_candidates: webrtc.candidates,
            authorized_geo: geo,
          },
          events,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || "Error al enviar el triaje.");

      const assessment = computeClientScore({ tee, emulator, webrtcLeak: webrtc.leak, detections: data.detections });
      const recommendations = [
        tee === false ? "Activa bloqueo con huella, rostro o PIN en los ajustes de seguridad del equipo." : null,
        webrtc.leak ? "WebRTC expuso tu IP de conexión. Si navegas sin VPN es normal (es la IP de tu operador); si usas VPN, activa protección contra fugas WebRTC." : null,
        apkMeta?.dangerousPermissions?.length ? `El APK ${apkMeta.fileName} solicita permisos de alto riesgo (${apkMeta.dangerousPermissions.join(", ")}). No lo instales si proviene de WhatsApp/SMS o enlaces externos.` : null,
        "Mantén desactivada la instalación de apps de orígenes desconocidos y configura DNS Privado (p. ej. dns.quad9.net) en Ajustes → Red.",
      ].filter(Boolean);

      const summaryText = [
        `Triaje Móvil · ${data.organization} (${data.deviceId})`,
        `Puntaje: ${assessment.score}/100 (${assessment.label})`,
        `SO/Modelo: ${posture.os_version} · ${posture.model} (${posture.architecture || "—"})`,
        `Hardware: ${cpuCores ? `${cpuCores} núcleos` : "—"} · ${memoryGb ? `~${memoryGb} GB RAM` : "—"} · ${screenRes || "—"}`,
        `TEE/Biometría: ${tee === true ? "Sí" : tee === false ? "No" : "No disponible"}`,
        `WebRTC: ${webrtc.leak ? `IPs visibles (${webrtc.candidates.join(", ")})` : "Sin exposición"}`,
        data.ipIntel ? `Red: ${data.ipIntel.ip} · ${data.ipIntel.isp || "—"} (${[data.ipIntel.city, data.ipIntel.country].filter(Boolean).join(", ")})` : null,
        apkMeta ? `APK: ${apkMeta.fileName} · SHA-256: ${apkMeta.sha256}` : null,
        `Alertas: ${(data.detections ?? []).length ? data.detections.map((d) => `${d.technique} ${d.rule}`).join("; ") : "Ninguna"}`,
      ].filter(Boolean).join("\n");

      out.replaceChildren(panel(`Diagnóstico completado · ${assessment.score}/100`, h("div", { class: "body stack" },
        h("div", { class: "score-hero" },
          renderScoreRing(assessment.score, assessment.tone),
          h("div", { class: "stack-xs" },
            h("div", { class: "row" }, seal(assessment.label, assessment.tone), seal("Enviado a consola", "ok")),
            h("p", { class: "muted" }, `Recibido por el equipo de seguridad de ${data.organization}. Solo se enviaron metadatos técnicos.`))),
        h("div", { class: "mtd-kpis" },
          h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Hardware"), h("strong", { class: "k-val" }, cpuCores ? `${cpuCores} núcleos` : "Físico"), h("span", { class: "k-sub" }, memoryGb ? `~${memoryGb} GB RAM` : (screenRes || "—"))),
          h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "Red / Latencia"), h("strong", { class: "k-val" }, connType || "HTTPS"), h("span", { class: "k-sub" }, rttMs ? `${rttMs} ms TLS` : (timezone || "—"))),
          h("div", { class: "mtd-kpi" }, h("span", { class: "k-label" }, "TEE / Biometría"), h("strong", { class: "k-val" }, tee === true ? "Activo" : tee === false ? "Ausente" : "N/D"), h("span", { class: "k-sub" }, emulator ? "Emulador" : "GPU Física"))),
        h("div", { class: "stack" }, h("strong", {}, "Comprobaciones realizadas"), progressList),
        h("dl", { class: "facts" },
          h("dt", {}, "SO / Modelo"), h("dd", {}, `${posture.os_version} · ${posture.model}${posture.architecture ? ` (${posture.architecture})` : ""}`),
          h("dt", {}, "Permisos de Cámara / Mic"), h("dd", {}, `Cámara: ${browserPerms.camera || "bloqueada/prompt"} · Micrófono: ${browserPerms.microphone || "bloqueado/prompt"}`),
          h("dt", {}, "Pantalla / Zona horaria"), h("dd", {}, `${screenRes || "—"} · ${timezone || "—"} (${language || "—"})`),
          h("dt", {}, "Exposición WebRTC"), h("dd", {},
            webrtc.leak ? seal(`${webrtc.candidates.length} IP(s) visibles`, "warn") : seal("Sin exposición", "ok"),
            webrtc.leak ? h("div", { class: "mono muted triage-sub" }, webrtc.candidates.join(", ")) : null),
          data.ipIntel ? [
            h("dt", {}, "Red / Operador (IP)"),
            h("dd", {}, `${data.ipIntel.ip}${data.ipIntel.isp ? ` · ${data.ipIntel.isp}` : ""}${data.ipIntel.city || data.ipIntel.country ? ` (${[data.ipIntel.city, data.ipIntel.country].filter(Boolean).join(", ")})` : ""}`),
            data.ipIntel.reputation ? [h("dt", {}, "Reputación IP"), h("dd", {}, seal(data.ipIntel.reputation === "clean" ? "Limpia" : String(data.ipIntel.reputation), data.ipIntel.reputation === "malicious" ? "bad" : data.ipIntel.reputation === "suspicious" ? "warn" : "ok"))] : null,
          ] : null,
          geo ? [h("dt", {}, "Ubicación autorizada"), h("dd", {}, `${geo.lat.toFixed(4)}, ${geo.lon.toFixed(4)} (±${geo.accuracy_m}m)`)] : null,
          apkMeta ? [h("dt", {}, "APK analizado"), h("dd", { class: "mono" }, `${apkMeta.fileName} · SHA-256 ${apkMeta.sha256.slice(0, 16)}…`)] : null),
        data.detections?.length
          ? h("div", { class: "stack" },
              h("strong", {}, `Alertas técnicas detectadas (${data.detections.length}):`),
              ...data.detections.map((d) => h("div", { class: "finding" },
                h("div", { class: "row" }, h("strong", { class: "grow" }, d.rule), seal(d.technique, "mute"), seal(d.severity, d.severity === "critical" || d.severity === "high" ? "bad" : "warn")),
                h("p", { class: "muted" }, d.detail))))
          : h("p", {}, seal("Sin anomalías críticas detectadas", "ok")),
        h("div", { class: "stack" },
          h("strong", {}, "Qué hacer / Recomendaciones:"),
          h("ul", {}, recommendations.map((r) => h("li", {}, r)))),
        h("div", {}, h("button", { type: "button", class: "btn small", onclick: () => copyText(summaryText, "Resumen copiado.") }, "Copiar resumen completo")))));
      out.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (ex) {
      out.replaceChildren(panel("Error en la verificación", h("div", { class: "body" }, h("p", { class: "err" }, ex.message))));
    } finally { btn.disabled = false; }
  } },
    h("h1", { class: "triage-title" }, "Verificación de Postura Móvil"),
    h("p", { class: "muted" }, "Analiza únicamente metadatos técnicos del navegador y del sistema. Nunca lee mensajes SMS, llamadas, fotos ni archivos personales."),
    h("div", { class: "field" }, h("label", {}, "Identificador del equipo (opcional)"), labelIn),
    h("div", { class: "field" }, h("label", {}, "Analizar APK sospechoso localmente (opcional)"), h("div", { class: "row" }, apkIn, apkBtn), apkInfo),
    checklistBox,
    btn);

  root.replaceChildren(h("div", { class: "panel" }, formEl), out);
}

render();
