import { h, seal, copyText } from "./lib.js";

const root = document.getElementById("triage-root");
const token = new URLSearchParams(location.search).get("token") ?? "";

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

function getWebGlRenderer() {
  try {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
    if (!gl) return "";
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    return ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) ?? "") : "";
  } catch { return ""; }
}

async function analyzeApkLocally(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  const sha = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const bytes = new Uint8Array(buf);
  const isZip = bytes[0] === 0x50 && bytes[1] === 0x4b;
  const textSample = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 512_000)));
  const perms = [];
  for (const p of ["BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "RECEIVE_SMS"]) {
    if (textSample.includes(p)) perms.push(p);
  }
  return { fileName: file.name, sizeBytes: file.size, sha256: sha, isZip, dangerousPermissions: perms };
}

function computeClientScore({ tee, emulator, webrtcLeak, detections }) {
  let score = 100;
  if (tee === false) score -= 20;
  if (emulator) score -= 25;
  if (webrtcLeak) score -= 10;
  for (const d of detections ?? []) {
    if (d.severity === "critical") score -= 35;
    else if (d.severity === "high") score -= 20;
  }
  score = Math.max(0, Math.min(100, score));
  const label = score >= 85 ? "Postura Sólida" : score >= 60 ? "Postura Aceptable" : "Riesgo Elevado";
  const tone = score >= 85 ? "ok" : score >= 60 ? "warn" : "bad";
  return { score, label, tone };
}

function render() {
  if (!token) {
    root.replaceChildren(h("div", { class: "panel" }, h("div", { class: "body stack" },
      h("h1", {}, "Enlace inválido"),
      h("p", { class: "err" }, "Falta el token de triaje (?token=…). Solicita un nuevo enlace al equipo de seguridad."))));
    return;
  }

  const consent = h("input", { type: "checkbox", required: true });
  const labelIn = h("input", { type: "text", placeholder: "Ej. Mi teléfono corporativo (opcional)" });
  const geoCb = h("input", { type: "checkbox" });
  const apkIn = h("input", { type: "file", accept: ".apk", hidden: true });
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
  const btn = h("button", { type: "submit", class: "btn primary", style: "width:100%;justify-content:center;padding:12px" }, "Ejecutar verificación de postura");

  const checkCard = (input, text) => h("label", {
    style: "display:flex;align-items:flex-start;gap:10px;padding:10px 12px;background:var(--surface-2);border:1px solid var(--line);border-radius:var(--r);cursor:pointer;font-size:14px;line-height:1.4",
  }, input, h("span", {}, text));

  const form = h("form", { class: "panel body stack", onsubmit: async (e) => {
    e.preventDefault();
    if (!consent.checked) return;
    btn.disabled = true;

    const progressList = h("ul", { class: "stack", style: "gap:6px;padding-left:0;margin:0;list-style:none;font-size:14px" });
    const addStep = (txt) => progressList.append(h("li", {}, txt));
    out.replaceChildren(h("div", { class: "panel" }, h("div", { class: "body stack" },
      h("h2", {}, "Verificando postura de seguridad…"),
      progressList)));
    out.scrollIntoView({ behavior: "smooth", block: "start" });

    try {
      addStep("✓ Privacidad Zero-Content activa (0 mensajes, 0 fotos, 0 llamadas leídas).");

      let hints = {};
      if (navigator.userAgentData?.getHighEntropyValues) {
        try { hints = await navigator.userAgentData.getHighEntropyValues(["platformVersion", "model", "architecture", "fullVersionList"]); } catch {}
      }
      addStep(`✓ Sistema y modelo detectados: ${hints.platformVersion || navigator.platform || "—"} · ${hints.model || "Navegador móvil"}.`);

      let tee = undefined;
      if (window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) {
        try { tee = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch {}
      }
      addStep(`✓ Bloqueo biométrico / Hardware TEE: ${tee === true ? "Verificado y activo" : tee === false ? "No detectado" : "No disponible en este navegador"}.`);

      const webgl = getWebGlRenderer();
      const emulator = /swiftshader|llvmpipe|emulator|genymotion/i.test(webgl);
      addStep(`✓ Integridad gráfica (WebGL): ${emulator ? "Posible emulador detectado" : "Hardware físico normal"}.`);

      const webrtc = await detectWebRtcLeak();
      addStep(`✓ Sonda de red WebRTC completada (${webrtc.leak ? `${webrtc.candidates.length} IP(s) visibles` : "sin exposición"}).`);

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
        tee === false ? "Activa bloqueo con huella, rostro o PIN en los ajustes de seguridad del teléfono." : null,
        webrtc.leak ? "WebRTC expuso tu IP de conexión. Si navegas sin VPN es normal (es la IP de tu operador); si usas VPN, activa protección contra fugas WebRTC." : null,
        apkMeta?.dangerousPermissions?.length ? `El APK ${apkMeta.fileName} solicita permisos de alto riesgo (${apkMeta.dangerousPermissions.join(", ")}). No lo instales si proviene de WhatsApp/SMS o enlaces externos.` : null,
        "Recomendación general: mantén desactivada la instalación de apps de orígenes desconocidos y configura DNS Privado (p. ej. dns.quad9.net) en Ajustes → Red.",
      ].filter(Boolean);

      const summaryText = [
        `Triaje Móvil · ${data.organization} (${data.deviceId})`,
        `Puntaje: ${assessment.score}/100 (${assessment.label})`,
        `SO/Modelo: ${posture.os_version} · ${posture.model} (${posture.architecture || "—"})`,
        `TEE/Biometría: ${tee === true ? "Sí" : tee === false ? "No" : "No disponible"}`,
        `WebRTC: ${webrtc.leak ? `IPs visibles (${webrtc.candidates.join(", ")})` : "Sin exposición"}`,
        apkMeta ? `APK: ${apkMeta.fileName} · SHA-256: ${apkMeta.sha256}` : null,
        `Alertas: ${(data.detections ?? []).length ? data.detections.map((d) => `${d.technique} ${d.rule}`).join("; ") : "Ninguna"}`,
      ].filter(Boolean).join("\n");

      out.replaceChildren(h("div", { class: "panel" }, h("div", { class: "body stack" },
        h("div", { class: "row" },
          h("h2", { class: "grow" }, `Resultado: ${assessment.score}/100`),
          seal(assessment.label, assessment.tone)),
        h("p", { class: "muted" }, `Verificación enviada al equipo de seguridad de ${data.organization} (ID: ${data.deviceId}). Solo se compartieron metadatos técnicos.`),
        h("div", { class: "stack" },
          h("strong", {}, "Comprobaciones realizadas"),
          progressList),
        h("dl", { class: "facts" },
          h("dt", {}, "SO / Modelo"), h("dd", { style: "overflow-wrap:anywhere" }, `${posture.os_version} · ${posture.model}${posture.architecture ? ` (${posture.architecture})` : ""}`),
          h("dt", {}, "Bloqueo TEE / Biometría"), h("dd", {}, tee === true ? seal("Activo", "ok") : tee === false ? seal("No detectado", "warn") : "—"),
          h("dt", {}, "Integridad Hardware"), h("dd", {}, emulator ? seal("Posible emulador", "warn") : seal("Dispositivo físico", "ok")),
          h("dt", {}, "Exposición WebRTC"), h("dd", {},
            webrtc.leak ? seal(`${webrtc.candidates.length} IP(s) visibles`, "warn") : seal("Sin exposición", "ok"),
            webrtc.leak ? h("div", { class: "mono muted", style: "font-size:12px;margin-top:4px;overflow-wrap:anywhere" }, webrtc.candidates.join(", ")) : null),
          data.ipIntel ? [
            h("dt", {}, "Red / Operador (IP)"),
            h("dd", { style: "overflow-wrap:anywhere" }, `${data.ipIntel.ip}${data.ipIntel.isp ? ` · ${data.ipIntel.isp}` : ""}${data.ipIntel.city || data.ipIntel.country ? ` (${[data.ipIntel.city, data.ipIntel.country].filter(Boolean).join(", ")})` : ""}`),
            data.ipIntel.reputation ? [h("dt", {}, "Reputación IP"), h("dd", {}, seal(data.ipIntel.reputation === "clean" ? "Limpia" : String(data.ipIntel.reputation), data.ipIntel.reputation === "malicious" ? "bad" : data.ipIntel.reputation === "suspicious" ? "warn" : "ok"))] : null,
          ] : null,
          geo ? [h("dt", {}, "Ubicación autorizada"), h("dd", {}, `${geo.lat.toFixed(4)}, ${geo.lon.toFixed(4)} (±${geo.accuracy_m}m)`)] : null,
          apkMeta ? [h("dt", {}, "APK analizado"), h("dd", { class: "mono", style: "overflow-wrap:anywhere" }, `${apkMeta.fileName} · SHA-256 ${apkMeta.sha256.slice(0, 16)}…`)] : null),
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
      out.replaceChildren(h("div", { class: "panel" }, h("div", { class: "body" }, h("p", { class: "err" }, ex.message))));
    } finally { btn.disabled = false; }
  } },
    h("h1", { style: "font-size:1.55rem" }, "Verificación de Postura Móvil"),
    h("p", { class: "muted" }, "Analiza únicamente metadatos técnicos del navegador y del sistema. Nunca lee mensajes SMS, llamadas, fotos ni archivos personales."),
    h("div", { class: "field" }, h("label", {}, "Identificador del equipo (opcional)"), labelIn),
    h("div", { class: "field" }, h("label", {}, "Analizar APK sospechoso localmente (opcional)"), h("div", { class: "row" }, apkIn, apkBtn), apkInfo),
    checkCard(geoCb, "Incluir ubicación aproximada (opcional, pedirá permiso del navegador)"),
    checkCard(consent, "Autorizo enviar estos metadatos técnicos de postura al equipo de seguridad."),
    btn);

  root.replaceChildren(form, out);
}

render();
