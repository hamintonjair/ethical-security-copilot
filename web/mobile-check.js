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
  const apkIn = h("input", { type: "file", accept: ".apk", style: "display:none" });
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
    out.replaceChildren(h("div", { class: "panel" }, h("div", { class: "body" }, h("p", { class: "muted" }, "Recolectando metadatos técnicos de postura y red…"))));
    try {
      let hints = {};
      if (navigator.userAgentData?.getHighEntropyValues) {
        try { hints = await navigator.userAgentData.getHighEntropyValues(["platformVersion", "model", "architecture", "fullVersionList"]); } catch {}
      }
      let tee = undefined;
      if (window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) {
        try { tee = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch {}
      }
      const webgl = getWebGlRenderer();
      const webrtc = await detectWebRtcLeak();
      let geo = undefined;
      if (geoCb.checked && navigator.geolocation) {
        geo = await new Promise((resolve) => {
          navigator.geolocation.getCurrentPosition(
            (p) => resolve({ lat: p.coords.latitude, lon: p.coords.longitude, accuracy_m: Math.round(p.coords.accuracy) }),
            () => resolve(undefined),
            { timeout: 5000 },
          );
        });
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
      }

      const posture = {
        os_version: hints.platformVersion || navigator.platform || "unknown",
        model: hints.model || navigator.userAgent.slice(0, 80),
        architecture: hints.architecture || "",
        hardware_backed_keystore: tee,
        webgl_renderer: webgl.slice(0, 200),
        emulator_suspected: /swiftshader|llvmpipe|emulator|genymotion/i.test(webgl),
      };

      const body = {
        token,
        label: labelIn.value.trim() || undefined,
        posture,
        network_context: {
          webrtc_leak_detected: webrtc.leak,
          webrtc_candidates: webrtc.candidates,
          authorized_geo: geo,
        },
        events,
      };

      const res = await fetch("/api/mobile/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || "Error al enviar el triaje.");

      const summaryText = [
        `Triaje Móvil · ${data.organization} (${data.deviceId})`,
        `SO/Modelo: ${posture.os_version} · ${posture.model}`,
        `TEE/Biometría: ${tee === true ? "Sí" : tee === false ? "No" : "No disponible"}`,
        `Fuga WebRTC: ${webrtc.leak ? `Sí (${webrtc.candidates.join(", ")})` : "No"}`,
        `Alertas: ${(data.detections ?? []).length ? data.detections.map((d) => `${d.technique} ${d.rule}`).join("; ") : "Ninguna"}`,
      ].join("\n");

      out.replaceChildren(h("div", { class: "panel" }, h("div", { class: "body stack" },
        h("div", { class: "row" }, h("h2", { class: "grow" }, "Verificación completada"), seal("Enviado", "ok")),
        h("p", { class: "muted" }, `Dispositivo ${data.deviceId} registrado para ${data.organization}.`),
        h("dl", { class: "facts" },
          h("dt", {}, "SO / Modelo"), h("dd", {}, `${posture.os_version} · ${posture.model}`),
          h("dt", {}, "Bloqueo TEE / Biometría"), h("dd", {}, tee === true ? seal("Activo", "ok") : tee === false ? seal("No detectado", "warn") : "—"),
          h("dt", {}, "Fuga WebRTC"), h("dd", {}, webrtc.leak ? seal(`Detectada (${webrtc.candidates.join(", ")})`, "warn") : seal("Sin fuga", "ok")),
          h("dt", {}, "Emulador"), h("dd", {}, posture.emulator_suspected ? seal("Posible emulador", "warn") : seal("Hardware real", "ok")),
          geo ? [h("dt", {}, "Ubicación autorizada"), h("dd", {}, `${geo.lat.toFixed(4)}, ${geo.lon.toFixed(4)} (±${geo.accuracy_m}m)`)] : null),
        data.detections?.length
          ? h("div", { class: "stack" },
              h("strong", {}, `Alertas detectadas (${data.detections.length}):`),
              ...data.detections.map((d) => h("div", { class: "finding" },
                h("div", { class: "row" }, h("strong", { class: "grow" }, d.rule), seal(d.technique, "mute"), seal(d.severity, "bad")),
                h("p", { class: "muted" }, d.detail))))
          : h("p", {}, seal("Sin anomalías críticas detectadas", "ok")),
        h("div", {}, h("button", { type: "button", class: "btn small", onclick: () => copyText(summaryText, "Resumen copiado.") }, "Copiar resumen")))));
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
