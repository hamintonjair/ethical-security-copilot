import { h, api, panel, empty, seal, fmtDate, toast, copyText, formDialog, confirmDialog, errorBox } from "../lib.js";

const PROFILE_LABEL = {
  web_triage: "Triaje Web (Zero-Install)",
  agent_root: "Agente Root (Magisk)",
  agent_standard: "Agente Estándar (MDM/Play)",
  dns_gateway: "DNS Privado (DoT/DoH)",
  webadb: "Auditoría USB (WebADB)",
};
const SEV_TONE = { critical: "bad", high: "bad", medium: "warn", low: "mute", info: "mute" };

export async function mobileView(ctx) {
  let devices = [];
  try { devices = await api("GET", "/api/mobile/devices"); }
  catch (e) { return { crumb: "Defensa Móvil", node: errorBox(e) }; }

  let selectedId = devices[0]?.id ?? null;
  const detailSlot = h("div", { class: "stack" });
  const reload = () => ctx.go("#/movil", true);

  const generateTriageLink = async () => {
    const isGlobal = !ctx.me?.user?.organization;
    const fields = [
      ...(isGlobal ? [{ name: "organization", label: "Cliente / Organización", required: true }] : []),
      { name: "label", label: "Nombre de la persona o equipo", required: true, placeholder: "Ej. Hamilton - Celular personal" },
    ];
    const v = await formDialog({
      title: "Generar enlace de Triaje Web (sin instalar nada)",
      intro: "Crea un enlace de un solo uso (15 min) para que el usuario revise la postura de su celular desde el navegador.",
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
          h("p", { class: "muted" }, "Envía este enlace al celular (por WhatsApp, correo o chat). Solo funciona una vez y no lee mensajes ni fotos:"),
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
      { name: "label", label: "Etiqueta del equipo", required: true, placeholder: "Ej. Lab Android Root" },
      { name: "profile", label: "Tipo de agente", type: "select", value: "agent_root", options: [["agent_root", "Agente Root / CLI (audit-agent.mjs)"], ["agent_standard", "Agente Estándar / API"]] },
    ];
    const v = await formDialog({
      title: "Token para agente externo (avanzado)",
      intro: "Para scripts CLI o integraciones que envían telemetría firmada con HMAC-SHA256 a POST /api/ingest/device.",
      submit: "Generar token",
      fields,
    });
    if (!v) return;
    try {
      const r = await api("POST", "/api/mobile/enroll-tokens", v);
      const cmd = `node integrations/mobile/audit-agent.mjs --url ${window.location.origin} --enroll ${r.token}`;
      await confirmDialog({
        title: "Token de agente (se muestra una sola vez)",
        confirm: "Cerrar",
        body: h("div", { class: "stack" },
          h("p", { class: "muted" }, "Ejecuta este comando en el equipo donde corre el agente:"),
          h("pre", { class: "report" }, cmd),
          h("button", { type: "button", class: "btn small primary", onclick: () => copyText(cmd, "Comando copiado.") }, "Copiar comando")),
      });
    } catch (e) { toast(e.message, true); }
  };

  const loadDetail = async (id) => {
    if (!id) { detailSlot.replaceChildren(); return; }
    selectedId = id;
    try {
      const d = await api("GET", `/api/mobile/devices/${id}`);
      const latest = d.telemetry?.[0];
      const detections = latest?.detections ?? [];
      const drift = latest?.drift ?? [];
      const canOps = ctx.can("openIncident");

      const sendCmd = async (command, extra = {}) => {
        try {
          await api("POST", `/api/mobile/devices/${d.id}/commands`, { command, params: extra });
          toast(`Orden «${command}» encolada para el dispositivo.`);
          loadDetail(d.id);
        } catch (e) { toast(e.message, true); }
      };

      const toggleKill = async () => {
        const next = !d.killSwitch;
        if (next && !(await confirmDialog({ title: `Activar Kill Switch en ${d.label}`, danger: true, confirm: "Detener dispositivo", body: h("p", { class: "muted" }, "El dispositivo dejará de aceptar telemetría de inmediato.") }))) return;
        try {
          await api("POST", `/api/mobile/devices/${d.id}/kill`, { active: next });
          toast(next ? "Kill switch activado en el dispositivo." : "Dispositivo reactivado.");
          reload();
        } catch (e) { toast(e.message, true); }
      };
      const removeDevice = async () => {
        if (!(await confirmDialog({ title: `Desconectar y eliminar «${d.label}»`, danger: true, confirm: "Desconectar y eliminar", body: h("p", { class: "muted" }, "Se revocará su token de inmediato y se eliminarán sus reportes de telemetría de esta vista (quedando constancia en Auditoría).") }))) return;
        try {
          await api("POST", `/api/mobile/devices/${d.id}/delete`);
          toast("Dispositivo desconectado y eliminado.");
          reload();
        } catch (e) { toast(e.message, true); }
      };

      detailSlot.replaceChildren(panel(`Dispositivo: ${d.label} (${d.organization})`, h("div", { class: "body stack" },
        h("div", { class: "row" },
          seal(PROFILE_LABEL[d.profile] ?? d.profile, "mute"),
          d.killSwitch ? seal("Kill switch activo", "bad") : seal("Activo", "ok"),
          canOps ? h("button", { type: "button", class: `btn small ${d.killSwitch ? "" : "danger"}`, onclick: toggleKill }, d.killSwitch ? "Reactivar dispositivo" : "Kill switch") : null,
          canOps ? h("button", { type: "button", class: "btn small danger", onclick: removeDevice }, "Desconectar y eliminar") : null),
        h("dl", { class: "facts" },
          h("dt", {}, "ID"), h("dd", { class: "mono" }, d.id),
          h("dt", {}, "SO / Modelo"), h("dd", {}, `${d.posture?.os_version || "—"} · ${d.posture?.model || "—"}${d.posture?.architecture ? ` (${d.posture.architecture})` : ""}`),
          h("dt", {}, "SELinux / TEE"), h("dd", {}, `${d.posture?.selinux_status || "—"} · Hardware Keystore/TEE: ${d.posture?.hardware_backed_keystore === true ? "Sí" : d.posture?.hardware_backed_keystore === false ? "No" : "—"}`),
          h("dt", {}, "WebGL / Emulador"), h("dd", {}, `${d.posture?.webgl_renderer || "—"} · ${d.posture?.emulator_suspected ? "Posible emulador" : "Hardware físico"}`),
          h("dt", {}, "CA de usuario / WebRTC"), h("dd", {}, `CAs: ${d.posture?.user_ca_certs_count ?? 0} · WebRTC: ${d.network?.webrtc_leak_detected ? `IPs visibles (${(d.network?.webrtc_candidates ?? []).join(", ")})` : "Sin exposición"}`),
          h("dt", {}, "IP pública"), h("dd", { class: "mono" }, d.network?.public_ip || "—"),
          d.network?.ip_intel ? [
            h("dt", {}, "Operador / Ubicación (IP)"),
            h("dd", {}, `${d.network.ip_intel.isp || "—"} · ${[d.network.ip_intel.city, d.network.ip_intel.country].filter(Boolean).join(", ") || "—"} ${d.network.ip_intel.asn ? `(${d.network.ip_intel.asn})` : ""}`),
            h("dt", {}, "Reputación IP"),
            h("dd", {}, seal(d.network.ip_intel.reputation === "clean" ? "Limpia" : String(d.network.ip_intel.reputation || "—"), d.network.ip_intel.reputation === "malicious" ? "bad" : d.network.ip_intel.reputation === "suspicious" ? "warn" : "ok")),
          ] : null,
          d.network?.authorized_geo ? [h("dt", {}, "Ubicación autorizada"), h("dd", {}, `${Number(d.network.authorized_geo.lat).toFixed(4)}, ${Number(d.network.authorized_geo.lon).toFixed(4)} (±${d.network.authorized_geo.accuracy_m ?? "?"}m)`)] : null,
          h("dt", {}, "Última señal"), h("dd", {}, d.lastSeen ? fmtDate(d.lastSeen) : "—")),
        latest?.payload?.events?.length
          ? h("div", { class: "stack" },
              h("h3", {}, `Eventos / APKs analizados (${latest.payload.events.length})`),
              h("ul", {}, latest.payload.events.map((ev) => h("li", {},
                h("strong", {}, ev.package_name || ev.category),
                ev.apk_sha256 ? ` · SHA-256: ${String(ev.apk_sha256).slice(0, 16)}…` : "",
                Array.isArray(ev.dangerous_permissions) && ev.dangerous_permissions.length ? ` · Permisos: ${ev.dangerous_permissions.join(", ")}` : ""))))
          : null,
        detections.length
          ? h("div", { class: "stack" },
              h("h3", {}, `Reglas MITRE ATT&CK / Postura activadas (${detections.length})`),
              ...detections.map((x) => h("div", { class: "finding" },
                h("div", { class: "row" }, h("strong", { class: "grow" }, x.rule), seal(x.technique, "mute"), seal(x.severity, SEV_TONE[x.severity] ?? "warn")),
                h("p", { class: "muted" }, x.detail))))
          : h("p", {}, seal("Sin amenazas MITRE detectadas en el último reporte", "ok")),
        drift.length
          ? h("div", { class: "stack" },
              h("h3", {}, `Desviaciones del Baseline (${drift.length})`),
              h("ul", {}, drift.map((dr) => h("li", {}, seal(dr.severity, SEV_TONE[dr.severity] ?? "warn"), " ", dr.detail))))
          : null,
        canOps && d.profile !== "web_triage" ? h("div", { class: "row" },
          h("button", { type: "button", class: "btn small", onclick: () => sendCmd("audit_now") }, "Auditar ahora"),
          h("button", { type: "button", class: "btn small", onclick: async () => {
            const v = await formDialog({ title: "Inhabilitar paquete sospechoso", submit: "Enviar orden", fields: [{ name: "package_name", label: "Nombre del paquete", required: true, placeholder: "com.example.suspect" }] });
            if (v) sendCmd("disable_package", v);
          } }, "Aislar paquete"),
          h("button", { type: "button", class: "btn small danger", onclick: () => sendCmd("conditional_access_revoke") }, "Revocar acceso condicional"))
          : d.profile === "web_triage" ? h("p", { class: "hint" }, "Modo Triaje Web (sin agente instalado): para volver a revisar este dispositivo, genera un nuevo enlace de Triaje Web.") : null,
        d.telemetry?.length ? h("details", { open: d.telemetry.length > 1 }, h("summary", {}, `Historial de red y movimientos (${d.telemetry.length})`),
          h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Fecha", "IP pública", "Operador / Ciudad (IP)", "GPS autorizado", "Origen"].map((t) => h("th", {}, t)))),
            h("tbody", {}, d.telemetry.map((t) => {
              const nc = t.payload?.network_context ?? {};
              const ii = nc.ip_intel ?? {};
              const g = nc.authorized_geo;
              return h("tr", {},
                h("td", {}, fmtDate(t.receivedAt)),
                h("td", { class: "mono" }, nc.public_ip || "—"),
                h("td", {}, [ii.isp, [ii.city, ii.country].filter(Boolean).join(", ")].filter(Boolean).join(" · ") || "—"),
                h("td", {}, g ? `${Number(g.lat).toFixed(4)}, ${Number(g.lon).toFixed(4)}` : "—"),
                h("td", {}, t.source));
            }))))) : null,
        d.commands?.length ? h("details", {}, h("summary", {}, `Historial de comandos (${d.commands.length})`),
          h("ul", {}, d.commands.map((c) => h("li", {}, h("code", {}, c.command), ` · ${c.status} · ${fmtDate(c.createdAt)}`)))) : null)));
    } catch (e) { detailSlot.replaceChildren(errorBox(e)); }
  };

  if (selectedId) loadDetail(selectedId);

  const webUsbOut = h("p", { class: "muted" }, "Conecta un teléfono Android por USB (con Depuración USB activada) en Chrome o Edge para verificar conectividad WebUSB.");
  const testWebUsb = async () => {
    if (!navigator.usb) { webUsbOut.textContent = "Este navegador no soporta WebUSB (usa Chrome o Edge de escritorio)."; return; }
    try {
      const dev = await navigator.usb.requestDevice({ filters: [{ classCode: 255, subclassCode: 66, protocolCode: 1 }] });
      webUsbOut.textContent = `✓ Dispositivo ADB autorizado por USB: ${dev.productName || "Android"} (VID: 0x${dev.vendorId.toString(16)}, PID: 0x${dev.productId.toString(16)}).`;
    } catch (e) { webUsbOut.textContent = `Conexión USB cancelada o sin dispositivo ADB (${e.message}).`; }
  };

  return {
    crumb: "Defensa Móvil",
    title: "Defensa Móvil",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {}, h("h1", {}, "Defensa Móvil y Triaje Web"),
          h("p", {}, "Revisa la seguridad de cualquier celular con un enlace sin instalar apps (Zero-Content: nunca lee mensajes, llamadas ni fotos).")),
        ctx.can("openIncident") ? h("div", { class: "row" },
          h("button", { class: "btn primary", onclick: generateTriageLink }, "Generar enlace de Triaje Web"),
          h("button", { class: "btn", onclick: generateAgentToken }, "Agente CLI (avanzado)")) : null),
      panel(`Dispositivos registrados (${devices.length})`,
        devices.length
          ? h("div", { class: "table-wrap" }, h("table", {},
              h("thead", {}, h("tr", {}, ["Dispositivo", "Organización", "Perfil", "Estado", "Última señal"].map((t) => h("th", {}, t)))),
              h("tbody", {}, devices.map((d) => h("tr", { class: "link", tabindex: "0", onclick: () => loadDetail(d.id) },
                h("td", {}, h("strong", {}, d.label)),
                h("td", {}, d.organization),
                h("td", {}, PROFILE_LABEL[d.profile] ?? d.profile),
                h("td", {}, d.killSwitch ? seal("Kill switch", "bad") : seal("Activo", "ok")),
                h("td", {}, d.lastSeen ? fmtDate(d.lastSeen) : "—"))))))
          : empty("Sin dispositivos", "Genera un enlace de Triaje Web (Perfil C) o un token de agente para enrolar el primer dispositivo.")),
      detailSlot,
      panel("Auditoría USB puntual (WebUSB / ADB)", h("div", { class: "body stack" },
        webUsbOut,
        h("div", {}, h("button", { type: "button", class: "btn small", onclick: testWebUsb }, "Detectar dispositivo Android por USB"))))),
  };
}
