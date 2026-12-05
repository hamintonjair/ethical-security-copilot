import { h, api, panel, empty, seal, toast, fmtDate, formDialog, confirmDialog, copyText, errorBox } from "../lib.js";
import { pagerBar, pageSizeSelect } from "./shared.js";

const PROVIDERS = [
  ["anthropic", "Anthropic (Claude)"],
  ["openai", "Compatible con OpenAI (OpenAI, Azure OpenAI, u otro endpoint con el mismo protocolo)"],
  ["gemini", "Google Gemini"],
];
const DEFAULT_BASE = {
  anthropic: "https://api.anthropic.com/v1",
  openai: "https://api.openai.com/v1",
  gemini: "https://generativelanguage.googleapis.com/v1beta",
};

const SEVERITIES = [["info", "Info o más (todo)"], ["low", "Baja o más"], ["medium", "Media o más"], ["high", "Alta o crítica"], ["critical", "Solo crítica"]];

function alertsPanel(ctx, acfg, orgs = []) {
  const isGlobal = !ctx.me.user.organization;
  let currentOrg = ctx.me.user.organization ?? "";
  const orgSel = isGlobal
    ? h("select", { onchange: async (e) => {
        currentOrg = e.target.value;
        const q = currentOrg ? `?organization=${encodeURIComponent(currentOrg)}` : "";
        acfg = await api("GET", `/api/alerts/config${q}`);
        syncUi();
      } },
        h("option", { value: "", selected: !currentOrg }, "Global (por defecto)"),
        ...orgs.map((o) => h("option", { value: o, selected: currentOrg === o }, o)))
    : h("strong", {}, currentOrg);

  const enabled = h("input", { type: "checkbox", checked: acfg.enabled });
  const webhookUrl = h("input", { type: "text", name: "webhook-url", autocomplete: "url", value: acfg.webhookUrl ?? "", placeholder: "https://tu-servidor.ejemplo/webhooks/esc" });
  const minSeverity = h("select", {}, SEVERITIES.map(([v, l]) => h("option", { value: v, selected: v === acfg.minSeverity }, l)));
  const notifyIncident = h("input", { type: "checkbox", checked: acfg.notifyIncidentOpen });
  const secret = h("input", { type: "password", name: "webhook-secret", autocomplete: "new-password", placeholder: acfg.hasSecret ? `Guardado (termina en …${acfg.secretLast4})` : "Opcional: para firmar el cuerpo (HMAC-SHA256)" });
  const clearSecret = h("input", { type: "checkbox" });
  const clearSecretField = h("div", { class: "field", hidden: !acfg.hasSecret }, h("label", {}, clearSecret, " Quitar el secreto de firma guardado"));
  const status = h("p", { class: "muted" }, acfg.updatedAt ? `Última actualización: ${fmtDate(acfg.updatedAt)} por ${acfg.updatedBy}.` : "Aún no configuradas.");
  const err = h("p", { class: "err", hidden: true, role: "alert" });
  const testOut = h("p", {});

  const fieldsBox = h("div", { class: "stack" },
    h("div", { class: "field" }, h("label", {}, "URL del webhook"), webhookUrl, h("span", { class: "hint" }, "Compatible con endpoints propios (POST JSON + X-ESC-Signature), n8n, Slack (hooks.slack.com) y Discord (discord.com/api/webhooks). Es solo un aviso: nada se bloquea automáticamente.")),
    h("div", { class: "field" }, h("label", {}, "Avisar desde"), minSeverity, h("span", { class: "hint" }, "Umbral de severidad para los hallazgos registrados en evaluaciones.")),
    h("div", { class: "field" }, h("label", {}, notifyIncident, " Avisar también al abrir un incidente")),
    h("div", { class: "field" }, h("label", {}, "Secreto de firma (opcional)"), secret, h("span", { class: "hint" }, "Si lo defines, cada envío incluye la cabecera X-ESC-Signature (HMAC-SHA256 del cuerpo) para que tu endpoint verifique que viene de aquí.")),
    clearSecretField);
  const toggleFields = () => { fieldsBox.hidden = !enabled.checked; };
  enabled.addEventListener("change", toggleFields);
  toggleFields();

  const syncUi = () => {
    enabled.checked = acfg.enabled;
    webhookUrl.value = acfg.webhookUrl ?? "";
    minSeverity.value = acfg.minSeverity ?? "high";
    notifyIncident.checked = acfg.notifyIncidentOpen;
    secret.value = ""; clearSecret.checked = false;
    secret.placeholder = acfg.hasSecret ? `Guardado (termina en …${acfg.secretLast4})` : "Opcional: para firmar el cuerpo (HMAC-SHA256)";
    clearSecretField.hidden = !acfg.hasSecret;
    status.textContent = acfg.updatedAt ? `Última actualización: ${fmtDate(acfg.updatedAt)} por ${acfg.updatedBy}.` : "Aún no configuradas.";
    toggleFields();
  };

  const save = async () => {
    err.hidden = true;
    try {
      const body = { organization: currentOrg || undefined, enabled: enabled.checked, webhookUrl: webhookUrl.value.trim() || undefined, minSeverity: minSeverity.value, notifyIncidentOpen: notifyIncident.checked, secret: secret.value.trim() || undefined, clearSecret: clearSecret.checked || undefined };
      acfg = await api("POST", "/api/alerts/config", body);
      syncUi();
      toast("Configuración de alertas guardada.");
    } catch (e) { err.textContent = e.issues?.length ? e.issues.map((i) => i.message).join(" ") : e.message; err.hidden = false; }
  };
  const test = async () => {
    testOut.textContent = "Enviando…"; testOut.className = "muted";
    try { await api("POST", "/api/alerts/test", { organization: currentOrg || undefined }); testOut.textContent = "✓ Enviada. Revisa el registro de auditoría o tu endpoint."; testOut.className = ""; }
    catch (e) { testOut.textContent = `✗ ${e.message}`; testOut.className = "err"; }
  };

  return panel("Alertas por webhook", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Avisa a un endpoint propio (o a Slack, Discord o n8n) cuando aparezca un hallazgo alto o se abra un incidente. Si un cliente tiene webhook propio, reemplaza al global para ese cliente."),
    h("div", { class: "field" }, h("label", {}, "Alcance: ", orgSel)),
    h("div", { class: "field" }, h("label", {}, enabled, " Activar las alertas")),
    fieldsBox,
    status, err,
    h("div", { class: "row" }, h("button", { class: "btn primary", onclick: save }, "Guardar"), h("button", { class: "btn", type: "button", onclick: test }, "Enviar alerta de prueba")),
    testOut));
}

function integrationsPanel(initial) {
  let state = initial;
  const message = h("div", {});
  const name = h("input", { type: "text", maxlength: "100", placeholder: "Ej.: Wazuh del servidor principal", autocomplete: "off" });
  const provider = h("select", {}, [
    ["wazuh", "Wazuh"],
    ["generic", "Webhook genérico / Fail2ban / Nginx"],
    ["cloudflare", "Cloudflare (WAF / Worker)"],
    ["other", "Otro proveedor"],
  ].map(([v, label]) => h("option", { value: v }, label)));
  const organization = h("input", { type: "text", maxlength: "200", placeholder: "Cliente/organización dueña de esta fuente", autocomplete: "off" });
  const contactName = h("input", { type: "text", maxlength: "200", placeholder: "Nombre del contacto", autocomplete: "off" });
  const contactEmail = h("input", { type: "email", maxlength: "200", placeholder: "correo@cliente.com", autocomplete: "off" });
  const list = h("div", { class: "stack" });
  const events = h("div", { class: "stack" });

  const reveal = (endpoint, secret) => {
    const key = h("code", {}, secret);
    const box = panel("Guarda la clave ahora", h("div", { class: "body stack" },
      h("p", { class: "warn" }, "La clave se muestra una sola vez. Guárdala en el gestor de secretos del servicio que enviará las alertas. Si la pierdes, tendrás que rotarla."),
      h("p", {}, "Endpoint: ", h("code", {}, endpoint)), h("p", {}, "Clave HMAC: ", key),
      h("p", { class: "muted" }, "Cada petición debe incluir X-ESC-Timestamp (segundos Unix) y X-ESC-Signature: sha256=<HMAC-SHA256 de timestamp + punto + cuerpo JSON exacto>. El evento debe seguir el esquema mostrado en el ejemplo.")));
    message.replaceChildren(box);
    box.scrollIntoView?.({ behavior: "smooth", block: "center" });
  };
  const editAttribution = async (it) => {
    const v = await formDialog({
      title: "Asignar cliente a la fuente de seguridad",
      submit: "Guardar cliente",
      intro: "Si esta fuente genera eventos correlacionados, el incidente se abrirá automáticamente asignado a este cliente.",
      fields: [
        { name: "organization", label: "Cliente / organización", value: it.organization ?? "" },
        { name: "contactName", label: "Nombre de contacto", value: it.contactName ?? "" },
        { name: "contactEmail", label: "Correo de contacto", type: "email", value: it.contactEmail ?? "" },
      ],
    });
    if (!v) return;
    try {
      await api("POST", `/api/integrations/${it.id}/attribution`, {
        organization: v.organization.trim() || null,
        contactName: v.contactName.trim() || null,
        contactEmail: v.contactEmail.trim() || null,
      });
      await reload(); toast("Atribución actualizada.");
    } catch (e) { toast(e.issues?.map(i => i.message).join(" ") || e.message, true); }
  };
  let evPage = 1, evSize = 10, evQuery = "";
  const evPager = h("div", {});
  const evSearch = h("input", { type: "text", placeholder: "Filtrar eventos por título, activo o fuente…", oninput: (e) => { evQuery = e.target.value; evPage = 1; renderEvents(); } });
  const evSizeSel = pageSizeSelect(evSize, (n) => { evSize = n; evPage = 1; renderEvents(); }, [10, 25, 50]);

  const renderEvents = () => {
    const q = evQuery.trim().toLowerCase();
    const filtered = state.events.filter((ev) => !q || `${ev.title} ${ev.summary} ${ev.asset ?? ""} ${ev.integrationName} ${ev.category}`.toLowerCase().includes(q));
    const totalPages = Math.max(1, Math.ceil(filtered.length / evSize));
    if (evPage > totalPages) evPage = totalPages;
    const slice = filtered.slice((evPage - 1) * evSize, evPage * evSize);
    const onGo = (p) => { evPage = Math.max(1, Math.min(totalPages, p)); renderEvents(); };
    evPager.replaceChildren(filtered.length ? pagerBar({ total: filtered.length, page: evPage, pageSize: evSize, onGo, noun: "eventos" }) : h("div", {}));
    events.replaceChildren(...(slice.length ? slice.map((ev) => h("article", { class: "finding" },
      h("div", { class: "row" },
        seal(ev.severity.toUpperCase(), ev.severity === "critical" || ev.severity === "high" ? "bad" : ev.severity === "medium" ? "warn" : "mute"),
        h("strong", { class: "grow" }, ev.title),
        h("span", { class: "muted" }, `${ev.integrationName}${ev.asset ? ` · ${ev.asset}` : ""}`)
      ),
      h("p", { style: "margin-top:6px" }, ev.summary),
      h("div", { class: "row", style: "margin-top:6px" },
        ev.incidentId ? h("a", { href: `#/incidentes/${ev.incidentId}` }, "→ Ver incidente correlado") : h("span", { class: "muted" }, "Señal aislada (sin incidente)"),
        h("span", { class: "muted" }, `Observado: ${fmtDate(ev.observedAt)} · Recibido: ${fmtDate(ev.receivedAt)}`)
      ))) : [empty("Sin eventos", q ? "No hay eventos que coincidan con tu búsqueda." : "Todavía no se han recibido eventos.")]));
  };

  const render = () => {
    list.replaceChildren(...(state.integrations.length ? state.integrations.map((it) => {
      const ep = `${location.origin}/hooks/security/${it.id}`;
      return panel(it.name,
        h("div", { class: "body stack" },
          h("p", {}, `${it.provider} · ${it.enabled ? "Activa" : "Desactivada"} · clave termina en …${it.secretLast4}`),
          h("p", {}, it.organization ? `Cliente: ${it.organization}${it.contactName ? ` · ${it.contactName}` : ""}${it.contactEmail ? ` · ${it.contactEmail}` : ""}` : "Sin cliente asignado todavía: si se correlacionan señales, el incidente se abrirá sin atribuir hasta que la completes."),
          h("p", { class: "muted mono" }, ep),
          h("div", { class: "row" },
            h("button", { class: "btn small", onclick: () => copyText(ep) }, "Copiar endpoint"),
            h("button", { class: "btn small", disabled: !it.enabled, onclick: async () => {
              try { await api("POST", `/api/integrations/${it.id}/test`, {}); await reload(); toast("Evento de prueba recibido y verificado por HMAC."); }
              catch (e) { toast(e.message, true); }
            } }, "Probar recepción"),
            h("button", { class: "btn small", onclick: () => editAttribution(it) }, it.organization ? "Editar cliente" : "Asignar cliente"),
            h("button", { class: "btn small", onclick: async () => {
              try { const r = await api("POST", `/api/integrations/${it.id}/rotate`, {}); reveal(ep, r.secret); await reload(); }
              catch (e) { toast(e.message, true); }
            } }, "Rotar clave"),
            h("button", { class: "btn small", onclick: async () => {
              try { await api("POST", `/api/integrations/${it.id}/enabled`, { enabled: !it.enabled }); await reload(); }
              catch (e) { toast(e.message, true); }
            } }, it.enabled ? "Desactivar" : "Activar"),
            h("button", { class: "btn small danger", onclick: async () => {
              if (!(await confirmDialog({ title: `Eliminar fuente «${it.name}»`, danger: true, confirm: "Eliminar", body: h("p", { class: "muted" }, "Se eliminará la fuente y sus eventos recibidos (los incidentes ya abiertos conservan su evidencia).") }))) return;
              try { await api("POST", `/api/integrations/${it.id}/delete`, {}); await reload(); toast("Fuente eliminada."); }
              catch (e) { toast(e.message, true); }
            } }, "Eliminar"))));
    }) : [h("p", { class: "muted" }, "Aún no hay fuentes conectadas.")]));
    renderEvents();
  };
  const reload = async () => { state = await api("GET", "/api/integrations"); render(); };
  const create = async () => {
    try {
      const r = await api("POST", "/api/integrations", { name: name.value.trim(), provider: provider.value, organization: organization.value.trim() || undefined, contactName: contactName.value.trim() || undefined, contactEmail: contactEmail.value.trim() || undefined });
      name.value = ""; organization.value = ""; contactName.value = ""; contactEmail.value = "";
      await reload(); reveal(r.endpoint, r.secret); toast("Fuente creada.");
    } catch (e) { toast(e.issues?.map(i => i.message).join(" ") || e.message, true); }
  };
  render();
  const example = `{"eventId":"alert-123","observedAt":"2026-11-27T14:30:00Z","severity":"high","category":"suspicious_login","title":"Inicio de sesión sospechoso","asset":"usuario@empresa.com","summary":"Inicio desde ubicación inusual","data":{"source":"proveedor"}}`;
  return panel("Fuentes de seguridad y correlación", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Entrada segura para alertas de EDR, identidad, correo, firewall y nube. Cada fuente firma sus eventos con HMAC-SHA256; cuando varias señales coherentes del mismo activo aparecen en una ventana de 60 minutos, el motor de correlación abre (o alimenta) un incidente automáticamente, con la evidencia ya adjunta para que una persona lo clasifique y decida. Ninguna acción de contención se ejecuta sola: eso sigue exigiendo siempre un plan aprobado por un humano."),
    h("p", { class: "muted" }, "Asigna el cliente/organización de cada fuente para que, si se correlaciona un incidente, quede atribuido desde el inicio en vez de llegar como \"sin asignar\"."),
    h("div", { class: "row" }, name, provider),
    h("div", { class: "row" }, organization, contactName, contactEmail),
    h("div", { class: "row" }, h("button", { class: "btn primary", onclick: create }, "Añadir fuente")),
    h("details", {}, h("summary", {}, "Conectar un agente Wazuh (recomendado)"),
      h("p", {}, "1. Crea arriba una fuente con proveedor \"Wazuh\" y guarda la clave HMAC que se muestra una sola vez."),
      h("p", {}, "2. En el manager de Wazuh, copia ", h("code", {}, "integrations/wazuh/custom-esc.py"), " del repositorio a ", h("code", {}, "/var/ossec/integrations/custom-esc.py"), " y crea el envoltorio ejecutable ", h("code", {}, "/var/ossec/integrations/custom-esc"), " (ver README del repositorio para el script exacto); dales permisos de ejecución al usuario \"wazuh\"."),
      h("p", {}, "3. Agrega a ", h("code", {}, "/var/ossec/etc/ossec.conf"), " (y reinicia el manager):"),
      h("pre", {}, `<integration>\n  <name>custom-esc</name>\n  <hook_url>${location.origin}/hooks/security/<ID-DE-LA-FUENTE></hook_url>\n  <api_key><CLAVE-HMAC-MOSTRADA-AL-CREAR></api_key>\n  <alert_format>json</alert_format>\n  <level>7</level>\n</integration>`),
      h("p", { class: "hint" }, "El nivel 7 es solo un punto de partida (evita saturar con ruido de bajo nivel); cada regla de Wazuh define su propio nivel de 0 a 16.")),
    h("details", {}, h("summary", {}, "Conectar Fail2ban / Linux / Nginx en tiempo real (script HMAC)"),
      h("p", {}, "Envía bloqueos reales de fuerza bruta SSH o ataques Nginx al instante a tu consola:"),
      h("pre", { class: "report" }, `#!/bin/sh
# Guardar como /usr/local/bin/esc-push.sh (chmod +x) y llamar desde Fail2ban actionban
ESC_URL="${location.origin}/hooks/security/<ID-DE-LA-FUENTE>"
ESC_SECRET="<CLAVE-HMAC>"
TS=$(date +%s)
BODY=$(printf '{"eventId":"f2b-%s-%s","observedAt":"%s","severity":"high","category":"brute_force","title":"Fail2ban bloqueo IP %s","asset":"%s","summary":"Intentos repetidos bloqueados por Fail2ban"}' "$1" "$TS" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$1")
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$ESC_SECRET" -hex | awk '{print $2}')
curl -sS -X POST "$ESC_URL" -H "Content-Type: application/json" -H "X-ESC-Timestamp: $TS" -H "X-ESC-Signature: sha256=$SIG" -d "$BODY"`)),
    h("details", {}, h("summary", {}, "Conectar Cloudflare / n8n / Alertas a Telegram o WhatsApp"),
      h("p", {}, "1. Entrante (detección): crea un flujo en n8n o Cloudflare Worker que reciba alertas de Cloudflare WAF, Google Workspace o Microsoft 365, firme el JSON con HMAC-SHA256 y lo envíe al endpoint de tu fuente."),
      h("p", {}, "2. Saliente (aviso inmediato al celular): arriba en «Alertas por webhook», pon el webhook de n8n / Slack / Discord / Telegram para recibir notificación instantánea cada vez que se abra un incidente o aparezca un hallazgo crítico.")),
    h("details", {}, h("summary", {}, "Formato de evento esperado (webhook genérico u otra fuente)"), h("p", {}, "La petición debe ser POST application/json y estar firmada con HMAC-SHA256. El identificador del evento debe ser único por fuente para evitar duplicados. El campo \"asset\" (host, usuario, IP…) es el que usa el motor de correlación para agrupar señales."), h("pre", {}, example)),
    message, list,
    h("h3", {}, "Eventos recibidos"),
    h("div", { class: "row" },
      h("div", { class: "grow", style: "min-width:220px" }, evSearch),
      h("div", { style: "width:160px" }, evSizeSel)
    ),
    evPager,
    events));
}

function cloudflarePanel(ctx, initial, orgs = []) {
  const isGlobal = !ctx.me.user.organization;
  let currentOrg = ctx.me.user.organization ?? "";
  let cf = initial;
  const enabled = h("input", { type: "checkbox", checked: cf.enabled });
  const zoneId = h("input", { type: "text", value: cf.zoneId ?? "", placeholder: "Ej. 023e105f4ecef8ad9ca31a8372d0c353", autocomplete: "off" });
  const apiToken = h("input", { type: "password", name: "cf-api-token", autocomplete: "new-password", placeholder: cf.hasToken ? `Guardado (termina en …${cf.tokenLast4})` : "API Token con permiso Zone:Firewall Services:Edit" });
  const status = h("p", { class: "muted" }, cf.hasToken ? `Token guardado (…${cf.tokenLast4})${cf.zoneName ? ` · Zona: ${cf.zoneName}` : ""}.` : "Sin token guardado todavía.");
  const err = h("p", { class: "err", hidden: true, role: "alert" });
  const testOut = h("p", {});
  let verifiedZoneName = cf.zoneName ?? "";

  const fieldsBox = h("div", { class: "stack" },
    h("div", { class: "field" }, h("label", {}, "Zone ID de Cloudflare"), zoneId, h("span", { class: "hint" }, "Lo encuentras en el panel de Cloudflare → Overview → barra derecha (API → Zone ID).")),
    h("div", { class: "field" }, h("label", {}, "API Token de Cloudflare"), apiToken, h("span", { class: "hint" }, "Crea un token con permiso únicamente de Zone → Firewall Services → Edit. Se cifra con AES-256-GCM y nunca se devuelve.")));
  const toggleFields = () => { fieldsBox.hidden = !enabled.checked; };
  enabled.addEventListener("change", toggleFields);
  toggleFields();

  const rulesBox = h("div", { class: "stack" });
  const syncCf = () => {
    enabled.checked = cf.enabled;
    zoneId.value = cf.zoneId ?? "";
    verifiedZoneName = cf.zoneName ?? "";
    apiToken.value = "";
    apiToken.placeholder = cf.hasToken ? `Guardado (termina en …${cf.tokenLast4})` : "API Token con permiso Zone:Firewall Services:Edit";
    status.textContent = cf.hasToken ? `Token guardado (…${cf.tokenLast4})${cf.zoneName ? ` · Zona: ${cf.zoneName}` : ""}.` : "Sin token guardado todavía.";
    rulesBox.replaceChildren();
    toggleFields();
  };

  const orgSel = isGlobal
    ? h("select", { onchange: async (e) => {
        currentOrg = e.target.value;
        const q = currentOrg ? `?organization=${encodeURIComponent(currentOrg)}` : "";
        cf = await api("GET", `/api/cloudflare/config${q}`);
        syncCf();
      } },
        h("option", { value: "", selected: !currentOrg }, "Global (por defecto)"),
        ...orgs.map((o) => h("option", { value: o, selected: currentOrg === o }, o)))
    : h("strong", {}, currentOrg);

  const save = async () => {
    err.hidden = true;
    try {
      cf = await api("POST", "/api/cloudflare/config", {
        organization: currentOrg || undefined,
        enabled: enabled.checked,
        zoneId: zoneId.value.trim(),
        zoneName: verifiedZoneName || undefined,
        apiToken: apiToken.value.trim() || undefined,
      });
      syncCf();
      toast("Configuración de Cloudflare WAF guardada.");
    } catch (e) { err.textContent = e.issues?.map((i) => i.message).join(" ") || e.message; err.hidden = false; }
  };

  const test = async () => {
    testOut.textContent = "Verificando zona en Cloudflare…"; testOut.className = "muted";
    try {
      const r = await api("POST", "/api/cloudflare/test", { organization: currentOrg || undefined, zoneId: zoneId.value.trim(), apiToken: apiToken.value.trim() || undefined });
      if (r.ok && r.zoneName) verifiedZoneName = r.zoneName;
      testOut.textContent = r.ok ? `✓ ${r.message}` : `✗ ${r.message}`;
      testOut.className = r.ok ? "" : "err";
    } catch (e) { testOut.textContent = `✗ ${e.issues?.map((i) => i.message).join(" ") || e.message}`; testOut.className = "err"; }
  };

  const loadRules = async () => {
    rulesBox.replaceChildren(h("p", { class: "muted" }, "Consultando reglas activas en Cloudflare…"));
    try {
      const q = currentOrg ? `?organization=${encodeURIComponent(currentOrg)}` : "";
      const r = await api("GET", `/api/cloudflare/rules${q}`);
      if (!r.rules.length) {
        rulesBox.replaceChildren(h("p", { class: "muted" }, `Sin reglas de bloqueo activo en ${r.zoneName}.`));
        return;
      }
      rulesBox.replaceChildren(
        h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, ["IP / Objetivo", "Notas", "Creada", ""].map((t) => h("th", {}, t)))),
          h("tbody", {}, r.rules.map((rule) =>
            h("tr", {},
              h("td", { class: "mono" }, rule.value),
              h("td", {}, rule.notes || "—"),
              h("td", {}, rule.createdOn ? fmtDate(rule.createdOn) : "—"),
              h("td", {}, h("button", {
                type: "button",
                class: "btn small danger",
                onclick: async () => {
                  if (!(await confirmDialog({ title: `Desbloquear ${rule.value} en Cloudflare`, danger: true, confirm: "Desbloquear IP", body: h("p", { class: "muted" }, "Se eliminará esta regla de bloqueo de tu zona de Cloudflare.") }))) return;
                  try { await api("POST", `/api/cloudflare/rules/${rule.id}/delete`, { organization: currentOrg || undefined, value: rule.value }); toast(`${rule.value} desbloqueada.`); loadRules(); }
                  catch (e) { toast(e.message, true); }
                },
              }, "Desbloquear"))
            )
          ))
        ))
      );
    } catch (e) { rulesBox.replaceChildren(h("p", { class: "err" }, e.message)); }
  };

  return panel("Bloqueo directo en Cloudflare WAF (con aprobación humana)", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Permite que un autorizador u operador bloquee IPs atacantes en Cloudflare con 1 clic desde un incidente, siempre tras confirmación explícita. La IA nunca puede ejecutar este bloqueo por su cuenta."),
    h("div", { class: "field" }, h("label", {}, "Alcance: ", orgSel)),
    h("div", { class: "field" }, h("label", {}, enabled, " Activar bloqueo directo en Cloudflare WAF")),
    fieldsBox,
    status, err,
    h("div", { class: "row" },
      h("button", { class: "btn primary", onclick: save }, "Guardar"),
      h("button", { class: "btn", type: "button", onclick: test }, "Probar conexión con Cloudflare"),
      h("button", { class: "btn", type: "button", onclick: loadRules }, "Ver reglas activas")
    ),
    testOut,
    rulesBox));
}

function mcpGuidePanel() {
  const mcpUrl = `${window.location.origin}/mcp`;
  const cursorJson = JSON.stringify({
    mcpServers: {
      "ethical-security-copilot": {
        url: mcpUrl,
        headers: { Authorization: "Bearer <ESC_HTTP_TOKEN>" },
      },
    },
  }, null, 2);
  const geminiJson = JSON.stringify({
    mcpServers: {
      "ethical-security-copilot": {
        httpUrl: mcpUrl,
        headers: { Authorization: "Bearer <ESC_HTTP_TOKEN>" },
      },
    },
  }, null, 2);

  return panel("Conectar una IA externa por MCP (Claude, ChatGPT, Gemini, Cursor…)", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Además del módulo de IA interno, puedes conectar cualquier cliente compatible con MCP remoto (Streamable HTTP) al endpoint de esta instancia. La IA conectada opera siempre con el rol restringido 'agent': propone planes y analiza evidencia, pero nunca aprueba ejecuciones ni abre/cierra incidentes sin confirmación humana."),
    h("div", { class: "row" },
      h("strong", {}, "Endpoint MCP: "),
      h("code", {}, mcpUrl),
      h("button", { type: "button", class: "btn small", onclick: () => copyText(mcpUrl, "URL MCP copiada.") }, "Copiar URL MCP")),
    h("details", {},
      h("summary", {}, "Claude (claude.ai / Claude Desktop — OAuth 2.1 recomendado)"),
      h("div", { class: "stack" },
        h("p", {}, "1. En Claude ve a Configuración / Conectores → Agregar conector personalizado."),
        h("p", {}, "2. Pega la URL ", h("code", {}, mcpUrl), " (no pongas token manual; usa OAuth)."),
        h("p", {}, "3. Se abrirá esta consola en ", h("code", {}, "/app/#/autorizar"), " para que inicies sesión con un usuario Autorizador y apruebes la conexión."))),
    h("details", {},
      h("summary", {}, "ChatGPT (Conectores / Apps MCP — OAuth 2.1)"),
      h("div", { class: "stack" },
        h("p", {}, "1. En ChatGPT (planes con conectores MCP / modo desarrollador) ve a Configuración → Conectores → Crear."),
        h("p", {}, "2. Pega la URL ", h("code", {}, mcpUrl), " y selecciona autenticación OAuth."),
        h("p", {}, "3. Inicia sesión con tu usuario Autorizador para emitir el token PKCE con rol 'agent'."))),
    h("details", {},
      h("summary", {}, "Cursor / Windsurf / VS Code / Antigravity (JSON con Token Bearer)"),
      h("div", { class: "stack" },
        h("p", {}, "Reemplaza ", h("code", {}, "<ESC_HTTP_TOKEN>"), " por el valor de la variable ", h("code", {}, "ESC_HTTP_TOKEN"), " configurada en Render:"),
        h("pre", {}, cursorJson),
        h("div", {}, h("button", { type: "button", class: "btn small", onclick: () => copyText(cursorJson, "Configuración JSON copiada.") }, "Copiar JSON")))),
    h("details", {},
      h("summary", {}, "Gemini CLI (~/.gemini/settings.json con Token Bearer)"),
      h("div", { class: "stack" },
        h("p", {}, "Agrega este bloque en ", h("code", {}, "~/.gemini/settings.json"), " reemplazando ", h("code", {}, "<ESC_HTTP_TOKEN>"), ":"),
        h("pre", {}, geminiJson),
        h("div", {}, h("button", { type: "button", class: "btn small", onclick: () => copyText(geminiJson, "Configuración Gemini CLI copiada.") }, "Copiar JSON"))))));
}

export async function aiConfigView(ctx) {
  const isGlobal = !ctx.me.user.organization;
  if (!isGlobal) {
    let acfg, cfcfg, ints;
    try { [acfg, cfcfg, ints] = await Promise.all([api("GET", "/api/alerts/config"), api("GET", "/api/cloudflare/config"), api("GET", "/api/integrations")]); }
    catch (e) { return { crumb: "Configuración", node: errorBox(e) }; }
    const roSources = panel("Fuentes de seguridad y eventos recibidos", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Vista de solo lectura de las fuentes externas (Wazuh, Fail2ban, Cloudflare, webhooks) y eventos atribuidos a tu organización."),
      (ints.integrations ?? []).length
        ? h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Fuente", "Proveedor", "Estado", "Actualizada"].map((t) => h("th", {}, t)))),
            h("tbody", {}, ints.integrations.map((i) => h("tr", {},
              h("td", {}, h("strong", {}, i.name)),
              h("td", {}, i.provider),
              h("td", {}, i.enabled ? seal("Activa", "ok") : seal("Inactiva", "mute")),
              h("td", {}, fmtDate(i.updatedAt)))))))
        : h("p", { class: "muted" }, "No hay fuentes asignadas a tu organización todavía."),
      (ints.events ?? []).length
        ? h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Recibido", "Fuente", "Severidad", "Título", "Incidente"].map((t) => h("th", {}, t)))),
            h("tbody", {}, ints.events.slice(0, 25).map((e) => h("tr", {},
              h("td", {}, fmtDate(e.receivedAt)),
              h("td", {}, e.integrationName),
              h("td", {}, e.severity),
              h("td", {}, e.title),
              h("td", {}, e.incidentId ? h("a", { href: `#/incidentes/${e.incidentId}` }, "Ver incidente") : "—"))))))
        : null));
    return { crumb: "Configuración", title: "Configuración", node: h("div", { class: "stack" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, `Configuración de ${ctx.me.user.organization}`),
        h("p", {}, "Configura el webhook de alertas y la zona de Cloudflare WAF exclusivos de tu organización."))),
      alertsPanel(ctx, acfg), cloudflarePanel(ctx, cfcfg), roSources) };
  }

  let cfg, acfg, cfcfg, integrations, orgs = [];
  try {
    const [c, a, cf, ints, exec] = await Promise.all([
      api("GET", "/api/ai/config"),
      api("GET", "/api/alerts/config"),
      api("GET", "/api/cloudflare/config"),
      api("GET", "/api/integrations"),
      api("GET", "/api/reports/executive?days=30").catch(() => null),
    ]);
    cfg = c; acfg = a; cfcfg = cf; integrations = ints;
    orgs = exec?.availableOrganizations ?? [];
  } catch (e) { return { crumb: "Configuración", node: errorBox(e) }; }

  const enabled = h("input", { type: "checkbox", checked: cfg.enabled });
  const provider = h("select", {}, PROVIDERS.map(([v, l]) => h("option", { value: v, selected: v === cfg.provider }, l)));
  // autocomplete="off" solo no basta: Chrome, al ver un campo de texto justo antes de uno de
  // contraseña, a veces lo trata como "usuario" de un formulario de acceso y le mete ahí el usuario
  // guardado del navegador (por eso aparecía "hamintonjair" en vez de la URL guardada). name="url"
  // con autocomplete="url" (un tipo de campo real, no "usuario") evita esa confusión.
  const baseUrl = h("input", { type: "text", name: "url", autocomplete: "url", value: cfg.baseUrl ?? "", placeholder: DEFAULT_BASE[cfg.provider] ?? "" });
  const baseUrlField = h("div", { class: "field" }, h("label", {}, "URL base (opcional)"), baseUrl,
    h("span", { class: "hint" }, "Déjala en blanco para usar la URL oficial del proveedor. Solo cámbiala si usas un proxy o un endpoint propio compatible."));
  const modelSelect = h("select", {}, cfg.model ? [h("option", { value: cfg.model, selected: true }, cfg.model)] : []);
  const modelManual = h("input", { type: "text", value: cfg.model ?? "", hidden: true, placeholder: "id del modelo" });
  const modelMsg = h("span", { class: "hint" }, "Pulsa \"Cargar modelos\" con tu llave puesta abajo para elegir de una lista real.");
  // autocomplete="new-password" (en vez de "off") es lo que de verdad le dice a Chrome "esto no es
  // una contraseña de acceso guardada": así deja de buscar hacia atrás un campo de texto para
  // tratarlo como "usuario" y rellenarlo con una credencial guardada del navegador.
  const apiKey = h("input", { type: "password", name: "ai-api-key", autocomplete: "new-password", placeholder: cfg.hasKey ? `Guardada (termina en …${cfg.keyLast4})` : "Pega aquí tu llave de API" });
  const status = h("p", { class: "muted" }, cfg.hasKey ? `Llave guardada, termina en …${cfg.keyLast4}. ` : "Sin llave guardada todavía. ",
    cfg.updatedAt ? `Última actualización: ${fmtDate(cfg.updatedAt)} por ${cfg.updatedBy}.` : "");
  const err = h("p", { class: "err", hidden: true, role: "alert" });
  const testOut = h("p", {});

  let manualMode = false;
  const toggleManual = (on) => {
    manualMode = on;
    modelSelect.hidden = on; modelManual.hidden = !on;
    manualToggle.textContent = on ? "Elegir de una lista" : "Escribir el id a mano";
  };
  const manualToggle = h("button", { type: "button", class: "btn small", onclick: () => toggleManual(!manualMode) }, "Escribir el id a mano");
  const currentModel = () => (manualMode ? modelManual.value.trim() : modelSelect.value);

  const onProviderChange = () => { baseUrl.placeholder = DEFAULT_BASE[provider.value] ?? ""; };
  provider.addEventListener("change", onProviderChange);

  const loadModels = async () => {
    modelMsg.textContent = "Cargando modelos…"; modelMsg.className = "hint";
    try {
      const key = apiKey.value.trim();
      const r = await api("POST", "/api/ai/config/models", { provider: provider.value, apiKey: key || undefined, baseUrl: baseUrl.value.trim() || undefined });
      const cur = currentModel();
      modelSelect.replaceChildren(...r.models.map((m) => h("option", { value: m.id, selected: m.id === cur }, m.label === m.id ? m.id : `${m.label} (${m.id})`)));
      if (!r.models.some((m) => m.id === cur) && cur) modelSelect.prepend(h("option", { value: cur, selected: true }, cur));
      toggleManual(false);
      modelMsg.textContent = `${r.models.length} modelo(s) disponible(s).`; modelMsg.className = "hint";
    } catch (e) {
      const raw = e.issues?.length ? e.issues.map((i) => i.message).join(" ") : e.message;
      const msg = raw.replace(/\.?$/, "");
      modelMsg.textContent = `No se pudieron cargar: ${msg}. Puedes escribir el id a mano.`; modelMsg.className = "err";
      toggleManual(true);
    }
  };

  const fieldsBox = h("div", { class: "stack" },
    h("div", { class: "field" }, h("label", {}, "Proveedor"), provider, h("span", { class: "hint" }, "No tiene que ser Claude: cualquier API compatible con OpenAI o con Gemini funciona igual.")),
    baseUrlField,
    h("div", { class: "field" }, h("label", {}, "Llave de API"), apiKey, h("span", { class: "hint" }, "Se cifra antes de guardarse. Déjala en blanco al guardar para conservar la actual; sí hace falta para cargar los modelos o probar la conexión.")),
    h("div", { class: "field" }, h("label", {}, "Modelo"),
      h("div", { class: "row" }, modelSelect, modelManual, h("button", { type: "button", class: "btn small", onclick: loadModels }, "Cargar modelos"), manualToggle),
      modelMsg));
  const toggleFields = () => { fieldsBox.hidden = !enabled.checked; };
  enabled.addEventListener("change", toggleFields);
  toggleFields();

  const save = async () => {
    err.hidden = true;
    try {
      const body = { enabled: enabled.checked, provider: provider.value, model: currentModel(), baseUrl: baseUrl.value.trim() || undefined, apiKey: apiKey.value.trim() || undefined };
      cfg = await api("POST", "/api/ai/config", body);
      apiKey.value = ""; apiKey.placeholder = cfg.hasKey ? `Guardada (termina en …${cfg.keyLast4})` : "Pega aquí tu llave de API";
      status.textContent = cfg.hasKey ? `Llave guardada, termina en …${cfg.keyLast4}. Última actualización: ${fmtDate(cfg.updatedAt)} por ${cfg.updatedBy}.` : "Sin llave guardada todavía.";
      toast("Configuración guardada.");
    } catch (e) { err.textContent = e.issues?.length ? e.issues.map((i) => i.message).join(" ") : e.message; err.hidden = false; }
  };
  const test = async () => {
    testOut.textContent = "Probando…"; testOut.className = "muted";
    try {
      const r = await api("POST", "/api/ai/config/test", { provider: provider.value, apiKey: apiKey.value.trim() || undefined, baseUrl: baseUrl.value.trim() || undefined, model: currentModel() || undefined });
      testOut.textContent = r.ok ? "✓ Conexión correcta." : `✗ ${r.message}`;
      testOut.className = r.ok ? "" : "err";
    } catch (e) { testOut.textContent = `✗ ${e.issues?.length ? e.issues.map((i) => i.message).join(" ") : e.message}`; testOut.className = "err"; }
  };

  // No auto-ejecutamos loadModels() ni test() al abrir Configuración para evitar consumir
  // cuota gratuita de Gemini/OpenAI innecesariamente; usa los botones cuando quieras probar o cambiar modelo.

  return { crumb: "Configuración", title: "Configuración", node: h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Integración de IA"),
      h("p", {}, "Conecta un modelo de IA por API, además (o en vez) de conectarlo por MCP. No tiene que ser Anthropic: también funciona con cualquier API compatible con OpenAI o con Gemini. Cuando actúa aquí dentro, tiene exactamente los mismos permisos que ya tiene el rol 'agent': nunca abre ni cierra un incidente, nunca toca ninguna red por sí solo."))),
    panel("Conexión del módulo de IA", h("div", { class: "body stack" },
      h("div", { class: "field" }, h("label", {}, enabled, " Activar el módulo de IA")),
      fieldsBox,
      status, err,
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: save }, "Guardar"), h("button", { class: "btn", type: "button", onclick: test }, "Probar conexión")),
      testOut)),
    mcpGuidePanel(),
    alertsPanel(ctx, acfg, orgs), cloudflarePanel(ctx, cfcfg, orgs), integrationsPanel(integrations)) };
}

