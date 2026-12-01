import { h, api, panel, empty, seal, fmtDate, toast, copyText, download, formDialog, confirmDialog, openDialog, errorBox, md, loadChatDraft, saveChatDraft, clearChatDraft, startThinking } from "../lib.js";
import { pagerBar, pageSizeSelect } from "./shared.js";

const INCIDENT_CHAT_KEY = "esc:ai-create:incident";

const STATUS = { open: "Abierto", contained: "Contenido", closed: "Cerrado" };
const STATUS_TONE = { open: "warn", contained: "ok", closed: "mute" };
const INC_SEV = { low: "Bajo", medium: "Medio", high: "Alto", critical: "Crítico" };
const INC_SEV_TONE = { low: "mute", medium: "warn", high: "bad", critical: "bad" };
const ACT_STATUS = { pending: "Pendiente", in_progress: "En curso", done: "Ejecutada" };
const ACT_STATUS_TONE = { pending: "warn", in_progress: "", done: "ok" };
const ACT_CAT = {
  containment: "Contención técnica",
  bank_operator: "Banco / Operador móvil",
  legal_report: "Denuncia / CSIRT / Fiscalía",
  recovery: "Recuperación de cuenta",
  communication: "Comunicación / Aviso",
  other: "Otra acción",
};
const KIND = {
  log: "Log del servidor",
  email_headers: "Correo (cabeceras / cuerpo)",
  suspicious_url: "Enlace / página sospechosa",
  sms_chat: "Mensaje WhatsApp / SMS",
  call_report: "Reporte de llamada (Vishing)",
  bank_alert: "Alerta / fraude bancario",
  security_event: "Evento de seguridad correlado",
  other: "Otro",
};
const SEV_TONE = { info: "mute", low: "", medium: "warn", high: "bad" };
const INCIDENT_TYPES = [
  ["phishing_email", "Phishing / correo malicioso"],
  ["banking_financial_fraud", "Fraude bancario / billeteras digitales"],
  ["vishing_smishing", "Llamadas o SMS fraudulentos (vishing / smishing)"],
  ["sim_swapping", "Robo o duplicación de SIM (SIM swapping)"],
  ["whatsapp_account_takeover", "Robo de cuenta de WhatsApp"],
  ["facebook_account_takeover", "Robo de cuenta de Facebook / Meta"],
  ["social_media_takeover", "Robo de otras redes / correo personal (Instagram, X, Gmail…)"],
  ["bec_social_engineering", "Suplantación de directivos / proveedores (BEC)"],
  ["mobile_malware_spyware", "Malware móvil / APK malicioso / spyware"],
  ["web_attack", "Ataque web (SQLi, XSS, defacement…)"],
  ["network_intrusion", "Intrusión en la red"],
  ["malware_ransomware", "Malware / ransomware"],
  ["ddos", "Denegación de servicio (DDoS)"],
  ["data_breach", "Fuga / robo de datos"],
  ["unauthorized_access", "Acceso no autorizado"],
  ["other", "Otro"],
];
const TYPE_LABEL = Object.fromEntries(INCIDENT_TYPES);
const CONTAINMENT_TOOLS = [
  ["firewall", "Firewall (iptables / ufw)"],
  ["nginx", "Nginx (deny)"],
  ["cloudflare", "Cloudflare (Firewall Rules / WAF)"],
  ["dns_blocklist", "DNS / Pi-hole / Cloudflare Gateway"],
  ["mail_filter", "Filtro de correo (Google Workspace / M365)"],
];
const TOOL_LABEL = Object.fromEntries(CONTAINMENT_TOOLS);

/** Diálogo genérico de checkboxes. El humano decide; nada se marca solo. */
const pickFrom = (options, title, intro, selected = []) => openDialog((close) => {
  const boxes = options.map(([val, label]) => {
    const cb = h("input", { type: "checkbox", value: val, checked: selected.includes(val) });
    return { val, cb, node: h("label", {}, cb, ` ${label}`) };
  });
  return h("form", { method: "dialog", onsubmit: (e) => { e.preventDefault(); close(boxes.filter((b) => b.cb.checked).map((b) => b.val)); } },
    h("h2", {}, title),
    h("p", { class: "muted" }, intro),
    h("div", { class: "checks" }, boxes.map((b) => b.node)),
    h("div", { class: "actions" },
      h("button", { type: "button", class: "btn", onclick: () => close(null) }, "Cancelar"),
      h("button", { type: "submit", class: "btn primary" }, "Guardar")));
});
const pickTypes = (title, intro, selected = []) => pickFrom(INCIDENT_TYPES, title, intro, selected);
const pickTargets = (title, intro, selected = []) => pickFrom(CONTAINMENT_TOOLS, title, intro, selected);

/* ---------- Asistente guiado unificado (.wizard) con checklist y guardado a bitácora ---------- */
function openGuidedWizard({ title, subtitle, steps, askAi, onSaveChecked, requireConsent = false }) {
  return openDialog((close) => {
    let index = 0;
    let consented = !requireConsent;
    const checked = new Map(); // key -> label
    const content = h("div", { class: "wizard" });
    const render = () => {
      const step = steps[index];
      const feedback = h("div", { class: "stack" });
      const progress = h("div", { class: "wizard-progress", "aria-label": `Paso ${index + 1} de ${steps.length}` },
        ...steps.map((_, i) => h("span", { class: i < index ? "done" : i === index ? "now" : "" }))
      );
      const consentEl = requireConsent && index === 0
        ? h("label", { class: "wizard-checklist" },
            h("label", { class: consented ? "checked" : "" },
              h("input", { type: "checkbox", checked: consented, onchange: (e) => { consented = e.target.checked; render(); } }),
              h("span", {}, "Confirmo que el titular está presente y autorizó expresamente esta asistencia.")
            ))
        : null;
      const checklist = step.checks?.length
        ? h("div", { class: "wizard-checklist" },
            ...step.checks.map((text, ci) => {
              const key = `${index}:${ci}`;
              const isDone = checked.has(key);
              const cb = h("input", {
                type: "checkbox",
                checked: isDone,
                onchange: () => { if (cb.checked) checked.set(key, text); else checked.delete(key); render(); },
              });
              return h("label", { class: isDone ? "checked" : "" }, cb, h("span", {}, text));
            })
          )
        : null;
      const links = step.links?.length
        ? h("div", { class: "row" }, ...step.links.map((l) => h("a", { class: "btn small", href: l.href, target: "_blank", rel: "noopener noreferrer" }, l.label)))
        : null;
      const askButton = askAi
        ? h("button", {
            type: "button",
            class: "btn small",
            onclick: async () => {
              askButton.disabled = true;
              feedback.replaceChildren(h("p", { class: "muted" }, "Consultando a la IA sobre este paso…"));
              const result = await askAi(`Estamos ejecutando el protocolo «${title}» en el paso «${step.title}». Da una guía táctica breve, concreta y segura para este paso según la evidencia del incidente. Nunca pidas contraseñas, códigos OTP, CVV, cookies ni documentos de identidad.`);
              askButton.disabled = false;
              feedback.replaceChildren(result?.answer
                ? h("div", { class: "ai-msg" }, md(result.answer))
                : h("p", { class: "err" }, result?.error ?? "No se recibió respuesta de la IA."));
            },
          }, "Consultar a la IA sobre este paso")
        : null;
      const saveBtn = onSaveChecked && checked.size > 0
        ? h("button", {
            type: "button",
            class: "btn small",
            onclick: async (e) => {
              const b = e.currentTarget;
              b.disabled = true;
              await onSaveChecked([...checked.values()]);
              checked.clear();
              close(true);
            },
          }, `Guardar ${checked.size} paso(s) en la bitácora`)
        : null;

      content.replaceChildren(...[
        h("div", { class: "wizard-head" },
          h("div", {}, h("h2", {}, title), h("p", { class: "muted" }, subtitle)),
          seal(`Paso ${index + 1} de ${steps.length}`, "mute")
        ),
        progress,
        consentEl,
        h("div", { class: "wizard-step" },
          h("h3", {}, step.title),
          h("p", {}, step.body),
          checklist,
          links,
          askButton,
          feedback
        ),
        h("div", { class: "wizard-note" },
          "El titular siempre ejecuta los bloqueos y cambios directamente en los canales oficiales; esta consola nunca solicita ni guarda contraseñas, códigos OTP, CVV ni documentos de identidad."
        ),
        h("div", { class: "actions" },
          saveBtn,
          h("button", { type: "button", class: "btn", disabled: index === 0, onclick: () => { index--; render(); } }, "Anterior"),
          h("button", { type: "button", class: "btn", onclick: () => close(null) }, "Cerrar"),
          index < steps.length - 1
            ? h("button", { type: "button", class: "btn primary", disabled: !consented, onclick: () => { index++; render(); } }, "Siguiente")
            : h("button", { type: "button", class: "btn primary", disabled: !consented, onclick: () => close(true) }, "Finalizar")
        ),
      ].filter(Boolean));
    };
    render();
    return content;
  });
}

const PROTOCOL_STEPS = {
  whatsapp: [
    {
      title: "Contén el engaño y protege a tus contactos",
      body: "Evita que el atacante siga estafando a familiares o clientes usando tu perfil mientras recuperas el control.",
      checks: [
        "Avisar por otro canal (llamada/SMS/redes) a contactos clave que no envíen dinero ni códigos.",
        "Conservar capturas de los mensajes fraudulentos, números y horas en UTC.",
        "Si también se perdió el teléfono o la SIM, llamar al operador para bloquear la SIM.",
      ],
    },
    {
      title: "Vuelve a registrar tu número en la app oficial de WhatsApp",
      body: "Al completar el registro en el teléfono oficial del titular, WhatsApp cierra automáticamente la sesión del atacante.",
      checks: [
        "Escribir el número en formato internacional en la app oficial y pedir código por SMS o llamada.",
        "El titular introduce el código directamente en WhatsApp (sin dictarlo ni pegarlo en la consola).",
        "Si aparece un PIN desconocido de 2FA, usar el correo de recuperación o el plazo oficial sin adivinarlo.",
      ],
      links: [{ href: "https://faq.whatsapp.com/506595211487528/?locale=es_LA", label: "Ayuda oficial: registro y verificación" }],
    },
    {
      title: "Asegura la cuenta recuperada",
      body: "Cierra cualquier acceso persistente dejado por el atacante.",
      checks: [
        "Revisar «Dispositivos vinculados» y cerrar todas las sesiones desconocidas.",
        "Activar verificación en dos pasos (PIN de 6 dígitos) con correo de recuperación seguro.",
      ],
      links: [{ href: "https://faq.whatsapp.com/1007324800132703/?locale=es_LA", label: "Ayuda oficial: pérdida o robo" }],
    },
  ],
  facebook: [
    {
      title: "Comprueba si conserva una sesión abierta o inicia recuperación oficial",
      body: "Trabajen desde un dispositivo y red habitual del titular. Meta conserva la verificación de identidad.",
      checks: [
        "Si hay sesión abierta, cambiar contraseña y cerrar sesiones desconocidas en Ajustes oficiales.",
        "Si perdió el acceso, iniciar recuperación en facebook.com/hacked directamente con el titular.",
      ],
      links: [
        { href: "https://www.facebook.com/settings", label: "Ajustes oficiales" },
        { href: "https://www.facebook.com/hacked", label: "Recuperación oficial (/hacked)" },
      ],
    },
    {
      title: "Recupera correo/teléfono vinculado y separa activos empresariales",
      body: "Protege el medio de recuperación y revisa páginas o cuentas publicitarias (Meta Business).",
      checks: [
        "Verificar control del correo electrónico y línea móvil asociados a la cuenta.",
        "En activos empresariales, otro administrador legítimo revisa roles, anuncios y pagos.",
      ],
      links: [{ href: "https://www.facebook.com/business/help/support", label: "Meta Business Support" }],
    },
    {
      title: "Endurece la cuenta y elimina accesos persistentes",
      body: "Evita que el atacante vuelva a entrar después de la recuperación.",
      checks: [
        "Eliminar correos, teléfonos y apps conectadas que no reconozca el titular.",
        "Activar 2FA con app autenticadora o llave de seguridad y guardar códigos de respaldo.",
      ],
    },
  ],
  banking: [
    {
      title: "Bloquea tarjetas y canales digitales ya mismo",
      body: "Llama al número oficial del reverso de tu tarjeta o entra desde un equipo limpio a la app oficial para congelar de inmediato el movimiento de fondos.",
      checks: [
        "Bloquear tarjetas de débito/crédito y desactivar compras internacionales o por Internet.",
        "Bloquear temporalmente banca web/móvil y billeteras (Nequi, Daviplata, etc.).",
        "Anotar fecha, hora exacta y el número de radicado de bloqueo entregado por el banco.",
      ],
    },
    {
      title: "Aísla el dispositivo si hubo app externa o control remoto",
      body: "Si instalaste un archivo .apk o diste acceso por AnyDesk, TeamViewer o RustDesk, corta la conexión de inmediato.",
      checks: [
        "Activar modo avión o desconectar Wi-Fi y datos del equipo comprometido.",
        "No volver a ingresar claves bancarias ni de correo desde ese dispositivo.",
        "Revisar en otro equipo limpio los inicios de sesión recientes del correo vinculado al banco.",
      ],
    },
    {
      title: "Verifica si hubo SIM Swapping",
      body: "Muchos fraudes bancarios se apoyan en duplicar la tarjeta SIM para interceptar códigos OTP por SMS.",
      checks: [
        "Comprobar si el teléfono perdió señal o muestra «Solo llamadas de emergencia».",
        "Si perdió señal, llamar al operador móvil desde otra línea para bloquear la SIM y congelar portabilidad.",
      ],
    },
    {
      title: "Preserva evidencia y formaliza la reclamación",
      body: "Documenta cada prueba con su hash SHA-256 para respaldar la reclamación bancaria y la denuncia penal.",
      checks: [
        "Guardar capturas de movimientos no reconocidos, SMS, correos, enlaces y teléfonos usados por el atacante.",
        "Radicar reclamación formal por fraude ante la entidad financiera.",
        "Presentar denuncia ante el CAI Virtual de la Policía Nacional y, si corresponde, queja ante la Superfinanciera.",
      ],
      links: [
        { href: "https://caivirtual.policia.gov.co/", label: "CAI Virtual — Policía Nacional" },
        { href: "https://www.superfinanciera.gov.co/", label: "Superintendencia Financiera" },
      ],
    },
  ],
  sim_swap: [
    {
      title: "Contacta a tu operador móvil desde otra línea",
      body: "Reporta de inmediato duplicación o portabilidad no autorizada de tu línea para cortar el acceso del atacante a tus SMS y llamadas.",
      checks: [
        "Llamar al operador desde otro teléfono y solicitar bloqueo inmediato por fraude / SIM Swapping.",
        "Solicitar congelamiento de portabilidad y cambios de SIM no presenciales.",
        "Guardar el número de radicado del reporte con fecha y hora.",
      ],
    },
    {
      title: "Congela banca, billeteras y correo principal",
      body: "Actúa en paralelo antes de que el atacante use tu línea para restablecer contraseñas o aprobar transferencias.",
      checks: [
        "Llamar a bancos y billeteras (Nequi, Daviplata, etc.) para bloquear transferencias y desactivar OTP por SMS.",
        "Cambiar la contraseña del correo principal desde un equipo seguro y cerrar todas las sesiones activas.",
        "Revisar que no hayan creado reglas de reenvío automático en el correo.",
      ],
    },
    {
      title: "Recupera WhatsApp/redes y endurece la línea",
      body: "Retoma el control con la nueva SIM legítima y migra el segundo factor fuera de SMS.",
      checks: [
        "Volver a registrar WhatsApp en tu teléfono oficial y cerrar «Dispositivos vinculados» desconocidos.",
        "Activar PIN de bloqueo en la tarjeta SIM y clave presencial con el operador.",
        "Migrar 2FA de SMS a aplicación autenticadora o Passkey.",
      ],
    },
  ],
  vishing_bec: [
    {
      title: "Corta el contacto y verifica por segundo canal",
      body: "Detén cualquier transferencia, entrega de códigos o ejecución de instrucciones recibidas por llamada, SMS o correo sospechoso.",
      checks: [
        "Colgar la llamada o no responder al correo/SMS; no dictar OTP, CVV ni claves.",
        "Validar cualquier solicitud de pago o cambio de cuenta llamando a un número previamente conocido.",
        "Si hubo transferencia en curso, llamar ya al banco para intentar reversión o congelamiento.",
      ],
    },
    {
      title: "Bloquea remitentes, dominios y números y alerta al equipo",
      body: "Evita que otros empleados o familiares caigan en la misma campaña.",
      checks: [
        "Generar y aplicar las listas de bloqueo de correo, DNS y teléfonos desde el Plan de contención.",
        "Enviar el reporte de Abuse/Takedown al registrador/hosting si hay dominio clonado.",
        "Revisar buzones afectados en busca de reglas de reenvío ocultas o sesiones anómalas.",
      ],
    },
  ],
  mobile_malware: [
    {
      title: "Aísla el teléfono comprometido de la red",
      body: "Corta de inmediato el canal de comando y control (C2) o acceso remoto del atacante.",
      checks: [
        "Activar modo avión y desconectar Wi-Fi en el celular afectado.",
        "Desde OTRO equipo limpio, cambiar contraseñas de correo, banca y redes y cerrar sesiones.",
      ],
    },
    {
      title: "Revisa permisos abusivos y restaura de forma segura",
      body: "Los troyanos bancarios móviles abusan de Accesibilidad y apps de soporte remoto.",
      checks: [
        "Documentar nombres de APKs sospechosos, permisos de Accesibilidad y apps tipo AnyDesk/TeamViewer.",
        "Respaldar únicamente fotos/documentos (nunca apps) y restablecer el dispositivo a valores de fábrica.",
      ],
    },
  ],
};

/* ---------- Chat de creación de incidente con IA ---------- */
function incidentAiCreatePanel(ctx) {
  if (!ctx.aiEnabled) return panel("Abrir incidente con la IA", h("div", { class: "body" }, h("p", { class: "muted" }, "El módulo de IA no está activado. Un autorizador puede activarlo en Configuración → Integración IA.")));
  if (!ctx.can("openIncident")) return null;
  const saved = loadChatDraft(INCIDENT_CHAT_KEY);
  const draftHistory = saved?.draftHistory ? [...saved.draftHistory] : [];
  let lastDraft = saved?.draft ?? null;
  const persist = () => saveChatDraft(INCIDENT_CHAT_KEY, { draftHistory, draft: lastDraft });
  const history = h("div", { class: "ai-history" });
  const draftBox = h("div", { class: "ai-draft" });
  const status = h("div", {});
  const q = h("textarea", { rows: 3, placeholder: "Cuéntale qué está pasando: organización, quién reporta, correo de contacto y un resumen breve. Te pregunta lo que falte.", onkeydown: (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); ask(); } } });
  const aiMsgCard = (question, answerNode) => h("article", { class: "ai-msg" }, h("p", { class: "q" }, question), answerNode);
  const renderDraft = (draft) => {
    const create = async () => {
      try { const r = await api("POST", "/api/incidents", { ...draft, draftHistory }); clearChatDraft(INCIDENT_CHAT_KEY); toast("Caso abierto."); ctx.go(`#/incidentes/${r.id}`); }
      catch (e) { toast(e.message, true); }
    };
    return panel("Borrador del caso", h("div", { class: "body stack" },
      h("dl", { class: "facts" },
        h("dt", {}, "Organización"), h("dd", {}, draft.organization),
        h("dt", {}, "Quién reporta"), h("dd", {}, `${draft.contactName} · ${draft.contactEmail}`),
        h("dt", {}, "Qué está pasando"), h("dd", {}, draft.summary),
        ...(draft.affectedAssets?.length ? [h("dt", {}, "Activos afectados"), h("dd", {}, draft.affectedAssets.join(", "))] : []),
        ...(draft.types?.length ? [h("dt", {}, "Tipo(s) de incidente"), h("dd", {}, draft.types.map((t) => TYPE_LABEL[t] ?? t).join(", "))] : []),
        ...(draft.containmentTargets?.length ? [h("dt", {}, "Herramientas de bloqueo"), h("dd", {}, draft.containmentTargets.map((t) => TOOL_LABEL[t] ?? t).join(", "))] : [])),
      h("p", { class: "muted" }, "Revísalo: el caso no se abre solo. Al confirmar se abre con estos datos y esta conversación queda como su historial de IA."),
      h("button", { class: "btn primary", onclick: create }, "Confirmar y abrir el caso")));
  };
  for (const m of draftHistory) history.append(aiMsgCard(m.question, md(m.answer)));
  if (lastDraft) draftBox.replaceChildren(renderDraft(lastDraft));
  const ask = async () => {
    const question = q.value;
    if (!question.trim()) return;
    const stopThinking = startThinking(status);
    try {
      const r = await api("POST", "/api/incidents/ai-create", { question });
      stopThinking(); status.replaceChildren();
      history.append(aiMsgCard(question, md(r.answer)));
      draftHistory.push({ question, answer: r.answer });
      const draftAction = r.actions.find((a) => a.tool === "incident_draft" && a.result?.draft);
      if (draftAction) { lastDraft = draftAction.result.draft; draftBox.replaceChildren(renderDraft(lastDraft)); draftBox.scrollIntoView({ block: "start" }); }
      else history.scrollIntoView({ block: "end" });
      persist();
      q.value = "";
    } catch (e) { stopThinking(); status.replaceChildren(h("p", { class: "err" }, e.message)); }
  };
  return panel("Abrir incidente con la IA", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Describe lo que está pasando y arma el caso conversando. Nada se abre solo: tú confirmas el borrador antes."),
    history, q, h("button", { class: "btn primary", onclick: ask }, "Enviar"), status, draftBox));
}

/* ---------- Listado de Incidentes con filtros, severidad y auto-refresco en vivo ---------- */
let liveListTimer = null;
export async function incidentsView(ctx) {
  if (liveListTimer) { clearInterval(liveListTimer); liveListTimer = null; }
  let list = await api("GET", "/api/incidents");
  let filterText = "", filterStatus = "all", filterSev = "all", liveOn = true, page = 1, pageSize = 10;

  const topPager = h("div", {});
  const tableHost = h("div", {});
  const liveLabel = h("span", { class: "muted" }, "En vivo (15s)");

  const open = async () => {
    const v = await formDialog({
      title: "Abrir incidente", submit: "Abrir caso",
      intro: "Para cuando a la organización o titular lo están atacando ahora mismo. No se toca ninguna red: solo se analiza evidencia y se coordina la contención.",
      fields: [
        { name: "organization", label: "Organización o titular", required: true },
        { name: "contactName", label: "Quién reporta", required: true },
        { name: "contactEmail", label: "Correo de contacto", type: "email", required: true },
        { name: "severity", label: "Severidad", type: "select", value: "high", options: [["critical", "Crítico (ataque activo / pérdida inmediata)"], ["high", "Alto"], ["medium", "Medio"], ["low", "Bajo"]] },
        { name: "summary", label: "Qué está pasando", type: "textarea", required: true, hint: "Breve: qué se observó y cuándo empezó." },
        { name: "affectedAssets", label: "Activos afectados (opcional)", hint: "Separados por coma: cuenta bancaria, WhatsApp, sitio web, correo…" },
      ],
    });
    if (!v) return;
    const types = await pickTypes("Tipo de incidente", "Marca el tipo o tipos que correspondan (opcional, se puede editar después).");
    const containmentTargets = await pickTargets("Herramientas de bloqueo disponibles", "¿Con cuáles de estas cuenta tu equipo? Si no marcas ninguna, el plan se genera para todas.");
    const body = { ...v, affectedAssets: (v.affectedAssets ?? "").split(",").map((s) => s.trim()).filter(Boolean), types: types ?? [], containmentTargets: containmentTargets ?? [] };
    try { const r = await api("POST", "/api/incidents", body); toast("Caso abierto."); ctx.go(`#/incidentes/${r.id}`); } catch (e) { toast(e.message, true); }
  };

  const paintTable = () => {
    const q = filterText.trim().toLowerCase();
    const filtered = list.filter((i) => {
      if (filterStatus !== "all" && i.status !== filterStatus) return false;
      if (filterSev !== "all" && (i.severity ?? "medium") !== filterSev) return false;
      if (q && !`${i.organization} ${i.summary} ${(i.types ?? []).join(" ")}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
    if (page > totalPages) page = totalPages;
    const slice = filtered.slice((page - 1) * pageSize, page * pageSize);
    const onGo = (p) => { page = Math.max(1, Math.min(totalPages, p)); paintTable(); };

    const rows = slice.map((i) => h("tr", {},
      h("td", {}, h("a", { href: `#/incidentes/${i.id}` }, i.organization), i.source === "correlation" ? h("span", {}, " ", seal("Auto-correlado", "mute")) : null),
      h("td", {}, seal(INC_SEV[i.severity ?? "medium"] ?? "Medio", INC_SEV_TONE[i.severity ?? "medium"] ?? "warn")),
      h("td", {}, i.summary.slice(0, 76)),
      h("td", {}, seal(STATUS[i.status] ?? i.status, STATUS_TONE[i.status])),
      h("td", {}, `${i.evidenceCount} ev. · ${i.actionCount ?? 0} acc.`),
      h("td", {}, fmtDate(i.createdAt))
    ));
    topPager.replaceChildren(filtered.length > pageSize ? pagerBar({ total: filtered.length, page, pageSize, onGo, noun: "incidentes" }) : h("div", {}));
    tableHost.replaceChildren(panel(null, slice.length
      ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Organización", "Severidad", "Resumen", "Estado", "Actividad", "Abierto"].map((t) => h("th", {}, t)))), h("tbody", {}, rows)))
      : empty("Sin incidentes que coincidan", "Ajusta los filtros o abre un caso cuando haya un ataque en curso."),
      filtered.length ? pagerBar({ total: filtered.length, page, pageSize, onGo, noun: "incidentes" }) : null));
  };
  paintTable();

  const refreshNow = async (silent = false) => {
    try {
      list = await api("GET", "/api/incidents");
      paintTable();
      if (!silent) toast("Listado actualizado.");
    } catch { /* ignorar fallo transitorio en segundo plano */ }
  };

  liveListTimer = setInterval(() => {
    if (!location.hash.startsWith("#/incidentes") || /^#\/incidentes\/[0-9a-f-]{36}$/.test(location.hash)) {
      clearInterval(liveListTimer); liveListTimer = null; return;
    }
    if (!liveOn || document.querySelector("dialog[open]")) return;
    refreshNow(true);
  }, 15_000);

  const searchIn = h("input", { type: "text", placeholder: "Buscar por cliente, resumen o tipo…", oninput: (e) => { filterText = e.target.value; page = 1; paintTable(); } });
  const statusSel = h("select", { onchange: (e) => { filterStatus = e.target.value; page = 1; paintTable(); } },
    h("option", { value: "all" }, "Estado: todos"), h("option", { value: "open" }, "Abiertos"), h("option", { value: "contained" }, "Contenidos"), h("option", { value: "closed" }, "Cerrados"));
  const sevSel = h("select", { onchange: (e) => { filterSev = e.target.value; page = 1; paintTable(); } },
    h("option", { value: "all" }, "Severidad: todas"), h("option", { value: "critical" }, "Crítico"), h("option", { value: "high" }, "Alto"), h("option", { value: "medium" }, "Medio"), h("option", { value: "low" }, "Bajo"));
  const sizeSel = pageSizeSelect(pageSize, (n) => { pageSize = n; page = 1; paintTable(); }, [10, 25, 50]);
  const liveCb = h("input", { type: "checkbox", checked: true, onchange: (e) => { liveOn = e.target.checked; liveLabel.textContent = liveOn ? "En vivo (15s)" : "Pausado"; } });

  const main = h("div", { class: "stack" },
    h("div", { class: "page-head" },
      h("div", {}, h("h1", {}, "Incidentes"), h("p", {}, "Respuesta a Incidentes / Defensa Activa: contención real, cadena de custodia SHA-256 y bitácora de radicados.")),
      h("div", { class: "row" },
        h("label", { class: "row", style: "gap:6px;cursor:pointer" }, liveCb, liveLabel),
        h("button", { type: "button", class: "btn small", onclick: () => refreshNow(false) }, "Actualizar"),
        ctx.can("openIncident") ? h("button", { class: "btn primary", onclick: open }, "Abrir incidente") : null
      )),
    h("div", { class: "row" },
      h("div", { class: "grow", style: "min-width:220px" }, searchIn),
      h("div", { style: "width:170px" }, statusSel),
      h("div", { style: "width:170px" }, sevSel),
      h("div", { style: "width:160px" }, sizeSel)
    ),
    topPager,
    tableHost);
  const aiSide = incidentAiCreatePanel(ctx);
  return { crumb: "Incidentes", title: "Incidentes", node: aiSide ? h("div", { class: "detail-layout" }, main, h("div", { class: "ai-side" }, aiSide)) : main };
}

/* ---------- Detalle de Incidente (operación real completa) ---------- */
let liveDetailTimer = null;
export async function incidentView(ctx, id) {
  if (liveDetailTimer) { clearInterval(liveDetailTimer); liveDetailTimer = null; }
  let d;
  try { d = await api("GET", `/api/incidents/${id}`); } catch (e) { return { crumb: "Incidentes", node: errorBox(e) }; }
  const reload = () => ctx.go(`#/incidentes/${id}`, true);
  const closed = d.status === "closed";

  if (!closed) {
    liveDetailTimer = setInterval(async () => {
      if (location.hash !== `#/incidentes/${id}`) { clearInterval(liveDetailTimer); liveDetailTimer = null; return; }
      if (document.querySelector("dialog[open]") || ["TEXTAREA", "INPUT", "SELECT"].includes(document.activeElement?.tagName)) return;
      try {
        const fresh = await api("GET", `/api/incidents/${id}`);
        if (fresh.evidence.length !== d.evidence.length || (fresh.actions?.length ?? 0) !== (d.actions?.length ?? 0) || fresh.status !== d.status) {
          reload();
        }
      } catch { /* ignorar fallo transitorio */ }
    }, 15_000);
  }

  const setStatus = async (status) => {
    if (status === "closed" && !(await confirmDialog({ title: "Cerrar el incidente", confirm: "Cerrar", danger: true, body: h("p", { class: "muted" }, "Ya no se podrá añadir más evidencia ni acciones. Genera el informe PDF antes si lo necesitas.") }))) return;
    try { await api("POST", `/api/incidents/${id}/status`, { status }); toast("Estado actualizado."); reload(); } catch (e) { toast(e.message, true); }
  };

  const editDetails = async () => {
    const v = await formDialog({
      title: "Editar datos y severidad del incidente",
      submit: "Guardar cambios",
      intro: "Útil para asignar el cliente en incidentes auto-correlados o actualizar severidad y activos afectados.",
      fields: [
        { name: "organization", label: "Organización o titular", required: true, value: d.organization },
        { name: "contactName", label: "Quién reporta", required: true, value: d.contactName },
        { name: "contactEmail", label: "Correo de contacto", type: "email", required: true, value: d.contactEmail },
        { name: "severity", label: "Severidad", type: "select", value: d.severity ?? "medium", options: [["critical", "Crítico"], ["high", "Alto"], ["medium", "Medio"], ["low", "Bajo"]] },
        { name: "summary", label: "Qué está pasando", type: "textarea", required: true, value: d.summary },
        { name: "affectedAssets", label: "Activos afectados (separados por coma)", value: (d.affectedAssets ?? []).join(", ") },
      ],
    });
    if (!v) return;
    try {
      await api("POST", `/api/incidents/${id}/details`, {
        ...v,
        affectedAssets: (v.affectedAssets ?? "").split(",").map((s) => s.trim()).filter(Boolean),
      });
      toast("Datos del incidente actualizados.");
      reload();
    } catch (e) { toast(e.message, true); }
  };

  const editTypes = async () => {
    const types = await pickTypes("Editar tipos de incidente", "Marca los tipos que correspondan. Nada se aplica solo: tú decides.", d.types ?? []);
    if (types === null) return;
    try { await api("POST", `/api/incidents/${id}/types`, { types }); toast("Tipos actualizados."); reload(); } catch (e) { toast(e.message, true); }
  };

  const editTargets = async () => {
    const targets = await pickTargets("Herramientas de bloqueo disponibles", "¿Con cuáles cuenta tu equipo? Si no marcas ninguna, el plan de contención se genera para todas.", d.containmentTargets ?? []);
    if (targets === null) return;
    try { await api("POST", `/api/incidents/${id}/targets`, { targets }); toast("Herramientas actualizadas."); reload(); } catch (e) { toast(e.message, true); }
  };

  const addAction = async () => {
    const v = await formDialog({
      title: "Registrar acción real o radicado",
      submit: "Guardar en bitácora",
      intro: "Deja trazabilidad verificable de bloqueos aplicados, llamadas al banco/operador o denuncias formales (se incluye en el informe PDF).",
      fields: [
        { name: "title", label: "Acción realizada o pendiente", required: true, hint: "Ej. Bloqueo de tarjetas Bancolombia / Regla Cloudflare aplicada / Denuncia CAI Virtual" },
        { name: "category", label: "Categoría", type: "select", value: "containment", options: Object.entries(ACT_CAT) },
        { name: "status", label: "Estado", type: "select", value: "done", options: [["done", "Ejecutada"], ["in_progress", "En curso"], ["pending", "Pendiente"]] },
        { name: "ticketRef", label: "Número de radicado / ticket (opcional)", hint: "Ej. RAD-482910, Ticket Claro #9921" },
        { name: "notes", label: "Notas adicionales (opcional)", type: "textarea" },
      ],
    });
    if (!v) return;
    try { await api("POST", `/api/incidents/${id}/actions`, v); toast("Acción registrada en bitácora."); reload(); }
    catch (e) { toast(e.message, true); }
  };

  const saveWizardStepsToLog = async (category, stepsList) => {
    try {
      for (const title of stepsList) {
        await api("POST", `/api/incidents/${id}/actions`, { title, category, status: "done", ticketRef: "", notes: "Registrado desde asistente paso a paso." });
      }
      toast(`${stepsList.length} paso(s) guardado(s) en la bitácora.`);
      reload();
    } catch (e) { toast(e.message, true); }
  };

  const cycleActionStatus = async (a) => {
    const next = a.status === "pending" ? "in_progress" : a.status === "in_progress" ? "done" : "pending";
    try { await api("POST", `/api/incidents/${id}/actions/${a.id}`, { status: next }); toast(`Estado: ${ACT_STATUS[next]}.`); reload(); }
    catch (e) { toast(e.message, true); }
  };

  const suggestBox = h("div", {});
  const acceptSuggested = async (types) => {
    const merged = [...new Set([...(d.types ?? []), ...types])];
    try { await api("POST", `/api/incidents/${id}/types`, { types: merged }); toast("Tipos marcados."); reload(); } catch (e) { toast(e.message, true); }
  };

  const evBox = h("div", {});
  const addEvidence = () => {
    let n = 0; const f = (label, ctl, hint) => { const id2 = `ie${++n}`; ctl.id = id2; return h("div", { class: "field" }, h("label", { for: id2 }, label), ctl, hint ? h("span", { class: "hint" }, hint) : null); };
    const err = h("p", { class: "err", hidden: true, role: "alert" });
    const form = h("form", { onsubmit: async (e) => {
      e.preventDefault(); err.hidden = true; const g = (k) => form.elements[k].value;
      try {
        const r = await api("POST", `/api/incidents/${id}/evidence`, { kind: g("kind"), description: g("description"), content: g("content") });
        toast(`Analizado y sellado (SHA-256): ${r.patterns.length} patrón(es), ${Object.values(r.iocs).flat().length} IOC(s).`);
        form.remove();
        if (r.suggestedTypes?.length) {
          suggestBox.replaceChildren(panel("Detección automática: tipos sugeridos", h("div", { class: "body stack" },
            h("p", { class: "muted" }, "Según los patrones de la evidencia, el sistema sugiere estos tipos. No se marca nada solo: confírmalo tú."),
            ...r.suggestedTypes.map((s) => h("div", { class: "stack" },
              h("strong", {}, TYPE_LABEL[s.type] ?? s.type), h("p", { class: "muted" }, s.reason),
              h("details", {}, h("summary", {}, "Opciones de bloqueo para este tipo"), h("ul", {}, (s.guidance ?? []).map((g2) => h("li", {}, g2)))))),
            h("div", { class: "row" },
              h("button", { class: "btn primary", onclick: () => acceptSuggested(r.suggestedTypes.map((s) => s.type)) }, "Marcar estos tipos"),
              h("button", { class: "btn", onclick: reload }, "Omitir")))));
          suggestBox.scrollIntoView({ block: "start" });
        } else reload();
      }
      catch (ex) { err.textContent = ex.issues?.length ? ex.issues.map((i) => i.message).join(" ") : ex.message; err.hidden = false; }
    } },
      f("Tipo", h("select", { name: "kind" },
        h("option", { value: "log" }, "Log del servidor"),
        h("option", { value: "email_headers" }, "Correo (cabeceras / cuerpo)"),
        h("option", { value: "suspicious_url" }, "Enlace / página sospechosa"),
        h("option", { value: "sms_chat" }, "Mensaje WhatsApp / SMS"),
        h("option", { value: "call_report" }, "Reporte de llamada (Vishing)"),
        h("option", { value: "bank_alert" }, "Alerta / fraude bancario"),
        h("option", { value: "other" }, "Otro texto"))),
      f("Descripción breve", h("input", { name: "description", required: true })),
      f("Contenido", h("textarea", { name: "content", rows: 10, required: true }), "Pega logs, cabeceras/texto de correo, URLs, mensajes de WhatsApp/SMS, resumen de llamada o alerta bancaria. Se calcula su hash SHA-256 original y se redactan credenciales/tokens antes de guardar."),
      err, h("div", { class: "row" }, h("button", { class: "btn primary", type: "submit" }, "Analizar y guardar"), h("button", { class: "btn", type: "button", onclick: () => form.remove() }, "Cancelar")));
    evBox.replaceChildren(panel("Nueva evidencia", h("div", { class: "body" }, form))); evBox.scrollIntoView({ block: "start" });
  };

  const allIps = [...new Set(d.evidence.flatMap((e) => e.iocs?.ips ?? []))];
  const allDomains = [...new Set(d.evidence.flatMap((e) => e.iocs?.domains ?? []))];
  const allUrls = [...new Set(d.evidence.flatMap((e) => e.iocs?.urls ?? []))];
  const allEmails = [...new Set(d.evidence.flatMap((e) => e.iocs?.emails ?? []))];
  const allPhones = [...new Set(d.evidence.flatMap((e) => e.iocs?.phones ?? []))];
  const hasAnyContainIoc = !!(allIps.length || allDomains.length || allEmails.length || allPhones.length);

  const containBox = h("div", {});
  const intelBox = h("div", {});
  const runIntel = async (btn) => {
    btn.disabled = true;
    intelBox.replaceChildren(h("p", { class: "muted" }, "Consultando URLhaus, RDAP y Spamhaus ZEN…"));
    try {
      const r = await api("POST", "/api/prevention/enrich", { ips: allIps.slice(0, 6), domains: allDomains.slice(0, 6), urls: allUrls.slice(0, 6) });
      const VTONE = { malicious: "bad", suspicious: "warn", clean: "ok", unknown: "mute" };
      const VLABEL = { malicious: "Malicioso", suspicious: "Sospechoso", clean: "Sin alerta", unknown: "Sin datos" };
      intelBox.replaceChildren(h("div", { class: "stack" },
        h("h3", {}, "Enriquecimiento Threat Intel (URLhaus / RDAP / Spamhaus)"),
        ...r.items.map((it) => h("div", { class: "finding" },
          h("div", { class: "row" }, seal(VLABEL[it.verdict] ?? it.verdict, VTONE[it.verdict] ?? "mute"), h("span", { class: "mono grow" }, it.indicator), it.sources.length ? h("span", { class: "muted" }, it.sources.join(" · ")) : null),
          h("ul", {}, it.details.map((x) => h("li", {}, x)))
        ))
      ));
    } catch (e) { intelBox.replaceChildren(h("p", { class: "err" }, e.message)); }
    finally { btn.disabled = false; }
  };
  const applyCloudflareBlock = async (btn) => {
    const ok = await confirmDialog({
      title: "Confirmar bloqueo real en Cloudflare WAF",
      confirm: `Bloquear ${allIps.length} IP(s) en Cloudflare`,
      danger: true,
      body: h("div", { class: "stack" },
        h("p", {}, "Esta acción aplicará reglas reales de bloqueo (IP Access Rules: block) en tu zona de Cloudflare para las siguientes IPs públicas:"),
        h("pre", { class: "report" }, allIps.join("\n")),
        h("p", { class: "muted" }, "Cada bloqueo quedará registrado automáticamente en la Bitácora de Acciones con el ID de regla de Cloudflare y en la cadena de auditoría.")
      ),
    });
    if (!ok) return;
    btn.disabled = true;
    try {
      const r = await api("POST", `/api/incidents/${id}/cloudflare-block`, { ips: allIps, confirmed: true });
      const okCount = r.results.filter((x) => x.ok).length;
      const failCount = r.results.length - okCount;
      toast(`Cloudflare (${r.zoneName}): ${okCount} IP(s) bloqueada(s)${failCount ? `, ${failCount} con error` : ""}.`, failCount > 0 && okCount === 0);
      reload();
    } catch (e) { toast(e.message, true); btn.disabled = false; }
  };

  const buildContain = async () => {
    try {
      const targets = (d.containmentTargets ?? []).length ? d.containmentTargets : "all";
      const r = await api("POST", `/api/incidents/${id}/contain`, { ips: allIps, domains: allDomains, emails: allEmails, phones: allPhones, targets });
      const files = Object.entries(r.rules);
      containBox.replaceChildren(h("div", { class: "stack" }, h("p", { class: "muted" }, "Estas reglas no se aplican solas: cópialas y aplícalas en tu firewall, nginx, Cloudflare, DNS o filtro de correo."),
        ...files.map(([name, content]) => h("div", { class: "stack" }, h("div", { class: "row" }, h("strong", {}, name), h("button", { class: "btn small", onclick: () => copyText(content) }, "Copiar"), h("button", { class: "btn small", onclick: () => download(name, content, "text/plain") }, "Descargar")), h("pre", { class: "report" }, content)))));
    } catch (e) { toast(e.message, true); }
  };

  /* ---------- Asistente de IA ---------- */
  const aiActionNodes = (actions) => actions.map((a) => {
    if (a.result?.rules) return h("div", { class: "stack" }, h("strong", {}, "Plan de contención generado:"), ...Object.entries(a.result.rules).map(([name, content]) => h("div", { class: "stack" }, h("div", { class: "row" }, h("span", {}, name), h("button", { class: "btn small", onclick: () => copyText(content) }, "Copiar"), h("button", { class: "btn small", onclick: () => download(name, content, "text/plain") }, "Descargar")), h("pre", { class: "report" }, content))));
    if (a.result?.text) return h("div", { class: "stack" }, h("strong", {}, "Informe generado:"), h("pre", { class: "report" }, a.result.text));
    if (a.result?.facts) return h("div", { class: "stack" }, h("strong", {}, "Evidencia analizada:"), h("p", { class: "muted" }, `${a.result.patterns?.length ?? 0} patrón(es) detectado(s).`));
    return null;
  }).filter(Boolean);
  const aiMsgCard = (question, answerNode, meta, actionNodes = []) => h("article", { class: "ai-msg" },
    h("p", { class: "q" }, question), answerNode, ...actionNodes, meta ? h("p", { class: "meta" }, meta) : null);
  const aiHistory = h("div", { class: "ai-history" }, ...(d.aiMessages ?? []).map((m) => aiMsgCard(m.question, md(m.answer), `${m.actor} · ${fmtDate(m.createdAt)}`)));
  const aiStatus = h("div", {});
  const askAi = async (question, textarea, authorizeActions = false) => {
    if (!question.trim()) return { error: "Escribe una pregunta para la IA." };
    const stopThinking = startThinking(aiStatus);
    try {
      const r = await api("POST", `/api/incidents/${id}/ai-assist`, { question, authorizeActions });
      stopThinking(); aiStatus.replaceChildren();
      aiHistory.append(aiMsgCard(question, md(r.answer), r.createdAt ? `${fmtDate(r.createdAt)}` : "", aiActionNodes(r.actions)));
      aiHistory.scrollIntoView({ block: "end" });
      if (textarea) textarea.value = "";
      if (r.actions.length) reload();
      return { answer: r.answer };
    } catch (e) { stopThinking(); aiStatus.replaceChildren(h("p", { class: "err" }, e.message)); return { error: e.message }; }
  };
  const aiPanel = () => {
    if (!ctx.aiEnabled) return panel("Asistente de IA", h("div", { class: "body" }, h("p", { class: "muted" }, "El módulo de IA no está activado. Un autorizador puede activarlo en Configuración → Integración IA.")));
    const delegate = h("input", { type: "checkbox" });
    const q = h("textarea", { rows: 3, placeholder: "Pídele algo, p. ej.: «revisa la evidencia y dime qué hacer» o «genera el plan de contención con los IOCs que ya tenemos».", onkeydown: (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } } });
    const send = async () => { const authorized = delegate.checked; delegate.checked = false; await askAi(q.value, q, authorized); };
    return panel("Asistente de IA", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "La IA solo actúa cuando se lo pides. Para que guarde análisis o actualice tipos/herramientas del caso, marca la autorización puntual antes de enviar. No controla cuentas externas ni aplica bloqueos."),
      aiHistory, q,
      h("label", { class: "row", style: "align-items:flex-start" }, delegate, h("span", { class: "muted" }, "Autorizar acciones limitadas de consola en esta consulta: guardar análisis de evidencia y actualizar tipos/herramientas. No aplica cambios fuera de esta plataforma.")),
      h("button", { class: "btn primary", onclick: send }, "Preguntar a la IA"), aiStatus));
  };

  /* ---------- Informes y Cartas Accionables ---------- */
  const reportBox = h("div", {});
  const buildReport = async (format) => {
    try { const r = await api("GET", `/api/incidents/${id}/report?format=${format}`); reportBox.replaceChildren(h("pre", { class: "report" }, r.text), h("div", { class: "row" }, h("button", { class: "btn small", onclick: () => copyText(r.text) }, "Copiar"), h("button", { class: "btn small", onclick: () => download(`incidente-${id.slice(0, 8)}.${format === "json" ? "json" : "md"}`, r.text, format === "json" ? "application/json" : "text/markdown") }, "Descargar"))); }
    catch (e) { toast(e.message, true); }
  };
  const buildTemplate = async (kind) => {
    try {
      const r = await api("GET", `/api/incidents/${id}/template?kind=${kind}`);
      reportBox.replaceChildren(
        h("div", { class: "stack" },
          h("strong", {}, r.title),
          h("pre", { class: "report" }, r.text),
          h("div", { class: "row" },
            h("button", { class: "btn small primary", onclick: () => copyText(r.text) }, "Copiar carta lista para enviar"),
            h("button", { class: "btn small", onclick: () => download(r.filename, r.text, "text/plain") }, "Descargar .txt")
          )
        )
      );
    } catch (e) { toast(e.message, true); }
  };

  /* ---------- Evidencia con patrones persistidos y SHA-256 forense ---------- */
  const evList = d.evidence.length ? d.evidence.map((e) => h("article", { class: "finding" },
    h("div", { class: "row" }, h("strong", { class: "grow" }, e.description), seal(KIND[e.kind] ?? e.kind, "mute"), h("span", { class: "muted" }, fmtDate(e.createdAt))),
    e.patterns?.length
      ? h("div", { class: "stack", style: "margin:8px 0" },
          ...e.patterns.map((p) => h("div", { class: "row" }, seal(p.severity.toUpperCase(), SEV_TONE[p.severity] ?? "mute"), h("strong", {}, p.title), h("span", { class: "muted" }, p.detail)))
        )
      : null,
    e.contentSha256
      ? h("div", { class: "row", style: "margin:6px 0" },
          h("span", { class: "muted" }, "SHA-256 forense:"),
          h("code", { class: "mono" }, e.contentSha256),
          h("button", { type: "button", class: "btn small", onclick: () => copyText(e.contentSha256) }, "Copiar hash")
        )
      : null,
    h("details", {}, h("summary", {}, "Ver detalle y contenido redactado"),
      h("p", { class: "muted" }, "IOCs: ", ["ips", "domains", "urls", "hashes", "emails", "phones"].map((k) => (e.iocs?.[k]?.length ? `${k} (${e.iocs[k].length}): ${e.iocs[k].join(", ")}` : null)).filter(Boolean).join(" · ") || "ninguno"),
      h("pre", { class: "report" }, e.redactedContent)))) : [empty("Sin evidencia todavía", "Añade logs, cabeceras de correo, URLs, mensajes de WhatsApp/SMS, llamadas o alertas bancarias para empezar el análisis.")];

  /* ---------- Bitácora de Acciones Reales y Radicados ---------- */
  const actionsList = (d.actions ?? []).length
    ? d.actions.map((a) => h("article", { class: "finding" },
        h("div", { class: "row" },
          seal(ACT_STATUS[a.status] ?? a.status, ACT_STATUS_TONE[a.status] ?? "mute"),
          h("strong", { class: "grow" }, a.title),
          seal(ACT_CAT[a.category] ?? a.category, "mute"),
          !closed && ctx.can("incidentWork") ? h("button", { type: "button", class: "btn small", onclick: () => cycleActionStatus(a) }, "Cambiar estado") : null
        ),
        h("p", { class: "muted", style: "margin-top:6px" },
          `${a.actor} · ${fmtDate(a.createdAt)}`,
          a.ticketRef ? ` · Radicado/Ticket: ${a.ticketRef}` : "",
          a.notes ? ` — ${a.notes}` : ""
        )
      ))
    : [empty("Sin acciones registradas", "Registra bloqueos aplicados, llamadas a bancos/operadores, radicados o denuncias para dejar trazabilidad en el PDF.")];

  const typeAiCard = (type) => {
    const answer = h("div", { class: "stack" });
    const ask = h("button", { class: "btn small primary", type: "button", onclick: async () => {
      ask.disabled = true;
      answer.replaceChildren(h("p", { class: "muted" }, "La IA está preparando el plan para este tipo de incidente…"));
      const guidance = d.guidance?.[type] ?? [];
      const result = await askAi(
        `Prepara el plan de respuesta para este incidente de tipo «${TYPE_LABEL[type] ?? type}». Resumen del caso: ${d.summary}. Activos afectados: ${(d.affectedAssets ?? []).join(", ") || "no especificados"}. Evidencia disponible: ${(d.evidence ?? []).length} elemento(s). Usa como contexto esta guía curada: ${guidance.join(" | ")}. Prioriza las próximas acciones y separa: (1) análisis que puedes hacer en la plataforma, (2) pasos que el titular/equipo debe realizar, (3) cambios con impacto que requieren confirmación humana antes de ejecutarse. No ejecutes cambios, bloqueos, cierres de sesión, borrados, notificaciones ni contacto con terceros; entrega solo el plan y marca cualquier dato que falte. Nunca solicites contraseñas, códigos, cookies de sesión ni documentos de identidad.`
      );
      ask.disabled = false;
      answer.replaceChildren(result?.answer
        ? h("div", { class: "ai-msg" }, md(result.answer))
        : h("p", { class: "err" }, result?.error ?? "No se recibió respuesta. Revisa la configuración de IA e inténtalo otra vez."));
    } }, "Pedir plan de respuesta a la IA");
    return h("details", { open: (d.types ?? []).length === 1 },
      h("summary", {}, TYPE_LABEL[type] ?? type),
      h("ul", {}, (d.guidance?.[type] ?? []).map((g) => h("li", {}, g))),
      ask,
      answer,
    );
  };

  const askAiCb = ctx.aiEnabled ? (question) => askAi(question, null) : null;
  const types = d.types ?? [];
  const wizardPanels = [
    types.includes("whatsapp_account_takeover") ? panel("Protocolo guiado: Recuperación de WhatsApp", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Acompaña al titular paso a paso sin pedir códigos ni PIN. Puedes guardar los pasos completados directamente en la bitácora."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard({ title: "Recuperación de WhatsApp", subtitle: "Control en manos del titular", steps: PROTOCOL_STEPS.whatsapp, askAi: askAiCb, onSaveChecked: !closed ? (s) => saveWizardStepsToLog("recovery", s) : null }) }, "Iniciar protocolo de WhatsApp paso a paso")
    )) : null,
    types.includes("facebook_account_takeover") ? panel("Protocolo guiado: Recuperación de Facebook / Meta", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Flujo supervisado con consentimiento del titular, separando cuenta personal de activos de Meta Business."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard({ title: "Recuperación supervisada de Facebook", subtitle: "El titular opera directamente en Meta", steps: PROTOCOL_STEPS.facebook, askAi: askAiCb, requireConsent: true, onSaveChecked: !closed ? (s) => saveWizardStepsToLog("recovery", s) : null }) }, "Iniciar recuperación supervisada")
    )) : null,
    types.includes("banking_financial_fraud") ? panel("Protocolo guiado: Fraude bancario / billeteras", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Contención inmediata de tarjetas/cuentas, aislamiento de dispositivo, verificación anti-SIM Swap y denuncia formal."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard({ title: "Asistente de contención: Fraude bancario", subtitle: "Contención inmediata con el titular", steps: PROTOCOL_STEPS.banking, askAi: askAiCb, onSaveChecked: !closed ? (s) => saveWizardStepsToLog("bank_operator", s) : null }) }, "Iniciar protocolo bancario paso a paso")
    )) : null,
    types.includes("sim_swapping") ? panel("Protocolo guiado: SIM Swapping", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Bloqueo urgente con el operador móvil, congelamiento de banca/correo y recuperación de WhatsApp."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard({ title: "Asistente de contención: SIM Swapping", subtitle: "Recuperación de línea y cuentas vinculadas", steps: PROTOCOL_STEPS.sim_swap, askAi: askAiCb, onSaveChecked: !closed ? (s) => saveWizardStepsToLog("bank_operator", s) : null }) }, "Iniciar protocolo anti-SIM Swap")
    )) : null,
    (types.includes("vishing_smishing") || types.includes("bec_social_engineering") || types.includes("phishing_email")) ? panel("Protocolo guiado: Phishing / BEC / Vishing", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Verificación por segundo canal, bloqueo de remitentes/dominios/teléfonos y reporte Abuse/Takedown."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard({ title: "Protocolo: Phishing, BEC y Vishing", subtitle: "Contención de ingeniería social", steps: PROTOCOL_STEPS.vishing_bec, askAi: askAiCb, onSaveChecked: !closed ? (s) => saveWizardStepsToLog("containment", s) : null }) }, "Iniciar protocolo anti-phishing / vishing")
    )) : null,
    types.includes("mobile_malware_spyware") ? panel("Protocolo guiado: Malware móvil / APK / Spyware", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Aislamiento inmediato del teléfono, rotación de credenciales desde equipo limpio y limpieza segura."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard({ title: "Protocolo: Malware móvil / Spyware", subtitle: "Aislamiento y recuperación de dispositivo", steps: PROTOCOL_STEPS.mobile_malware, askAi: askAiCb, onSaveChecked: !closed ? (s) => saveWizardStepsToLog("containment", s) : null }) }, "Iniciar protocolo de malware móvil")
    )) : null,
  ].filter(Boolean);

  const main = h("div", { class: "stack" },
    panel("Resumen", h("div", { class: "body" }, h("dl", { class: "facts" },
      h("dt", {}, "Contacto"), h("dd", {}, `${d.contactName} · ${d.contactEmail}`),
      h("dt", {}, "Severidad"), h("dd", {}, seal(INC_SEV[d.severity ?? "medium"] ?? "Medio", INC_SEV_TONE[d.severity ?? "medium"] ?? "warn")),
      h("dt", {}, "Activos afectados"), h("dd", {}, d.affectedAssets.join(", ") || "sin especificar"),
      h("dt", {}, "Qué está pasando"), h("dd", {}, d.summary),
      h("dt", {}, "Tipo(s) de incidente"), h("dd", {}, types.length ? h("div", { class: "row" }, types.map((t) => seal(TYPE_LABEL[t] ?? t, "mute"))) : h("span", { class: "muted" }, "sin marcar (check-out pendiente)")),
      h("dt", {}, "Herramientas de bloqueo"), h("dd", {}, (d.containmentTargets ?? []).length ? h("div", { class: "row" }, d.containmentTargets.map((t) => seal(TOOL_LABEL[t] ?? t, "mute"))) : h("span", { class: "muted" }, "sin marcar (se genera para todas por defecto)"))),
      !closed ? h("div", { class: "row", style: "margin-top:14px" },
        h("button", { class: "btn small", onclick: editDetails }, "Editar datos / severidad"),
        h("button", { class: "btn small", onclick: editTypes }, "Marcar / editar tipos"),
        h("button", { class: "btn small", onclick: editTargets }, "Herramientas de bloqueo"),
        d.status === "open" ? h("button", { class: "btn", onclick: () => setStatus("contained") }, "Marcar como contenido") : null,
        h("button", { class: "btn danger", onclick: () => setStatus("closed") }, "Cerrar incidente")) : null)),
    ...wizardPanels,
    panel(`Bitácora de acciones reales y radicados (${(d.actions ?? []).length})`, h("div", {}, actionsList), !closed && ctx.can("incidentWork") ? h("button", { class: "btn small primary", onclick: addAction }, "Registrar acción / radicado") : null),
    types.length ? panel("Asistencia de IA por tipo de incidente", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Pide un plan contextual para cada tipo marcado. Cualquier cambio externo requiere aprobación humana y se ejecuta en el servicio correspondiente."),
      ...types.map(typeAiCard))) : null,
    panel(`Evidencia y cadena de custodia (${d.evidence.length})`, h("div", {}, evList), !closed ? h("button", { class: "btn small primary", onclick: addEvidence }, "Añadir evidencia") : null),
    evBox,
    suggestBox,
    panel("Plan de contención y Threat Intel", h("div", { class: "body stack" },
      h("p", { class: "muted" }, `IOCs acumulados: ${allIps.length} IP(s), ${allDomains.length} dominio(s), ${allEmails.length} correo(s), ${allPhones.length} teléfono(s).`),
      h("p", { class: "muted" }, (d.containmentTargets ?? []).length
        ? `Se generará solo para: ${d.containmentTargets.map((t) => TOOL_LABEL[t] ?? t).join(", ")}.`
        : "Sin herramientas marcadas: se generará para todas (firewall, nginx, Cloudflare, DNS, filtro de correo y teléfonos)."),
      h("div", { class: "row" },
        h("button", { class: "btn primary", disabled: !hasAnyContainIoc, onclick: buildContain }, "Generar reglas de bloqueo"),
        !closed && ctx.can("openIncident") && ctx.cloudflareEnabled && allIps.length
          ? h("button", { class: "btn solid-danger", onclick: (e) => applyCloudflareBlock(e.currentTarget) }, `Aplicar bloqueo en Cloudflare WAF (${allIps.length} IP)`)
          : null,
        h("button", { class: "btn", disabled: !allIps.length && !allDomains.length && !allUrls.length, onclick: (e) => runIntel(e.currentTarget) }, "Enriquecer IOCs en vivo (URLhaus / RDAP)")
      ),
      intelBox,
      containBox)),
    panel("Informe y cartas listas para enviar", h("div", { class: "body stack" },
      h("div", { class: "row" },
        h("button", { class: "btn primary", onclick: () => buildReport("markdown") }, "Ver informe (Markdown)"),
        h("button", { class: "btn", onclick: () => buildReport("json") }, "Ver informe (JSON)"),
        h("a", { class: "btn", href: `/api/incidents/${id}/report?format=pdf`, target: "_blank" }, "Descargar PDF")
      ),
      h("p", { class: "muted" }, "Cartas operativas prellenadas con los IOCs, radicados y hashes SHA-256 de este incidente:"),
      h("div", { class: "row" },
        h("button", { class: "btn small", onclick: () => buildTemplate("abuse_takedown") }, "Abuse / Takedown (Hosting/Registrador)"),
        h("button", { class: "btn small", onclick: () => buildTemplate("bank_operator_claim") }, "Reclamación Banco / Operador"),
        h("button", { class: "btn small", onclick: () => buildTemplate("csirt_legal") }, "Denuncia CAI Virtual / colCERT")
      ),
      reportBox)));

  return { crumb: `Incidentes › ${d.organization}`, title: d.organization, node: h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, d.organization), h("p", { class: "row" },
      seal(STATUS[d.status] ?? d.status, STATUS_TONE[d.status]),
      seal(INC_SEV[d.severity ?? "medium"] ?? "Medio", INC_SEV_TONE[d.severity ?? "medium"] ?? "warn"),
      d.source === "correlation" ? seal("Abierto por correlación automática", "mute") : null,
      h("span", { class: "muted" }, `Abierto ${fmtDate(d.createdAt)} por ${d.createdBy}`)))),
    !closed ? h("div", { class: "detail-layout" }, main, h("div", { class: "ai-side" }, aiPanel())) : main) };
}
