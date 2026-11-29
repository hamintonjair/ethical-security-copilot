import { h, api, panel, empty, seal, fmtDate, toast, copyText, download, formDialog, confirmDialog, openDialog, errorBox, ROLE, md, loadChatDraft, saveChatDraft, clearChatDraft, startThinking } from "../lib.js";

const INCIDENT_CHAT_KEY = "esc:ai-create:incident";

const STATUS = { open: "Abierto", contained: "Contenido", closed: "Cerrado" };
const STATUS_TONE = { open: "warn", contained: "ok", closed: "mute" };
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
  const form = h("form", { method: "dialog", onsubmit: (e) => { e.preventDefault(); close(boxes.filter((b) => b.cb.checked).map((b) => b.val)); } },
    h("h2", {}, title),
    h("p", { class: "muted" }, intro),
    h("div", { class: "checks" }, boxes.map((b) => b.node)),
    h("div", { class: "actions" },
      h("button", { type: "button", class: "btn", onclick: () => close(null) }, "Cancelar"),
      h("button", { type: "submit", class: "btn primary" }, "Guardar")));
  return form;
});
const pickTypes = (title, intro, selected = []) => pickFrom(INCIDENT_TYPES, title, intro, selected);
const pickTargets = (title, intro, selected = []) => pickFrom(CONTAINMENT_TOOLS, title, intro, selected);
const whatsappRecoverySteps = [
  {
    title: "Contén el engaño y protege a tus contactos",
    body: "Desde otro canal, avisa a tus contactos que no envíen dinero ni compartan códigos por mensajes de tu cuenta. Conserva capturas y horas como evidencia. Si también perdiste el teléfono o la SIM, llama a tu operador para bloquear la SIM.",
  },
  {
    title: "Recupera el control de tu número",
    body: "Si ya no controlas la línea, solicita a tu operador una SIM de reemplazo con el mismo número. WhatsApp necesita que tengas acceso al número asociado.",
  },
  {
    title: "Vuelve a registrar tu número en WhatsApp",
    body: "Abre la aplicación oficial de WhatsApp en tu teléfono, escribe tu número en formato internacional y solicita el código por SMS o llamada. Introduce ese código únicamente dentro de WhatsApp. Cuando el registro se complete, WhatsApp cerrará la sesión de los otros dispositivos.",
  },
  {
    title: "Resuelve la verificación en dos pasos",
    body: "Si WhatsApp solicita un PIN que no reconoces, no lo adivines ni lo compartas. Usa el correo de recuperación si está disponible o sigue las opciones y tiempos que indique el proceso oficial de WhatsApp.",
  },
  {
    title: "Asegura la cuenta recuperada",
    body: "En WhatsApp, revisa Dispositivos vinculados y cierra cualquier sesión que no reconozcas. Activa la verificación en dos pasos con un correo de recuperación. Revisa si el atacante pidió dinero o envió mensajes y conserva esa evidencia en el incidente.",
  },
];
function openWhatsappRecoveryWizard() {
  return openDialog((close) => {
    let index = 0;
    const content = h("div", { class: "stack" });
    const render = () => {
      const step = whatsappRecoverySteps[index];
      content.replaceChildren(
        h("h2", {}, "Asistente de recuperación de WhatsApp"),
        h("p", { class: "muted" }, `Paso ${index + 1} de ${whatsappRecoverySteps.length}`),
        h("h3", {}, step.title),
        h("p", {}, step.body),
        h("p", { class: "muted" }, "Como especialista, puedes acompañar al titular paso a paso. El titular debe escribir los códigos y PIN directamente en WhatsApp; no te los debe dictar ni enviar, y no se guardan en este caso."),
        h("div", { class: "actions" },
          h("button", { type: "button", class: "btn", disabled: index === 0, onclick: () => { index--; render(); } }, "Anterior"),
          h("button", { type: "button", class: "btn", onclick: () => close(null) }, "Cerrar"),
          index < whatsappRecoverySteps.length - 1
            ? h("button", { type: "button", class: "btn primary", onclick: () => { index++; render(); } }, "Siguiente")
            : h("button", { type: "button", class: "btn primary", onclick: () => close(true) }, "Finalizar")
        )
      );
    };
    render();
    return content;
  });
}

const facebookRecoverySteps = [
  {
    title: "Confirma la autorización y prepara una sesión segura",
    body: "El titular debe estar presente y aceptar que lo acompañes. Trabajen en un dispositivo y una red que ya haya usado. La plataforma no debe recibir ni guardar contraseñas, códigos, cookies de sesión o documentos de identidad.",
    link: null,
  },
  {
    title: "Comprueba si conserva una sesión propia abierta",
    body: "Si el titular todavía tiene acceso desde un dispositivo suyo, puede proteger la cuenta en los ajustes oficiales: cambiar la contraseña, revisar el correo y teléfono asociados, y cerrar las sesiones que no reconozca. El agente puede orientarlo mientras el titular opera la cuenta.",
    link: "https://www.facebook.com/settings",
    linkLabel: "Abrir ajustes oficiales",
  },
  {
    title: "Inicia la recuperación oficial de la cuenta",
    body: "Si no puede iniciar sesión, abre la recuperación oficial desde un dispositivo que haya usado antes. El titular debe introducir directamente cualquier contraseña, código, CAPTCHA o verificación de identidad que Facebook solicite.",
    link: "https://www.facebook.com/hacked",
    linkLabel: "Abrir recuperación oficial",
  },
  {
    title: "Recupera los medios de contacto en paralelo",
    body: "Si perdió acceso al correo o al número asociado, inicia la recuperación con el proveedor del correo o la compañía móvil. Si sospechan de duplicado de SIM, contacten al operador por su canal oficial. No cambien la titularidad de esos medios desde esta plataforma.",
    link: null,
  },
  {
    title: "Separa el caso personal del empresarial",
    body: "Para una Página o activos de negocio, un administrador legítimo que aún tenga acceso puede revisar roles y accesos. Si hay anuncios, pagos o un portafolio comercial afectado, el titular o administrador puede abrir un caso en el soporte empresarial que tenga disponible.",
    link: "https://www.facebook.com/business/help/support",
    linkLabel: "Abrir ayuda para empresas",
  },
  {
    title: "Asegura la cuenta y documenta el resultado",
    body: "Cuando el titular recupere acceso, ayúdalo a quitar sesiones y datos de contacto desconocidos, activar autenticación en dos pasos, revisar administradores, anuncios, pagos y publicaciones, y guardar evidencia sin incluir secretos.",
    link: null,
  },
];

function openFacebookRecoveryWizard(askAi) {
  return openDialog((close) => {
    let index = 0;
    const content = h("div", { class: "stack" });
    const render = () => {
      const step = facebookRecoverySteps[index];
      let nextButton;
      const feedback = h("div", { class: "stack" });
      const consent = h("input", { type: "checkbox", onchange: () => { if (nextButton) nextButton.disabled = !consent.checked; } });
      nextButton = h("button", { type: "button", class: "btn primary", disabled: index === 0, onclick: () => { index = Math.min(index + 1, facebookRecoverySteps.length - 1); render(); } }, "Siguiente");
      const askButton = h("button", { type: "button", class: "btn small", onclick: async () => {
        askButton.disabled = true;
        feedback.replaceChildren(h("p", { class: "muted" }, "Consultando a la IA…"));
        const result = await askAi(`Estamos en un incidente de recuperación de una cuenta de Facebook comprometida. El titular autorizó asistencia y está presente. Estamos en el paso «${step.title}». Explica la siguiente acción segura y práctica para este paso. No pidas ni proceses contraseñas, códigos, cookies, CAPTCHA ni documentos; si Facebook exige verificarlos, indica que el titular los introduzca directamente en Facebook. Distingue cuenta personal de activos empresariales cuando aplique.`);
        askButton.disabled = false;
        feedback.replaceChildren(result?.answer
          ? h("div", { class: "ai-msg" }, md(result.answer))
          : h("p", { class: "err" }, result?.error ?? "No se recibió respuesta. Revisa la configuración de IA del incidente e inténtalo otra vez."));
      } }, "Consultar a la IA sobre este paso");
      const actions = [
        h("button", { type: "button", class: "btn", disabled: index === 0, onclick: () => { index = Math.max(index - 1, 0); render(); } }, "Anterior"),
        h("button", { type: "button", class: "btn", onclick: () => close(null) }, "Cerrar"),
        index < facebookRecoverySteps.length - 1
          ? nextButton
          : h("button", { type: "button", class: "btn primary", onclick: () => close(true) }, "Finalizar"),
      ];
      content.replaceChildren(...[
        h("h2", {}, "Recuperación supervisada de Facebook"),
        h("p", { class: "muted" }, `Paso ${index + 1} de ${facebookRecoverySteps.length} · el titular conserva el control de su cuenta`),
        index === 0 ? h("label", { class: "check" }, consent, " Confirmo que el titular está presente y autorizó esta asistencia.") : null,
        h("h3", {}, step.title), h("p", {}, step.body),
        step.link ? h("a", { class: "btn small", href: step.link, target: "_blank", rel: "noopener noreferrer" }, step.linkLabel) : null,
        askButton,
        feedback,
        h("p", { class: "muted" }, "La IA de esta plataforma no tiene una sesión ni permisos de Facebook y no puede completar verificaciones en nombre del titular. Puede coordinar el proceso y continuar después de cada paso."),
        h("div", { class: "actions" }, actions),
      ].filter(Boolean));
    };
    render();
    return content;
  });
}

function openGuidedWizard(title, subtitle, steps, askAi) {
  return openDialog((close) => {
    let index = 0;
    const checked = new Set();
    const content = h("div", { class: "wizard" });
    const render = () => {
      const step = steps[index];
      const feedback = h("div", { class: "stack" });
      const progress = h("div", { class: "wizard-progress", "aria-label": `Paso ${index + 1} de ${steps.length}` },
        ...steps.map((_, i) => h("span", { class: i < index ? "done" : i === index ? "now" : "" }))
      );
      const checklist = step.checks?.length
        ? h("div", { class: "wizard-checklist" },
            ...step.checks.map((text, ci) => {
              const key = `${index}:${ci}`;
              const isDone = checked.has(key);
              const cb = h("input", {
                type: "checkbox",
                checked: isDone,
                onchange: () => { if (cb.checked) checked.add(key); else checked.delete(key); render(); },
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
              const result = await askAi(`Estamos ejecutando el protocolo «${title}» en el paso «${step.title}». Da una guía táctica breve, concreta y segura para este paso según la evidencia del incidente. Nunca pidas contraseñas, códigos OTP, CVV ni datos de tarjeta.`);
              askButton.disabled = false;
              feedback.replaceChildren(result?.answer
                ? h("div", { class: "ai-msg" }, md(result.answer))
                : h("p", { class: "err" }, result?.error ?? "No se recibió respuesta de la IA."));
            },
          }, "Consultar a la IA sobre este paso")
        : null;

      content.replaceChildren(...[
        h("div", { class: "wizard-head" },
          h("div", {}, h("h2", {}, title), h("p", { class: "muted" }, subtitle)),
          seal(`Paso ${index + 1} de ${steps.length}`, "mute")
        ),
        progress,
        h("div", { class: "wizard-step" },
          h("h3", {}, step.title),
          h("p", {}, step.body),
          checklist,
          links,
          askButton,
          feedback
        ),
        h("div", { class: "wizard-note" },
          "El titular siempre ejecuta los bloqueos y cambios directamente en los canales oficiales; esta consola nunca solicita ni guarda contraseñas, códigos OTP ni datos de tarjeta."
        ),
        h("div", { class: "actions" },
          h("button", { type: "button", class: "btn", disabled: index === 0, onclick: () => { index--; render(); } }, "Anterior"),
          h("button", { type: "button", class: "btn", onclick: () => close(null) }, "Cerrar"),
          index < steps.length - 1
            ? h("button", { type: "button", class: "btn primary", onclick: () => { index++; render(); } }, "Siguiente")
            : h("button", { type: "button", class: "btn primary", onclick: () => close(true) }, "Finalizar")
        ),
      ].filter(Boolean));
    };
    render();
    return content;
  });
}

const bankingFraudSteps = [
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
    body: "Si instalaste un archivo .apk o diste acceso por AnyDesk, TeamViewer o RustDesk, corta la conexión de inmediato para impedir que el atacante siga operando.",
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
    body: "Documenta cada prueba sin alterar los originales para respaldar la reclamación bancaria y la denuncia penal.",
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
];

const simSwapSteps = [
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
    title: "Recupera y protege WhatsApp y redes sociales",
    body: "En cuanto recuperes tu línea con una SIM legítima, retoma el control de tus cuentas de mensajería y redes.",
    checks: [
      "Volver a registrar WhatsApp en tu teléfono oficial y cerrar «Dispositivos vinculados» desconocidos.",
      "Revisar sesiones activas en Facebook, Instagram y demás redes vinculadas al número.",
      "Avisar a tus contactos por otro canal que ignoren solicitudes de dinero o códigos.",
    ],
  },
  {
    title: "Endurece la línea y migra tu 2FA",
    body: "Evita que puedan volver a secuestrar tu número o tus cuentas con un segundo ataque.",
    checks: [
      "Activar PIN de bloqueo en la tarjeta SIM.",
      "Solicitar clave de seguridad presencial con el operador para futuros cambios de SIM.",
      "Migrar el segundo factor (2FA) de SMS a aplicación autenticadora o llave FIDO2/Passkey.",
    ],
  },
];

/** Chat para abrir un caso conversando. La IA solo arma un borrador (incident_draft); el caso lo abre
 * el humano con un clic, que llama a la misma ruta de siempre. Al confirmar, esta conversación pasa
 * a ser el historial de IA del caso nuevo, así que "continúa" sin cortes dentro de él. */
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
  // Si había una conversación en curso guardada (de antes de salir de esta vista), se retoma tal cual.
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

export async function incidentsView(ctx) {
  const list = await api("GET", "/api/incidents");
  const open = async () => {
    const v = await formDialog({
      title: "Abrir incidente", submit: "Abrir caso",
      intro: "Para cuando a la organización la están atacando ahora mismo. No se toca ninguna red: solo se analiza lo que pegues aquí.",
      fields: [
        { name: "organization", label: "Organización", required: true },
        { name: "contactName", label: "Quién reporta", required: true },
        { name: "contactEmail", label: "Correo de contacto", type: "email", required: true },
        { name: "summary", label: "Qué está pasando", type: "textarea", required: true, hint: "Breve: qué se observó y cuándo empezó." },
        { name: "affectedAssets", label: "Activos afectados (opcional)", hint: "Separados por coma: sitio web, correo, VPN…" },
      ],
    });
    if (!v) return;
    const types = await pickTypes("Tipo de incidente", "Marca el tipo o tipos que correspondan (opcional, se puede editar después). Esto no activa nada: solo ayuda a mostrar las opciones de bloqueo adecuadas para tu caso.");
    const containmentTargets = await pickTargets("Herramientas de bloqueo disponibles", "¿Con cuáles de estas cuenta tu equipo? (opcional, se puede editar después). Si no marcas ninguna, el plan de contención se genera para todas.");
    const body = { ...v, affectedAssets: (v.affectedAssets ?? "").split(",").map((s) => s.trim()).filter(Boolean), types: types ?? [], containmentTargets: containmentTargets ?? [] };
    try { const r = await api("POST", "/api/incidents", body); toast("Caso abierto."); ctx.go(`#/incidentes/${r.id}`); } catch (e) { toast(e.message, true); }
  };
  const rows = list.map((i) => h("tr", {}, h("td", {}, h("a", { href: `#/incidentes/${i.id}` }, i.organization), i.source === "correlation" ? h("span", {}, " ", seal("Auto-correlado", "mute")) : null), h("td", {}, i.summary.slice(0, 80)),
    h("td", {}, seal(STATUS[i.status] ?? i.status, STATUS_TONE[i.status])), h("td", {}, `${i.evidenceCount} evidencia(s)`), h("td", {}, fmtDate(i.createdAt))));
  const main = h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Incidentes"), h("p", {}, "Respuesta a Incidentes / Defensa Activa: cerrar el paso a un ataque en curso, en tus propios sistemas.")),
      ctx.can("openIncident") ? h("button", { class: "btn primary", onclick: open }, "Abrir incidente") : null),
    panel(null, list.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Organización", "Resumen", "Estado", "Evidencia", "Abierto"].map((t) => h("th", {}, t)))), h("tbody", {}, rows)))
      : empty("Sin incidentes", "Cuando algo esté pasando, abre un caso para analizar la evidencia y generar la contención.")));
  const aiSide = incidentAiCreatePanel(ctx);
  return { crumb: "Incidentes", title: "Incidentes", node: aiSide ? h("div", { class: "detail-layout" }, main, h("div", { class: "ai-side" }, aiSide)) : main };
}

export async function incidentView(ctx, id) {
  let d;
  try { d = await api("GET", `/api/incidents/${id}`); } catch (e) { return { crumb: "Incidentes", node: errorBox(e) }; }
  const reload = () => ctx.go(`#/incidentes/${id}`, true);
  const closed = d.status === "closed";

  const setStatus = async (status) => {
    if (status === "closed" && !(await confirmDialog({ title: "Cerrar el incidente", confirm: "Cerrar", danger: true, body: h("p", { class: "muted" }, "Ya no se podrá añadir más evidencia. Genera el informe antes si lo necesitas.") }))) return;
    try { await api("POST", `/api/incidents/${id}/status`, { status }); toast("Estado actualizado."); reload(); } catch (e) { toast(e.message, true); }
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
        toast(`Analizado: ${r.patterns.length} patrón(es), ${Object.values(r.iocs).flat().length} IOC(s).`);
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
      f("Contenido", h("textarea", { name: "content", rows: 10, required: true }), "Pega logs, cabeceras/texto de correo, URLs, mensajes de WhatsApp/SMS, resumen de llamada o alerta bancaria. Se redactan automáticamente credenciales y tokens antes de guardar."),
      err, h("div", { class: "row" }, h("button", { class: "btn primary", type: "submit" }, "Analizar y guardar"), h("button", { class: "btn", type: "button", onclick: () => form.remove() }, "Cancelar")));
    evBox.replaceChildren(panel("Nueva evidencia", h("div", { class: "body" }, form))); evBox.scrollIntoView({ block: "start" });
  };

  const allIps = [...new Set(d.evidence.flatMap((e) => e.iocs?.ips ?? []))], allDomains = [...new Set(d.evidence.flatMap((e) => e.iocs?.domains ?? []))], allUrls = [...new Set(d.evidence.flatMap((e) => e.iocs?.urls ?? []))];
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
  const buildContain = async () => {
    try {
      const targets = (d.containmentTargets ?? []).length ? d.containmentTargets : "all";
      const r = await api("POST", `/api/incidents/${id}/contain`, { ips: allIps, domains: allDomains, targets });
      const files = Object.entries(r.rules);
      containBox.replaceChildren(h("div", { class: "stack" }, h("p", { class: "muted" }, "Estas reglas no se aplican solas: cópialas y ejecútalas tú en tu propio firewall, nginx o Cloudflare."),
        ...files.map(([name, content]) => h("div", { class: "stack" }, h("div", { class: "row" }, h("strong", {}, name), h("button", { class: "btn small", onclick: () => copyText(content) }, "Copiar"), h("button", { class: "btn small", onclick: () => download(name, content, "text/plain") }, "Descargar")), h("pre", { class: "report" }, content)))));
    } catch (e) { toast(e.message, true); }
  };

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

  const reportBox = h("div", {});
  const buildReport = async (format) => {
    try { const r = await api("GET", `/api/incidents/${id}/report?format=${format}`); reportBox.replaceChildren(h("pre", { class: "report" }, r.text), h("div", { class: "row" }, h("button", { class: "btn small", onclick: () => copyText(r.text) }, "Copiar"), h("button", { class: "btn small", onclick: () => download(`incidente-${id.slice(0, 8)}.${format === "json" ? "json" : "md"}`, r.text, format === "json" ? "application/json" : "text/markdown") }, "Descargar"))); }
    catch (e) { toast(e.message, true); }
  };

  const evList = d.evidence.length ? d.evidence.map((e) => h("article", { class: "finding" },
    h("div", { class: "row" }, h("strong", { class: "grow" }, e.description), seal(KIND[e.kind] ?? e.kind, "mute"), h("span", { class: "muted" }, fmtDate(e.createdAt))),
    h("details", {}, h("summary", {}, "Ver detalle"),
      h("p", { class: "muted" }, "IOCs: ", ["ips", "domains", "urls", "hashes", "emails", "phones"].map((k) => (e.iocs?.[k]?.length ? `${k} (${e.iocs[k].length}): ${e.iocs[k].join(", ")}` : null)).filter(Boolean).join(" · ") || "ninguno"),
      h("pre", { class: "report" }, e.redactedContent)))) : [empty("Sin evidencia todavía", "Añade un log o unas cabeceras de correo para empezar el análisis.")];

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

  const main = h("div", { class: "stack" },
    panel("Resumen", h("div", { class: "body" }, h("dl", { class: "facts" }, h("dt", {}, "Contacto"), h("dd", {}, `${d.contactName} · ${d.contactEmail}`),
      h("dt", {}, "Activos afectados"), h("dd", {}, d.affectedAssets.join(", ") || "sin especificar"), h("dt", {}, "Qué está pasando"), h("dd", {}, d.summary),
      h("dt", {}, "Tipo(s) de incidente"), h("dd", {}, (d.types ?? []).length ? h("div", { class: "row" }, (d.types ?? []).map((t) => seal(TYPE_LABEL[t] ?? t, "mute"))) : h("span", { class: "muted" }, "sin marcar (check-out pendiente)")),
      h("dt", {}, "Herramientas de bloqueo"), h("dd", {}, (d.containmentTargets ?? []).length ? h("div", { class: "row" }, d.containmentTargets.map((t) => seal(TOOL_LABEL[t] ?? t, "mute"))) : h("span", { class: "muted" }, "sin marcar (se genera para todas por defecto)"))),
      !closed ? h("div", { class: "row" },
        h("button", { class: "btn small", onclick: editTypes }, "Marcar / editar tipos"),
        h("button", { class: "btn small", onclick: editTargets }, "Marcar / editar herramientas de bloqueo"),
        d.status === "open" ? h("button", { class: "btn", onclick: () => setStatus("contained") }, "Marcar como contenido") : null,
        h("button", { class: "btn danger", onclick: () => setStatus("closed") }, "Cerrar incidente")) : null)),
    (d.types ?? []).includes("whatsapp_account_takeover") ? panel("Recuperación de cuenta de WhatsApp", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Este asistente ayuda al especialista a acompañar al titular. El titular conserva el control del teléfono e introduce en WhatsApp sus propios códigos y PIN; la consola nunca los solicita ni los guarda."),
      h("button", { class: "btn primary", onclick: openWhatsappRecoveryWizard }, "Iniciar recuperación asistida"),
      h("ol", {},
        h("li", {}, "Acompaña al titular mientras vuelve a registrar su número en la aplicación oficial de WhatsApp y solicita el código por SMS o llamada. El titular debe escribir el código directamente en WhatsApp; nunca te lo debe dictar ni enviar, y no debe pegarse en este caso."),
        h("li", {}, "Si alguien activó un PIN de verificación en dos pasos que la persona no conoce, no lo adivines. Usa las opciones de recuperación que muestre WhatsApp y sigue sus tiempos de espera."),
        h("li", {}, "Si la persona perdió el acceso a su SIM o número, contacta al operador móvil para bloquear la SIM y solicitar otra con el mismo número."),
        h("li", {}, "Al recuperar la cuenta, revisa Dispositivos vinculados y cierra los que no reconozcas; activa la verificación en dos pasos con correo de recuperación y avisa a tus contactos por otro canal.")
      ),
      h("div", { class: "row" },
        h("a", { class: "btn small", href: "https://faq.whatsapp.com/506595211487528/?locale=es_LA", target: "_blank", rel: "noopener noreferrer" }, "Ayuda oficial: registro y verificación"),
        h("a", { class: "btn small", href: "https://faq.whatsapp.com/1007324800132703/?locale=es_LA", target: "_blank", rel: "noopener noreferrer" }, "Ayuda oficial: recuperar tras pérdida o robo")
      ))) : null,
    (d.types ?? []).includes("facebook_account_takeover") ? panel("Recuperación supervisada de Facebook", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "La IA puede orientar cada etapa desde el asistente del incidente y el especialista acompaña al titular. Facebook mantiene la verificación de identidad; el titular opera la cuenta y escribe directamente cualquier contraseña, código o documento en sus canales oficiales."),
      h("button", { class: "btn primary", onclick: () => openFacebookRecoveryWizard((question) => askAi(question, null)) }, "Iniciar recuperación supervisada"),
      h("a", { class: "btn small", href: "https://www.facebook.com/hacked", target: "_blank", rel: "noopener noreferrer" }, "Recuperación oficial de Facebook"),
    )) : null,
    (d.types ?? []).includes("banking_financial_fraud") ? panel("Contención asistida: Fraude bancario / billeteras", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Guía paso a paso para frenar movimientos no autorizados, aislar dispositivos comprometidos y preservar evidencia para el banco y autoridades."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard("Asistente de contención: Fraude bancario", "Contención inmediata con el titular", bankingFraudSteps, ctx.aiEnabled ? (question) => askAi(question, null) : null) }, "Iniciar protocolo bancario paso a paso"),
      h("div", { class: "row" },
        h("a", { class: "btn small", href: "https://caivirtual.policia.gov.co/", target: "_blank", rel: "noopener noreferrer" }, "CAI Virtual — Policía Nacional"),
        h("a", { class: "btn small", href: "https://www.superfinanciera.gov.co/", target: "_blank", rel: "noopener noreferrer" }, "Superintendencia Financiera")
      )
    )) : null,
    (d.types ?? []).includes("sim_swapping") ? panel("Contención asistida: SIM Swapping", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Protocolo de emergencia cuando la línea móvil fue duplicada o portada sin autorización, protegiendo banca, correo y WhatsApp."),
      h("button", { class: "btn primary", onclick: () => openGuidedWizard("Asistente de contención: SIM Swapping", "Recuperación de línea y cuentas vinculadas", simSwapSteps, ctx.aiEnabled ? (question) => askAi(question, null) : null) }, "Iniciar protocolo anti-SIM Swap")
    )) : null,
    (d.types ?? []).length ? panel("Asistencia de IA por tipo de incidente", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "La IA ya puede analizar evidencia, proponer pasos y preparar planes para cada tipo marcado. Pídele un plan específico abajo. Cualquier acción que cambie una cuenta o sistema requiere aprobación humana y se aplica en el servicio correspondiente."),
      ...(d.types ?? []).map(typeAiCard))) : null,
    panel(`Evidencia (${d.evidence.length})`, h("div", {}, evList), !closed ? h("button", { class: "btn small primary", onclick: addEvidence }, "Añadir evidencia") : null),
    evBox,
    suggestBox,
    panel("Plan de contención", h("div", { class: "body stack" }, h("p", { class: "muted" }, `IOCs acumulados: ${allIps.length} IP(s), ${allDomains.length} dominio(s).`),
      h("p", { class: "muted" }, (d.containmentTargets ?? []).length
        ? `Se generará solo para: ${d.containmentTargets.map((t) => TOOL_LABEL[t] ?? t).join(", ")}.`
        : "Sin herramientas marcadas: se generará para todas (firewall, nginx, Cloudflare, DNS y filtro de correo)."),
      h("div", { class: "row" },
        h("button", { class: "btn primary", disabled: !allIps.length && !allDomains.length, onclick: buildContain }, "Generar reglas de bloqueo"),
        h("button", { class: "btn", disabled: !allIps.length && !allDomains.length && !allUrls.length, onclick: (e) => runIntel(e.currentTarget) }, "Enriquecer IOCs en vivo (URLhaus / RDAP)")
      ),
      intelBox,
      containBox)),
    panel("Informe", h("div", { class: "body stack" }, h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => buildReport("markdown") }, "Ver informe (Markdown)"), h("button", { class: "btn", onclick: () => buildReport("json") }, "Ver informe (JSON)"), h("a", { class: "btn", href: `/api/incidents/${id}/report?format=pdf`, target: "_blank" }, "Descargar PDF")), reportBox)));
  return { crumb: `Incidentes › ${d.organization}`, title: d.organization, node: h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, d.organization), h("p", { class: "row" }, seal(STATUS[d.status] ?? d.status, STATUS_TONE[d.status]), d.source === "correlation" ? seal("Abierto por correlación automática", "mute") : null, h("span", { class: "muted" }, `Abierto ${fmtDate(d.createdAt)} por ${d.createdBy}`)))),
    !closed ? h("div", { class: "detail-layout" }, main, h("div", { class: "ai-side" }, aiPanel())) : main) };
}

