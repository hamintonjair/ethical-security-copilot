import { h, api, panel, seal, toast, formDialog, errorBox } from "../lib.js";

const CATEGORIES = [
  {
    id: "url_web",
    label: "Enlace / Página web",
    kind: "suspicious_url",
    placeholder: "Pega aquí una URL o dominio sospechoso (ej. https://bancolombia-seguridad.xyz/desbloquear-clave)",
    example: "https://bancolombia-verificacion.xyz/sucursal/actualizar-clave?token=9821",
    hint: "Detecta suplantación de marcas/bancos, typosquatting, Punycode/homógrafos, acortadores, descargas .apk/.exe y rutas de robo de credenciales.",
  },
  {
    id: "email",
    label: "Correo electrónico",
    kind: "email_headers",
    placeholder: "Pega las cabeceras completas y/o el texto del correo sospechoso…",
    example: "From: Seguridad Bancolombia <alertas@soporte-bancario.xyz>\nReturn-Path: <bounce@envios-desconocidos.top>\nAuthentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\nSubject: URGENTE: Su cuenta será bloqueada en 24 horas\n\nEstimado cliente, actualice su clave dinámica aquí: https://bancolombia-seguro.top/verificar y revise el adjunto factura.html",
    hint: "Analiza SPF/DKIM/DMARC, incoherencias From/Return-Path/Reply-To, suplantación de marca, fraude BEC, urgencia y adjuntos peligrosos.",
  },
  {
    id: "whatsapp_sms",
    label: "WhatsApp / SMS",
    kind: "sms_chat",
    placeholder: "Pega el mensaje recibido por WhatsApp, SMS o Telegram (incluye el número si lo tienes)…",
    example: "Hola mamá cambié de número +57 300 555 0199, me robaron el celular y necesito que me hagas un Nequi urgente. También te llegó un código de 6 dígitos por error, reenvíamelo ya por favor.",
    hint: "Detecta robo de código de 6 dígitos de WhatsApp, suplantación de familiares, smishing bancario, falsos envíos y enlaces a APKs.",
  },
  {
    id: "call_vishing",
    label: "Llamada (Vishing)",
    kind: "call_report",
    placeholder: "Describe qué dijeron en la llamada, desde qué número llamaron y qué datos o acciones pidieron…",
    example: "Llamaron desde +57 310 555 0144 diciendo ser asesores de Davivienda por una compra inusual. Pidieron instalar AnyDesk para cancelar la compra y dictar el código OTP que llegó por SMS.",
    hint: "Detecta vishing bancario, petición de OTP/CVV, instalación de AnyDesk/TeamViewer, señales previas a SIM Swapping y estafas con clonación de voz.",
  },
  {
    id: "bank_fraud",
    label: "Alerta / Fraude bancario",
    kind: "bank_alert",
    placeholder: "Pega el texto de la alerta bancaria o describe el movimiento no reconocido y lo ocurrido…",
    example: "Llegó SMS de transferencia no reconocida por $3.500.000 desde nuevo dispositivo en Nequi y 5 minutos antes mi celular quedó sin señal (solo llamadas de emergencia).",
    hint: "Detecta transacciones no autorizadas, correlación con SIM Swapping, registro de dispositivos desconocidos y malware móvil bancario.",
  },
];

const RISK_LABEL = {
  low: "Riesgo bajo",
  medium: "Riesgo medio",
  high: "Riesgo alto",
  critical: "Riesgo crítico",
};
const RISK_TONE = {
  low: "ok",
  medium: "warn",
  high: "bad",
  critical: "bad",
};
const SEV_TONE = { info: "mute", low: "", medium: "warn", high: "bad" };

export async function preventionView(ctx) {
  let guides = [];
  try {
    const g = await api("GET", "/api/prevention/guides");
    guides = g.guides ?? [];
  } catch (e) {
    return { crumb: "Escudo Preventivo", node: errorBox(e) };
  }

  let activeCat = CATEGORIES[0];
  let lastResult = null;
  let lastContent = "";

  const tabsWrap = h("div", { class: "tabs", role: "tablist" });
  const hintEl = h("span", { class: "hint" }, activeCat.hint);
  const textarea = h("textarea", {
    rows: 7,
    required: true,
    placeholder: activeCat.placeholder,
  });
  const errEl = h("p", { class: "err", hidden: true, role: "alert" });
  const resultBox = h("div", { class: "stack" });

  const renderTabs = () => {
    tabsWrap.replaceChildren(
      ...CATEGORIES.map((cat) =>
        h("button", {
          type: "button",
          role: "tab",
          "aria-selected": String(cat.id === activeCat.id),
          onclick: () => {
            activeCat = cat;
            textarea.placeholder = cat.placeholder;
            hintEl.textContent = cat.hint;
            errEl.hidden = true;
            renderTabs();
          },
        }, cat.label)
      )
    );
  };
  renderTabs();

  const escalateToIncident = async () => {
    if (!lastResult) return;
    const v = await formDialog({
      title: "Abrir incidente desde el Escudo Preventivo",
      submit: "Crear incidente con esta evidencia",
      intro: "Se abrirá un caso formal y se guardará automáticamente el análisis como primera evidencia (redactando secretos).",
      fields: [
        { name: "organization", label: "Organización o titular afectado", required: true },
        { name: "contactName", label: "Quién reporta", required: true, value: ctx.me?.user?.displayName || ctx.me?.user?.username || "" },
        { name: "contactEmail", label: "Correo de contacto", type: "email", required: true },
        {
          name: "summary",
          label: "Resumen del incidente",
          type: "textarea",
          required: true,
          value: `[${activeCat.label}] ${lastResult.summary}`,
        },
        {
          name: "affectedAssets",
          label: "Activos afectados (opcional, separados por coma)",
          value: [...(lastResult.iocs?.domains ?? []), ...(lastResult.iocs?.phones ?? [])].slice(0, 5).join(", "),
        },
      ],
    });
    if (!v) return;
    try {
      const types = (lastResult.suggestedTypes ?? []).map((t) => t.type);
      const inc = await api("POST", "/api/incidents", {
        ...v,
        affectedAssets: (v.affectedAssets ?? "").split(",").map((s) => s.trim()).filter(Boolean),
        types,
        containmentTargets: [],
      });
      await api("POST", `/api/incidents/${inc.id}/evidence`, {
        kind: activeCat.kind,
        description: `Evidencia escalada desde Escudo Preventivo (${activeCat.label})`,
        content: lastContent,
      });
      toast("Incidente abierto con la evidencia analizada.");
      ctx.go(`#/incidentes/${inc.id}`);
    } catch (e) {
      toast(e.message, true);
    }
  };

  const renderResult = (res) => {
    const iocParts = [
      ["ips", "IPs"],
      ["domains", "Dominios"],
      ["urls", "URLs"],
      ["emails", "Correos"],
      ["phones", "Teléfonos"],
      ["hashes", "Hashes"],
    ]
      .filter(([k]) => res.iocs?.[k]?.length)
      .map(([k, label]) => h("div", {}, h("strong", {}, `${label} (${res.iocs[k].length}): `), h("span", { class: "mono" }, res.iocs[k].join(", "))));

    resultBox.replaceChildren(
      panel("Resultado de verificación preventiva", h("div", { class: "body stack" },
        h("div", { class: "row" },
          seal(`${RISK_LABEL[res.riskLevel] ?? res.riskLevel} · ${res.score}/100`, RISK_TONE[res.riskLevel] ?? "mute"),
          h("strong", { class: "grow" }, res.summary)
        ),
        res.patterns?.length
          ? h("div", { class: "stack" },
              h("h3", {}, `Señales detectadas (${res.patterns.length})`),
              ...res.patterns.map((p) =>
                h("div", { class: "finding" },
                  h("div", { class: "row" }, seal(p.severity.toUpperCase(), SEV_TONE[p.severity] ?? "mute"), h("strong", {}, p.title)),
                  h("p", { class: "muted", style: "margin-top:6px" }, p.detail)
                )
              )
            )
          : h("p", { class: "muted" }, "No se detectaron patrones maliciosos conocidos en el texto analizado."),
        h("div", { class: "stack" },
          h("h3", {}, "Acciones preventivas recomendadas ahora mismo"),
          h("ul", {}, (res.recommendedActions ?? []).map((a) => h("li", {}, a)))
        ),
        iocParts.length ? h("div", { class: "stack" }, h("h3", {}, "Indicadores extraídos (IOCs)"), ...iocParts) : null,
        h("div", { class: "row" },
          ctx.can("openIncident")
            ? h("button", { type: "button", class: "btn primary", onclick: escalateToIncident }, "Escalar y abrir incidente con esta evidencia")
            : null,
          h("button", { type: "button", class: "btn", onclick: () => { textarea.value = ""; resultBox.replaceChildren(); lastResult = null; } }, "Limpiar")
        )
      ))
    );
    resultBox.scrollIntoView({ block: "start" });
  };

  const form = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      errEl.hidden = true;
      const content = textarea.value.trim();
      if (content.length < 3) {
        errEl.textContent = "Pega un enlace, correo, mensaje o descripción para analizar.";
        errEl.hidden = false;
        return;
      }
      try {
        const res = await api("POST", "/api/prevention/check", { category: activeCat.id, content });
        lastResult = res;
        lastContent = content;
        renderResult(res);
      } catch (ex) {
        errEl.textContent = ex.issues?.length ? ex.issues.map((i) => i.message).join(" ") : ex.message;
        errEl.hidden = false;
      }
    },
  },
    tabsWrap,
    h("div", { class: "field" },
      h("label", {}, "Contenido a verificar (análisis 100% pasivo, sin abrir enlaces)"),
      textarea,
      hintEl
    ),
    errEl,
    h("div", { class: "row" },
      h("button", { type: "submit", class: "btn primary" }, "Analizar riesgo"),
      h("button", {
        type: "button",
        class: "btn",
        onclick: () => { textarea.value = activeCat.example; errEl.hidden = true; },
      }, "Cargar ejemplo de prueba")
    )
  );

  const guidesPanel = panel("Guías de blindaje preventivo por categoría", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Controles concretos para prevenir ataques antes de que ocurran en correo, web, banca, WhatsApp, redes sociales y telefonía."),
    ...guides.map((g, idx) =>
      h("details", { open: idx === 0 },
        h("summary", {}, h("strong", {}, `${g.category} — `), g.title),
        h("p", { class: "muted", style: "margin:8px 0" }, g.summary),
        h("ul", {}, g.rules.map((r) => h("li", {}, r)))
      )
    )
  ));

  return {
    crumb: "Escudo Preventivo",
    title: "Escudo Preventivo",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {},
          h("h1", {}, "Escudo Preventivo"),
          h("p", {}, "Verifica enlaces, correos, mensajes de WhatsApp/SMS, llamadas y alertas bancarias antes de hacer clic o entregar información.")
        )
      ),
      panel("Verificador rápido pre-ataque", h("div", { class: "body" }, form)),
      resultBox,
      guidesPanel
    ),
  };
}
