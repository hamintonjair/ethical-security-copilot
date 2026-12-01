import { h, api, panel, empty, seal, fmtDate, toast, formDialog, errorBox } from "../lib.js";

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

const RISK_LABEL = { low: "Riesgo bajo", medium: "Riesgo medio", high: "Riesgo alto", critical: "Riesgo crítico" };
const RISK_TONE = { low: "ok", medium: "warn", high: "bad", critical: "bad" };
const SEV_TONE = { info: "mute", low: "", medium: "warn", high: "bad" };
const VERDICT_TONE = { malicious: "bad", suspicious: "warn", clean: "ok", unknown: "mute" };
const VERDICT_LABEL = { malicious: "Malicioso", suspicious: "Sospechoso", clean: "Sin alerta", unknown: "Sin datos" };
const MATURITY_TONE = { Sólido: "ok", Intermedio: "warn", Básico: "warn", Crítico: "bad" };
const TECH_LABEL = {
  tld_swap: "Cambio de TLD",
  brand_lure: "Señuelo de marca",
  homoglyph_leet: "Homógrafo / Leet",
  typo_omission: "Omisión de letra",
  typo_transpose: "Transposición",
};

export async function preventionView(ctx) {
  let guides = [], catalog = { categories: [], controls: [] }, audits = [];
  try {
    const [g, cat, aud] = await Promise.all([
      api("GET", "/api/prevention/guides"),
      api("GET", "/api/prevention/posture/catalog"),
      api("GET", "/api/prevention/audits"),
    ]);
    guides = g.guides ?? [];
    catalog = cat;
    audits = aud ?? [];
  } catch (e) {
    return { crumb: "Escudo Preventivo", node: errorBox(e) };
  }

  let mainSection = "verifier"; // verifier | posture | typosquat | guides
  let activeCat = CATEGORIES[0];
  let lastResult = null;
  let lastContent = "";
  let selectedAuditId = audits[0]?.id ?? null;

  const mainTabsEl = h("div", { class: "tabs", role: "tablist" });
  const bodySlot = h("div", { class: "stack" });

  /* ---------- Sección 1: Verificador Pre-Ataque + Threat Intel en vivo ---------- */
  function renderVerifierSection() {
    const subTabs = h("div", { class: "tabs", role: "tablist" });
    const hintEl = h("span", { class: "hint" }, activeCat.hint);
    const textarea = h("textarea", { rows: 7, required: true, placeholder: activeCat.placeholder, value: lastContent });
    const errEl = h("p", { class: "err", hidden: true, role: "alert" });
    const resultBox = h("div", { class: "stack" });

    const paintSubTabs = () => {
      subTabs.replaceChildren(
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
              paintSubTabs();
            },
          }, cat.label)
        )
      );
    };
    paintSubTabs();

    const escalateToIncident = async () => {
      if (!lastResult) return;
      const v = await formDialog({
        title: "Abrir incidente desde el Escudo Preventivo",
        submit: "Crear incidente con esta evidencia",
        intro: "Se abrirá un caso formal y se guardará automáticamente el análisis como primera evidencia (redactando secretos).",
        fields: [
          { name: "organization", label: "Organización o titular afectado", required: true, value: ctx.me?.user?.organization || "" },
          { name: "contactName", label: "Quién reporta", required: true, value: ctx.me?.user?.displayName || ctx.me?.user?.username || "" },
          { name: "contactEmail", label: "Correo de contacto", type: "email", required: true },
          { name: "summary", label: "Resumen del incidente", type: "textarea", required: true, value: `[${activeCat.label}] ${lastResult.summary}` },
          { name: "affectedAssets", label: "Activos afectados (opcional, separados por coma)", value: [...(lastResult.iocs?.domains ?? []), ...(lastResult.iocs?.phones ?? [])].slice(0, 5).join(", ") },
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
      const enrichBox = h("div", { class: "stack" });
      const hasEnrichable = (res.iocs?.ips?.length || res.iocs?.domains?.length || res.iocs?.urls?.length);
      const runEnrich = async (btn) => {
        btn.disabled = true;
        enrichBox.replaceChildren(h("p", { class: "muted" }, "Consultando URLhaus, RDAP y Spamhaus ZEN…"));
        try {
          const r = await api("POST", "/api/prevention/enrich", {
            ips: res.iocs?.ips ?? [],
            domains: res.iocs?.domains ?? [],
            urls: res.iocs?.urls ?? [],
          });
          enrichBox.replaceChildren(
            h("div", { class: "stack" },
              h("h3", {}, "Inteligencia de amenazas en vivo (URLhaus / RDAP / Spamhaus)"),
              ...r.items.map((it) =>
                h("div", { class: "finding" },
                  h("div", { class: "row" },
                    seal(VERDICT_LABEL[it.verdict] ?? it.verdict, VERDICT_TONE[it.verdict] ?? "mute"),
                    h("span", { class: "mono grow" }, it.indicator),
                    it.sources.length ? h("span", { class: "muted" }, it.sources.join(" · ")) : null
                  ),
                  h("ul", {}, it.details.map((d) => h("li", {}, d)))
                )
              )
            )
          );
        } catch (e) {
          enrichBox.replaceChildren(h("p", { class: "err" }, e.message));
        } finally {
          btn.disabled = false;
        }
      };

      const iocParts = [
        ["ips", "IPs"], ["domains", "Dominios"], ["urls", "URLs"], ["emails", "Correos"], ["phones", "Teléfonos"], ["hashes", "Hashes"],
      ]
        .filter(([k]) => res.iocs?.[k]?.length)
        .map(([k, label]) => h("div", {}, h("strong", {}, `${label} (${res.iocs[k].length}): `), h("span", { class: "mono" }, res.iocs[k].join(", "))));

      const enrichBtn = hasEnrichable
        ? h("button", { type: "button", class: "btn", onclick: (e) => runEnrich(e.currentTarget) }, "Enriquecer IOCs en vivo (URLhaus / RDAP)")
        : null;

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
            enrichBtn,
            h("button", { type: "button", class: "btn", onclick: () => { textarea.value = ""; lastContent = ""; lastResult = null; resultBox.replaceChildren(); } }, "Limpiar")
          ),
          enrichBox
        ))
      );
    };

    if (lastResult) renderResult(lastResult);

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
      subTabs,
      h("div", { class: "field" },
        h("label", {}, "Contenido a verificar (análisis 100% pasivo, sin abrir enlaces)"),
        textarea,
        hintEl
      ),
      errEl,
      h("div", { class: "row" },
        h("button", { type: "submit", class: "btn primary" }, "Analizar riesgo"),
        h("button", { type: "button", class: "btn", onclick: () => { textarea.value = activeCat.example; errEl.hidden = true; } }, "Cargar ejemplo de prueba")
      )
    );

    return h("div", { class: "stack" }, panel("Verificador rápido pre-ataque", h("div", { class: "body" }, form)), resultBox);
  }

  /* ---------- Sección 2: Auditoría de Postura Preventiva (Hardening medible + PDF) ---------- */
  function renderPostureSection() {
    const canEdit = ctx.can("incidentWork");
    const createAudit = async () => {
      const v = await formDialog({
        title: "Nueva auditoría de postura preventiva",
        submit: "Crear auditoría",
        intro: "Evalúa el nivel real de blindaje de una organización o persona en las 6 categorías críticas y exporta el informe en PDF.",
        fields: [
          { name: "organization", label: "Organización / Cliente", required: true, value: ctx.me?.user?.organization || "" },
          { name: "ownerName", label: "Responsable / Titular", required: true, value: ctx.me?.user?.displayName || "" },
          { name: "notes", label: "Notas iniciales (opcional)", type: "textarea" },
        ],
      });
      if (!v) return;
      try {
        const created = await api("POST", "/api/prevention/audits", v);
        audits = [created, ...audits];
        selectedAuditId = created.id;
        toast("Auditoría preventiva creada.");
        renderActiveSection();
      } catch (e) {
        toast(e.message, true);
      }
    };

    const listPanel = panel("Auditorías guardadas",
      audits.length
        ? h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Organización", "Responsable", "Puntaje", "Actualizado", ""].map((t) => h("th", {}, t)))),
            h("tbody", {}, audits.map((a) =>
              h("tr", { class: a.id === selectedAuditId ? "link" : "link", onclick: () => { selectedAuditId = a.id; renderActiveSection(); } },
                h("td", {}, h("strong", {}, a.organization)),
                h("td", {}, a.ownerName),
                h("td", {}, seal(`${a.summary.overallScore}% · ${a.summary.maturityLevel}`, MATURITY_TONE[a.summary.maturityLevel] ?? "mute")),
                h("td", {}, fmtDate(a.updatedAt)),
                h("td", {}, h("a", { class: "btn small", href: `/api/prevention/audits/${a.id}/report?format=pdf`, target: "_blank", onclick: (e) => e.stopPropagation() }, "PDF"))
              )
            ))
          ))
        : empty("Sin auditorías de postura todavía", "Crea una auditoría para medir el blindaje de un cliente en correo, web, banca, WhatsApp, redes y telefonía."),
      canEdit ? h("button", { type: "button", class: "btn small primary", onclick: createAudit }, "Nueva auditoría") : null
    );

    const current = audits.find((a) => a.id === selectedAuditId);
    if (!current) return h("div", { class: "stack" }, listPanel);

    const draftControls = structuredClone(current.controls ?? {});
    const saveChanges = async (btn) => {
      btn.disabled = true;
      try {
        const updated = await api("POST", `/api/prevention/audits/${current.id}`, { controls: draftControls, notes: current.notes });
        audits = audits.map((x) => (x.id === updated.id ? updated : x));
        toast(`Postura guardada: ${updated.summary.overallScore}% (${updated.summary.maturityLevel}).`);
        renderActiveSection();
      } catch (e) {
        toast(e.message, true);
      } finally {
        btn.disabled = false;
      }
    };

    const summaryCards = h("div", { class: "grid2" },
      ...current.summary.byCategory.map((cat) =>
        h("div", { class: "wizard-step" },
          h("div", { class: "row" },
            h("strong", { class: "grow" }, cat.label),
            seal(`${cat.score}%`, cat.score >= 80 ? "ok" : cat.score >= 50 ? "warn" : "bad")
          ),
          h("p", { class: "muted" }, `${cat.implemented} implementado(s) · ${cat.partial} parcial(es) · ${cat.missing} pendiente(s)`)
        )
      )
    );

    const categoryEditors = catalog.categories.map((cat) => {
      const items = catalog.controls.filter((c) => c.category === cat.id);
      return h("details", { open: cat.id === "email" || cat.id === "bank" },
        h("summary", {}, `${cat.label} (${items.length} controles)`),
        h("div", { class: "stack", style: "margin-top:12px" },
          ...items.map((c) => {
            const ans = draftControls[c.id] ?? { status: "missing", note: "" };
            const sel = h("select", {
              disabled: !canEdit,
              onchange: () => { draftControls[c.id] = { ...(draftControls[c.id] ?? {}), status: sel.value }; },
            },
              h("option", { value: "missing", selected: ans.status === "missing" }, "Pendiente"),
              h("option", { value: "partial", selected: ans.status === "partial" }, "Parcial"),
              h("option", { value: "implemented", selected: ans.status === "implemented" }, "Implementado"),
              h("option", { value: "na", selected: ans.status === "na" }, "No aplica")
            );
            return h("div", { class: "finding" },
              h("div", { class: "row" },
                seal(c.priority.toUpperCase(), c.priority === "critical" ? "bad" : c.priority === "high" ? "warn" : "mute"),
                h("strong", { class: "grow" }, c.title),
                h("div", { style: "width:165px" }, sel)
              ),
              h("p", { class: "muted", style: "margin-top:6px" }, c.detail)
            );
          })
        )
      );
    });

    const editorPanel = panel(`Postura: ${current.organization} — ${current.summary.overallScore}% (${current.summary.maturityLevel})`,
      h("div", { class: "body stack" },
        summaryCards,
        ...categoryEditors,
        h("div", { class: "row" },
          canEdit ? h("button", { type: "button", class: "btn primary", onclick: (e) => saveChanges(e.currentTarget) }, "Guardar evaluación de postura") : null,
          h("a", { class: "btn", href: `/api/prevention/audits/${current.id}/report?format=pdf`, target: "_blank" }, "Descargar informe PDF")
        )
      )
    );

    return h("div", { class: "stack" }, listPanel, editorPanel);
  }

  /* ---------- Sección 3: Detector de Dominios Clonados (Typosquatting) ---------- */
  function renderTyposquatSection() {
    const input = h("input", { type: "text", required: true, placeholder: "Ej. miempresa.com o bancolombia.com" });
    const outBox = h("div", { class: "stack" });
    const errEl = h("p", { class: "err", hidden: true, role: "alert" });

    const form = h("form", {
      onsubmit: async (e) => {
        e.preventDefault();
        errEl.hidden = true;
        const domain = input.value.trim();
        if (!domain) return;
        outBox.replaceChildren(h("p", { class: "muted" }, `Comprobando variantes de typosquatting en DNS para ${domain}…`));
        try {
          const r = await api("POST", "/api/prevention/typosquat", { domain, resolveDns: true });
          outBox.replaceChildren(
            panel(`Resultados para ${r.sourceDomain} — ${r.activeCount} de ${r.checked} variante(s) activas en DNS`,
              h("div", { class: "table-wrap" }, h("table", {},
                h("thead", {}, h("tr", {}, ["Dominio variante", "Técnica", "Estado DNS", "MX (puede enviar correo)", "IPs"].map((t) => h("th", {}, t)))),
                h("tbody", {}, r.findings.map((f) =>
                  h("tr", {},
                    h("td", { class: "mono" }, f.domain),
                    h("td", {}, TECH_LABEL[f.technique] ?? f.technique),
                    h("td", {}, f.registered ? seal("ACTIVO EN DNS", f.hasMx ? "bad" : "warn") : seal("Libre / sin DNS", "ok")),
                    h("td", {}, f.hasMx ? seal("Sí (riesgo phishing)", "bad") : "No"),
                    h("td", { class: "mono" }, f.ips.join(", ") || "—")
                  )
                ))
              ))
            )
          );
        } catch (ex) {
          outBox.replaceChildren();
          errEl.textContent = ex.message;
          errEl.hidden = false;
        }
      },
    },
      h("div", { class: "field" },
        h("label", {}, "Dominio a proteger"),
        input,
        h("span", { class: "hint" }, "Genera variantes típicas usadas por atacantes (cambios de TLD, señuelos -seguridad/-soporte, homógrafos y errores de tecleo) y consulta DNS pasivo (A y MX) para ver cuáles existen realmente.")
      ),
      errEl,
      h("button", { type: "submit", class: "btn primary" }, "Detectar dominios similares")
    );

    return h("div", { class: "stack" }, panel("Detector de dominios clonados (Typosquatting)", h("div", { class: "body" }, form)), outBox);
  }

  /* ---------- Sección 4: Guías de Blindaje ---------- */
  function renderGuidesSection() {
    return panel("Guías de blindaje preventivo por categoría", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Controles concretos para prevenir ataques antes de que ocurran en correo, web, banca, WhatsApp, redes sociales y telefonía."),
      ...guides.map((g, idx) =>
        h("details", { open: idx === 0 },
          h("summary", {}, h("strong", {}, `${g.category} — `), g.title),
          h("p", { class: "muted", style: "margin:8px 0" }, g.summary),
          h("ul", {}, g.rules.map((r) => h("li", {}, r)))
        )
      )
    ));
  }

  const SECTIONS = [
    ["verifier", "Verificador Pre-Ataque"],
    ["posture", `Postura Preventiva (${audits.length})`],
    ["typosquat", "Detector de Typosquatting"],
    ["guides", "Guías de Blindaje"],
  ];

  function renderMainTabs() {
    mainTabsEl.replaceChildren(
      ...SECTIONS.map(([id, label]) =>
        h("button", {
          type: "button",
          role: "tab",
          "aria-selected": String(mainSection === id),
          onclick: () => { mainSection = id; renderMainTabs(); renderActiveSection(); },
        }, id === "posture" ? `Postura Preventiva (${audits.length})` : label)
      )
    );
  }

  function renderActiveSection() {
    renderMainTabs();
    const node =
      mainSection === "verifier" ? renderVerifierSection() :
      mainSection === "posture" ? renderPostureSection() :
      mainSection === "typosquat" ? renderTyposquatSection() :
      renderGuidesSection();
    bodySlot.replaceChildren(node);
  }

  renderActiveSection();

  return {
    crumb: "Escudo Preventivo",
    title: "Escudo Preventivo",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {},
          h("h1", {}, "Escudo Preventivo"),
          h("p", {}, "Prevención activa antes del ataque: verifica amenazas en tiempo real, mide la postura de blindaje con reporte PDF y detecta dominios clonados.")
        )
      ),
      mainTabsEl,
      bodySlot
    ),
  };
}
