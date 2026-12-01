import { h, api, panel, empty, stateSeal, fmtDate, toast, MODE, STATE, TARGET_TYPE, targetText, md, ApiError, loadChatDraft, saveChatDraft, clearChatDraft, startThinking } from "../lib.js";
import { getModules, pagerBar, pageSizeSelect } from "./shared.js";

const ASSESSMENT_CHAT_KEY = "esc:ai-create:assessment";

/** Chat para crear una evaluación conversando. La IA solo arma un borrador (assessment_draft); la
 * evaluación la crea el humano con un clic, que llama a la misma ruta de siempre (solo "authorizer").
 * Al confirmar, esta conversación pasa a ser el historial de IA de la evaluación nueva. */
function assessmentAiCreatePanel(ctx) {
  if (!ctx.aiEnabled) return panel("Crear evaluación con la IA", h("div", { class: "body" }, h("p", { class: "muted" }, "El módulo de IA no está activado. Un autorizador puede activarlo en Configuración → Integración IA.")));
  if (!ctx.can("createAssessment")) return null;
  const saved = loadChatDraft(ASSESSMENT_CHAT_KEY);
  const draftHistory = saved?.draftHistory ? [...saved.draftHistory] : [];
  let lastDraft = saved?.draft ?? null;
  const persist = () => saveChatDraft(ASSESSMENT_CHAT_KEY, { draftHistory, draft: lastDraft });
  const history = h("div", { class: "ai-history" });
  const draftBox = h("div", { class: "ai-draft" });
  const status = h("div", {});
  const q = h("textarea", { rows: 3, placeholder: "Describe la evaluación: nombre, organización y responsable que autoriza, qué quieres probar (alcance), desde cuándo hasta cuándo, y con qué módulos. Te pregunta lo que falte.", onkeydown: (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); ask(); } } });
  const aiMsgCard = (question, answerNode) => h("article", { class: "ai-msg" }, h("p", { class: "q" }, question), answerNode);
  const renderDraft = (draft) => {
    const create = async () => {
      try { const r = await api("POST", "/api/assessments", { ...draft, draftHistory }); clearChatDraft(ASSESSMENT_CHAT_KEY); toast("Evaluación creada como borrador."); ctx.go(`#/evaluaciones/${r.id}`); }
      catch (e) { toast(e.issues?.length ? e.issues.map((i) => i.message).join(" ") : e.message, true); }
    };
    return panel("Borrador de la evaluación", h("div", { class: "body stack" },
      h("dl", { class: "facts" },
        h("dt", {}, "Nombre"), h("dd", {}, draft.name),
        h("dt", {}, "Autorizador"), h("dd", {}, `${draft.authorizer.organization} · ${draft.authorizer.name} · ${draft.authorizer.email}`),
        h("dt", {}, "En emergencia"), h("dd", {}, draft.authorizer.emergencyContact),
        h("dt", {}, "Alcance"), h("dd", {}, draft.scope.map((t) => `${TARGET_TYPE[t.type] ?? t.type}: ${targetText(t)}`).join("; ")),
        h("dt", {}, "Ventana"), h("dd", {}, `${fmtDate(draft.window.notBefore)} → ${fmtDate(draft.window.notAfter)}`),
        h("dt", {}, "Ritmo"), h("dd", {}, `${draft.window.maxRequestsPerSecond} peticiones/s · ${draft.window.maxConcurrency} en paralelo`),
        h("dt", {}, "Modos"), h("dd", {}, draft.allowedModes.map((m) => MODE[m] ?? m).join(", ")),
        h("dt", {}, "Módulos"), h("dd", {}, draft.allowedModules.join(", "))),
      h("p", { class: "muted" }, "Revísalo: nada se crea solo. Al confirmar se crea como borrador (todavía sin autorizar ninguna ejecución) y esta conversación queda como su historial de IA."),
      h("button", { class: "btn primary", onclick: create }, "Confirmar y crear la evaluación")));
  };
  // Si había una conversación en curso guardada (de antes de salir de esta vista), se retoma tal cual.
  for (const m of draftHistory) history.append(aiMsgCard(m.question, md(m.answer)));
  if (lastDraft) draftBox.replaceChildren(renderDraft(lastDraft));
  const ask = async () => {
    const question = q.value;
    if (!question.trim()) return;
    const stopThinking = startThinking(status);
    try {
      const r = await api("POST", "/api/assessments/ai-create", { question });
      stopThinking(); status.replaceChildren();
      history.append(aiMsgCard(question, md(r.answer)));
      draftHistory.push({ question, answer: r.answer });
      const draftAction = r.actions.find((a) => a.tool === "assessment_draft" && a.result?.draft);
      if (draftAction) { lastDraft = draftAction.result.draft; draftBox.replaceChildren(renderDraft(lastDraft)); draftBox.scrollIntoView({ block: "start" }); }
      else history.scrollIntoView({ block: "end" });
      persist();
      q.value = "";
    } catch (e) { stopThinking(); status.replaceChildren(h("p", { class: "err" }, e.message)); }
  };
  return panel("Crear evaluación con la IA", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Describe lo que quieres evaluar y arma la autorización conversando. Nada se crea solo: tú confirmas el borrador antes."),
    history, q, h("button", { class: "btn primary", onclick: ask }, "Enviar"), status, draftBox));
}

export async function assessmentsView(ctx) {
  const list = await api("GET", "/api/assessments");
  let filterText = "", filterState = "all", page = 1, pageSize = 10;
  const topPager = h("div", {});
  const tableHost = h("div", {});

  const paint = () => {
    const q = filterText.trim().toLowerCase();
    const filtered = list.filter((a) => {
      if (filterState !== "all" && a.state !== filterState) return false;
      if (q && !`${a.name} ${a.organization} ${a.state}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
    if (page > totalPages) page = totalPages;
    const slice = filtered.slice((page - 1) * pageSize, page * pageSize);
    const onGo = (p) => { page = Math.max(1, Math.min(totalPages, p)); paint(); };

    topPager.replaceChildren(filtered.length > pageSize ? pagerBar({ total: filtered.length, page, pageSize, onGo, noun: "evaluaciones" }) : h("div", {}));
    tableHost.replaceChildren(panel(null, slice.length ? h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Evaluación"), h("th", {}, "Organización"), h("th", {}, "Estado"), h("th", {}, "Ventana"), h("th", {}, "Versión"))),
      h("tbody", {}, slice.map((a) => h("tr", { class: "link", tabindex: "0", onclick: () => ctx.go(`#/evaluaciones/${a.id}`), onkeydown: (e) => { if (e.key === "Enter") ctx.go(`#/evaluaciones/${a.id}`); } },
        h("td", {}, h("a", { href: `#/evaluaciones/${a.id}` }, a.name)), h("td", {}, a.organization), h("td", {}, stateSeal(a.state)),
        h("td", {}, `${fmtDate(a.window.notBefore)} → ${fmtDate(a.window.notAfter)}`), h("td", {}, `v${a.version}`))))))
      : empty(list.length ? "Sin evaluaciones que coincidan" : "Aún no hay evaluaciones",
          list.length ? "Ajusta los filtros de búsqueda o estado." : ctx.can("createAssessment") ? "Crea la primera para definir un alcance autorizado." : "Un autorizador debe crear la primera.",
          !list.length && ctx.can("createAssessment") ? h("a", { class: "btn primary", href: "#/evaluaciones/nueva" }, "Nueva evaluación") : null),
      filtered.length ? pagerBar({ total: filtered.length, page, pageSize, onGo, noun: "evaluaciones" }) : null));
  };
  paint();

  const searchIn = h("input", { type: "text", placeholder: "Buscar por nombre u organización…", oninput: (e) => { filterText = e.target.value; page = 1; paint(); } });
  const stateSel = h("select", { onchange: (e) => { filterState = e.target.value; page = 1; paint(); } },
    h("option", { value: "all" }, "Estado: todos"),
    ...Object.entries(STATE).map(([k, label]) => h("option", { value: k }, label)));
  const sizeSel = pageSizeSelect(pageSize, (n) => { pageSize = n; page = 1; paint(); }, [10, 25, 50]);

  const main = h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Evaluaciones"), h("p", {}, "Cada evaluación es una autorización firmada: define qué se puede probar, cuándo y con qué límites.")),
      ctx.can("createAssessment") ? h("a", { class: "btn primary", href: "#/evaluaciones/nueva" }, "Nueva evaluación") : null),
    h("div", { class: "row" },
      h("div", { class: "grow", style: "min-width:220px" }, searchIn),
      h("div", { style: "width:180px" }, stateSel),
      h("div", { style: "width:160px" }, sizeSel)
    ),
    topPager,
    tableHost);
  const aiSide = assessmentAiCreatePanel(ctx);
  return { crumb: "Evaluaciones", title: "Evaluaciones", node: aiSide ? h("div", { class: "detail-layout" }, main, h("div", { class: "ai-side" }, aiSide)) : main };
}

export async function newAssessmentView(ctx) {
  if (!ctx.can("createAssessment")) return { crumb: "Evaluaciones", node: h("p", { class: "err" }, "Solo un autorizador puede crear evaluaciones.") };
  const form = await assessmentForm(ctx, { submitText: "Crear evaluación", onSave: async (body) => {
    const r = await api("POST", "/api/assessments", body); toast("Evaluación creada como borrador."); ctx.go(`#/evaluaciones/${r.id}`);
  } });
  return { crumb: "Evaluaciones › Nueva", title: "Nueva evaluación", node: h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Nueva evaluación"), h("p", {}, "Se crea como borrador. Después tú avanzas el ciclo: validar alcance, planificar y aprobar."))),
    form) };
}

/* ---------- Formulario (crear y nueva versión) ---------- */
const LABELS = { name: "Nombre", authorizer: "Entidad autorizadora", allowedModes: "Modos", scope: "Alcance", exclusions: "Exclusiones", window: "Ventana", allowedModules: "Módulos", testAccounts: "Cuentas de prueba", authorizationDocRef: "Documento de autorización" };
const FIELD = { organization: "organización", name: "nombre", email: "correo", phone: "teléfono", emergencyContact: "contacto de emergencia", value: "valor", reason: "motivo", notBefore: "inicio", notAfter: "fin", maxRequestsPerSecond: "peticiones por segundo", maxConcurrency: "paralelismo", label: "etiqueta", secretRef: "referencia" };
function es(msg) {
  if (/^Required$/i.test(msg)) return "falta este dato";
  if (/Invalid ip/i.test(msg)) return "no es una IP válida";
  if (/Invalid email/i.test(msg)) return "no es un correo válido";
  if (/Invalid url/i.test(msg)) return "no es una URL válida";
  if (/Invalid datetime/i.test(msg)) return "fecha no válida";
  let m = /at least (\d+) character/.exec(msg); if (m) return `mínimo ${m[1]} caracteres`;
  if (/at least 1 element/.test(msg)) return "elige o añade al menos uno";
  if (/^Invalid/i.test(msg)) return "formato no válido";
  return msg;
}
function issueText(i) {
  const parts = i.path.split("."); const out = [];
  for (const p of parts) out.push(/^\d+$/.test(p) ? `n.º ${Number(p) + 1}` : LABELS[p] ?? FIELD[p] ?? p);
  return `${out.join(", ")}: ${es(i.message)}`;
}

const toLocal = (iso) => { const d = new Date(iso); const p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };
let uid = 0;
const field = (label, ctl, hint) => { const id = `fld${++uid}`; ctl.id = id; return h("div", { class: "field" }, h("label", { for: id }, label), ctl, hint ? h("span", { class: "hint" }, hint) : null); };
const text = (name, value = "", o = {}) => h("input", { type: o.type ?? "text", name, value, required: o.required, placeholder: o.placeholder, autocomplete: "off" });
const sel = (name, opts, value) => h("select", { name }, opts.map(([v, l]) => h("option", { value: v, selected: v === value }, l)));
const rm = (row) => h("button", { type: "button", class: "btn small", "aria-label": "Quitar fila", onclick: () => row.remove() }, "Quitar");

export async function assessmentForm(ctx, { initial, submitText, onSave }) {
  const mods = await getModules();
  const i = initial ?? {};
  const now = new Date(); const week = new Date(now.getTime() + 7 * 864e5);
  const W = i.window ?? { notBefore: now.toISOString(), notAfter: week.toISOString(), maxRequestsPerSecond: 5, maxConcurrency: 2 };
  const A = i.authorizer ?? {};

  /* alcance */
  const scopeBox = h("div", {});
  const scopeRow = (t = { type: "ip", value: "" }) => {
    const extra = h("div", {});
    const type = sel("type", Object.entries(TARGET_TYPE), t.type);
    const value = text("value", t.value ?? "", { placeholder: "Valor", required: true });
    const paint = () => {
      extra.replaceChildren();
      if (type.value === "domain") extra.append(h("label", { class: "hint" }, h("input", { type: "checkbox", name: "includeSubdomains", checked: !!t.includeSubdomains }), " Incluir subdominios"));
      if (type.value === "url") extra.append(h("input", { type: "text", name: "pathPrefix", value: t.pathPrefix ?? "", placeholder: "Prefijo de ruta (opcional), p. ej. /api" }));
    };
    type.addEventListener("change", paint); paint();
    const row = h("div", { class: "listrow", "data-kind": "scope" }, type, h("div", {}, value, extra)); row.append(rm(row)); return row;
  };
  (i.scope?.length ? i.scope : [undefined]).forEach((t) => scopeBox.append(scopeRow(t)));

  /* exclusiones */
  const exclBox = h("div", {});
  const exclRow = (e) => {
    const kind = e?.technique ? "technique" : e?.target?.type ?? "ip";
    const row = h("div", { class: "listrow excl", "data-kind": "excl" },
      sel("kind", [...Object.entries(TARGET_TYPE), ["technique", "Técnica o módulo"]], kind),
      text("value", e?.technique ?? e?.target?.value ?? "", { placeholder: "Activo o nombre del módulo", required: true }),
      text("reason", e?.reason ?? "", { placeholder: "Motivo", required: true })); row.append(rm(row)); return row;
  };
  (i.exclusions ?? []).forEach((e) => exclBox.append(exclRow(e)));

  /* cuentas de prueba */
  const accBox = h("div", {});
  const accRow = (a) => { const row = h("div", { class: "listrow two", "data-kind": "acc" }, text("label", a?.label ?? "", { placeholder: "Etiqueta, p. ej. usuario normal", required: true }), text("secretRef", a?.secretRef ?? "", { placeholder: "Nombre del secreto en tu gestor", required: true })); row.append(rm(row)); return row; };
  (i.testAccounts ?? []).forEach((a) => accBox.append(accRow(a)));

  const REAL_DEFAULTS = ["config_audit", "http_header_audit", "tls_audit", "cookie_audit", "cors_audit", "http_methods_audit", "dns_email_audit", "exposed_files_audit", "typosquat_audit", "tcp_port_check"];
  const modeBox = h("div", { class: "checks" }, [["passive", "Pasivo", "Analiza datos que tú aportas. No usa la red."], ["lab", "Laboratorio", "Solo localhost y la red Docker del laboratorio."], ["active", "Activo controlado", "Contra sistemas reales; cada plan exige tu aprobación."]]
    .map(([v, l, d]) => h("label", {}, h("input", { type: "checkbox", name: "mode", value: v, checked: (i.allowedModes ?? ["passive", "active"]).includes(v) }), h("span", {}, h("strong", {}, l), h("br"), h("span", { class: "hint" }, d)))));
  const modBox = h("div", { class: "checks" }, mods.map((m) => h("label", {}, h("input", { type: "checkbox", name: "module", value: m.id, checked: (i.allowedModules ?? REAL_DEFAULTS).includes(m.id) }),
    h("span", {}, h("strong", {}, m.title), m.changesState ? h("span", { class: "hint" }, " · cambia estado") : null, h("br"), h("span", { class: "hint" }, m.description)))));
  const setModulesPreset = (ids) => { modBox.querySelectorAll('input[name="module"]').forEach((cb) => { cb.checked = ids.includes(cb.value); }); };

  const errBox = h("div", { role: "alert" });
  const btn = h("button", { type: "submit", class: "btn primary" }, submitText);
  const f = h("form", { novalidate: false, onsubmit: async (e) => {
    e.preventDefault(); errBox.replaceChildren(); btn.disabled = true;
    const fd = new FormData(f);
    const rows = (kind) => [...f.querySelectorAll(`[data-kind="${kind}"]`)];
    const val = (row, n) => row.querySelector(`[name="${n}"]`)?.value.trim();
    const scope = rows("scope").map((r) => { const t = { type: val(r, "type"), value: val(r, "value") }; if (t.type === "domain") t.includeSubdomains = !!r.querySelector('[name="includeSubdomains"]')?.checked; if (t.type === "url" && val(r, "pathPrefix")) t.pathPrefix = val(r, "pathPrefix"); return t; });
    const exclusions = rows("excl").map((r) => { const k = val(r, "kind"); return k === "technique" ? { technique: val(r, "value"), reason: val(r, "reason") } : { target: { type: k, value: val(r, "value") }, reason: val(r, "reason") }; });
    const hours = fd.get("hFrom") && fd.get("hTo") ? { from: fd.get("hFrom"), to: fd.get("hTo"), tz: String(fd.get("tz") || "America/Bogota") } : undefined;
    const body = {
      name: String(fd.get("name")).trim(), authorizationDocRef: String(fd.get("doc")).trim() || undefined,
      authorizer: { organization: String(fd.get("org")).trim(), name: String(fd.get("aname")).trim(), email: String(fd.get("email")).trim(), phone: String(fd.get("phone")).trim() || undefined, emergencyContact: String(fd.get("emergency")).trim() },
      allowedModes: fd.getAll("mode"), allowedModules: fd.getAll("module"), scope, exclusions,
      testAccounts: rows("acc").map((r) => ({ label: val(r, "label"), secretRef: val(r, "secretRef") })),
      window: { notBefore: fd.get("from") ? new Date(String(fd.get("from"))).toISOString() : "", notAfter: fd.get("to") ? new Date(String(fd.get("to"))).toISOString() : "", maxRequestsPerSecond: Number(fd.get("rps")), maxConcurrency: Number(fd.get("conc")), ...(fd.get("total") ? { maxTotalRequests: Number(fd.get("total")) } : {}), ...(hours ? { allowedHours: hours } : {}) },
    };
    try { await onSave(body); }
    catch (ex) {
      const issues = ex instanceof ApiError ? ex.issues : [];
      errBox.replaceChildren(h("p", { class: "err" }, ex.message), issues.length ? h("ul", { class: "errlist" }, issues.map((x) => h("li", {}, issueText(x)))) : null);
      errBox.scrollIntoView({ block: "center" });
    } finally { btn.disabled = false; }
  } },
    h("fieldset", {}, h("legend", {}, "La evaluación"),
      field("Nombre", text("name", i.name ?? "", { required: true }), "Cómo la reconocerá tu equipo."),
      field("Documento de autorización (opcional)", text("doc", i.authorizationDocRef ?? ""), "Referencia al contrato o carta firmada. No pegues el documento.")),
    h("fieldset", {}, h("legend", {}, "Quién autoriza"), h("div", { class: "cols" },
      field("Organización", text("org", A.organization ?? "", { required: true })), field("Nombre del responsable", text("aname", A.name ?? "", { required: true })),
      field("Correo", text("email", A.email ?? "", { type: "email", required: true })), field("Teléfono (opcional)", text("phone", A.phone ?? "")),
      field("Contacto de emergencia", text("emergency", A.emergencyContact ?? "", { required: true }), "A quién avisar si algo sale mal."))),
    h("fieldset", {}, h("legend", {}, "Modos permitidos"), h("div", { class: "field" }, modeBox)),
    h("fieldset", {}, h("legend", {}, "Alcance"), h("p", { class: "hint field" }, "Solo lo que escribas aquí podrá probarse. Los rangos CIDR deben ser /16 o más pequeños (IPv6, /48)."), scopeBox,
      h("button", { type: "button", class: "btn small", onclick: () => scopeBox.append(scopeRow()) }, "Añadir objetivo"), h("div", { class: "field" })),
    h("fieldset", {}, h("legend", {}, "Exclusiones"), h("p", { class: "hint field" }, "Activos o técnicas que nunca se tocan, aunque estén dentro del alcance."), exclBox,
      h("button", { type: "button", class: "btn small", onclick: () => exclBox.append(exclRow()) }, "Añadir exclusión"), h("div", { class: "field" })),
    h("fieldset", {}, h("legend", {}, "Ventana y límites"), h("div", { class: "cols" },
      field("Inicio", h("input", { type: "datetime-local", name: "from", value: toLocal(W.notBefore), required: true })), field("Fin", h("input", { type: "datetime-local", name: "to", value: toLocal(W.notAfter), required: true })),
      field("Peticiones por segundo", text("rps", W.maxRequestsPerSecond, { type: "number", required: true })), field("Operaciones en paralelo", text("conc", W.maxConcurrency, { type: "number", required: true })),
      field("Tope de peticiones (opcional)", text("total", W.maxTotalRequests ?? "", { type: "number" })),
      field("Horario permitido desde (opcional)", text("hFrom", W.allowedHours?.from ?? "", { placeholder: "09:00" })), field("hasta", text("hTo", W.allowedHours?.to ?? "", { placeholder: "17:00" })),
      field("Zona horaria del horario", text("tz", W.allowedHours?.tz ?? "America/Bogota")))),
    h("fieldset", {}, h("legend", {}, "Módulos permitidos"),
      h("div", { class: "row", style: "margin-bottom:10px" },
        h("button", { type: "button", class: "btn small", onclick: () => setModulesPreset(REAL_DEFAULTS) }, "Todos los módulos reales (Web + Correo + TLS + DNS)"),
        h("button", { type: "button", class: "btn small", onclick: () => setModulesPreset(["config_audit"]) }, "Solo análisis pasivo")
      ),
      h("div", { class: "field" }, modBox)),
    h("fieldset", {}, h("legend", {}, "Cuentas de prueba (opcional)"), h("p", { class: "hint field" }, "Escribe solo el nombre con el que guardas cada credencial en tu gestor de secretos. Nunca la contraseña."), accBox,
      h("button", { type: "button", class: "btn small", onclick: () => accBox.append(accRow()) }, "Añadir cuenta"), h("div", { class: "field" })),
    errBox, h("div", { class: "row" }, btn, h("a", { class: "btn", href: i.id ? `#/evaluaciones/${i.id}` : "#/evaluaciones" }, "Cancelar")));
  return f;
}
