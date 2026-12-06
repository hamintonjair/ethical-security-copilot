import { h, api, panel, empty, seal, stateSeal, fmtDate, shortHash, toast, confirmDialog, download, copyText, STATE, MODE, SEVERITY, SEV_TONE, TRIAGE, TARGET_TYPE, targetText, md, startThinking } from "../lib.js";
import { plansTable, getModules } from "./shared.js";
import { assessmentForm } from "./assessments.js";

const ORDER = ["draft", "scope_validated", "planned", "approved", "executing", "verifying", "triage", "reported", "closed"];
const HELP = {
  draft: "La evaluación existe pero todavía no autoriza nada. Valida el alcance para continuar.",
  scope_validated: "El alcance y la firma están revisados. El siguiente paso es planificar.",
  planned: "Lista para autorizar. Al aprobarla, el agente podrá ejecutar los módulos permitidos dentro de la ventana.",
  approved: "Autorizada. Los módulos pasivos y de laboratorio corren solos; el modo activo sigue pidiendo aprobación por plan.",
  executing: "Ya hubo ejecuciones. Puedes registrar hallazgos y revisar planes.",
  verifying: "En verificación de hallazgos.", triage: "En triaje: marca cada hallazgo como confirmado, falso positivo o riesgo aceptado.",
  reported: "El informe quedó cerrado. Puedes cerrar la evaluación.", halted: "Está detenida y no se puede reanudar. Para continuar hay que crear una nueva versión de la autorización.",
  closed: "Cerrada. Solo queda consultarla.",
};
const NEXT = {
  draft: [["scope_validated", "Validar alcance", false]], scope_validated: [["planned", "Pasar a planificación", false]],
  planned: [["approved", "Aprobar la evaluación", false], ["scope_validated", "Volver a validar el alcance", false]],
  approved: [["halted", "Detener la evaluación", true]], executing: [["halted", "Detener la evaluación", true]],
  reported: [["closed", "Cerrar la evaluación", false]], halted: [["closed", "Cerrar la evaluación", false]], verifying: [["halted", "Detener la evaluación", true]], triage: [["halted", "Detener la evaluación", true]],
};
const CONFIRM = {
  approved: "Aprobar autoriza al agente a ejecutar los módulos permitidos sobre el alcance, dentro de la ventana y los límites definidos. Revisa que todo esté correcto.",
  halted: "La evaluación quedará detenida y no se podrá reanudar: habrá que crear una nueva versión de la autorización.",
  closed: "Una evaluación cerrada ya no admite cambios.",
};
const TABS = [["resumen", "Resumen"], ["ciclo", "Ciclo de vida"], ["ejecutar", "Ejecutar escaneos"], ["planes", "Planes"], ["hallazgos", "Hallazgos"], ["cadena", "Cadena de suministro"], ["informe", "Informe"]];
const MANIFEST_KINDS = [
  ["npm_package_lock", "npm — package-lock.json"],
  ["npm_package_json", "npm — package.json"],
  ["pip_requirements", "Python (pip) — requirements.txt"],
  ["manual", "Otro ecosistema — lista manual \"nombre@versión\""],
];
const SC_SEVERITY = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", unknown: "Sin determinar" };
const SC_SEV_TONE = { critical: "bad", high: "bad", medium: "warn", low: "", unknown: "mute" };

export async function assessmentView(ctx, id, tab = "resumen") {
  const d = await api("GET", `/api/assessments/${id}`);
  const reload = () => ctx.go(`#/evaluaciones/${id}/${tab}`);
  if (tab === "version") return versionView(ctx, d);
  const names = new Map([[id, d.name]]);

  const allMods = await getModules();
  const body = ({ resumen: () => summary(d), ciclo: () => lifecycle(ctx, d, reload), ejecutar: () => scanTab(ctx, d, allMods, reload), planes: () => panel(null, plansTable(d.plans, { canDecide: ctx.can("decidePlan"), nameOf: (x) => names.get(x), reload })),
    hallazgos: () => findingsTab(ctx, d, reload), cadena: () => supplyChainTab(ctx, d, reload), informe: () => reportTab(ctx, d) }[tab] ?? (() => summary(d)))();
  const tabCount = { planes: d.plans.filter((p) => p.status === "pending_approval").length, hallazgos: d.findings.length };

  const main = h("div", { class: "stack" },
    h("div", { class: "tabs", role: "tablist" }, TABS.map(([k, l]) => h("button", { role: "tab", "aria-selected": String(k === tab), onclick: () => ctx.go(`#/evaluaciones/${id}/${k}`) }, l, tabCount[k] ? ` (${tabCount[k]})` : ""))),
    body);
  const showAi = ctx.can("findings");
  const node = h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, d.name), h("p", { class: "row" }, stateSeal(d.state), seal(`Versión ${d.version}`, "mute"),
      d.signatureValid ? seal("Firma válida", "ok") : seal("Firma NO válida", "bad")))),
    showAi ? h("div", { class: "detail-layout" }, main, h("div", { class: "ai-side" }, aiAssistPanel(ctx, d, reload))) : main);
  return { crumb: `Evaluaciones › ${d.name}`, title: d.name, node };
}

/* ---------- Resumen ---------- */
function summary(d) {
  const L = d.window;
  return h("div", { class: "stack" },
    h("div", { class: "grid2" },
      panel("Autorización", h("div", { class: "body" }, h("dl", { class: "facts" },
        h("dt", {}, "Organización"), h("dd", {}, d.authorizer.organization), h("dt", {}, "Responsable"), h("dd", {}, `${d.authorizer.name} · ${d.authorizer.email}${d.authorizer.phone ? " · " + d.authorizer.phone : ""}`),
        h("dt", {}, "En emergencia"), h("dd", {}, d.authorizer.emergencyContact), h("dt", {}, "Documento"), h("dd", {}, d.authorizationDocRef || "—"),
        h("dt", {}, "Creada"), h("dd", {}, `${fmtDate(d.createdAt)} por ${d.createdBy}`), h("dt", {}, "Huella"), h("dd", { class: "mono" }, d.contentHash)))),
      panel("Ventana y límites", h("div", { class: "body" }, h("dl", { class: "facts" },
        h("dt", {}, "Desde"), h("dd", {}, fmtDate(L.notBefore)), h("dt", {}, "Hasta"), h("dd", {}, fmtDate(L.notAfter)),
        h("dt", {}, "Horario"), h("dd", {}, L.allowedHours ? `${L.allowedHours.from}–${L.allowedHours.to} (${L.allowedHours.tz})` : "Sin restricción"),
        h("dt", {}, "Ritmo"), h("dd", {}, `${L.maxRequestsPerSecond} peticiones/s · ${L.maxConcurrency} en paralelo${L.maxTotalRequests ? ` · máx. ${L.maxTotalRequests}` : ""}`),
        h("dt", {}, "Modos"), h("dd", {}, d.allowedModes.map((m) => MODE[m] ?? m).join(", ")), h("dt", {}, "Módulos"), h("dd", {}, d.allowedModules.join(", ")))))),
    panel("Alcance autorizado", h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Tipo"), h("th", {}, "Objetivo"))),
      h("tbody", {}, d.scope.map((t) => h("tr", {}, h("td", {}, TARGET_TYPE[t.type] ?? t.type), h("td", { class: "mono" }, targetText(t)))))))),
    d.exclusions.length ? panel("Exclusiones", h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Qué"), h("th", {}, "Motivo"))),
      h("tbody", {}, d.exclusions.map((e) => h("tr", {}, h("td", { class: "mono" }, e.technique ? `Técnica: ${e.technique}` : targetText(e.target)), h("td", {}, e.reason))))))) : null,
    d.testAccounts?.length ? panel("Cuentas de prueba (solo referencias)", h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, d.testAccounts.map((a) => h("tr", {}, h("td", {}, a.label), h("td", { class: "mono" }, a.secretRef))))))) : null,
    panel("Versiones", h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Versión"), h("th", {}, "Estado"), h("th", {}, "Creada"), h("th", {}, "Huella"))),
      h("tbody", {}, d.versions.map((v) => h("tr", {}, h("td", {}, `v${v.version}`), h("td", {}, stateSeal(v.state)), h("td", {}, `${fmtDate(v.createdAt)} · ${v.createdBy}`), h("td", { class: "mono" }, shortHash(v.contentHash) + "…"))))))));
}

/* ---------- Ciclo ---------- */
function lifecycle(ctx, d, reload) {
  const idx = ORDER.indexOf(d.state);
  const halted = d.state === "halted";
  const actions = ctx.can("advance") ? NEXT[d.state] ?? [] : [];
  const act = async ([to, label, danger]) => {
    if (CONFIRM[to] && !(await confirmDialog({ title: label, danger, confirm: label, body: h("p", { class: "muted" }, CONFIRM[to]) }))) return;
    try { await api("POST", `/api/assessments/${d.id}/advance`, { to }); toast("Estado actualizado."); reload(); } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "stack" },
    panel("Dónde está", h("div", { class: "body stack" },
      h("ol", { class: `steps${halted ? " halted" : ""}`, "aria-label": "Ciclo de vida" }, ORDER.map((s, i) => h("li", { class: halted ? (i === 0 ? "now" : "") : i < idx ? "done" : i === idx ? "now" : "", "aria-current": !halted && i === idx ? "step" : null },
        h("span", { class: "n" }, i < idx && !halted ? "✓" : String(i + 1)), h("span", { class: "t" }, STATE[s])))),
      halted ? h("p", {}, seal("Detenida", "bad"), " ", HELP.halted) : h("p", {}, HELP[d.state]),
      h("p", { class: "hint" }, "Los pasos de ejecución, verificación, triaje e informe avanzan solos cuando hay ejecuciones y al cerrar el informe."))),
    ctx.can("advance") ? panel("Acciones", h("div", { class: "body row" },
      actions.map((a, i) => h("button", { class: `btn ${a[2] ? "danger" : i === 0 ? "primary" : ""}`, onclick: () => act(a) }, a[1])),
      ["approved", "executing", "verifying", "triage"].includes(d.state) ? h("a", { class: "btn primary", href: `#/evaluaciones/${d.id}/ejecutar` }, "Ir a Ejecutar escaneos →") : null,
      d.state !== "closed" ? h("a", { class: "btn", href: `#/evaluaciones/${d.id}/version` }, "Nueva versión del alcance") : null,
      !actions.length && d.state === "closed" ? h("span", { class: "muted" }, "No hay acciones disponibles.") : null)) : null);
}

/* ---------- Ejecutar escaneos reales (con aprobación humana integrada) ---------- */
function moduleAcceptsTarget(modId, target) {
  if (modId === "config_audit") return true;
  if (["http_header_audit", "cookie_audit", "cors_audit", "http_methods_audit", "exposed_files_audit", "lab_write_probe"].includes(modId)) return target.type === "url";
  if (["dns_email_audit", "typosquat_audit"].includes(modId)) return target.type === "domain" || target.type === "url";
  if (["tls_audit", "tcp_port_check"].includes(modId)) return target.type !== "cidr";
  return true;
}

function scanTab(ctx, d, allMods, reload) {
  const canRun = ctx.can("decidePlan"); // authorizer u operator
  const ready = ["approved", "executing", "verifying", "triage"].includes(d.state);
  if (!ready) {
    return panel("Ejecución de escaneos reales", h("div", { class: "body stack" },
      h("p", {}, `Esta evaluación está en estado «${STATE[d.state] ?? d.state}». Para ejecutar pruebas reales primero debes aprobarla en el Ciclo de vida.`),
      h("div", { class: "row" }, h("a", { class: "btn primary", href: `#/evaluaciones/${d.id}/ciclo` }, "Ir al Ciclo de vida para aprobar"))));
  }
  if (!canRun) {
    return panel("Ejecución de escaneos reales", h("div", { class: "body" },
      h("p", { class: "muted" }, "Solo un autorizador u operador puede lanzar escaneos reales desde la consola.")));
  }

  const allowedMeta = allMods.filter((m) => (d.allowedModules ?? []).includes(m.id));
  const targetBoxes = d.scope.map((t) => {
    const cb = h("input", { type: "checkbox", checked: true });
    return { t, cb, node: h("label", {}, cb, ` ${TARGET_TYPE[t.type] ?? t.type}: `, h("span", { class: "mono" }, targetText(t))) };
  });
  const modSel = h("select", {}, allowedMeta.map((m) => h("option", { value: m.id }, `${m.title} (${m.id})`)));
  const modeSel = h("select", {}, (d.allowedModes ?? ["active"]).map((m) => h("option", { value: m, selected: m === "active" }, MODE[m] ?? m)));
  const descEl = h("p", { class: "hint" }, "");
  const portsInput = h("input", { type: "text", value: "80,443,22,21,25,3306,5432,8080,8443", placeholder: "80,443,22" });
  const portsField = h("div", { class: "field", hidden: true }, h("label", {}, "Puertos TCP a comprobar (máx. 32)"), portsInput);
  const cfgInput = h("textarea", { rows: 6, placeholder: "Pega aquí nginx.conf, sshd_config o configuración a auditar sin red…" });
  const cfgField = h("div", { class: "field", hidden: true }, h("label", {}, "Contenido de configuración (solo para config_audit)"), cfgInput);

  const syncModUi = () => {
    const cur = allowedMeta.find((m) => m.id === modSel.value);
    descEl.textContent = cur ? cur.description : "";
    portsField.hidden = modSel.value !== "tcp_port_check";
    cfgField.hidden = modSel.value !== "config_audit";
    if (cur && !cur.modes.includes(modeSel.value)) {
      const compat = cur.modes.find((x) => (d.allowedModes ?? []).includes(x));
      if (compat) modeSel.value = compat;
    }
  };
  modSel.addEventListener("change", syncModUi);
  syncModUi();

  const statusBox = h("div", { class: "stack" });
  const resultsBox = h("div", { class: "stack" });
  const findingBox = h("div", {});

  const renderScanOutput = (runs) => {
    const allSuggestions = runs.flatMap((x) => (x.suggestions ?? []).map((s) => ({ ...s, moduleId: x.moduleId })));
    resultsBox.replaceChildren(
      panel(`Resultados reales (${runs.length} módulo(s) · ${allSuggestions.length} hallazgo(s) sugerido(s))`, h("div", { class: "body stack" },
        allSuggestions.length
          ? h("div", { class: "stack" },
              h("h3", {}, "Vulnerabilidades / hallazgos detectados"),
              ...allSuggestions.map((s) =>
                h("div", { class: "finding" },
                  h("div", { class: "row" },
                    seal(SEVERITY[s.severity] ?? s.severity, SEV_TONE[s.severity] ?? ""),
                    h("strong", { class: "grow" }, s.title),
                    h("span", { class: "mono muted" }, s.asset),
                    h("button", {
                      type: "button",
                      class: "btn small primary",
                      onclick: () => {
                        findingBox.replaceChildren(findingForm(d, () => reload(), {
                          title: s.title,
                          asset: s.asset,
                          facts: `Detectado por módulo ${s.moduleId}: ${s.detail}`,
                          impact: "Confirmar impacto real sobre la aplicación o servicio evaluado.",
                          reco: "Aplicar la corrección de endurecimiento recomendada y volver a ejecutar el módulo para verificar.",
                        }));
                        findingBox.scrollIntoView({ block: "start" });
                      },
                    }, "Registrar hallazgo")
                  ),
                  h("p", { class: "muted", style: "margin-top:6px" }, s.detail)
                )
              )
            )
          : h("p", { class: "muted" }, "No se detectaron vulnerabilidades en los módulos ejecutados."),
        ...runs.map((run) =>
          h("details", { open: runs.length === 1 },
            h("summary", {}, `${run.title} (${run.status}) — ${run.facts?.length ?? 0} hecho(s)${run.denials?.length ? ` · ${run.denials.length} denegación(es)` : ""}`),
            run.facts?.length ? h("ul", {}, run.facts.map((f) => h("li", {}, f))) : null,
            run.denials?.length ? h("pre", { class: "report" }, JSON.stringify(run.denials, null, 2)) : null
          )
        )
      ))
    );
  };

  const executeOne = async (modId, mode, targets, params, autoApprove) => {
    let r = await api("POST", `/api/assessments/${d.id}/scan`, { moduleId: modId, mode, targets, params });
    if (r.status === "pending_approval") {
      if (!autoApprove) return r;
      const app = await api("POST", `/api/plans/${r.planId}/approve`, {});
      r = await api("POST", `/api/assessments/${d.id}/scan`, { moduleId: modId, mode, targets, params, planId: r.planId, approvalToken: app.token });
    }
    return r;
  };

  const runSingle = async (btn) => {
    const targets = targetBoxes.filter((b) => b.cb.checked).map((b) => b.t);
    if (!targets.length) return toast("Selecciona al menos un objetivo del alcance.", true);
    const modId = modSel.value, mode = modeSel.value;
    const params = modId === "tcp_port_check" ? { ports: portsInput.value.trim() || "80,443" } : modId === "config_audit" ? { content: cfgInput.value } : {};
    btn.disabled = true;
    statusBox.replaceChildren(h("p", { class: "muted" }, `Ejecutando ${modId} en modo ${MODE[mode] ?? mode}…`));
    try {
      const r = await executeOne(modId, mode, targets, params, false);
      if (r.status === "pending_approval") {
        statusBox.replaceChildren(panel("Plan pendiente de aprobación humana", h("div", { class: "body stack" },
          h("p", {}, `El módulo «${modId}» en modo ${MODE[mode] ?? mode} requiere tu aprobación explícita antes de tocar el objetivo real.`),
          h("div", { class: "row" },
            h("button", {
              type: "button",
              class: "btn primary",
              onclick: async (e) => {
                e.currentTarget.disabled = true;
                const ok = await confirmDialog({
                  title: `Aprobar y ejecutar ${modId}`,
                  confirm: "Aprobar y ejecutar ahora",
                  body: h("p", {}, `Se generará un token de aprobación de un solo uso y se ejecutará «${modId}» sobre ${targets.length} objetivo(s) autorizado(s).`),
                });
                if (!ok) { e.currentTarget.disabled = false; return; }
                statusBox.replaceChildren(h("p", { class: "muted" }, `Aprobando plan y ejecutando ${modId} en vivo…`));
                try {
                  const app = await api("POST", `/api/plans/${r.planId}/approve`, {});
                  const done = await api("POST", `/api/assessments/${d.id}/scan`, { moduleId: modId, mode, targets, params, planId: r.planId, approvalToken: app.token });
                  const title = allowedMeta.find((m) => m.id === modId)?.title ?? modId;
                  statusBox.replaceChildren();
                  renderScanOutput([{ moduleId: modId, title, ...done }]);
                  toast(`Escaneo terminado: ${done.facts?.length ?? 0} hechos, ${done.suggestions?.length ?? 0} sugerencias.`);
                } catch (ex) { statusBox.replaceChildren(h("p", { class: "err" }, ex.message)); }
              },
            }, "Aprobar plan y ejecutar ahora"),
            h("a", { class: "btn", href: `#/evaluaciones/${d.id}/planes` }, "Ver en pestaña Planes")
          ))));
      } else {
        const title = allowedMeta.find((m) => m.id === modId)?.title ?? modId;
        statusBox.replaceChildren();
        renderScanOutput([{ moduleId: modId, title, ...r }]);
        toast(`Escaneo terminado: ${r.facts?.length ?? 0} hechos, ${r.suggestions?.length ?? 0} sugerencias.`);
      }
    } catch (ex) {
      statusBox.replaceChildren(h("p", { class: "err" }, ex.message));
    } finally { btn.disabled = false; }
  };

  const runFullSuite = async (btn) => {
    const targets = targetBoxes.filter((b) => b.cb.checked).map((b) => b.t);
    if (!targets.length) return toast("Selecciona al menos un objetivo del alcance.", true);
    const runnable = allowedMeta.filter((m) => !m.changesState && m.id !== "config_audit" && m.modes.includes("active") && (d.allowedModes ?? []).includes("active") && targets.some((t) => moduleAcceptsTarget(m.id, t)));
    if (!runnable.length) return toast("No hay módulos activos compatibles con los objetivos seleccionados (asegúrate de tener modo Activo y objetivos URL/Dominio).", true);
    const ok = await confirmDialog({
      title: `Confirmar auditoría real completa (${runnable.length} módulos)`,
      confirm: `Aprobar y ejecutar ${runnable.length} módulos`,
      body: h("div", { class: "stack" },
        h("p", {}, "Se aprobará y ejecutará cada módulo de solo lectura sobre los objetivos autorizados, dejando rastro en la auditoría encadenada:"),
        h("ul", {}, runnable.map((m) => h("li", {}, h("strong", {}, m.title), ` (${m.id})`)))
      ),
    });
    if (!ok) return;
    btn.disabled = true;
    const runs = [];
    for (let i = 0; i < runnable.length; i++) {
      const m = runnable[i];
      const compatTargets = targets.filter((t) => moduleAcceptsTarget(m.id, t));
      statusBox.replaceChildren(h("p", { class: "muted" }, `Ejecutando auditoría real (${i + 1}/${runnable.length}): ${m.title}…`));
      try {
        const params = m.id === "tcp_port_check" ? { ports: portsInput.value.trim() || "80,443,22,25,3306,5432,8080" } : {};
        const r = await executeOne(m.id, "active", compatTargets, params, true);
        runs.push({ moduleId: m.id, title: m.title, ...r });
      } catch (ex) {
        runs.push({ moduleId: m.id, title: m.title, status: "error", facts: [], suggestions: [], denials: [{ error: ex.message }] });
      }
      renderScanOutput(runs);
    }
    statusBox.replaceChildren();
    toast(`Auditoría completa finalizada (${runs.length} módulos).`);
    btn.disabled = false;
  };

  return h("div", { class: "stack" },
    panel("Ejecutar escaneos reales contra el alcance autorizado", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Ejecuta módulos reales de auditoría (TLS, cabeceras HTTP, cookies, CORS, métodos HTTP, SPF/DKIM/DMARC, archivos expuestos, puertos TCP y typosquatting) respetando estrictamente la ventana, el ritmo y la aprobación humana."),
      h("div", { class: "field" }, h("label", {}, "Objetivos a evaluar"), h("div", { class: "checks" }, targetBoxes.map((b) => b.node))),
      h("div", { class: "cols" },
        h("div", { class: "field" }, h("label", {}, "Módulo"), modSel),
        h("div", { class: "field" }, h("label", {}, "Modo"), modeSel)
      ),
      descEl,
      portsField,
      cfgField,
      h("div", { class: "row" },
        h("button", { type: "button", class: "btn primary", onclick: (e) => runSingle(e.currentTarget) }, "Ejecutar módulo seleccionado"),
        h("button", { type: "button", class: "btn", onclick: (e) => runFullSuite(e.currentTarget) }, "Auditoría completa (todos los módulos reales)")
      )
    )),
    statusBox,
    resultsBox,
    findingBox
  );
}

async function versionView(ctx, d) {
  if (!ctx.can("createAssessment")) return { crumb: d.name, node: h("p", { class: "err" }, "Solo un autorizador puede crear versiones.") };
  const form = await assessmentForm(ctx, { initial: d, submitText: "Crear nueva versión", onSave: async (body) => { const r = await api("POST", `/api/assessments/${d.id}/versions`, body); toast(`Versión ${r.version} creada como borrador.`); ctx.go(`#/evaluaciones/${d.id}/ciclo`); } });
  return { crumb: `Evaluaciones › ${d.name} › Nueva versión`, title: "Nueva versión", node: h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Nueva versión del alcance"),
      h("p", {}, "La versión nueva vuelve a borrador y las aprobaciones de planes anteriores dejan de valer. Hay que repetir el ciclo."))), form) };
}

/* ---------- Hallazgos ---------- */
function findingsTab(ctx, d, reload) {
  const canWrite = ctx.can("findings");
  const open = ["executing", "verifying", "triage"].includes(d.state);
  const formBox = h("div", {});
  const list = d.findings.length ? d.findings.map(({ id, data: x }) => h("article", { class: "finding" },
    h("div", { class: "row" }, h("h3", { class: "grow" }, x.title), seal(SEVERITY[x.severity] ?? x.severity, SEV_TONE[x.severity] ?? ""),
      canWrite ? h("select", { "aria-label": "Triaje", onchange: async (e) => { try { await api("POST", `/api/findings/${id}/triage`, { triage: e.target.value }); toast("Triaje actualizado."); } catch (ex) { toast(ex.message, true); reload(); } } },
        Object.entries(TRIAGE).map(([v, l]) => h("option", { value: v, selected: v === x.triage }, l))) : seal(TRIAGE[x.triage] ?? x.triage, "mute")),
    h("p", { class: "muted" }, h("span", { class: "mono" }, x.asset), ` · CVSS ${x.cvssScore} · confianza ${x.confidence}`),
    h("details", {}, h("summary", {}, "Ver detalle"),
      h("h3", {}, "Hechos observados"), h("ul", {}, x.observedFacts.map((f) => h("li", {}, f))),
      x.riskHypotheses?.length ? [h("h3", {}, "Hipótesis de riesgo (sin verificar)"), h("ul", {}, x.riskHypotheses.map((f) => h("li", {}, f)))] : null,
      h("h3", {}, "Evidencia (redactada)"), x.evidence.map((e) => h("div", {}, h("p", {}, e.description), h("pre", { class: "report" }, e.redactedContent), e.reproSteps?.length ? h("ol", {}, e.reproSteps.map((s) => h("li", {}, s))) : null)),
      h("div", { class: "cols" }, h("div", {}, h("h3", {}, "Impacto de negocio"), h("p", {}, x.businessImpact)), h("div", {}, h("h3", {}, "Recomendación"), h("p", {}, x.recommendation)))))) : [empty("Sin hallazgos", "Los hallazgos aparecen aquí cuando el agente o un analista los registran.")];
  const openImport = () => {
    const defaultAsset = h("input", { type: "text", value: d.scope?.[0]?.value ?? "", placeholder: "Ej. https://miapp.com o 192.0.2.10" });
    const jsonArea = h("textarea", { rows: 8, required: true, placeholder: "Pega aquí Nmap XML (-oX), Nuclei JSONL (-jsonl), Strix (vulnerabilities.json) o SARIF 2.1.0 (findings.sarif)…" });
    const fileIn = h("input", { type: "file", accept: ".json,.jsonl,.sarif,.xml,application/json,text/xml,application/xml", onchange: async (e) => {
      const f = e.target.files?.[0];
      if (f) jsonArea.value = await f.text();
    } });
    const err = h("p", { class: "err", hidden: true, role: "alert" });
    const submitBtn = h("button", { type: "submit", class: "btn primary" }, "Importar hallazgos");
    formBox.replaceChildren(panel("Importar resultados (Kali / Nmap / Nuclei / Strix / SARIF)", h("form", { class: "body stack", onsubmit: async (e) => {
      e.preventDefault(); err.hidden = true; submitBtn.disabled = true;
      try {
        const r = await api("POST", `/api/assessments/${d.id}/import-strix`, { content: jsonArea.value, defaultAsset: defaultAsset.value.trim() || undefined });
        toast(`Importación lista: ${r.imported} agregado(s), ${r.skipped} omitido(s).`);
        if (r.errors?.length) err.textContent = `Algunos se omitieron: ${r.errors.join(" | ")}`, err.hidden = false;
        if (r.imported > 0) reload();
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
      finally { submitBtn.disabled = false; }
    } },
      h("p", { class: "muted" }, "Sube o pega la salida de Nmap (-oX XML), Nuclei (-jsonl), Strix (vulnerabilities.json) o SARIF 2.1.0. Cada hallazgo se valida contra el alcance autorizado y entra en estado «Sin verificar» para triaje."),
      h("div", { class: "field" }, h("label", {}, "Cargar archivo (.xml / .jsonl / .json / .sarif)"), fileIn),
      h("div", { class: "field" }, h("label", {}, "Activo por defecto en alcance"), defaultAsset, h("span", { class: "hint" }, "Se usa cuando un resultado del reporte no trae una URL/IP en alcance.")),
      h("div", { class: "field" }, h("label", {}, "Contenido del reporte"), jsonArea),
      err,
      h("div", { class: "row" }, submitBtn, h("button", { type: "button", class: "btn", onclick: () => formBox.replaceChildren() }, "Cancelar")))));
    formBox.scrollIntoView({ block: "start" });
  };

  return h("div", { class: "stack" },
    panel("Hallazgos", h("div", {}, list), canWrite ? h("div", { class: "row" },
      h("button", { class: "btn small primary", disabled: !open, title: open ? "" : "Disponible cuando la evaluación ya tuvo ejecuciones", onclick: () => { formBox.replaceChildren(findingForm(d, () => reload())); formBox.scrollIntoView({ block: "start" }); } }, "Registrar hallazgo"),
      h("button", { class: "btn small", disabled: !open, title: open ? "" : "Disponible cuando la evaluación ya tuvo ejecuciones", onclick: openImport }, "Importar Kali / Strix / SARIF")) : null),
    formBox, canWrite && !open ? h("p", { class: "hint" }, "Se pueden registrar o importar hallazgos cuando la evaluación ya tuvo ejecuciones (estado «En ejecución» o posterior).") : null);
}

function aiAssistPanel(ctx, d, reload) {
  if (!ctx.aiEnabled) return panel("Asistente de IA", h("div", { class: "body" }, h("p", { class: "muted" }, "El módulo de IA no está activado. Un autorizador puede activarlo en Configuración → Integración IA.")));
  const aiMsgCard = (question, answerNode, meta, actionNodes = []) => h("article", { class: "ai-msg" },
    h("p", { class: "q" }, question), answerNode, ...actionNodes, meta ? h("p", { class: "meta" }, meta) : null);
  const history = h("div", { class: "ai-history" }, ...(d.aiMessages ?? []).map((m) => aiMsgCard(m.question, md(m.answer), `${m.actor} · ${fmtDate(m.createdAt)}`)));
  const status = h("div", {});
  const q = h("textarea", { rows: 3, placeholder: "Pídele algo, p. ej.: «revisa los hallazgos y dime si falta algo» o «redacta el informe en borrador con lo confirmado hasta ahora».", onkeydown: (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); ask(); } } });
  const ask = async () => {
    if (!q.value.trim()) return;
    const stopThinking = startThinking(status);
    try {
      const r = await api("POST", `/api/assessments/${d.id}/ai-assist`, { question: q.value });
      stopThinking(); status.replaceChildren();
      const actionNodes = r.actions.map((a) => {
        if (a.result?.findingId) return h("p", {}, `✓ Hallazgo registrado (id ${a.result.findingId}).`);
        if (a.result?.text) return h("div", { class: "stack" }, h("strong", {}, "Borrador de informe:"), h("pre", { class: "report" }, a.result.text));
        if (a.tool === "scope_validate") return h("p", {}, a.result?.authorized ? "✓ Target autorizado por el alcance." : `✗ Target NO autorizado${a.result?.reasons?.length ? ": " + a.result.reasons.join(", ") : ""}.`);
        if (a.tool === "scan_initiate" && a.result?.status === "pending_approval") return h("p", {}, `⏳ Plan pendiente de aprobación humana (id ${a.result.planId}). Un operator debe aprobarlo aparte y entregar el token.`);
        if (a.tool === "scan_initiate" && a.result?.status) return h("div", { class: "stack" }, h("strong", {}, `Módulo: ${a.result.status}`), h("p", { class: "muted" }, `${a.result.facts?.length ?? 0} hecho(s), ${a.result.denials?.length ?? 0} denegación(es).`));
        if (a.tool === "scan_stop") return h("p", {}, `🛑 Kill switch activado. Ejecuciones abortadas: ${a.result?.abortedRuns ?? 0}.`);
        if (a.tool === "supply_chain_analyze" && a.result?.dependencies != null) return h("p", {}, `${a.result.dependencies} dependencia(s) analizadas, ${a.result.vulnerable} con vulnerabilidades conocidas.`);
        if (a.result?.error) return h("p", { class: "err" }, `${a.result.error}${a.result.message ? ": " + a.result.message : ""}`);
        return null;
      }).filter(Boolean);
      history.append(aiMsgCard(q.value, md(r.answer), r.createdAt ? fmtDate(r.createdAt) : "", actionNodes));
      history.scrollIntoView({ block: "end" });
      q.value = "";
      if (r.actions.some((a) => a.result?.findingId || a.tool === "scan_initiate" || a.tool === "scan_stop")) reload();
    } catch (e) { stopThinking(); status.replaceChildren(h("p", { class: "err" }, e.message)); }
  };
  return panel("Asistente de IA", h("div", { class: "body stack" },
    h("p", { class: "muted" }, "Usa el modelo configurado por tu organización, con los mismos permisos que ya tiene por MCP: puede validar alcance, registrar hallazgos, redactar el informe, analizar cadena de suministro y lanzar módulos — en modo activo (o si el módulo cambia estado) sigue pidiendo primero la aprobación humana de un plan, igual que por MCP o por la consola. Nunca abre ni cierra la evaluación."),
    history, q, h("button", { class: "btn primary", onclick: ask }, "Preguntar a la IA"), status));
}

function findingForm(d, done, prefill = {}) {
  const lines = (v) => String(v).split("\n").map((s) => s.trim()).filter(Boolean);
  const err = h("p", { class: "err", hidden: true, role: "alert" });
  let n = 0;
  const f = (label, ctl, hint) => { const id = `ff${++n}`; ctl.id = id; return h("div", { class: "field" }, h("label", { for: id }, label), ctl, hint ? h("span", { class: "hint" }, hint) : null); };
  const T = (name, v = "", o = {}) => h("input", { type: o.type ?? "text", name, value: prefill[name] ?? v, required: true, step: o.step, min: o.min, max: o.max });
  const A = (name, rows = 3, req = true) => h("textarea", { name, rows, required: req }, prefill[name] ?? "");
  const S = (name, o) => h("select", { name }, Object.entries(o).map(([v, l]) => h("option", { value: v, selected: prefill[name] === v }, l)));
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.hidden = true; const g = (k) => form.elements[k].value;
    try {
      await api("POST", `/api/assessments/${d.id}/findings`, {
        title: g("title"), asset: g("asset"), severity: g("severity"), cvssVector: g("vector"), cvssScore: Number(g("score")), confidence: g("confidence"), triage: g("triage"),
        observedFacts: lines(g("facts")), riskHypotheses: lines(g("hyp")),
        evidence: [{ description: g("evdesc"), redactedContent: g("evbody"), reproSteps: lines(g("repro")) }], businessImpact: g("impact"), recommendation: g("reco") });
      toast("Hallazgo registrado."); done();
    } catch (ex) { err.textContent = ex.issues?.length ? `${ex.message} ${ex.issues.map((i) => `${i.path}: ${i.message}`).join("; ")}` : ex.message; err.hidden = false; }
  } },
    f("Título", T("title")), f("Activo afectado", T("asset"), "Debe estar dentro del alcance. Ej.: https://app.ejemplo.com o 10.0.0.5:8080"),
    h("div", { class: "cols" }, f("Severidad", S("severity", SEVERITY)), f("Puntaje CVSS", T("score", "0", { type: "number", step: "0.1", min: "0", max: "10" }), "Debe corresponder a la severidad."),
      f("Confianza", S("confidence", { high: "Alta", medium: "Media", low: "Baja" })), f("Triaje inicial", S("triage", TRIAGE))),
    f("Vector CVSS", T("vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")),
    f("Hechos observados", A("facts"), "Uno por línea. Solo lo que se vio, sin suposiciones."), f("Hipótesis de riesgo (opcional)", A("hyp", 2, false), "Uno por línea. Lo que podría pasar y no está verificado."),
    f("Evidencia: qué muestra", T("evdesc")), f("Evidencia: contenido", A("evbody", 4), "Se redactan automáticamente credenciales, tokens y datos personales."), f("Pasos para reproducir", A("repro", 3, false), "Uno por línea."),
    f("Impacto de negocio", A("impact", 2)), f("Recomendación", A("reco", 2)), err,
    h("div", { class: "row" }, h("button", { type: "submit", class: "btn primary" }, "Guardar hallazgo"), h("button", { type: "button", class: "btn", onclick: () => form.remove() }, "Cancelar")));
  return panel("Nuevo hallazgo", h("div", { class: "body" }, form));
}

/* ---------- Cadena de suministro ---------- */
function supplyChainTab(ctx, d, reload) {
  const kind = h("select", {}, MANIFEST_KINDS.map(([v, l]) => h("option", { value: v }, l)));
  const ecoField = h("div", { class: "field", hidden: true }, h("label", {}, "Ecosistema OSV"), h("input", { type: "text", placeholder: "Go, Maven, RubyGems, crates.io, Packagist, NuGet…" }));
  const ecoInput = ecoField.querySelector("input");
  kind.addEventListener("change", () => { ecoField.hidden = kind.value !== "manual"; });
  const content = h("textarea", { rows: 8, placeholder: "Pega aquí el contenido del archivo (o, si elegiste \"lista manual\", una línea por paquete: nombre@versión)." });
  const out = h("div", {});
  const err = h("p", { class: "err", hidden: true, role: "alert" });
  const analyze = async () => {
    err.hidden = true; out.replaceChildren(h("p", { class: "muted" }, "Analizando contra OSV.dev…"));
    try {
      const r = await api("POST", `/api/assessments/${d.id}/supply-chain`, { kind: kind.value, content: content.value, osvEcosystem: ecoInput.value.trim() || undefined });
      out.replaceChildren(supplyChainResults(ctx, d, r, reload));
    } catch (e) {
      out.replaceChildren();
      err.textContent = e.issues?.length ? e.issues.map((i) => i.message).join(" ") : e.message; err.hidden = false;
    }
  };
  return h("div", { class: "stack" },
    panel("Analizar dependencias (SBOM + vulnerabilidades conocidas)", h("div", { class: "body stack" },
      h("p", { class: "muted" }, "Pega el manifiesto de dependencias de tu proyecto. Se genera la lista de paquetes (SBOM) y se cruza contra OSV.dev, la base pública de vulnerabilidades conocidas. Es solo lectura: no instala ni ejecuta nada, y ningún hallazgo se guarda por sí solo."),
      h("div", { class: "field" }, h("label", {}, "Tipo de manifiesto"), kind), ecoField,
      h("div", { class: "field" }, h("label", {}, "Contenido"), content),
      h("button", { class: "btn primary", onclick: analyze }, "Analizar"), err)),
    out);
}

function supplyChainResults(ctx, d, r, reload) {
  const canWrite = ctx.can("findings");
  const open = ["executing", "verifying", "triage"].includes(d.state);
  const formBox = h("div", {});
  const rows = r.results.map((dep) => h("tr", {},
    h("td", { class: "mono" }, dep.name), h("td", { class: "mono" }, dep.version), h("td", {}, dep.ecosystem),
    h("td", {}, dep.vulns.length ? dep.vulns.map((v) => h("div", {}, seal(SC_SEVERITY[v.severity] ?? v.severity, SC_SEV_TONE[v.severity] ?? ""), " ", h("span", { class: "mono" }, v.id),
      v.aliases?.length ? ` (${v.aliases.join(", ")})` : "", h("p", { class: "muted" }, v.summary))) : seal("Sin vulnerabilidades conocidas", "ok")),
    h("td", {}, canWrite && dep.vulns.length ? h("button", { class: "btn small", disabled: !open, title: open ? "" : "Disponible cuando la evaluación ya tuvo ejecuciones", onclick: () => {
      formBox.replaceChildren(findingForm(d, () => reload(), {
        title: `Dependencia vulnerable: ${dep.name}@${dep.version} (${dep.vulns.map((v) => v.id).join(", ")})`,
        asset: `${dep.ecosystem}:${dep.name}@${dep.version}`,
        facts: dep.vulns.map((v) => `${v.id} (${SC_SEVERITY[v.severity] ?? v.severity}): ${v.summary}`).join("\n"),
        impact: "Pendiente de evaluar según cómo se usa esta dependencia en el proyecto.",
        reco: `Actualizar ${dep.name} a una versión que no esté afectada por ${dep.vulns.map((v) => v.id).join(", ")}.`,
      }));
      formBox.scrollIntoView({ block: "start" });
    } }, "Registrar hallazgo") : null)));
  return h("div", { class: "stack" },
    h("p", {}, `${r.dependencies} dependencia(s) analizadas · ${r.vulnerable} con vulnerabilidades conocidas.`),
    h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Paquete"), h("th", {}, "Versión"), h("th", {}, "Ecosistema"), h("th", {}, "Vulnerabilidades"), h("th", {}))), h("tbody", {}, rows))),
    formBox,
    canWrite && !open ? h("p", { class: "hint" }, "Se pueden registrar hallazgos cuando la evaluación ya tuvo ejecuciones (estado «En ejecución» o posterior). El título, el activo, los hechos y la recomendación ya vienen prellenados: solo falta elegir la severidad y el puntaje CVSS correctos.") : null);
}

/* ---------- Informe ---------- */
function reportTab(ctx, d) {
  const out = h("div", {});
  let last = null;
  const states = h("div", { class: "checks" }, Object.entries(TRIAGE).map(([v, l]) => h("label", {}, h("input", { type: "checkbox", name: "st", value: v, checked: v === "confirmed" }), l)));
  const fmt = h("select", { id: "rfmt" }, h("option", { value: "markdown" }, "Markdown"), h("option", { value: "json" }, "JSON"));
  const pdfLink = h("a", { class: "btn", href: `/api/assessments/${d.id}/report?includeStates=confirmed`, target: "_blank" }, "Descargar PDF (confirmados)");
  const updatePdfLink = () => { const inc = [...states.querySelectorAll("input:checked")].map((i) => i.value).join(",") || "confirmed"; pdfLink.href = `/api/assessments/${d.id}/report?includeStates=${encodeURIComponent(inc)}`; };
  states.addEventListener("change", updatePdfLink);
  const gen = async (finalize) => {
    const includeStates = [...states.querySelectorAll("input:checked")].map((i) => i.value);
    if (!includeStates.length) return toast("Elige al menos un estado de hallazgo.", true);
    if (finalize && !(await confirmDialog({ title: "Cerrar el informe", confirm: "Cerrar informe", body: h("p", { class: "muted" }, "La evaluación pasará a «Informada». Podrás generar vistas previas todas las veces que quieras, pero este paso solo avanza el ciclo."), danger: false }))) return;
    try {
      const r = await api("POST", `/api/assessments/${d.id}/report`, { format: fmt.value, includeStates, finalize });
      last = { text: r.text, format: r.format };
      out.replaceChildren(h("p", { class: "muted" }, `${r.findings} hallazgo(s) incluidos.`), h("pre", { class: "report" }, r.text),
        h("div", { class: "row" }, h("button", { class: "btn", onclick: () => copyText(last.text) }, "Copiar"), h("button", { class: "btn", onclick: () => download(`informe-${d.id.slice(0, 8)}.${last.format === "json" ? "json" : "md"}`, last.text, last.format === "json" ? "application/json" : "text/markdown") }, "Descargar")));
      if (finalize) { toast("Informe cerrado."); ctx.go(`#/evaluaciones/${d.id}/informe`); }
    } catch (e) { toast(e.message, true); }
  };
  return h("div", { class: "stack" }, panel("Generar informe", h("div", { class: "body stack" },
    h("div", { class: "field" }, h("span", { class: "legend" }, "Incluir hallazgos"), states, h("span", { class: "hint" }, "Por defecto solo los confirmados.")),
    h("div", { class: "field" }, h("label", { for: "rfmt" }, "Formato"), fmt),
    h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => gen(false) }, "Vista previa"),
      ctx.can("finalize") ? h("button", { class: "btn", onclick: () => gen(true) }, "Cerrar informe") : null, pdfLink),
    h("p", { class: "hint" }, "El informe separa hechos observados de hipótesis, redacta datos sensibles e incluye el estado de la cadena de auditoría."))), out);
}
