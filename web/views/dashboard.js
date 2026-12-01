import { h, api, panel, empty, seal, stateSeal, fmtDate, STATE } from "../lib.js";
import { actionLabel, plansTable } from "./shared.js";

const INC_SEV = { low: "Bajo", medium: "Medio", high: "Alto", critical: "Crítico" };
const INC_SEV_TONE = { low: "mute", medium: "warn", high: "bad", critical: "bad" };
const SEV_WEIGHT = { critical: 4, high: 3, medium: 2, low: 1 };
const INC_STATUS = { open: "Abierto", contained: "Contenido", closed: "Cerrado" };
const INC_STATUS_TONE = { open: "warn", contained: "ok", closed: "mute" };
const MATURITY_TONE = { Sólido: "ok", Intermedio: "warn", Básico: "warn", Crítico: "bad" };

export async function dashboardView(ctx) {
  const reload = () => ctx.go("#/");
  const [d, list, incidents, postureAudits, execInit] = await Promise.all([
    api("GET", "/api/dashboard"),
    api("GET", "/api/assessments"),
    api("GET", "/api/incidents").catch(() => []),
    api("GET", "/api/prevention/audits").catch(() => []),
    api("GET", "/api/reports/executive?days=30").catch(() => null),
  ]);

  const names = new Map(list.map((a) => [a.id, a.name]));
  const order = Object.keys(STATE);
  const counts = order.filter((s) => d.counts[s]);

  const activeIncidents = incidents
    .filter((i) => i.status !== "closed")
    .sort((a, b) => (SEV_WEIGHT[b.severity ?? "medium"] ?? 0) - (SEV_WEIGHT[a.severity ?? "medium"] ?? 0));
  const criticalOrHigh = activeIncidents.filter((i) => ["critical", "high"].includes(i.severity ?? "medium")).length;

  const avgPosture = postureAudits.length
    ? Math.round(postureAudits.reduce((sum, a) => sum + (a.summary?.overallScore ?? 0), 0) / postureAudits.length)
    : null;
  const lowPostureCount = postureAudits.filter((a) => (a.summary?.overallScore ?? 0) < 60).length;

  const kpis = h("div", { class: "grid2" },
    panel("Incidentes activos", h("div", { class: "body stack" },
      h("div", { class: "row" },
        h("h2", {}, String(activeIncidents.length)),
        criticalOrHigh ? seal(`${criticalOrHigh} crítico/alto`, "bad") : seal("Sin críticos abiertos", "ok")
      ),
      h("p", { class: "muted" }, activeIncidents.length
        ? "Casos abiertos o en contención con seguimiento forense y bitácora de radicados."
        : "No hay ataques activos registrados en este momento.")
    ), h("a", { href: "#/incidentes" }, "Abrir incidentes")),
    panel("Postura preventiva", h("div", { class: "body stack" },
      h("div", { class: "row" },
        h("h2", {}, avgPosture !== null ? `${avgPosture}%` : "—"),
        avgPosture !== null
          ? seal(lowPostureCount ? `${lowPostureCount} con brechas altas` : "Blindaje estable", lowPostureCount ? "warn" : "ok")
          : seal("Sin auditorías", "mute")
      ),
      h("p", { class: "muted" }, postureAudits.length
        ? `Promedio de ${postureAudits.length} auditoría(s) de endurecimiento (correo, web, banca, WhatsApp, redes, SIM).`
        : "Crea tu primera auditoría en Escudo Preventivo para medir el blindaje real.")
    ), h("a", { href: "#/prevencion" }, "Escudo Preventivo"))
  );

  let execState = { org: ctx.me?.user?.organization ?? "", days: 30, data: execInit };
  const execBody = h("div", { class: "body stack" });
  const renderExec = () => {
    const s = execState.data;
    if (!s) { execBody.replaceChildren(h("p", { class: "muted" }, "No se pudo cargar el resumen ejecutivo.")); return; }
    const isGlobal = !ctx.me?.user?.organization;
    const orgSel = isGlobal
      ? h("select", { onchange: async (e) => { execState.org = e.target.value; await refreshExec(); } },
          h("option", { value: "", selected: !execState.org }, "Consolidado global (todos los clientes)"),
          ...(s.availableOrganizations ?? []).map((o) => h("option", { value: o, selected: execState.org === o }, o)))
      : h("strong", {}, ctx.me.user.organization);
    const daysSel = h("select", { onchange: async (e) => { execState.days = Number(e.target.value) || 30; await refreshExec(); } },
      [["30", "Últimos 30 días"], ["90", "Últimos 90 días"], ["365", "Último año"]].map(([val, lbl]) =>
        h("option", { value: val, selected: String(execState.days) === val }, lbl)));
    const q = new URLSearchParams({ days: String(execState.days), format: "pdf" });
    if (execState.org) q.set("organization", execState.org);
    const pdfHref = `/api/reports/executive?${q.toString()}`;
    execBody.replaceChildren(
      h("div", { class: "row" },
        h("label", {}, "Cliente: ", orgSel),
        h("label", {}, "Periodo: ", daysSel),
        h("a", { class: "btn primary small", href: pdfHref, target: "_blank" }, "Descargar PDF ejecutivo")),
      h("dl", { class: "facts" },
        h("dt", {}, "Incidentes (periodo / total)"), h("dd", {}, `${s.incidents.inPeriod} / ${s.incidents.total} (${s.incidents.open} abiertos, ${s.incidents.contained} contenidos)`),
        h("dt", {}, "Hallazgos confirmados"), h("dd", {}, `${s.assessments.findings.confirmed} de ${s.assessments.findings.total} (Críticos: ${s.assessments.findings.bySeverity.critical}, Altos: ${s.assessments.findings.bySeverity.high})`),
        h("dt", {}, "Postura preventiva"), h("dd", {}, s.posture.latestScore !== null ? `${s.posture.latestScore}% (${s.posture.latestMaturity}) · ${s.posture.openHighGaps} brecha(s) crítica/alta` : "Sin auditorías"),
        h("dt", {}, "IOCs recurrentes"), h("dd", {}, s.incidents.topIocs.length ? s.incidents.topIocs.slice(0, 4).map((x) => `${x.kind}: ${x.value} (${x.count})`).join(", ") : "Ninguno en el periodo")));
  };
  const refreshExec = async () => {
    const q = new URLSearchParams({ days: String(execState.days) });
    if (execState.org) q.set("organization", execState.org);
    execState.data = await api("GET", `/api/reports/executive?${q.toString()}`);
    renderExec();
  };
  renderExec();

  const node = h("div", { class: "stack" },
    h("div", { class: "page-head" },
      h("div", {},
        h("h1", {}, "Panel de Operaciones"),
        h("p", {}, d.killSwitch.active
          ? "Todo está detenido. Nada se ejecuta hasta que un autorizador libere el kill switch."
          : "Centro de mando en tiempo real: amenazas activas, blindaje preventivo, aprobaciones y auditoría encadenada.")
      ),
      h("div", { class: "row" },
        h("a", { class: "btn primary", href: "#/prevencion" }, "Verificar amenaza"),
        h("a", { class: "btn", href: "#/incidentes" }, "Gestionar incidentes"),
        ctx.can("createAssessment") ? h("a", { class: "btn", href: "#/evaluaciones/nueva" }, "Nueva evaluación") : null
      )
    ),
    kpis,
    panel("Reporte ejecutivo por cliente", execBody),
    panel(`Incidentes activos (${activeIncidents.length})`,
      activeIncidents.length
        ? h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Organización", "Severidad", "Estado", "Resumen", "Actividad"].map((t) => h("th", {}, t)))),
            h("tbody", {}, activeIncidents.slice(0, 8).map((i) =>
              h("tr", {},
                h("td", {}, h("a", { href: `#/incidentes/${i.id}` }, i.organization), i.source === "correlation" ? h("span", {}, " ", seal("Auto-correlado", "mute")) : null),
                h("td", {}, seal(INC_SEV[i.severity ?? "medium"] ?? "Medio", INC_SEV_TONE[i.severity ?? "medium"] ?? "warn")),
                h("td", {}, seal(INC_STATUS[i.status] ?? i.status, INC_STATUS_TONE[i.status] ?? "mute")),
                h("td", {}, i.summary.slice(0, 72)),
                h("td", {}, `${i.evidenceCount} ev. · ${i.actionCount ?? 0} acc.`)
              )
            ))
          ))
        : empty("Sin incidentes activos", "Cuando detectes un ataque real o una alerta de Wazuh/webhook se correlacione, aparecerá aquí con prioridad inmediata."),
      h("a", { href: "#/incidentes" }, "Ver todos")),
    panel("Planes esperando aprobación",
      d.pendingPlans.length ? plansTable(d.pendingPlans, { canDecide: ctx.can("decidePlan"), nameOf: (id) => names.get(id), reload, showAssessment: true })
        : empty("Nada pendiente", "No hay planes esperando una decisión.")),
    postureAudits.length
      ? panel("Postura preventiva por cliente",
          h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Organización", "Responsable", "Nivel de blindaje", "Actualizado", ""].map((t) => h("th", {}, t)))),
            h("tbody", {}, postureAudits.slice(0, 6).map((a) =>
              h("tr", {},
                h("td", {}, h("strong", {}, a.organization)),
                h("td", {}, a.ownerName),
                h("td", {}, seal(`${a.summary.overallScore}% · ${a.summary.maturityLevel}`, MATURITY_TONE[a.summary.maturityLevel] ?? "mute")),
                h("td", {}, fmtDate(a.updatedAt)),
                h("td", {}, h("a", { class: "btn small", href: `/api/prevention/audits/${a.id}/report?format=pdf`, target: "_blank" }, "PDF"))
              )
            ))
          )),
          h("a", { href: "#/prevencion" }, "Gestionar postura"))
      : null,
    h("div", { class: "grid2" },
      panel("Evaluaciones técnicas", counts.length
        ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, counts.map((s) => h("tr", {}, h("td", {}, stateSeal(s)), h("td", {}, String(d.counts[s])))))))
        : empty("Aún no hay evaluaciones", ctx.can("createAssessment") ? "Crea la primera para empezar." : "Un autorizador debe crear la primera.",
            ctx.can("createAssessment") ? h("a", { class: "btn primary", href: "#/evaluaciones/nueva" }, "Nueva evaluación") : null),
        h("a", { href: "#/evaluaciones" }, "Ver todas")),
      panel("Registro de auditoría", h("div", { class: "body" }, h("p", {}, `${d.auditTotal} registros encadenados por hash.`),
        ctx.can("audit") ? h("p", {}, h("a", { href: "#/auditoria" }, "Abrir el libro y verificar la cadena")) : h("p", { class: "muted" }, "Tu rol no accede al libro de auditoría.")))),
    ctx.can("audit") ? panel("Actividad reciente", d.recentAudit.length
      ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Cuándo"), h("th", {}, "Quién"), h("th", {}, "Qué"))),
          h("tbody", {}, d.recentAudit.map((r) => h("tr", {}, h("td", {}, fmtDate(r.ts)), h("td", {}, r.actor), h("td", {}, actionLabel(r.action)))))))
      : empty("Sin actividad todavía")) : null
  );
  return { crumb: "Panel", title: "Panel", node };
}
