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
  const [d, list, incidents, postureAudits] = await Promise.all([
    api("GET", "/api/dashboard"),
    api("GET", "/api/assessments"),
    api("GET", "/api/incidents").catch(() => []),
    api("GET", "/api/prevention/audits").catch(() => []),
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
