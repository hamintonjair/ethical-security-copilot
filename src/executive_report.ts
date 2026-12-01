import type { Store } from "./store.js";
import { computePostureScore } from "./posture.js";

export interface ExecutiveSummary {
  organization: string | null;
  days: number;
  periodStart: string;
  generatedAt: string;
  availableOrganizations: string[];
  assessments: {
    total: number;
    inPeriod: number;
    byState: Record<string, number>;
    findings: {
      total: number;
      confirmed: number;
      bySeverity: Record<"critical" | "high" | "medium" | "low" | "info", number>;
    };
  };
  incidents: {
    total: number;
    inPeriod: number;
    open: number;
    contained: number;
    closed: number;
    bySeverity: Record<"critical" | "high" | "medium" | "low", number>;
    topTypes: Array<{ type: string; count: number }>;
    topIocs: Array<{ kind: string; value: string; count: number }>;
  };
  posture: {
    totalAudits: number;
    avgScore: number | null;
    latestScore: number | null;
    latestMaturity: string | null;
    latestOrg: string | null;
    openHighGaps: number;
  };
}

const sameOrg = (a?: string | null, b?: string | null) =>
  (a ?? "").trim().toLowerCase() === (b ?? "").trim().toLowerCase();

export async function buildExecutiveSummary(
  store: Store,
  opts: { organization?: string | null; days?: number } = {},
): Promise<ExecutiveSummary> {
  const days = Math.min(365, Math.max(1, Math.round(Number(opts.days ?? 30) || 30)));
  const org = opts.organization?.trim() || null;
  const now = Date.now();
  const cutoffMs = now - days * 86_400_000;
  const periodStart = new Date(cutoffMs).toISOString();
  const generatedAt = new Date(now).toISOString();

  const [allAssessments, allIncidents, allPosture] = await Promise.all([
    store.listAssessments(),
    store.listIncidents(),
    store.listPreventionAudits(),
  ]);

  const orgSet = new Set<string>();
  for (const a of allAssessments) if (a.organization?.trim()) orgSet.add(a.organization.trim());
  for (const i of allIncidents) if (i.organization?.trim()) orgSet.add(i.organization.trim());
  for (const p of allPosture) if (p.organization?.trim()) orgSet.add(p.organization.trim());
  const availableOrganizations = [...orgSet].sort((a, b) => a.localeCompare(b, "es"));

  const assessments = org ? allAssessments.filter((a) => sameOrg(a.organization, org)) : allAssessments;
  const incidents = org ? allIncidents.filter((i) => sameOrg(i.organization, org)) : allIncidents;
  const posture = org ? allPosture.filter((p) => sameOrg(p.organization, org)) : allPosture;

  // Evaluaciones y hallazgos
  const byState: Record<string, number> = {};
  let assInPeriod = 0;
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let totalFindings = 0, confirmedFindings = 0;

  for (const a of assessments) {
    byState[a.state] = (byState[a.state] ?? 0) + 1;
    if (Date.parse(a.createdAt) >= cutoffMs) assInPeriod++;
    const fs = await store.listFindings(a.id);
    for (const f of fs) {
      totalFindings++;
      if (f.data?.triage === "confirmed") {
        confirmedFindings++;
        const sev = f.data?.severity;
        if (sev && sev in bySeverity) bySeverity[sev as keyof typeof bySeverity]++;
      }
    }
  }

  // Incidentes, tipos y top IOCs
  let incInPeriod = 0, open = 0, contained = 0, closed = 0;
  const incSev = { critical: 0, high: 0, medium: 0, low: 0 };
  const typeCounts = new Map<string, number>();
  const iocCounts = new Map<string, { kind: string; value: string; count: number }>();

  for (const inc of incidents) {
    if (inc.status === "open") open++;
    else if (inc.status === "contained") contained++;
    else if (inc.status === "closed") closed++;
    const sev = (inc.severity ?? "medium") as keyof typeof incSev;
    if (sev in incSev) incSev[sev]++;
    const inWin = Date.parse(inc.createdAt) >= cutoffMs;
    if (inWin) incInPeriod++;
    for (const t of inc.types ?? []) typeCounts.set(t, (typeCounts.get(t) ?? 0) + 1);

    if (inWin || inc.status !== "closed") {
      const detail = await store.getIncident(inc.id);
      for (const ev of detail?.evidence ?? []) {
        for (const ip of ev.iocs?.ips ?? []) {
          const k = `ip:${ip}`;
          const cur = iocCounts.get(k) ?? { kind: "IP", value: ip, count: 0 };
          cur.count++; iocCounts.set(k, cur);
        }
        for (const dom of ev.iocs?.domains ?? []) {
          const k = `dom:${dom}`;
          const cur = iocCounts.get(k) ?? { kind: "Dominio", value: dom, count: 0 };
          cur.count++; iocCounts.set(k, cur);
        }
      }
    }
  }

  const topTypes = [...typeCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([type, count]) => ({ type, count }));

  const topIocs = [...iocCounts.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  // Postura preventiva
  const scored = posture.map((p) => ({ p, summary: computePostureScore(p.controls) }));
  const avgScore = scored.length
    ? Math.round(scored.reduce((s, x) => s + x.summary.overallScore, 0) / scored.length)
    : null;
  const latest = scored[0] ?? null;
  const openHighGaps = latest
    ? latest.summary.priorityGaps.filter((g) => g.priority === "critical" || g.priority === "high").length
    : 0;

  return {
    organization: org,
    days,
    periodStart,
    generatedAt,
    availableOrganizations,
    assessments: {
      total: assessments.length,
      inPeriod: assInPeriod,
      byState,
      findings: { total: totalFindings, confirmed: confirmedFindings, bySeverity },
    },
    incidents: {
      total: incidents.length,
      inPeriod: incInPeriod,
      open,
      contained,
      closed,
      bySeverity: incSev,
      topTypes,
      topIocs,
    },
    posture: {
      totalAudits: posture.length,
      avgScore,
      latestScore: latest ? latest.summary.overallScore : null,
      latestMaturity: latest ? latest.summary.maturityLevel : null,
      latestOrg: latest ? latest.p.organization : null,
      openHighGaps,
    },
  };
}

export function buildExecutiveReportMarkdown(s: ExecutiveSummary): string {
  const scopeTitle = s.organization ?? "Consolidado Global (todos los clientes)";
  const fmt = (iso: string) => new Date(iso).toLocaleDateString("es-CO", { year: "numeric", month: "short", day: "numeric" });
  const lines: string[] = [
    `# Reporte Ejecutivo de Seguridad — ${scopeTitle}`,
    "",
    `- **Periodo analizado:** últimos ${s.days} días (desde ${fmt(s.periodStart)} hasta ${fmt(s.generatedAt)})`,
    `- **Alcance:** ${s.organization ? `Cliente ${s.organization}` : `${s.availableOrganizations.length} organización(es) registradas`}`,
    "",
    "## 1. Resumen de Postura Preventiva",
    s.posture.totalAudits
      ? [
          `- **Auditorías registradas:** ${s.posture.totalAudits}`,
          `- **Puntaje promedio:** ${s.posture.avgScore}%`,
          `- **Última auditoría${s.posture.latestOrg ? ` (${s.posture.latestOrg})` : ""}:** ${s.posture.latestScore}% — Madurez **${s.posture.latestMaturity}**`,
          `- **Brechas críticas/altas pendientes:** ${s.posture.openHighGaps}`,
        ].join("\n")
      : "- Sin auditorías de postura preventiva registradas todavía.",
    "",
    "## 2. Respuesta a Incidentes",
    `- **Total histórico:** ${s.incidents.total} (${s.incidents.inPeriod} abiertos en los últimos ${s.days} días)`,
    `- **Estado actual:** ${s.incidents.open} abierto(s) · ${s.incidents.contained} contenido(s) · ${s.incidents.closed} cerrado(s)`,
    `- **Severidad:** Crítico ${s.incidents.bySeverity.critical} · Alto ${s.incidents.bySeverity.high} · Medio ${s.incidents.bySeverity.medium} · Bajo ${s.incidents.bySeverity.low}`,
  ];

  if (s.incidents.topTypes.length) {
    lines.push("", "### Vectores de ataque más frecuentes");
    for (const t of s.incidents.topTypes) lines.push(`- \`${t.type}\`: ${t.count} caso(s)`);
  }

  if (s.incidents.topIocs.length) {
    lines.push("", "### Indicadores de Compromiso (IOCs) recurrentes");
    for (const ioc of s.incidents.topIocs) lines.push(`- **${ioc.kind}** \`${ioc.value}\` (${ioc.count} mención/es)`);
  }

  lines.push(
    "",
    "## 3. Evaluaciones Autorizadas y Hallazgos",
    `- **Evaluaciones totales:** ${s.assessments.total} (${s.assessments.inPeriod} creadas en los últimos ${s.days} días)`,
    `- **Hallazgos confirmados:** ${s.assessments.findings.confirmed} de ${s.assessments.findings.total} registrados`,
    `- **Distribución por severidad (confirmados):** Crítico ${s.assessments.findings.bySeverity.critical} · Alto ${s.assessments.findings.bySeverity.high} · Medio ${s.assessments.findings.bySeverity.medium} · Bajo ${s.assessments.findings.bySeverity.low} · Info ${s.assessments.findings.bySeverity.info}`,
    "",
    "## 4. Recomendaciones Prioritarias",
  );

  const recs: string[] = [];
  if (s.incidents.open > 0) recs.push(`Atender y contener los **${s.incidents.open} incidente(s) abierto(s)** prioritariamente los de severidad Crítica/Alta.`);
  if (s.assessments.findings.bySeverity.critical + s.assessments.findings.bySeverity.high > 0) {
    recs.push(`Remediar los **${s.assessments.findings.bySeverity.critical + s.assessments.findings.bySeverity.high} hallazgo(s) confirmados Críticos/Altos** en evaluaciones.`);
  }
  if (s.posture.openHighGaps > 0) recs.push(`Cerrar las **${s.posture.openHighGaps} brecha(s) críticas/altas** detectadas en la última auditoría de postura preventiva.`);
  if (!recs.length) recs.push("Mantener monitoreo continuo, rotación periódica de credenciales y auditorías trimestrales de postura preventiva.");
  for (const r of recs) lines.push(`- ${r}`);

  return lines.join("\n");
}
