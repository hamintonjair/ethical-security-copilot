import type { z } from "zod";
import type { FindingInput } from "./schemas.js";

type FindingPayload = Omit<z.infer<typeof FindingInput>, "assessmentId">;
type Sev = "info" | "low" | "medium" | "high" | "critical";

const DEFAULT_CVSS: Record<Sev, { score: number; vector: string }> = {
  critical: { score: 9.2, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N" },
  high: { score: 7.5, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" },
  medium: { score: 5.3, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" },
  low: { score: 3.1, vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N" },
  info: { score: 0, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N" },
};

function normSeverity(raw: unknown, scoreHint?: number): Sev {
  if (typeof scoreHint === "number" && !Number.isNaN(scoreHint)) {
    if (scoreHint >= 9) return "critical";
    if (scoreHint >= 7) return "high";
    if (scoreHint >= 4) return "medium";
    if (scoreHint > 0) return "low";
  }
  const s = String(raw ?? "").trim().toLowerCase();
  if (["critical", "critico", "crítico"].includes(s)) return "critical";
  if (["high", "alto", "alta", "error"].includes(s)) return "high";
  if (["medium", "medio", "media", "warning", "moderate"].includes(s)) return "medium";
  if (["low", "bajo", "baja", "note"].includes(s)) return "low";
  if (["info", "informational", "none"].includes(s)) return "info";
  return "medium";
}

function asLines(v: unknown, fallback: string): string[] {
  if (Array.isArray(v)) {
    const out = v.map((x) => String(x ?? "").trim()).filter(Boolean);
    if (out.length) return out.slice(0, 10);
  }
  if (typeof v === "string" && v.trim()) {
    const out = v.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (out.length) return out.slice(0, 10);
  }
  return [fallback];
}

/**
 * Convierte la salida de Strix (`vulnerabilities.json` o `findings.sarif` SARIF 2.1.0)
 * en hallazgos listos para validar contra el alcance y registrar con `createFinding`.
 */
export function parseStrixOrSarif(rawJson: string, fallbackAsset: string): FindingPayload[] {
  let doc: any;
  try {
    doc = JSON.parse(rawJson);
  } catch {
    throw new Error("El archivo no es JSON válido.");
  }

  // 1. Formato SARIF 2.1.0 (findings.sarif)
  if (doc && typeof doc === "object" && Array.isArray(doc.runs)) {
    const out: FindingPayload[] = [];
    for (const run of doc.runs) {
      const rules = new Map<string, any>();
      for (const r of run?.tool?.driver?.rules ?? []) {
        if (r?.id) rules.set(String(r.id), r);
      }
      for (const res of run?.results ?? []) {
        const rule = res?.ruleId ? rules.get(String(res.ruleId)) : undefined;
        const secScore = Number(res?.properties?.["security-severity"] ?? rule?.properties?.["security-severity"]);
        const sev = normSeverity(res?.level ?? rule?.defaultConfiguration?.level, Number.isFinite(secScore) ? secScore : undefined);
        const cvss = DEFAULT_CVSS[sev];
        const msg = String(res?.message?.text ?? rule?.shortDescription?.text ?? res?.ruleId ?? "Hallazgo importado (SARIF)").trim();
        const uri = res?.locations?.[0]?.physicalLocation?.artifactLocation?.uri;
        const line = res?.locations?.[0]?.physicalLocation?.region?.startLine;
        const snippet = res?.locations?.[0]?.physicalLocation?.region?.snippet?.text;
        const asset = String(uri && /^https?:\/\/|^\d{1,3}(?:\.\d{1,3}){3}/.test(String(uri)) ? uri : fallbackAsset).trim();
        const title = String(rule?.shortDescription?.text ?? res?.ruleId ?? msg).slice(0, 180);
        const evText = [uri ? `Ubicación: ${uri}${line ? `:${line}` : ""}` : "", snippet ? `Fragmento:\n${snippet}` : "", msg].filter(Boolean).join("\n\n");
        const reco = String(rule?.help?.text ?? rule?.fullDescription?.text ?? "Revisar la ubicación reportada, validar el flujo afectado y aplicar el parche correspondiente.").slice(0, 1000);

        out.push({
          title,
          asset,
          severity: sev,
          cvssScore: Number.isFinite(secScore) ? Math.min(10, Math.max(0, secScore)) : cvss.score,
          cvssVector: cvss.vector,
          confidence: "medium",
          triage: "unverified",
          observedFacts: [msg.slice(0, 1000)],
          riskHypotheses: ["Importado automáticamente desde reporte SARIF (pendiente de verificación humana en triaje)."],
          evidence: [{ description: "Evidencia SARIF 2.1.0", redactedContent: evText.slice(0, 4000), reproSteps: [] }],
          businessImpact: "Riesgo técnico detectado por análisis automatizado; validar impacto según exposición del activo.",
          recommendation: reco,
        });
      }
    }
    if (!out.length) throw new Error("El archivo SARIF no contiene resultados en runs[].results.");
    return out;
  }

  // 2. Formato Strix vulnerabilities.json (array directo o { vulnerabilities: [...] })
  const items: any[] = Array.isArray(doc)
    ? doc
    : Array.isArray(doc?.vulnerabilities)
      ? doc.vulnerabilities
      : Array.isArray(doc?.findings)
        ? doc.findings
        : [];

  if (!items.length) {
    throw new Error("No se encontraron vulnerabilidades en el JSON (esperado: arreglo Strix vulnerabilities.json o SARIF 2.1.0).");
  }

  return items.map((v, idx) => {
    const scoreRaw = Number(v?.cvssScore ?? v?.cvss_score ?? v?.cvss);
    const sev = normSeverity(v?.severity ?? v?.risk, Number.isFinite(scoreRaw) ? scoreRaw : undefined);
    const cvss = DEFAULT_CVSS[sev];
    const title = String(v?.title ?? v?.name ?? v?.vulnerability ?? `Vulnerabilidad Strix #${idx + 1}`).trim().slice(0, 180);
    const rawAsset = v?.asset ?? v?.target ?? v?.url ?? v?.endpoint ?? "";
    const asset = String(rawAsset && String(rawAsset).trim() ? rawAsset : fallbackAsset).trim().slice(0, 300);
    const desc = String(v?.description ?? v?.summary ?? v?.details ?? title).trim().slice(0, 1000);
    const poc = String(v?.poc ?? v?.proof_of_concept ?? v?.evidence ?? v?.payload ?? desc).trim().slice(0, 4000);
    const repro = asLines(v?.reproSteps ?? v?.reproduction_steps ?? v?.steps, "Revisar PoC adjunta en la evidencia.");
    const impact = String(v?.businessImpact ?? v?.impact ?? "Riesgo reportado por Strix; validar impacto de negocio durante el triaje.").trim().slice(0, 1000);
    const reco = String(v?.recommendation ?? v?.remediation ?? v?.fix ?? v?.patch ?? "Aplicar remediación recomendada y volver a validar.").trim().slice(0, 1000);

    return {
      title,
      asset,
      severity: sev,
      cvssScore: Number.isFinite(scoreRaw) ? Math.min(10, Math.max(0, scoreRaw)) : cvss.score,
      cvssVector: String(v?.cvssVector ?? v?.cvss_vector ?? cvss.vector),
      confidence: v?.poc || v?.proof_of_concept ? "high" : "medium",
      triage: "unverified",
      observedFacts: asLines(v?.observedFacts ?? desc, title),
      riskHypotheses: ["Importado desde Strix (pendiente de confirmación en triaje)."],
      evidence: [{ description: "Prueba de concepto / evidencia Strix", redactedContent: poc, reproSteps: repro }],
      businessImpact: impact,
      recommendation: reco,
    };
  });
}
