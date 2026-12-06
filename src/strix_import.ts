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

const RISKY_HIGH_PORTS = new Set([21, 23, 445, 3389, 5900, 6379, 9200, 11211, 27017]);
const RISKY_MED_PORTS = new Set([22, 25, 110, 143, 1433, 1521, 3306, 5432, 8080, 8443]);

const xmlAttr = (attrs: string, name: string): string => {
  const m = new RegExp(`\\b${name}=["']([^"']*)["']`, "i").exec(attrs);
  return m ? m[1] : "";
};

function parseNmapXml(xml: string, fallbackAsset: string): FindingPayload[] {
  const out: FindingPayload[] = [];
  const hostRe = /<host\b[^>]*>([\s\S]*?)<\/host>/gi;
  let hm: RegExpExecArray | null;
  while ((hm = hostRe.exec(xml))) {
    const hBody = hm[1];
    const addrM = /<address\b([^>]*addrtype=["']ipv[46]["'][^>]*)>/i.exec(hBody) ?? /<address\b([^>]*)>/i.exec(hBody);
    const ip = addrM ? xmlAttr(addrM[1], "addr") : "";
    const hostNameM = /<hostname\b([^>]*)>/i.exec(hBody);
    const hostname = hostNameM ? xmlAttr(hostNameM[1], "name") : "";
    const asset = ip || hostname || fallbackAsset;

    const portRe = /<port\b([^>]*)>([\s\S]*?)<\/port>/gi;
    let pm: RegExpExecArray | null;
    while ((pm = portRe.exec(hBody))) {
      const portId = Number(xmlAttr(pm[1], "portid"));
      const proto = xmlAttr(pm[1], "protocol") || "tcp";
      const pBody = pm[2];
      const stateM = /<state\b([^>]*)>/i.exec(pBody);
      const state = stateM ? xmlAttr(stateM[1], "state") : "";
      if (state !== "open") continue;

      const svcM = /<service\b([^>]*)>/i.exec(pBody);
      const svcName = svcM ? xmlAttr(svcM[1], "name") : "desconocido";
      const product = svcM ? xmlAttr(svcM[1], "product") : "";
      const version = svcM ? xmlAttr(svcM[1], "version") : "";
      const banner = [product, version].filter(Boolean).join(" ").trim();

      const scripts: string[] = [];
      const scrRe = /<script\b([^>]*)\/?>/gi;
      let sm: RegExpExecArray | null;
      while ((sm = scrRe.exec(pBody))) {
        const sid = xmlAttr(sm[1], "id");
        const sout = xmlAttr(sm[1], "output");
        if (sid) scripts.push(`${sid}: ${sout}`);
      }

      const sev: Sev = RISKY_HIGH_PORTS.has(portId) ? "high" : RISKY_MED_PORTS.has(portId) ? "medium" : "info";
      const cvss = DEFAULT_CVSS[sev];
      const title = `Puerto abierto ${portId}/${proto} (${svcName}${banner ? ` — ${banner}` : ""})`.slice(0, 180);
      const evLines = [
        `Host: ${asset}${hostname && hostname !== asset ? ` (${hostname})` : ""}`,
        `Servicio: ${svcName}${banner ? ` · Versión: ${banner}` : ""}`,
        ...scripts.slice(0, 5),
      ];
      out.push({
        title,
        asset,
        severity: sev,
        cvssScore: cvss.score,
        cvssVector: cvss.vector,
        confidence: "high",
        triage: "unverified",
        observedFacts: [`Nmap detectó el puerto ${portId}/${proto} en estado open (${svcName}${banner ? `, ${banner}` : ""}).`],
        riskHypotheses: ["Importado desde Nmap XML (confirmar en triaje si el servicio debe ser accesible)."],
        evidence: [{ description: "Salida Nmap XML (-oX)", redactedContent: evLines.join("\n").slice(0, 4000), reproSteps: [`nmap -sV -p ${portId} ${asset}`] }],
        businessImpact: sev === "high"
          ? "Servicio sensible o administrativo expuesto directamente; alto riesgo de acceso no autorizado o explotación."
          : "Superficie de red expuesta; verificar necesidad operativa y reglas de firewall.",
        recommendation: sev === "info"
          ? "Confirmar que el servicio esté actualizado y protegido por TLS/WAF si corresponde."
          : `Restringir el acceso al puerto ${portId}/${proto} mediante firewall/VPN solo a IPs autorizadas y deshabilitar servicios innecesarios.`,
      });
    }
  }
  if (!out.length) throw new Error("El archivo Nmap XML no contiene puertos en estado 'open'.");
  return out;
}

function mapNucleiItems(items: any[], fallbackAsset: string): FindingPayload[] {
  return items.map((n, idx) => {
    const info = n?.info ?? {};
    const sev = normSeverity(info?.severity ?? n?.severity);
    const cvss = DEFAULT_CVSS[sev];
    const title = String(info?.name ?? n?.["template-id"] ?? `Hallazgo Nuclei #${idx + 1}`).trim().slice(0, 180);
    const asset = String(n?.["matched-at"] ?? n?.host ?? fallbackAsset).trim().slice(0, 300);
    const desc = String(info?.description ?? `Coincidencia de plantilla Nuclei (${n?.["template-id"] ?? "sin-id"}).`).trim().slice(0, 1000);
    const extracted = Array.isArray(n?.["extracted-results"]) ? n["extracted-results"].join(", ") : "";
    const evParts = [
      n?.["template-id"] ? `Plantilla: ${n["template-id"]}` : "",
      n?.["matcher-name"] ? `Matcher: ${n["matcher-name"]}` : "",
      extracted ? `Extraído: ${extracted}` : "",
      n?.["curl-command"] ? `Comando:\n${n["curl-command"]}` : "",
    ].filter(Boolean);
    const reco = String(info?.remediation ?? "Revisar la coincidencia reportada por Nuclei, aplicar el parche o endurecimiento indicado y revalidar.").trim().slice(0, 1000);

    return {
      title,
      asset,
      severity: sev,
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      confidence: "high",
      triage: "unverified",
      observedFacts: [desc],
      riskHypotheses: ["Importado desde Nuclei JSONL (pendiente de verificación humana en triaje)."],
      evidence: [{ description: "Evidencia Nuclei (-jsonl)", redactedContent: (evParts.join("\n") || desc).slice(0, 4000), reproSteps: [] }],
      businessImpact: "Vulnerabilidad o exposición detectada por plantilla Nuclei; evaluar impacto según criticidad del activo.",
      recommendation: reco,
    };
  });
}

/**
 * Convierte la salida de herramientas de pentesting (Strix `vulnerabilities.json`,
 * `findings.sarif` SARIF 2.1.0, `nmap -oX` XML o `nuclei -jsonl` JSONL)
 * en hallazgos listos para validar contra el alcance y registrar con `createFinding`.
 */
export function parseStrixOrSarif(rawJson: string, fallbackAsset: string): FindingPayload[] {
  const trimmed = rawJson.trim();
  if (trimmed.startsWith("<") && /<nmaprun\b/i.test(trimmed)) {
    return parseNmapXml(trimmed, fallbackAsset);
  }

  let doc: any;
  try {
    doc = JSON.parse(trimmed);
  } catch {
    // Intentar Nuclei JSONL (una línea JSON por hallazgo)
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const parsedLines: any[] = [];
    for (const l of lines) {
      try {
        const obj = JSON.parse(l);
        if (obj && typeof obj === "object" && (obj["template-id"] || obj.info)) parsedLines.push(obj);
      } catch { /* ignorar líneas no JSON */ }
    }
    if (parsedLines.length) return mapNucleiItems(parsedLines, fallbackAsset);
    throw new Error("Formato no reconocido (esperado: Strix JSON, SARIF 2.1.0, Nmap XML -oX o Nuclei JSONL).");
  }

  if (Array.isArray(doc) && doc.length && (doc[0]?.["template-id"] || doc[0]?.info?.name)) {
    return mapNucleiItems(doc, fallbackAsset);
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
