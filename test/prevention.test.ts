import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Store } from "../src/store.js";
import { createServer } from "../src/server.js";
import { evaluateThreat, PREVENTION_GUIDES } from "../src/prevention.js";
import { computePostureScore, buildPostureReport, POSTURE_CONTROLS } from "../src/posture.js";
import { generateLookalikeDomains, checkTyposquatting, enrichIocs } from "../src/threat_intel.js";
import { containmentRules, buildIncidentReport, buildActionableTemplate } from "../src/incident.js";
import { blockIpsInCloudflare, testCloudflareZone, listCloudflareBlockRules, deleteCloudflareRule, isPublicBlockableIp } from "../src/cloudflare.js";
import { buildPayload } from "../src/alerts.js";
import { sha256 } from "../src/crypto.js";

const KEY = Buffer.from("prevent-key-prevent-key-12345678");

async function boot(role: "agent" | "authorizer" | "operator" | "analyst" | "auditor", store: Store) {
  const { server } = createServer({ store, role, actor: `${role}-prev` });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "t-prev", version: "1" });
  await Promise.all([server.connect(a), client.connect(b)]);
  const call = async (name: string, args: Record<string, unknown>) => {
    const r: any = await client.callTool({ name, arguments: args });
    return { isError: !!r.isError, data: JSON.parse(r.content[0].text) };
  };
  return { call };
}

test("Escudo Preventivo (URL): detecta suplantación de Bancolombia, typosquatting, Punycode y APK", () => {
  const phish = evaluateThreat("url_web", "https://bancolombia-seguridad.xyz/sucursal/desbloquear-clave");
  assert.ok(phish.riskLevel === "high" || phish.riskLevel === "critical", JSON.stringify(phish));
  assert.ok(phish.patterns.some((p) => /suplantación de Bancolombia/i.test(p.title)));
  assert.ok(phish.suggestedTypes.some((s) => s.type === "banking_financial_fraud"));

  const typo = evaluateThreat("url_web", "https://bancolomb1a.com/login");
  assert.ok(typo.patterns.some((p) => /typosquatting|suplantación/i.test(p.title)), JSON.stringify(typo.patterns));

  const idn = evaluateThreat("url_web", "https://xn--facebok-9za.com/verify");
  assert.ok(idn.patterns.some((p) => /Punycode/i.test(p.title)));

  const apk = evaluateThreat("url_web", "http://185.199.108.1/app-banco.apk");
  assert.equal(apk.riskLevel, "critical");
  assert.ok(apk.suggestedTypes.some((s) => s.type === "mobile_malware_spyware"));

  const safe = evaluateThreat("url_web", "https://www.bancolombia.com/personas");
  assert.equal(safe.riskLevel, "low");
});

test("Escudo Preventivo (Correo): detecta suplantación de marca, SPF/DMARC fallido, BEC y adjunto .html", () => {
  const raw = [
    "From: Seguridad Bancolombia <alertas@soporte-bancario.xyz>",
    "Return-Path: <bounce@envios-desconocidos.top>",
    "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail",
    "Subject: URGENTE: Cambio de cuenta bancaria y factura vencida",
    "",
    "Actualice su clave dinámica aquí: https://bancolombia-seguro.top/verificar y abra factura.html",
  ].join("\n");
  const res = evaluateThreat("email", raw);
  assert.equal(res.riskLevel, "critical");
  assert.ok(res.patterns.some((p) => /Bancolombia/i.test(p.title)));
  assert.ok(res.patterns.some((p) => /BEC/i.test(p.title)));
  assert.ok(res.patterns.some((p) => /adjunto/i.test(p.title)));
  assert.ok(res.suggestedTypes.some((s) => s.type === "bec_social_engineering"));
});

test("Escudo Preventivo (WhatsApp/SMS): detecta robo de código de 6 dígitos y estafa familiar con teléfono", () => {
  const msg = "Hola mamá cambié de número +57 300 555 0199, hazme un Nequi urgente y reenvíame el código de 6 dígitos que te llegó por error.";
  const res = evaluateThreat("whatsapp_sms", msg);
  assert.equal(res.riskLevel, "critical");
  assert.ok(res.iocs.phones?.some((p) => p.includes("300 555 0199")));
  assert.ok(res.suggestedTypes.some((s) => s.type === "whatsapp_account_takeover"));
  assert.ok(res.suggestedTypes.some((s) => s.type === "vishing_smishing"));
});

test("Escudo Preventivo (Llamada Vishing y Alerta Bancaria): detecta AnyDesk, OTP y SIM Swapping", () => {
  const call = evaluateThreat("call_vishing", "Llamaron de +57 310 555 0144 diciendo ser de Davivienda, pidieron instalar AnyDesk y dictar el código OTP por actualización de eSIM.");
  assert.equal(call.riskLevel, "critical");
  assert.ok(call.suggestedTypes.some((s) => s.type === "sim_swapping"));
  assert.ok(call.suggestedTypes.some((s) => s.type === "mobile_malware_spyware"));

  const bank = evaluateThreat("bank_fraud", "Transferencia no reconocida por $3.500.000 desde nuevo dispositivo en Nequi y el celular quedó sin señal (solo llamadas de emergencia).");
  assert.equal(bank.riskLevel, "critical");
  assert.ok(bank.suggestedTypes.some((s) => s.type === "banking_financial_fraud"));
  assert.ok(bank.suggestedTypes.some((s) => s.type === "sim_swapping"));
});

test("MCP threat_check y nuevas evidencias en incidentes funcionan end-to-end sobre Postgres/PGlite", async () => {
  const store = await Store.open("memory", KEY);
  const op = await boot("operator", store);
  const agent = await boot("agent", store);

  const check = await agent.call("threat_check", {
    category: "whatsapp_sms",
    content: "Hola cambié de número +57 301 555 0111, reenvíame el código de 6 dígitos de WhatsApp",
  });
  assert.equal(check.isError, false);
  assert.ok(check.data.score >= 70);

  const opened = await op.call("incident_open", {
    organization: "Cliente Demo",
    contactName: "Carlos",
    contactEmail: "carlos@demo.test",
    summary: "Intento de fraude bancario y smishing por WhatsApp",
    affectedAssets: ["Nequi", "WhatsApp"],
    types: ["banking_financial_fraud", "vishing_smishing"],
  });
  assert.equal(opened.isError, false);

  const ev = await agent.call("incident_evidence_analyze", {
    incidentId: opened.data.incidentId,
    kind: "sms_chat",
    description: "Mensaje recibido por WhatsApp",
    content: "Tu cuenta Nequi fue bloqueada, ingresa a https://nequi-verificacion.xyz/desbloquear",
  });
  assert.equal(ev.isError, false, JSON.stringify(ev));
  assert.ok(ev.data.suggestedTypes.some((s: any) => s.type === "banking_financial_fraud"));
  assert.ok(PREVENTION_GUIDES.length >= 6);
});

test("Fase 3 — Auditoría de Postura Preventiva: puntaje ponderado, persistencia en DB y reporte Markdown", async () => {
  const store = await Store.open("memory", KEY);
  const created = await store.createPreventionAudit({
    organization: "Jojama SAS",
    ownerName: "Hamilton",
    notes: "Evaluación inicial",
    controls: {
      email_dmarc: { status: "implemented" },
      email_mfa: { status: "partial" },
      wa_2fa: { status: "implemented" },
      sim_pin: { status: "na" },
    },
  }, "hamilton", "authorizer");
  assert.ok(created && created.id);

  const summary = computePostureScore(created.controls);
  assert.ok(summary.overallScore > 0 && summary.overallScore < 100);
  assert.equal(summary.byCategory.length, 6);
  assert.ok(POSTURE_CONTROLS.length >= 25);

  const report = buildPostureReport(created);
  assert.match(report, /Auditoría de Postura Preventiva — Jojama SAS/);
  assert.match(report, /Brechas prioritarias/);

  const updated = await store.updatePreventionAudit(created.id, {
    controls: { ...created.controls, bank_limits: { status: "implemented" } },
  }, "hamilton", "authorizer");
  assert.ok(updated);
  assert.ok(computePostureScore(updated.controls).overallScore > summary.overallScore);
});

test("Fase 3 y 4 — Typosquatting DNS, Threat Intel (URLhaus/RDAP/DNSBL) y contención DNS/Correo", async () => {
  const cands = generateLookalikeDomains("jojama.com");
  assert.ok(cands.some((c) => c.domain === "jojama.xyz"));
  assert.ok(cands.some((c) => c.domain === "jojama-seguridad.com"));

  const typoRes = await checkTyposquatting("jojama.com", {
    resolveDns: true,
    resolver: {
      resolve4: async (h) => (h === "jojama-seguridad.com" ? ["203.0.113.55"] : []),
      resolveMx: async (h) => (h === "jojama-seguridad.com" ? [{ exchange: "mail.jojama-seguridad.com", priority: 10 }] : []),
    },
  });
  assert.equal(typoRes.activeCount, 1);
  assert.equal(typoRes.findings[0].domain, "jojama-seguridad.com");
  assert.equal(typoRes.findings[0].risk, "high");

  const recentDate = new Date(Date.now() - 5 * 86_400_000).toISOString();
  const intel = await enrichIocs(
    { ips: ["203.0.113.9"], domains: ["phish-nuevo.xyz"], urls: ["https://phish-nuevo.xyz/login"] },
    {
      fetchImpl: (async (url: string) => {
        if (url.includes("urlhaus-api.abuse.ch/v1/url/")) {
          return new Response(JSON.stringify({ query_status: "ok", threat: "malware_download", url_status: "online" }), { status: 200 });
        }
        if (url.includes("rdap.org/domain/")) {
          return new Response(JSON.stringify({ events: [{ eventAction: "registration", eventDate: recentDate }] }), { status: 200 });
        }
        return new Response(JSON.stringify({ query_status: "no_results" }), { status: 200 });
      }) as typeof fetch,
      resolve4: async () => ["127.0.0.2"],
    },
  );
  assert.equal(intel.items.find((i) => i.kind === "url")?.verdict, "malicious");
  assert.equal(intel.items.find((i) => i.kind === "domain")?.verdict, "suspicious");
  assert.equal(intel.items.find((i) => i.kind === "ip")?.verdict, "malicious");

  const rules = containmentRules(["203.0.113.9"], ["phish-nuevo.xyz"], ["dns_blocklist", "mail_filter"], { emails: ["estafa@phish-nuevo.xyz"], phones: ["+57 300 555 0199"] });
  assert.match(rules["dns-blocklist.txt"], /0\.0\.0\.0 phish-nuevo\.xyz/);
  assert.match(rules["mail-filter-blocklist.txt"], /estafa@phish-nuevo\.xyz/);
  assert.match(rules["telefonos-bloqueo.txt"], /\+57 300 555 0199/);
});

test("Operación real de incidentes: severidad, edición, SHA-256 + patrones persistidos, bitácora y cartas accionables", async () => {
  const store = await Store.open("memory", KEY);
  const inc = await store.createIncident({
    organization: "Pendiente",
    contactName: "Ana",
    contactEmail: "ana@empresa.test",
    summary: "Ataque bancario con SIM swap",
    affectedAssets: ["Nequi"],
    severity: "critical",
  }, "ana");

  const updated = await store.updateIncidentDetails(inc.id, { organization: "Jojama SAS", severity: "high", affectedAssets: ["Nequi", "Línea móvil"] }, "ana", "authorizer");
  assert.equal(updated, true);

  const rawEv = "Transferencia no reconocida en Nequi y sin señal (+57 300 555 0199) https://nequi-verificacion.xyz/login";
  const hash = sha256(rawEv);
  await store.addIncidentEvidence(inc.id, {
    kind: "bank_alert",
    description: "Alerta SMS y captura",
    redactedContent: rawEv,
    iocs: { ips: [], domains: ["nequi-verificacion.xyz"], urls: ["https://nequi-verificacion.xyz/login"], hashes: [], emails: [], phones: ["+57 300 555 0199"] },
    patterns: [{ title: "Movimiento no autorizado", severity: "high", detail: "Bloqueo inmediato" }],
    contentSha256: hash,
  }, "ana");

  const act = await store.addIncidentAction(inc.id, {
    title: "Bloqueo de cuenta Nequi",
    category: "bank_operator",
    status: "in_progress",
    ticketRef: "RAD-998877",
    notes: "Llamada a línea de fraudes",
  }, "ana", "authorizer");
  assert.ok(act && act !== "CLOSED");

  const doneAct = await store.updateIncidentAction(inc.id, act.id, { status: "done" }, "ana", "authorizer");
  assert.equal(doneAct?.status, "done");

  const loaded = await store.getIncident(inc.id);
  assert.ok(loaded);
  assert.equal(loaded.incident.organization, "Jojama SAS");
  assert.equal(loaded.incident.severity, "high");
  assert.equal(loaded.evidence[0].contentSha256, hash);
  assert.equal(loaded.evidence[0].patterns.length, 1);
  assert.equal(loaded.actions.length, 1);

  const report = buildIncidentReport(loaded.incident, loaded.evidence, "markdown", [], loaded.actions);
  assert.match(report, new RegExp(hash));
  assert.match(report, /RAD-998877/);
  assert.match(report, /Movimiento no autorizado/);

  const takedown = buildActionableTemplate(loaded.incident, loaded.evidence, loaded.actions, "abuse_takedown");
  assert.match(takedown.text, /nequi-verificacion\.xyz/);
  assert.match(takedown.text, new RegExp(hash));

  const bankClaim = buildActionableTemplate(loaded.incident, loaded.evidence, loaded.actions, "bank_operator_claim");
  assert.match(bankClaim.text, /RAD-998877/);

  const legal = buildActionableTemplate(loaded.incident, loaded.evidence, loaded.actions, "csirt_legal");
  assert.match(legal.text, /CAI Virtual/);
  assert.match(legal.text, new RegExp(hash));
});

test("Cloudflare WAF: cifra token en Store, rechaza IPs privadas y bloquea IP pública vía API v4", async () => {
  assert.equal(isPublicBlockableIp("203.0.113.55"), true);
  assert.equal(isPublicBlockableIp("192.168.1.10"), false);
  assert.equal(isPublicBlockableIp("127.0.0.1"), false);

  const store = await Store.open("memory", KEY);
  await store.setCloudflareConfig({ enabled: true, zoneId: "023e105f4ecef8ad9ca31a8372d0c353", zoneName: "jojama.com", apiToken: "cf-secret-token-123456" }, "hamilton");
  const pub = await store.getCloudflareConfig();
  assert.equal(pub.enabled, true);
  assert.equal(pub.tokenLast4, "3456");
  const sec = await store.getCloudflareSecret();
  assert.equal(sec?.apiToken, "cf-secret-token-123456");

  const z = await testCloudflareZone({
    apiToken: "tok",
    zoneId: "023e105f4ecef8ad9ca31a8372d0c353",
    fetchImpl: (async () => new Response(JSON.stringify({ success: true, result: { name: "jojama.com" } }), { status: 200 })) as typeof fetch,
  });
  assert.equal(z.ok, true);
  assert.equal(z.zoneName, "jojama.com");

  const res = await blockIpsInCloudflare({
    apiToken: "tok",
    zoneId: "023e105f4ecef8ad9ca31a8372d0c353",
    ips: ["203.0.113.55", "10.0.0.5"],
    note: "Bloqueo de prueba",
    fetchImpl: (async () => new Response(JSON.stringify({ success: true, result: { id: "cf-rule-abc123" } }), { status: 200 })) as typeof fetch,
  });
  assert.equal(res[0].ok, true);
  assert.equal(res[0].ruleId, "cf-rule-abc123");
  assert.equal(res[1].ok, false);

  const listed = await listCloudflareBlockRules({
    apiToken: "tok",
    zoneId: "023e105f4ecef8ad9ca31a8372d0c353",
    fetchImpl: (async () => new Response(JSON.stringify({ success: true, result: [{ id: "r1", mode: "block", configuration: { target: "ip", value: "203.0.113.55" }, notes: "ESC" }] }), { status: 200 })) as typeof fetch,
  });
  assert.equal(listed.ok, true);
  assert.equal(listed.rules[0].value, "203.0.113.55");

  const del = await deleteCloudflareRule({
    apiToken: "tok",
    zoneId: "023e105f4ecef8ad9ca31a8372d0c353",
    ruleId: "r1",
    fetchImpl: (async () => new Response(JSON.stringify({ success: true }), { status: 200 })) as typeof fetch,
  });
  assert.equal(del.ok, true);
});

test("Configuración real: webhooks Slack/Discord y eliminación de fuentes de seguridad", async () => {
  const slack = buildPayload({ kind: "incident_open", title: "Incidente crítico", severity: "critical", asset: "api.jojama.com" }, "https://hooks.slack.com/services/T00/B00/XXX");
  assert.ok(typeof slack.text === "string" && slack.text.includes("Incidente crítico"));

  const discord = buildPayload({ kind: "finding", title: "SQLi", severity: "high" }, "https://discord.com/api/webhooks/123/abc");
  assert.ok(typeof discord.content === "string" && discord.content.includes("SQLi"));

  const store = await Store.open("memory", KEY);
  const src = await store.createSecurityIntegration({ name: "Fuente prueba", provider: "generic" }, "hamilton");
  const ok = await store.deleteSecurityIntegration(src.id, "hamilton");
  assert.equal(ok, true);
  assert.equal((await store.listSecurityIntegrations()).length, 0);
});
