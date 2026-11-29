import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Store } from "../src/store.js";
import { createServer } from "../src/server.js";
import { evaluateThreat, PREVENTION_GUIDES } from "../src/prevention.js";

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
