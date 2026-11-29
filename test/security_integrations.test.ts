import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { Store } from "../src/store.js";

test("fuente de eventos: firma HMAC, deduplicación, redacción y auditoría", async () => {
  const store = await Store.open("memory", Buffer.alloc(32, 7));
  try {
    const source = await store.createSecurityIntegration({ name: "EDR de prueba", provider: "generic" }, "admin");
    assert.equal(typeof source.secret, "string");
    assert.equal((await store.listSecurityIntegrations())[0].secretLast4, source.secret.slice(-4));
    assert.equal(JSON.stringify(await store.listSecurityIntegrations()).includes(source.secret), false);

    const timestamp = String(Math.floor(Date.now() / 1000));
    const event = {
      eventId: "external-1", observedAt: new Date().toISOString(), severity: "high", category: "suspicious_login",
      title: "Inicio sospechoso", asset: "persona@example.com", summary: "token: abcdefghijklmnop",
      data: { apiKey: "sensitive", location: "Bogota" },
    };
    const raw = JSON.stringify(event);
    const signature = "sha256=" + createHmac("sha256", source.secret).update(`${timestamp}.${raw}`).digest("hex");
    assert.deepEqual(await store.ingestSecurityEvent(source.id, timestamp, signature, raw, event), { status: "accepted", eventId: (await store.listSecurityEvents())[0].id, incidentId: null });
    assert.equal((await store.ingestSecurityEvent(source.id, timestamp, signature, raw, event)).status, "duplicate");
    const stored = (await store.listSecurityEvents())[0];
    assert.equal(stored.asset, "[REDACTED:EMAIL]");
    assert.equal(stored.summary.includes("abcdefghijklmnop"), false);
    assert.equal((await store.verifyAuditChain()).ok, true);

    assert.equal((await store.ingestSecurityEvent(source.id, timestamp, "sha256=" + "0".repeat(64), raw, event)).status, "invalid_signature");
    const old = String(Math.floor(Date.now() / 1000) - 600);
    const oldSig = "sha256=" + createHmac("sha256", source.secret).update(`${old}.${raw}`).digest("hex");
    assert.equal((await store.ingestSecurityEvent(source.id, old, oldSig, raw, event)).status, "invalid_timestamp");
  } finally { await store.close(); }
});

test("motor de correlación: una señal aislada no abre incidente, varias señales coherentes sí", async () => {
  const store = await Store.open("memory", Buffer.alloc(32, 9));
  try {
    const source = await store.createSecurityIntegration({ name: "Wazuh de prueba", provider: "wazuh", organization: "Cliente de prueba S.A.S", contactName: "Ana Pérez", contactEmail: "ana@cliente.test" }, "admin");
    const send = async (severity: string, eventId: string, asset = "host-01") => {
      const timestamp = String(Math.floor(Date.now() / 1000));
      const event = { eventId, observedAt: new Date().toISOString(), severity, category: "intrusion", title: `Alerta ${eventId}`, asset, summary: "detalle de la alerta" };
      const raw = JSON.stringify(event);
      const signature = "sha256=" + createHmac("sha256", source.secret).update(`${timestamp}.${raw}`).digest("hex");
      return store.ingestSecurityEvent(source.id, timestamp, signature, raw, event);
    };

    // Una sola señal alta: todavía es ruido (se necesitan 2+ altas, o 4+ medias, o 1 crítica), no se abre nada.
    const r1 = await send("high", "h-1");
    assert.equal(r1.status, "accepted");
    assert.equal(r1.status === "accepted" ? r1.incidentId : undefined, null);
    assert.equal((await store.listIncidents()).length, 0);

    // Segunda señal alta sobre el mismo activo: ya son 2 señales "high+" -> dispara la correlación.
    const r2 = await send("high", "h-2");
    assert.equal(r2.status, "accepted");
    const incidentId = r2.status === "accepted" ? r2.incidentId : null;
    assert.ok(incidentId);
    const incidents = await store.listIncidents();
    assert.equal(incidents.length, 1);
    assert.equal(incidents[0].source, "correlation");
    assert.equal(incidents[0].organization, "Cliente de prueba S.A.S");
    assert.equal(incidents[0].contactEmail, "ana@cliente.test");
    assert.equal(incidents[0].affectedAssets[0], "host-01");

    const detail = await store.getIncident(incidents[0].id);
    assert.ok(detail);
    assert.equal(detail!.evidence.length, 2); // las dos señales ya correlacionadas quedaron como evidencia
    assert.ok(detail!.evidence.every((e: any) => e.kind === "security_event"));

    // Una tercera señal sobre el MISMO activo mientras el incidente sigue abierto: se adjunta al mismo, no crea otro.
    const r3 = await send("high", "h-3");
    assert.equal(r3.status === "accepted" ? r3.incidentId : null, incidentId);
    assert.equal((await store.listIncidents()).length, 1);
    const detail2 = await store.getIncident(incidents[0].id);
    assert.equal(detail2!.evidence.length, 3);

    // Una señal sobre OTRO activo no toca el incidente existente ni abre uno nuevo por sí sola.
    const r4 = await send("medium", "m-2", "host-02");
    assert.equal(r4.status === "accepted" ? r4.incidentId : undefined, null);
    assert.equal((await store.listIncidents()).length, 1);

    // Atribución editable después de crear la fuente.
    assert.equal(await store.setSecurityIntegrationAttribution(source.id, { organization: "Cliente renombrado", contactName: null, contactEmail: null }, "admin"), true);
    assert.equal((await store.listSecurityIntegrations())[0].organization, "Cliente renombrado");
  } finally { await store.close(); }
});

test("motor de correlación: una sola alerta crítica abre incidente de inmediato, sin atribución queda marcado como pendiente", async () => {
  const store = await Store.open("memory", Buffer.alloc(32, 11));
  try {
    const source = await store.createSecurityIntegration({ name: "Fuente sin cliente asignado", provider: "generic" }, "admin");
    const timestamp = String(Math.floor(Date.now() / 1000));
    const event = { eventId: "crit-1", observedAt: new Date().toISOString(), severity: "critical", category: "ransomware", title: "Cifrado masivo detectado", asset: "fileserver-01", summary: "actividad de cifrado masivo" };
    const raw = JSON.stringify(event);
    const signature = "sha256=" + createHmac("sha256", source.secret).update(`${timestamp}.${raw}`).digest("hex");
    const r = await store.ingestSecurityEvent(source.id, timestamp, signature, raw, event);
    assert.ok(r.incidentId);
    const incidents = await store.listIncidents();
    assert.equal(incidents.length, 1);
    assert.equal(incidents[0].organization.startsWith("Fuente sin atribuir"), true);
    assert.equal(incidents[0].contactName, "Pendiente de asignar");
  } finally { await store.close(); }
});
