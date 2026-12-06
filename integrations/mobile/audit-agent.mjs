#!/usr/bin/env node
/**
 * Agente de referencia Perfil A (Root / Laboratorio) — Política Zero-Content.
 * Recolecta únicamente metadatos técnicos (SO, SELinux, paquetes, firmas, CAs de usuario)
 * y transmite con Authorization: Bearer + X-Timestamp + X-Signature (HMAC-SHA256).
 *
 * Uso:
 *   node audit-agent.mjs --url https://tu-servidor.onrender.com --enroll <ONE_TIME_TOKEN> --config ./device.json
 *   node audit-agent.mjs --url https://tu-servidor.onrender.com --config ./device.json
 */
import { createHmac } from "node:crypto";
import { execSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const arg = (k) => { const i = args.indexOf(k); return i !== -1 ? args[i + 1] : undefined; };
const baseUrl = (arg("--url") || process.env.ESC_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const cfgPath = arg("--config") || "./esc-mobile-device.json";
const enrollTok = arg("--enroll");

const sh = (cmd) => { try { return execSync(cmd, { encoding: "utf8", timeout: 5000 }).trim(); } catch { return ""; } };

if (enrollTok) {
  const res = await fetch(`${baseUrl}/api/devices/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: enrollTok }),
  });
  const data = await res.json();
  if (!res.ok) { console.error("Error de enrolamiento:", data); process.exit(1); }
  writeFileSync(cfgPath, JSON.stringify(data, null, 2), { mode: 0o600 });
  console.log("Enrolado correctamente:", data.device_id, "→ guardado en", cfgPath);
  process.exit(0);
}

if (!existsSync(cfgPath)) { console.error("Falta configuración. Ejecuta primero con --enroll <TOKEN>."); process.exit(1); }
const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));

// Recolector Zero-Content (solo metadatos técnicos; nunca lee SMS, llamadas ni /data/data/*/databases)
const osVer = sh("getprop ro.build.version.release") || process.platform;
const patch = sh("getprop ro.build.version.security_patch") || "";
const selinux = sh("getenforce") || "Enforcing";
const adbTcp = sh("getprop service.adb.tcp.port") !== "" && sh("getprop service.adb.tcp.port") !== "-1";
const userCas = sh("ls /data/misc/user/0/cacerts-added 2>/dev/null | wc -l");
const magisk = sh("ls /data/adb/modules 2>/dev/null").split(/\r?\n/).filter(Boolean);

const payload = {
  schema_version: "1.1.0",
  device_id: cfg.device_id,
  telemetry_source: "agent_root",
  timestamp_utc: new Date().toISOString(),
  telemetry_type: "snapshot",
  posture: {
    os_version: osVer,
    security_patch: patch || undefined,
    selinux_status: selinux,
    adb_tcp_enabled: adbTcp,
    magisk_modules: magisk,
    user_ca_certs_count: Number(userCas) || 0,
  },
  network_context: {},
  events: [],
};

const rawBody = JSON.stringify(payload);
const ts = new Date().toISOString();
const sig = createHmac("sha256", cfg.hmac_secret_key).update(ts + rawBody).digest("hex");

const res = await fetch(`${baseUrl}/api/ingest/device`, {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    Authorization: `Bearer ${cfg.device_token}`,
    "X-Timestamp": ts,
    "X-Signature": sig,
  },
  body: rawBody,
});
const out = await res.json();
console.log("Respuesta ingesta:", res.status, JSON.stringify(out, null, 2));
