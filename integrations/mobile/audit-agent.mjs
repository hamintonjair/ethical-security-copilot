#!/usr/bin/env node
/**
 * Agente CLI de referencia (Perfil A Root/Android o estación de laboratorio) — Política Zero-Content.
 * Enrola el dispositivo y envía inmediatamente el primer reporte firmado con HMAC-SHA256
 * (sin usar process.exit abrupto para evitar el fallo UV_HANDLE_CLOSING de Node 24 en Windows).
 *
 * Uso:
 *   node integrations/mobile/audit-agent.mjs --url https://ethical-security-copilot.onrender.com --enroll <ONE_TIME_TOKEN>
 *   node integrations/mobile/audit-agent.mjs --url https://ethical-security-copilot.onrender.com
 */
import { createHmac } from "node:crypto";
import { execSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";

const args = process.argv.slice(2);
const arg = (k) => { const i = args.indexOf(k); return i !== -1 ? args[i + 1] : undefined; };
const baseUrl = (arg("--url") || process.env.ESC_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const cfgPath = arg("--config") || "./esc-mobile-device.json";
const enrollTok = arg("--enroll");

const sh = (cmd) => { try { return execSync(cmd, { encoding: "utf8", timeout: 4000, stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return ""; } };

async function main() {
  let cfg;
  let isFirstBaseline = false;

  if (enrollTok) {
    const res = await fetch(`${baseUrl}/api/devices/enroll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: enrollTok }),
    });
    const data = await res.json();
    if (!res.ok) {
      console.error("Error de enrolamiento:", data.message || JSON.stringify(data));
      process.exitCode = 1;
      return;
    }
    writeFileSync(cfgPath, JSON.stringify(data, null, 2), { mode: 0o600 });
    console.log(`✓ Enrolado correctamente: ${data.device_id} → guardado en ${cfgPath}`);
    cfg = data;
    isFirstBaseline = true;
  } else {
    if (!existsSync(cfgPath)) {
      console.error("Falta configuración. Ejecuta primero con --enroll <TOKEN>.");
      process.exitCode = 1;
      return;
    }
    cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
  }

  // Recolector Zero-Content (Android vía getprop/getenforce si existe, o metadatos OS en PC/Lab)
  const isWin = process.platform === "win32";
  const androidVer = isWin ? "" : sh("getprop ro.build.version.release");
  const androidModel = isWin ? "" : sh("getprop ro.product.model");
  const osVer = androidVer ? `Android ${androidVer}` : `${os.type()} ${os.release()}`;
  const model = androidModel || `${os.hostname()} (${os.cpus()[0]?.model?.trim() || os.arch()})`;
  const patch = isWin ? "" : sh("getprop ro.build.version.security_patch");
  const selinux = isWin ? "N/A (Host Lab)" : (sh("getenforce") || "Enforcing");
  const adbPort = isWin ? "" : sh("getprop service.adb.tcp.port");
  const adbTcp = adbPort !== "" && adbPort !== "-1";
  const userCas = isWin ? 0 : (Number(sh("ls /data/misc/user/0/cacerts-added 2>/dev/null | wc -l")) || 0);
  const magisk = isWin ? [] : sh("ls /data/adb/modules 2>/dev/null").split(/\r?\n/).filter(Boolean);

  const payload = {
    schema_version: "1.1.0",
    device_id: cfg.device_id,
    telemetry_source: "agent_root",
    timestamp_utc: new Date().toISOString(),
    telemetry_type: isFirstBaseline ? "baseline" : "snapshot",
    posture: {
      os_version: osVer,
      model: model.slice(0, 120),
      architecture: os.arch(),
      security_patch: patch || undefined,
      selinux_status: selinux,
      adb_tcp_enabled: adbTcp,
      magisk_modules: magisk,
      user_ca_certs_count: userCas,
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
  if (!res.ok) {
    console.error("✗ Error enviando telemetría:", res.status, out);
    process.exitCode = 1;
    return;
  }
  console.log(`✓ Telemetría enviada (${payload.telemetry_type}): SO=${osVer} · Modelo=${model}`);
  console.log(`  Detecciones: ${out.detections?.length ?? 0} · Drift: ${out.drift?.length ?? 0} · Comandos pendientes: ${out.pendingCommands?.length ?? 0}`);
}

main().catch((e) => { console.error("Error inesperado:", e.message); process.exitCode = 1; });
