#!/usr/bin/env node
/**
 * Agente CLI en tiempo real (Android Root / Linux / Windows Host) — Política estricta Zero-Content.
 * Recolecta metadatos reales de postura, interfaces, puertos en escucha, conexiones TCP activas y procesos/paquetes,
 * responde órdenes de la consola (audit_now, etc.) y soporta monitoreo continuo (--watch).
 *
 * Uso:
 *   1ª vez (enrolar + quedar conectado en vivo):
 *     node integrations/mobile/audit-agent.mjs --url https://ethical-security-copilot.onrender.com --enroll <TOKEN> --watch
 *   Siguientes veces (usa ./esc-mobile-device.json automáticamente, incluso si re-ejecutas con --enroll):
 *     node integrations/mobile/audit-agent.mjs --watch
 */
import { createHash, createHmac } from "node:crypto";
import { execSync } from "node:child_process";
import { existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";

const args = process.argv.slice(2);
const hasFlag = (k) => args.includes(k);
const arg = (k) => {
  const i = args.indexOf(k);
  return i !== -1 && args[i + 1] && !args[i + 1].startsWith("--") ? args[i + 1] : undefined;
};

const cfgPath = arg("--config") || "./esc-mobile-device.json";
const enrollTok = arg("--enroll");
const watchMode = hasFlag("--watch");
const intervalSec = Math.max(8, Math.min(300, Number(arg("--interval") || 15)));

const sha256Hex = (s) => createHash("sha256").update(s).digest("hex");
const sh = (cmd, timeout = 5000) => {
  try {
    return execSync(cmd, { encoding: "utf8", timeout, stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return "";
  }
};

let stopping = false;
process.on("SIGINT", () => {
  stopping = true;
  console.log("\n⏹ Deteniendo agente de forma segura…");
});

function collectLocalInterfaces() {
  const nets = os.networkInterfaces();
  const out = [];
  for (const [name, list] of Object.entries(nets)) {
    for (const item of list || []) {
      if (item.internal) continue;
      out.push({ name: name.slice(0, 80), ip: item.address.slice(0, 80), family: String(item.family) });
      if (out.length >= 20) return out;
    }
  }
  return out;
}

function filetimeHexToIso(hexStr) {
  try {
    const ticks = BigInt(hexStr);
    if (ticks <= 0n) return null;
    const ms = Number(ticks / 10000n - 11644473600000n);
    if (!Number.isFinite(ms) || ms < 946684800000 || ms > 4102444800000) return null;
    return new Date(ms).toISOString();
  } catch {
    return null;
  }
}

function collectWindowsSensorAudit() {
  const sensorEvents = [];
  const seen = new Set();
  let cameraActiveNow = false;
  let micActiveNow = false;

  for (const sensor of ["webcam", "microphone"]) {
    for (const rootKey of ["HKCU", "HKLM"]) {
      const regPath = `${rootKey}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\${sensor}`;
      const raw = sh(`reg query "${regPath}" /s`, 4000);
      if (!raw) continue;

      const blocks = raw.split(/\r?\n(?=\s*HKEY_)/i);
      for (const block of blocks) {
        const lines = block.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        if (!lines.length) continue;
        const header = lines[0];
        const marker = `\\ConsentStore\\${sensor}\\`;
        const idx = header.toLowerCase().indexOf(marker.toLowerCase());
        if (idx === -1) continue;
        const sub = header.slice(idx + marker.length).trim();
        if (!sub || sub.toLowerCase() === "nonpackaged") continue;

        let startHex = null;
        let stopHex = null;
        let consentVal = "";
        for (const l of lines.slice(1)) {
          const mStart = /^LastUsedTimeStart\s+REG_QWORD\s+(0x[0-9a-fA-F]+|\d+)/i.exec(l);
          if (mStart) startHex = mStart[1];
          const mStop = /^LastUsedTimeStop\s+REG_QWORD\s+(0x[0-9a-fA-F]+|\d+)/i.exec(l);
          if (mStop) stopHex = mStop[1];
          const mVal = /^Value\s+REG_SZ\s+(.+)$/i.exec(l);
          if (mVal) consentVal = mVal[1].trim();
        }
        if (!startHex) continue;

        let startTicks = 0n;
        let stopTicks = 0n;
        try { startTicks = BigInt(startHex); } catch {}
        try { stopTicks = stopHex ? BigInt(stopHex) : 0n; } catch {}
        if (startTicks <= 0n) continue;

        const isActive = startTicks > 0n && stopTicks === 0n;
        if (isActive && sensor === "webcam") cameraActiveNow = true;
        if (isActive && sensor === "microphone") micActiveNow = true;

        let appName = sub;
        let appPath = "";
        if (sub.toLowerCase().startsWith("nonpackaged\\")) {
          appPath = sub.slice("NonPackaged\\".length).replace(/#/g, "\\");
          const parts = appPath.split("\\");
          appName = parts[parts.length - 1] || appPath;
        } else {
          appName = sub.replace(/_[a-z0-9]{10,16}$/i, "");
        }

        const dedupKey = `${sensor}:${(appPath || appName).toLowerCase()}`;
        if (seen.has(dedupKey)) continue;
        seen.add(dedupKey);

        const lastIso = filetimeHexToIso(stopTicks > 0n ? stopHex : startHex);
        sensorEvents.push({
          category: "sensor_audit",
          sensor,
          app: appName.slice(0, 120),
          app_path: appPath ? appPath.slice(0, 220) : undefined,
          consent: consentVal || "Allow",
          active_now: isActive,
          last_used_utc: lastIso || undefined,
        });
      }
    }
  }

  sensorEvents.sort((a, b) => {
    if (a.active_now !== b.active_now) return a.active_now ? -1 : 1;
    return String(b.last_used_utc || "").localeCompare(String(a.last_used_utc || ""));
  });

  return { cameraActiveNow, micActiveNow, sensorEvents: sensorEvents.slice(0, 40) };
}

function collectWindowsTelemetry() {
  const pidToProc = new Map();
  const procList = [];
  const rawTasks = sh("tasklist /nh /fo csv", 6000);
  if (rawTasks) {
    for (const line of rawTasks.split(/\r?\n/)) {
      const m = /^"([^"]+)","(\d+)","[^"]*","[^"]*","([^"]+)"/.exec(line.trim());
      if (!m) continue;
      const name = m[1];
      const pid = Number(m[2]);
      const memKb = Number(m[3].replace(/[^\d]/g, "")) || 0;
      if (!pidToProc.has(pid)) pidToProc.set(pid, name);
      procList.push({ name, pid, memKb });
    }
  }

  procList.sort((a, b) => b.memKb - a.memKb);
  const topProcs = [];
  const seenNames = new Set();
  for (const p of procList) {
    const key = `${p.name.toLowerCase()}`;
    if (seenNames.has(key) && topProcs.length > 15) continue;
    seenNames.add(key);
    topProcs.push({
      category: "process_audit",
      process: p.name.slice(0, 120),
      pid: p.pid,
      memory_kb: p.memKb,
    });
    if (topProcs.length >= 35) break;
  }

  const listeningPorts = [];
  const seenListen = new Set();
  const activeFlows = [];
  const seenFlow = new Set();

  for (const proto of ["tcp", "tcpv6"]) {
    const rawNet = sh(proto === "tcp" ? "netstat -ano -p tcp" : "netstat -ano -p tcpv6", 5000);
    for (const line of rawNet.split(/\r?\n/)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5 || parts[0].toUpperCase() !== "TCP") continue;
      const local = parts[1];
      const foreign = parts[2];
      const state = parts[3].toUpperCase();
      const pid = Number(parts[4]) || 0;
      const proc = pidToProc.get(pid) || (pid === 4 ? "System" : `PID:${pid}`);

      const splitAddr = (ep) => {
        const idx = ep.lastIndexOf(":");
        if (idx === -1) return { ip: ep, port: 0 };
        return { ip: ep.slice(0, idx).replace(/^\[|\]$/g, ""), port: Number(ep.slice(idx + 1)) || 0 };
      };
      const loc = splitAddr(local);
      const rem = splitAddr(foreign);

      if (state === "LISTENING" && loc.port > 0) {
        const k = `${loc.ip}:${loc.port}`;
        if (!seenListen.has(k) && listeningPorts.length < 60) {
          seenListen.add(k);
          listeningPorts.push({
            category: "listening_port",
            protocol: "tcp",
            bind_ip: loc.ip,
            port: loc.port,
            pid,
            process: proc,
          });
        }
      } else if ((state === "ESTABLISHED" || state === "SYN_SENT" || state === "CLOSE_WAIT") && rem.port > 0) {
        if (rem.ip === "127.0.0.1" || rem.ip === "::1" || rem.ip === "0.0.0.0") continue;
        const k = `${rem.ip}:${rem.port}:${proc}`;
        if (!seenFlow.has(k) && activeFlows.length < 80) {
          seenFlow.add(k);
          activeFlows.push({
            category: "network_flow",
            protocol: "tcp",
            src_ip: loc.ip,
            src_port: loc.port,
            dst_ip: rem.ip,
            dst_port: rem.port,
            state,
            pid,
            process: proc,
          });
        }
      }
    }
  }

  let firewallEnabled = undefined;
  const fwOut = sh("netsh advfirewall show allprofiles state", 4000);
  if (fwOut) {
    const hasOff = /\b(OFF|DESACTIVADO|INACTIVO)\b/i.test(fwOut);
    const hasOn = /\b(ON|ACTIVADO|ACTIVO)\b/i.test(fwOut);
    if (hasOff) firewallEnabled = false;
    else if (hasOn) firewallEnabled = true;
  }

  const sensors = collectWindowsSensorAudit();

  return {
    firewallEnabled,
    cameraActiveNow: sensors.cameraActiveNow,
    micActiveNow: sensors.micActiveNow,
    processesCount: procList.length,
    openPortsCount: seenListen.size,
    activeConnectionsCount: seenFlow.size,
    events: [...sensors.sensorEvents, ...listeningPorts, ...activeFlows, ...topProcs].slice(0, 260),
  };
}

function collectPosixOrAndroidTelemetry(isAndroid) {
  const events = [];
  let openPortsCount = 0;
  let activeConnectionsCount = 0;
  let processesCount = 0;
  let cameraActiveNow = false;
  let micActiveNow = false;

  if (isAndroid) {
    const SENSITIVE_PERMS = [
      "CAMERA",
      "RECORD_AUDIO",
      "READ_SMS",
      "RECEIVE_SMS",
      "SEND_SMS",
      "READ_CALL_LOG",
      "PROCESS_OUTGOING_CALLS",
      "ACCESS_FINE_LOCATION",
      "SYSTEM_ALERT_WINDOW",
      "BIND_ACCESSIBILITY_SERVICE",
      "BIND_NOTIFICATION_LISTENER_SERVICE",
      "BIND_DEVICE_ADMIN",
    ];
    const pkgLines = sh("pm list packages -3 -i 2>/dev/null", 6000).split(/\r?\n/).filter(Boolean);
    for (const rawLine of pkgLines.slice(0, 45)) {
      const m = /^package:([^\s]+)(?:\s+installer=(.+))?$/.exec(rawLine.trim());
      if (!m) continue;
      const pkg = m[1];
      const instRaw = (m[2] || "").trim();
      const installer = /vending|play|galaxy|xiaomi|huawei/i.test(instRaw)
        ? "play_store"
        : (!instRaw || instRaw === "null" || /packageinstaller/i.test(instRaw) ? "unknown_sideload" : instRaw.slice(0, 40));

      const dump = sh(`dumpsys package ${pkg} 2>/dev/null`, 2500);
      const granted = [];
      if (dump) {
        for (const p of SENSITIVE_PERMS) {
          const reGranted = new RegExp(`android\\.permission\\.${p}:\\s*granted=true`, "i");
          const reService = new RegExp(`android\\.permission\\.${p}`, "i");
          if (reGranted.test(dump) || (p.startsWith("BIND_") && reService.test(dump))) {
            granted.push(p);
          }
        }
      }
      events.push({
        category: "package_audit",
        package_name: pkg,
        installer,
        dangerous_permissions: granted,
      });
    }

    const camDump = sh("dumpsys media.camera 2>/dev/null", 3000);
    const activeCamMatch = /Client(?:\s+Name|\[\d+\])?[:\s]+([a-zA-Z0-9._]+)/i.exec(camDump);
    if (activeCamMatch && !/empty|none/i.test(activeCamMatch[1])) {
      cameraActiveNow = true;
      events.unshift({ category: "sensor_audit", sensor: "webcam", app: activeCamMatch[1], active_now: true, last_used_utc: new Date().toISOString() });
    }
  }

  const psOut = sh("ps -A -o pid,comm 2>/dev/null || ps -ef 2>/dev/null", 4000);
  if (psOut) {
    const lines = psOut.split(/\r?\n/).slice(1).filter(Boolean);
    processesCount = lines.length;
    for (const line of lines.slice(0, 35)) {
      const m = /^\s*(\d+)\s+(.+)$/.exec(line);
      if (m) events.push({ category: "process_audit", pid: Number(m[1]), process: m[2].trim().slice(0, 120) });
    }
  }

  const ssOut = sh("ss -tunp 2>/dev/null || netstat -tun 2>/dev/null", 4000);
  if (ssOut) {
    for (const line of ssOut.split(/\r?\n/).slice(1)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;
      const proto = parts[0].toLowerCase();
      const state = parts[1].toUpperCase();
      const local = parts[4] || "";
      const rem = parts[5] || "";
      const splitAddr = (ep) => {
        const idx = ep.lastIndexOf(":");
        if (idx === -1) return { ip: ep, port: 0 };
        return { ip: ep.slice(0, idx).replace(/^\[|\]$/g, ""), port: Number(ep.slice(idx + 1)) || 0 };
      };
      const loc = splitAddr(local);
      const dst = splitAddr(rem);
      if (state === "LISTEN" && loc.port > 0 && openPortsCount < 50) {
        openPortsCount++;
        events.push({ category: "listening_port", protocol: proto, bind_ip: loc.ip, port: loc.port });
      } else if (state === "ESTAB" || state === "ESTABLISHED") {
        if (dst.ip && dst.ip !== "127.0.0.1" && dst.ip !== "::1" && activeConnectionsCount < 70) {
          activeConnectionsCount++;
          events.push({ category: "network_flow", protocol: proto, src_ip: loc.ip, src_port: loc.port, dst_ip: dst.ip, dst_port: dst.port, state: "ESTABLISHED" });
        }
      }
    }
  }

  return {
    firewallEnabled: undefined,
    cameraActiveNow,
    micActiveNow,
    processesCount,
    openPortsCount,
    activeConnectionsCount,
    events: events.slice(0, 250),
  };
}

function buildTelemetryPayload(cfg, telemetryType) {
  const isWin = process.platform === "win32";
  const androidVer = isWin ? "" : sh("getprop ro.build.version.release");
  const isAndroid = Boolean(androidVer);
  const androidModel = isAndroid ? sh("getprop ro.product.model") : "";
  const osVer = isAndroid ? `Android ${androidVer}` : `${os.type()} ${os.release()}`;
  const model = androidModel || `${os.hostname()} (${os.cpus()[0]?.model?.trim() || os.arch()})`;
  const patch = isAndroid ? sh("getprop ro.build.version.security_patch") : "";
  const selinux = isAndroid ? (sh("getenforce") || "Enforcing") : "N/A (Host)";
  const adbPort = isAndroid ? sh("getprop service.adb.tcp.port") : "";
  const adbTcp = adbPort !== "" && adbPort !== "-1";
  const userCas = isAndroid ? (Number(sh("ls /data/misc/user/0/cacerts-added 2>/dev/null | wc -l")) || 0) : 0;
  const magisk = isAndroid ? sh("ls /data/adb/modules 2>/dev/null").split(/\r?\n/).filter(Boolean) : [];

  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const memGb = Math.round((totalMem / (1024 ** 3)) * 10) / 10;
  const memUsedPct = totalMem > 0 ? Math.round(((totalMem - freeMem) / totalMem) * 100) : 0;
  const uptimeHours = Math.round((os.uptime() / 3600) * 10) / 10;
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;

  const extra = isWin ? collectWindowsTelemetry() : collectPosixOrAndroidTelemetry(isAndroid);

  return {
    schema_version: "1.1.0",
    device_id: cfg.device_id,
    telemetry_source: cfg.profile === "agent_standard" ? "agent_standard" : "agent_root",
    timestamp_utc: new Date().toISOString(),
    telemetry_type: telemetryType,
    posture: {
      os_version: osVer,
      model: model.slice(0, 120),
      hostname: os.hostname().slice(0, 120),
      architecture: os.arch(),
      security_patch: patch || undefined,
      selinux_status: selinux,
      adb_tcp_enabled: adbTcp,
      magisk_modules: magisk,
      user_ca_certs_count: userCas,
      cpu_cores: os.cpus().length || 1,
      memory_gb: memGb,
      memory_used_pct: memUsedPct,
      uptime_hours: uptimeHours,
      firewall_enabled: extra.firewallEnabled,
      timezone,
      open_ports_count: extra.openPortsCount,
      active_connections_count: extra.activeConnectionsCount,
      processes_count: extra.processesCount,
      camera_active_now: extra.cameraActiveNow,
      mic_active_now: extra.micActiveNow,
      interfaces: collectLocalInterfaces(),
    },
    network_context: {},
    events: extra.events,
  };
}

async function signedPost(baseUrl, path, cfg, bodyObj) {
  const rawBody = JSON.stringify(bodyObj);
  const ts = new Date().toISOString();
  const sig = createHmac("sha256", cfg.hmac_secret_key).update(ts + rawBody).digest("hex");
  const res = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${cfg.device_token}`,
      "X-Timestamp": ts,
      "X-Signature": sig,
    },
    body: rawBody,
  });
  let out = {};
  try { out = await res.json(); } catch {}
  return { res, out };
}

async function handlePendingCommands(baseUrl, cfg, commands) {
  for (const cmd of commands || []) {
    console.log(`⚡ Ejecutando orden remota: ${cmd.command} (${cmd.id.slice(0, 8)}…)`);
    let status = "done";
    let result = {};

    if (cmd.command === "audit_now") {
      const fresh = buildTelemetryPayload(cfg, "snapshot");
      const sent = await signedPost(baseUrl, "/api/ingest/device", cfg, fresh);
      result = {
        message: "Auditoría en vivo ejecutada y enviada",
        open_ports: fresh.posture.open_ports_count,
        active_connections: fresh.posture.active_connections_count,
        processes: fresh.posture.processes_count,
        ingest_ok: sent.res.ok,
      };
    } else if (cmd.command === "conditional_access_revoke") {
      result = { message: "Sesión local cerrada y credenciales revocadas en el agente." };
      await signedPost(baseUrl, "/api/devices/commands/ack", cfg, {
        device_id: cfg.device_id,
        command_id: cmd.id,
        status: "done",
        result,
      });
      try { unlinkSync(cfgPath); } catch {}
      console.log("🔒 Acceso condicional revocado desde la consola. Credenciales locales eliminadas.");
      stopping = true;
      return;
    } else if (cmd.command === "disable_package" && process.platform !== "win32" && sh("getprop ro.build.version.release")) {
      const pkg = String(cmd.params?.package_name || "").replace(/[^a-zA-Z0-9._]/g, "");
      const out = pkg ? sh(`su -c "pm disable-user --user 0 ${pkg}"`) : "";
      status = out ? "done" : "failed";
      result = { package_name: pkg, output: out || "No se pudo deshabilitar (requiere Android Root)." };
    } else if (cmd.command === "revoke_permission" && process.platform !== "win32" && sh("getprop ro.build.version.release")) {
      const pkg = String(cmd.params?.package_name || "").replace(/[^a-zA-Z0-9._]/g, "");
      const rawPerm = String(cmd.params?.permission || "").replace(/[^a-zA-Z0-9._]/g, "");
      const fullPerm = rawPerm.startsWith("android.permission.") ? rawPerm : `android.permission.${rawPerm}`;
      const out = pkg && rawPerm ? (sh(`su -c "pm revoke ${pkg} ${fullPerm}"`) || sh(`pm revoke ${pkg} ${fullPerm}`)) : "";
      status = pkg && rawPerm ? "done" : "failed";
      result = { message: `Permiso ${fullPerm} revocado en ${pkg}.`, output: out || "Ejecutado" };
    } else {
      status = "unsupported";
      result = { message: `Orden '${cmd.command}' aplica solo a Android con agente privilegiado; registrada como revisada.` };
    }

    const ack = await signedPost(baseUrl, "/api/devices/commands/ack", cfg, {
      device_id: cfg.device_id,
      command_id: cmd.id,
      status,
      result,
    });
    if (ack.res.ok) {
      console.log(`  ✓ Orden ${cmd.command} confirmada (${status}).`);
    }
  }
}

async function main() {
  const existingCfg = existsSync(cfgPath) ? (() => { try { return JSON.parse(readFileSync(cfgPath, "utf8")); } catch { return null; } })() : null;
  const baseUrl = (arg("--url") || process.env.ESC_URL || existingCfg?.base_url || "https://ethical-security-copilot.onrender.com").replace(/\/+$/, "");

  let cfg = existingCfg;
  let isFirstBaseline = false;

  if (enrollTok) {
    if (existingCfg?.enrolled_token_sha256 === sha256Hex(enrollTok) && existingCfg?.device_id) {
      console.log(`ℹ El dispositivo ya estaba enrolado (${existingCfg.device_id}); reutilizando ${cfgPath}.`);
    } else {
      const res = await fetch(`${baseUrl}/api/devices/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: enrollTok }),
      });
      const data = await res.json();
      if (!res.ok) {
        if (res.status === 401 && existingCfg?.device_id && existingCfg?.device_token && existingCfg?.hmac_secret_key) {
          console.log(`ℹ Ese token de un solo uso ya fue consumido; usando el dispositivo ya enrolado (${existingCfg.device_id}) de ${cfgPath}.`);
          cfg = existingCfg;
        } else {
          console.error("✗ Error de enrolamiento:", data.message || JSON.stringify(data));
          console.error("  Genera un nuevo token en Defensa Móvil → Agente CLI, o ejecuta sin --enroll si ya tienes esc-mobile-device.json.");
          process.exitCode = 1;
          return;
        }
      } else {
        cfg = { ...data, base_url: baseUrl, enrolled_token_sha256: sha256Hex(enrollTok) };
        writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), { mode: 0o600 });
        console.log(`✓ Enrolado correctamente: ${cfg.device_id} → guardado en ${cfgPath}`);
        isFirstBaseline = true;
      }
    }
  } else if (!cfg?.device_id) {
    console.error("✗ No existe configuración local. Ejecuta la primera vez con --enroll <TOKEN>.");
    process.exitCode = 1;
    return;
  }

  if (watchMode) {
    console.log(`📡 Modo monitoreo en tiempo real activo cada ${intervalSec}s hacia ${baseUrl} (Ctrl+C para detener)…`);
  }

  let cycle = 0;
  do {
    cycle++;
    const payload = buildTelemetryPayload(cfg, isFirstBaseline && cycle === 1 ? "baseline" : "snapshot");
    const { res, out } = await signedPost(baseUrl, "/api/ingest/device", cfg, payload);
    if (!res.ok) {
      console.error(`✗ Error enviando telemetría (${res.status}):`, out.message || JSON.stringify(out));
      if (res.status === 401 || res.status === 403) {
        process.exitCode = 1;
        return;
      }
    } else {
      const p = payload.posture;
      const timeStr = new Date().toLocaleTimeString("es-CO");
      console.log(
        `[${timeStr}] ✓ Reporte (${payload.telemetry_type}) · RAM ${p.memory_used_pct}% · ` +
        `Puertos: ${p.open_ports_count} · Conexiones: ${p.active_connections_count} · ` +
        `Cámara: ${p.camera_active_now ? "EN USO" : "Libre"} · Mic: ${p.mic_active_now ? "EN USO" : "Libre"} · ` +
        `Alertas MITRE: ${out.detections?.length ?? 0}`,
      );
      if (out.pendingCommands?.length) {
        await handlePendingCommands(baseUrl, cfg, out.pendingCommands);
      }
    }

    if (watchMode && !stopping) {
      await new Promise((resolve) => setTimeout(resolve, intervalSec * 1000));
    }
  } while (watchMode && !stopping);
}

main().catch((e) => {
  console.error("Error inesperado:", e.message);
  process.exitCode = 1;
});
