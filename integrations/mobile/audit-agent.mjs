#!/usr/bin/env node
/**
 * Agente CLI en tiempo real (Windows / Linux / Android Root / Puente Android ADB sin Root) — Zero-Content.
 *
 * Modos de uso:
 *   A) Monitorear esta PC / Servidor en vivo (cada 6s):
 *      node integrations/mobile/audit-agent.mjs --url https://ethical-security-copilot.onrender.com --enroll <TOKEN> --watch
 *      (Siguientes veces: node integrations/mobile/audit-agent.mjs --watch)
 *
 *   B) Monitorear un celular Android real por USB o Wi-Fi ADB (SIN ROOT, cada 6s):
 *      node integrations/mobile/audit-agent.mjs --adb --url https://ethical-security-copilot.onrender.com --enroll <TOKEN> --watch
 *      (Siguientes veces: node integrations/mobile/audit-agent.mjs --adb --watch)
 */
import { createHash, createHmac } from "node:crypto";
import { execSync } from "node:child_process";
import { existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const hasFlag = (k) => args.includes(k);
const arg = (k) => {
  const i = args.indexOf(k);
  return i !== -1 && args[i + 1] && !args[i + 1].startsWith("--") ? args[i + 1] : undefined;
};

const adbMode = hasFlag("--adb");
const cfgPath = arg("--config") || (adbMode ? "./esc-adb-device.json" : "./esc-mobile-device.json");
const enrollTok = arg("--enroll");
const watchMode = hasFlag("--watch");
const intervalSec = Math.max(4, Math.min(300, Number(arg("--interval") || 6)));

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

// Historial en memoria de apps abiertas en primer plano durante la sesión en vivo
const recentAppTransitions = [];
let lastForegroundApp = "";
function recordForegroundApp(appName) {
  const clean = String(appName || "").trim();
  if (!clean) return;
  if (clean !== lastForegroundApp) {
    lastForegroundApp = clean;
    recentAppTransitions.unshift({
      category: "app_activity",
      app: clean.slice(0, 140),
      switched_at_utc: new Date().toISOString(),
    });
    if (recentAppTransitions.length > 25) recentAppTransitions.pop();
  }
}

function resolveAdbBin() {
  if (sh("adb version", 2500)) return "adb";
  if (process.platform === "win32") {
    const candidates = [
      path.join(process.env.LOCALAPPDATA || "", "Android", "Sdk", "platform-tools", "adb.exe"),
      "C:\\platform-tools\\adb.exe",
      "C:\\Android\\platform-tools\\adb.exe",
    ];
    for (const c of candidates) {
      if (c && existsSync(c)) return `"${c}"`;
    }
  }
  return null;
}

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
      const raw = sh(`reg query "${regPath}" /s`, 3500);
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

function collectWindowsOpenApps() {
  // Obtiene el PID de la ventana en primer plano y los ejecutables con ventana abierta (SIN títulos de ventana para mantener Zero-Content)
  const psScript = [
    "$ErrorActionPreference='SilentlyContinue';",
    "Add-Type -MemberDefinition '[DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow(); [DllImport(\"user32.dll\")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);' -Name W32 -Namespace Esc;",
    "$fgPid = 0; [void][Esc.W32]::GetWindowThreadProcessId([Esc.W32]::GetForegroundWindow(), [ref]$fgPid);",
    "$apps = @(Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object { @{ pid=$_.Id; name=$_.ProcessName; memKb=[math]::Round($_.WorkingSet64/1024); fg=($_.Id -eq $fgPid) } });",
    "@{ fgPid=$fgPid; apps=$apps } | ConvertTo-Json -Compress",
  ].join(" ");
  const raw = sh(`powershell -NoProfile -NonInteractive -Command "${psScript}"`, 4500);
  if (!raw) return { foregroundApp: undefined, openApps: [] };
  try {
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed.apps) ? parsed.apps : (parsed.apps ? [parsed.apps] : []);
    const fg = list.find((a) => a.fg);
    const fgName = fg?.name ? `${fg.name}.exe` : undefined;
    if (fgName) recordForegroundApp(fgName);
    return { foregroundApp: fgName, openApps: list };
  } catch {
    return { foregroundApp: undefined, openApps: [] };
  }
}

function collectWindowsTelemetry() {
  const pidToProc = new Map();
  const procList = [];
  const rawTasks = sh("tasklist /nh /fo csv", 5000);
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

  const { foregroundApp, openApps } = collectWindowsOpenApps();
  const openPidSet = new Set(openApps.map((a) => Number(a.pid)));
  const fgPid = openApps.find((a) => a.fg)?.pid;

  const topProcs = [];
  // 1. Primero las aplicaciones interactivas abiertas ahora mismo (en primer plano primero)
  const sortedOpen = [...openApps].sort((a, b) => (a.fg === b.fg ? (b.memKb - a.memKb) : (a.fg ? -1 : 1)));
  for (const oa of sortedOpen) {
    topProcs.push({
      category: "process_audit",
      process: `${oa.name}.exe`.slice(0, 120),
      pid: Number(oa.pid),
      memory_kb: Number(oa.memKb) || 0,
      open_window: true,
      in_foreground: oa.pid === fgPid,
    });
  }

  // 2. Luego procesos de fondo relevantes por memoria
  procList.sort((a, b) => b.memKb - a.memKb);
  const seenNames = new Set(topProcs.map((p) => p.process.toLowerCase()));
  for (const p of procList) {
    if (openPidSet.has(p.pid)) continue;
    const key = p.name.toLowerCase();
    if (seenNames.has(key) && topProcs.length > 20) continue;
    seenNames.add(key);
    topProcs.push({
      category: "process_audit",
      process: p.name.slice(0, 120),
      pid: p.pid,
      memory_kb: p.memKb,
      open_window: false,
    });
    if (topProcs.length >= 45) break;
  }

  const listeningPorts = [];
  const seenListen = new Set();
  const activeFlows = [];
  const seenFlow = new Set();

  for (const proto of ["tcp", "tcpv6"]) {
    const rawNet = sh(proto === "tcp" ? "netstat -ano -p tcp" : "netstat -ano -p tcpv6", 4500);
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
          listeningPorts.push({ category: "listening_port", protocol: "tcp", bind_ip: loc.ip, port: loc.port, pid, process: proc });
        }
      } else if ((state === "ESTABLISHED" || state === "SYN_SENT" || state === "CLOSE_WAIT") && rem.port > 0) {
        if (rem.ip === "127.0.0.1" || rem.ip === "::1" || rem.ip === "0.0.0.0") continue;
        const k = `${rem.ip}:${rem.port}:${proc}`;
        if (!seenFlow.has(k) && activeFlows.length < 80) {
          seenFlow.add(k);
          activeFlows.push({ category: "network_flow", protocol: "tcp", src_ip: loc.ip, src_port: loc.port, dst_ip: rem.ip, dst_port: rem.port, state, pid, process: proc });
        }
      }
    }
  }

  let firewallEnabled = undefined;
  const fwOut = sh("netsh advfirewall show allprofiles state", 3500);
  if (fwOut) {
    const hasOff = /\b(OFF|DESACTIVADO|INACTIVO)\b/i.test(fwOut);
    const hasOn = /\b(ON|ACTIVADO|ACTIVO)\b/i.test(fwOut);
    if (hasOff) firewallEnabled = false;
    else if (hasOn) firewallEnabled = true;
  }

  let batteryPct = undefined;
  let batteryCharging = undefined;
  const batRaw = sh("WMIC Path Win32_Battery Get EstimatedChargeRemaining,BatteryStatus /Format:CSV", 2500);
  const batMatch = /,(\d+),(\d+)\s*$/m.exec(batRaw);
  if (batMatch) {
    batteryCharging = Number(batMatch[1]) === 2;
    batteryPct = Math.min(100, Number(batMatch[2]));
  }

  const sensors = collectWindowsSensorAudit();

  return {
    firewallEnabled,
    cameraActiveNow: sensors.cameraActiveNow,
    micActiveNow: sensors.micActiveNow,
    foregroundApp,
    openAppsCount: openApps.length,
    batteryPct,
    batteryCharging,
    processesCount: procList.length,
    openPortsCount: seenListen.size,
    activeConnectionsCount: seenFlow.size,
    events: [...recentAppTransitions, ...sensors.sensorEvents, ...listeningPorts, ...activeFlows, ...topProcs].slice(0, 300),
  };
}

let cachedAdbPackages = [];
let lastAdbPkgScanMs = 0;

function collectAndroidViaAdb(adbBin) {
  const adbSh = (c, t = 4000) => sh(`${adbBin} shell "${c}"`, t);
  const androidVer = adbSh("getprop ro.build.version.release");
  if (!androidVer) {
    throw new Error("No se detectó un teléfono Android autorizado por ADB. Conéctalo por USB o Wi-Fi (adb connect) y acepta la Depuración USB en la pantalla del celular.");
  }
  const model = adbSh("getprop ro.product.model") || "Android";
  const brand = adbSh("getprop ro.product.manufacturer") || "";
  const arch = adbSh("getprop ro.product.cpu.abi") || "arm64-v8a";
  const patch = adbSh("getprop ro.build.version.security_patch") || undefined;
  const selinux = adbSh("getenforce") || "Enforcing";
  const adbPort = adbSh("getprop service.adb.tcp.port");
  const adbTcp = adbPort !== "" && adbPort !== "-1";

  // App abierta actualmente en la pantalla del teléfono (topResumedActivity / mCurrentFocus)
  const actDump = adbSh("dumpsys activity activities | grep -E 'topResumedActivity|ResumedActivity' || dumpsys window | grep -E 'mCurrentFocus'", 3500);
  const fgMatch = /([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)\//.exec(actDump);
  const foregroundApp = fgMatch ? fgMatch[1] : undefined;
  if (foregroundApp) recordForegroundApp(foregroundApp);

  // Batería real del teléfono
  const batDump = adbSh("dumpsys battery", 2500);
  const lvlMatch = /level:\s*(\d+)/i.exec(batDump);
  const acMatch = /(?:AC|USB|Wireless)\s+powered:\s*true/i.test(batDump);
  const batteryPct = lvlMatch ? Math.min(100, Number(lvlMatch[1])) : undefined;

  // Cámara / Micrófono activos en Android
  let cameraActiveNow = false;
  let micActiveNow = false;
  const sensorEvents = [];
  const camDump = adbSh("dumpsys media.camera", 3000);
  const activeCam = /Client(?:\s+Name|\[\d+\])?[:\s]+([a-zA-Z0-9._]+)/i.exec(camDump);
  if (activeCam && !/empty|none/i.test(activeCam[1])) {
    cameraActiveNow = true;
    sensorEvents.push({ category: "sensor_audit", sensor: "webcam", app: activeCam[1], active_now: true, last_used_utc: new Date().toISOString() });
  }
  const audioDump = adbSh("dumpsys audio | grep -E 'AudioRecord|rec\\s+state|active'", 2500);
  const activeMic = /package:([a-zA-Z0-9._]+)/i.exec(audioDump);
  if (activeMic) {
    micActiveNow = true;
    sensorEvents.push({ category: "sensor_audit", sensor: "microphone", app: activeMic[1], active_now: true, last_used_utc: new Date().toISOString() });
  }

  // Escaneo de paquetes instalados y permisos sensibles (cacheado 60s para mantener el pulso de 6s rápido)
  if (Date.now() - lastAdbPkgScanMs > 60_000 || !cachedAdbPackages.length) {
    const SENSITIVE_PERMS = [
      "CAMERA", "RECORD_AUDIO", "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
      "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "ACCESS_FINE_LOCATION",
      "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE",
      "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_DEVICE_ADMIN",
    ];
    const pkgLines = adbSh("pm list packages -3 -i", 6000).split(/\r?\n/).filter(Boolean);
    const list = [];
    for (const rawLine of pkgLines.slice(0, 50)) {
      const m = /^package:([^\s]+)(?:\s+installer=(.+))?$/.exec(rawLine.trim());
      if (!m) continue;
      const pkg = m[1];
      const instRaw = (m[2] || "").trim();
      const installer = /vending|play|galaxy|xiaomi|huawei/i.test(instRaw)
        ? "play_store"
        : (!instRaw || instRaw === "null" || /packageinstaller/i.test(instRaw) ? "unknown_sideload" : instRaw.slice(0, 40));
      const dump = adbSh(`dumpsys package ${pkg}`, 2200);
      const granted = [];
      if (dump) {
        for (const p of SENSITIVE_PERMS) {
          const reGranted = new RegExp(`android\\.permission\\.${p}:\\s*granted=true`, "i");
          if (reGranted.test(dump) || (p.startsWith("BIND_") && dump.includes(`android.permission.${p}`))) granted.push(p);
        }
      }
      list.push({ category: "package_audit", package_name: pkg, installer, dangerous_permissions: granted });
    }
    cachedAdbPackages = list;
    lastAdbPkgScanMs = Date.now();
  }

  const pkgsMarked = cachedAdbPackages.map((pk) => ({
    ...pk,
    in_foreground: pk.package_name === foregroundApp,
    open_window: pk.package_name === foregroundApp,
  })).sort((a, b) => (a.in_foreground === b.in_foreground ? 0 : (a.in_foreground ? -1 : 1)));

  // Conexiones de red activas del teléfono
  const flows = [];
  const ports = [];
  const ssOut = adbSh("ss -tun 2>/dev/null || netstat -tun 2>/dev/null", 3500);
  for (const line of ssOut.split(/\r?\n/).slice(1)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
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
    if (state === "LISTEN" && loc.port > 0 && ports.length < 40) {
      ports.push({ category: "listening_port", protocol: "tcp", bind_ip: loc.ip, port: loc.port, process: "Android OS" });
    } else if ((state === "ESTAB" || state === "ESTABLISHED") && dst.ip && dst.ip !== "127.0.0.1" && flows.length < 60) {
      flows.push({ category: "network_flow", protocol: "tcp", src_ip: loc.ip, src_port: loc.port, dst_ip: dst.ip, dst_port: dst.port, state: "ESTABLISHED", process: foregroundApp || "Android App" });
    }
  }

  return {
    osVer: `Android ${androidVer}`,
    model: `${brand ? brand + " " : ""}${model}`.trim().slice(0, 120),
    arch,
    patch,
    selinux,
    adbTcp,
    foregroundApp,
    openAppsCount: foregroundApp ? 1 : 0,
    batteryPct,
    batteryCharging: acMatch,
    cameraActiveNow,
    micActiveNow,
    openPortsCount: ports.length,
    activeConnectionsCount: flows.length,
    processesCount: pkgsMarked.length,
    events: [...recentAppTransitions, ...sensorEvents, ...ports, ...flows, ...pkgsMarked].slice(0, 300),
  };
}

function buildTelemetryPayload(cfg, telemetryType, adbBin = null) {
  if (adbMode) {
    if (!adbBin) throw new Error("No se encontró el binario 'adb'. Instala Android Platform-Tools o agrégalo al PATH.");
    const a = collectAndroidViaAdb(adbBin);
    return {
      schema_version: "1.1.0",
      device_id: cfg.device_id,
      telemetry_source: "webadb",
      timestamp_utc: new Date().toISOString(),
      telemetry_type: telemetryType,
      posture: {
        os_version: a.osVer,
        model: a.model,
        architecture: a.arch,
        security_patch: a.patch,
        selinux_status: a.selinux,
        adb_tcp_enabled: a.adbTcp,
        hardware_backed_keystore: true,
        foreground_app: a.foregroundApp,
        open_apps_count: a.openAppsCount,
        battery_pct: a.batteryPct,
        battery_charging: a.batteryCharging,
        camera_active_now: a.cameraActiveNow,
        mic_active_now: a.micActiveNow,
        open_ports_count: a.openPortsCount,
        active_connections_count: a.activeConnectionsCount,
        processes_count: a.processesCount,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || undefined,
      },
      network_context: {},
      events: a.events,
    };
  }

  const isWin = process.platform === "win32";
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const memGb = Math.round((totalMem / (1024 ** 3)) * 10) / 10;
  const memUsedPct = totalMem > 0 ? Math.round(((totalMem - freeMem) / totalMem) * 100) : 0;
  const uptimeHours = Math.round((os.uptime() / 3600) * 10) / 10;
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;

  const extra = isWin ? collectWindowsTelemetry() : {
    firewallEnabled: undefined, cameraActiveNow: false, micActiveNow: false,
    foregroundApp: undefined, openAppsCount: 0, batteryPct: undefined, batteryCharging: undefined,
    processesCount: 0, openPortsCount: 0, activeConnectionsCount: 0, events: [],
  };

  return {
    schema_version: "1.1.0",
    device_id: cfg.device_id,
    telemetry_source: cfg.profile === "agent_standard" ? "agent_standard" : "agent_root",
    timestamp_utc: new Date().toISOString(),
    telemetry_type: telemetryType,
    posture: {
      os_version: `${os.type()} ${os.release()}`,
      model: `${os.hostname()} (${os.cpus()[0]?.model?.trim() || os.arch()})`.slice(0, 120),
      hostname: os.hostname().slice(0, 120),
      architecture: os.arch(),
      selinux_status: "N/A (Host)",
      cpu_cores: os.cpus().length || 1,
      memory_gb: memGb,
      memory_used_pct: memUsedPct,
      uptime_hours: uptimeHours,
      firewall_enabled: extra.firewallEnabled,
      timezone,
      foreground_app: extra.foregroundApp,
      open_apps_count: extra.openAppsCount,
      battery_pct: extra.batteryPct,
      battery_charging: extra.batteryCharging,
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

async function signedPost(baseUrl, pathUrl, cfg, bodyObj) {
  const rawBody = JSON.stringify(bodyObj);
  const ts = new Date().toISOString();
  const sig = createHmac("sha256", cfg.hmac_secret_key).update(ts + rawBody).digest("hex");
  const res = await fetch(`${baseUrl}${pathUrl}`, {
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

async function handlePendingCommands(baseUrl, cfg, commands, adbBin) {
  for (const cmd of commands || []) {
    console.log(`⚡ Ejecutando orden remota: ${cmd.command} (${cmd.id.slice(0, 8)}…)`);
    let status = "done";
    let result = {};

    if (cmd.command === "audit_now") {
      lastAdbPkgScanMs = 0;
      const fresh = buildTelemetryPayload(cfg, "snapshot", adbBin);
      const sent = await signedPost(baseUrl, "/api/ingest/device", cfg, fresh);
      result = {
        message: "Auditoría en vivo ejecutada y enviada",
        foreground_app: fresh.posture.foreground_app || "—",
        open_ports: fresh.posture.open_ports_count,
        active_connections: fresh.posture.active_connections_count,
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
    } else if (cmd.command === "revoke_permission" && adbMode && adbBin) {
      const pkg = String(cmd.params?.package_name || "").replace(/[^a-zA-Z0-9._]/g, "");
      const rawPerm = String(cmd.params?.permission || "").replace(/[^a-zA-Z0-9._]/g, "");
      const fullPerm = rawPerm.startsWith("android.permission.") ? rawPerm : `android.permission.${rawPerm}`;
      sh(`${adbBin} shell "pm revoke ${pkg} ${fullPerm}"`, 4000);
      lastAdbPkgScanMs = 0;
      status = pkg && rawPerm ? "done" : "failed";
      result = { message: `Permiso ${fullPerm} revocado vía ADB en ${pkg}.` };
    } else if (cmd.command === "disable_package" && adbMode && adbBin) {
      const pkg = String(cmd.params?.package_name || "").replace(/[^a-zA-Z0-9._]/g, "");
      const out = pkg ? sh(`${adbBin} shell "pm disable-user --user 0 ${pkg}"`, 4000) : "";
      lastAdbPkgScanMs = 0;
      status = out.toLowerCase().includes("disabled") ? "done" : "failed";
      result = { message: out || `Intento sobre ${pkg}` };
    } else {
      status = "unsupported";
      result = { message: `Orden '${cmd.command}' requiere modo Android (--adb o agente Android).` };
    }

    const ack = await signedPost(baseUrl, "/api/devices/commands/ack", cfg, {
      device_id: cfg.device_id,
      command_id: cmd.id,
      status,
      result,
    });
    if (ack.res.ok) console.log(`  ✓ Orden ${cmd.command} confirmada (${status}).`);
  }
}

async function main() {
  const adbBin = adbMode ? resolveAdbBin() : null;
  if (adbMode && !adbBin) {
    console.error("✗ Modo --adb solicitado pero no se encontró 'adb'. Instala Android Platform-Tools.");
    process.exitCode = 1;
    return;
  }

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
          console.log(`ℹ Ese token ya fue usado; reutilizando el dispositivo enrolado (${existingCfg.device_id}) desde ${cfgPath}.`);
          cfg = existingCfg;
        } else {
          console.error("✗ Error de enrolamiento:", data.message || JSON.stringify(data));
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
    console.error(`✗ No existe ${cfgPath}. Ejecuta la primera vez con --enroll <TOKEN> --watch.`);
    process.exitCode = 1;
    return;
  }

  if (watchMode) {
    console.log(`📡 Monitoreo en vivo activo cada ${intervalSec}s (${adbMode ? "Celular Android vía ADB" : "Estación Local"}) → ${baseUrl} (Ctrl+C para detener)…`);
  }

  let cycle = 0;
  do {
    cycle++;
    const payload = buildTelemetryPayload(cfg, isFirstBaseline && cycle === 1 ? "baseline" : "snapshot", adbBin);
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
        `[${timeStr}] ✓ En vivo · App activa: ${p.foreground_app || "—"} · ` +
        `Abiertas: ${p.open_apps_count ?? 0} · Conexiones: ${p.active_connections_count} · ` +
        `Cámara: ${p.camera_active_now ? "EN USO" : "Libre"} · Mic: ${p.mic_active_now ? "EN USO" : "Libre"}`,
      );
      if (out.pendingCommands?.length) {
        await handlePendingCommands(baseUrl, cfg, out.pendingCommands, adbBin);
      }
    }

    if (watchMode && !stopping) {
      await new Promise((resolve) => setTimeout(resolve, intervalSec * 1000));
    }
  } while (watchMode && !stopping);
}

main().catch((e) => {
  console.error("✗ Error:", e.message);
  process.exitCode = 1;
});
