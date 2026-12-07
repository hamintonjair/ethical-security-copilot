import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";
import { newToken, sha256 } from "./crypto.js";
import type { Store } from "./store.js";
import { sendAlertIfDue } from "./alerts.js";
import { enrichIocs } from "./threat_intel.js";

export const MOBILE_PROFILES = ["agent_root", "agent_standard", "web_triage", "dns_gateway", "webadb"] as const;
export type MobileProfile = (typeof MOBILE_PROFILES)[number];

export const MOBILE_COMMANDS = [
  "audit_now",
  "revoke_permission",
  "disable_package",
  "block_uid_network",
  "conditional_access_revoke",
] as const;

export const MobileEnrollCreateIn = z.object({
  organization: z.string().trim().min(1).max(200),
  label: z.string().trim().min(2).max(120),
  profile: z.enum(MOBILE_PROFILES).default("web_triage"),
});

export const DeviceEnrollIn = z.object({
  token: z.string().trim().min(16).max(200),
  label: z.string().trim().min(1).max(120).optional(),
});

export const MobileTelemetryIn = z.object({
  schema_version: z.string().default("1.1.0"),
  device_id: z.string().trim().min(3).max(120),
  telemetry_source: z.enum(["agent_root", "agent_standard", "web_triage", "dns_gateway", "webadb"]),
  timestamp_utc: z.string().default(() => new Date().toISOString()),
  telemetry_type: z.enum(["baseline", "delta", "snapshot"]).default("snapshot"),
  posture: z.object({
    os_version: z.string().max(80).optional(),
    model: z.string().max(120).optional(),
    hostname: z.string().max(120).optional(),
    architecture: z.string().max(40).optional(),
    security_patch: z.string().max(40).optional(),
    selinux_status: z.string().max(40).optional(),
    adb_tcp_enabled: z.boolean().optional(),
    hardware_backed_keystore: z.boolean().optional(),
    magisk_modules: z.array(z.string().max(120)).max(100).optional(),
    user_ca_certs_count: z.number().int().min(0).max(500).optional(),
    webgl_renderer: z.string().max(240).optional(),
    emulator_suspected: z.boolean().optional(),
    cpu_cores: z.number().int().min(1).max(512).optional(),
    memory_gb: z.number().min(0).max(4096).optional(),
    memory_used_pct: z.number().min(0).max(100).optional(),
    uptime_hours: z.number().min(0).max(1_000_000).optional(),
    firewall_enabled: z.boolean().optional(),
    antivirus_status: z.string().max(120).optional(),
    timezone: z.string().max(80).optional(),
    language: z.string().max(40).optional(),
    screen_res: z.string().max(40).optional(),
    connection_type: z.string().max(40).optional(),
    rtt_ms: z.number().min(0).max(60_000).optional(),
    open_ports_count: z.number().int().min(0).max(65535).optional(),
    active_connections_count: z.number().int().min(0).max(65535).optional(),
    processes_count: z.number().int().min(0).max(100_000).optional(),
    interfaces: z.array(z.object({
      name: z.string().max(80),
      ip: z.string().max(80),
      family: z.string().max(16).optional(),
    })).max(32).optional(),
    camera_active_now: z.boolean().optional(),
    mic_active_now: z.boolean().optional(),
    browser_permissions: z.record(z.string(), z.string().max(32)).optional(),
    battery_pct: z.number().min(0).max(100).optional(),
    battery_charging: z.boolean().optional(),
    storage_used_gb: z.number().min(0).max(100_000).optional(),
    storage_quota_gb: z.number().min(0).max(100_000).optional(),
    downlink_mbps: z.number().min(0).max(100_000).optional(),
    screen_orientation: z.string().max(40).optional(),
    cameras_count: z.number().int().min(0).max(32).optional(),
    microphones_count: z.number().int().min(0).max(32).optional(),
    foreground_app: z.string().max(160).optional(),
    open_apps_count: z.number().int().min(0).max(10_000).optional(),
  }).default({}),
  network_context: z.object({
    public_ip: z.string().max(80).optional(),
    ja4_fingerprint: z.string().max(120).optional(),
    ja4_mismatch: z.boolean().optional(),
    webrtc_leak_detected: z.boolean().optional(),
    webrtc_candidates: z.array(z.string().max(120)).max(30).optional(),
    dns_hijack_detected: z.boolean().optional(),
    authorized_geo: z.object({
      lat: z.number(),
      lon: z.number(),
      accuracy_m: z.number().optional(),
    }).optional(),
    ip_intel: z.record(z.string(), z.unknown()).optional(),
  }).default({}),
  events: z.array(z.record(z.string(), z.unknown())).max(500).default([]),
});

export const MobileCommandIn = z.object({
  command: z.enum(MOBILE_COMMANDS),
  params: z.record(z.string(), z.unknown()).default({}),
});

export const DeviceCommandAckIn = z.object({
  device_id: z.string().trim().min(3).max(120),
  command_id: z.string().uuid(),
  status: z.enum(["done", "failed", "unsupported"]).default("done"),
  result: z.record(z.string(), z.unknown()).default({}),
});

export const DeviceUnlinkIn = z.object({
  device_id: z.string().trim().min(3).max(120),
});

export interface MobileBaseline {
  packages: Record<string, { sha256?: string; cert_fingerprint?: string; installer?: string }>;
  magisk_modules: string[];
  user_ca_certs_count: number;
  selinux_status?: string;
  adb_tcp_enabled?: boolean;
}

export interface DriftItem {
  kind: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  detail: string;
}

export interface MitreDetection {
  rule: string;
  technique: string;
  severity: "low" | "medium" | "high" | "critical";
  detail: string;
  target?: string;
}

export function buildBaseline(payload: z.infer<typeof MobileTelemetryIn>): MobileBaseline {
  const packages: MobileBaseline["packages"] = {};
  for (const ev of payload.events) {
    if (ev.category === "package_audit" && typeof ev.package_name === "string" && ev.package_name) {
      packages[ev.package_name] = {
        sha256: typeof ev.apk_sha256 === "string" ? ev.apk_sha256 : undefined,
        cert_fingerprint: typeof ev.cert_fingerprint === "string" ? ev.cert_fingerprint : undefined,
        installer: typeof ev.installer === "string" ? ev.installer : undefined,
      };
    }
  }
  return {
    packages,
    magisk_modules: [...(payload.posture.magisk_modules ?? [])],
    user_ca_certs_count: payload.posture.user_ca_certs_count ?? 0,
    selinux_status: payload.posture.selinux_status,
    adb_tcp_enabled: payload.posture.adb_tcp_enabled,
  };
}

export function evaluateBaselineDrift(baseline: MobileBaseline, payload: z.infer<typeof MobileTelemetryIn>): DriftItem[] {
  const drift: DriftItem[] = [];
  for (const ev of payload.events) {
    if (ev.category !== "package_audit" || typeof ev.package_name !== "string") continue;
    const prev = baseline.packages[ev.package_name];
    if (!prev) {
      drift.push({
        kind: "new_package",
        severity: ev.installer === "unknown_sideload" ? "high" : "info",
        detail: `Nuevo paquete respecto al baseline: ${ev.package_name} (origen: ${String(ev.installer ?? "desconocido")})`,
      });
    } else if (typeof ev.cert_fingerprint === "string" && prev.cert_fingerprint && ev.cert_fingerprint !== prev.cert_fingerprint) {
      drift.push({
        kind: "cert_mutation",
        severity: "critical",
        detail: `Mutación de firma de certificado en ${ev.package_name} (posible suplantación/reempaquetado).`,
      });
    }
  }

  const baseMods = new Set(baseline.magisk_modules ?? []);
  for (const m of payload.posture.magisk_modules ?? []) {
    if (!baseMods.has(m)) {
      drift.push({ kind: "new_magisk_module", severity: "critical", detail: `Nuevo módulo Magisk fuera del baseline: ${m}` });
    }
  }
  if ((payload.posture.user_ca_certs_count ?? 0) > (baseline.user_ca_certs_count ?? 0)) {
    drift.push({ kind: "new_user_ca", severity: "high", detail: `Aumento de certificados CA de usuario (${baseline.user_ca_certs_count} → ${payload.posture.user_ca_certs_count}).` });
  }
  if (baseline.selinux_status === "Enforcing" && payload.posture.selinux_status === "Permissive") {
    drift.push({ kind: "selinux_downgrade", severity: "critical", detail: "SELinux degradado de Enforcing a Permissive." });
  }
  if (baseline.adb_tcp_enabled === false && payload.posture.adb_tcp_enabled === true) {
    drift.push({ kind: "adb_tcp_enabled", severity: "high", detail: "ADB sobre TCP activado respecto al baseline." });
  }
  return drift;
}

export function evaluateMitreRules(
  payload: z.infer<typeof MobileTelemetryIn>,
  drift: DriftItem[],
  knownBadIocs: Set<string> = new Set(),
): MitreDetection[] {
  const out: MitreDetection[] = [];

  for (const ev of payload.events) {
    if (ev.category === "package_audit") {
      const pkg = String(ev.package_name ?? "desconocido");
      const perms = Array.isArray(ev.dangerous_permissions) ? ev.dangerous_permissions.map(String) : [];
      const hasAccess = perms.some((p) => /ACCESSIBILITY|NOTIFICATION_LISTENER/i.test(p));
      const spyPerms = perms.filter((p) => /CAMERA|RECORD_AUDIO|READ_SMS|RECEIVE_SMS|SEND_SMS|READ_CALL_LOG|PROCESS_OUTGOING_CALLS|BIND_DEVICE_ADMIN|BIND_ACCESSIBILITY_SERVICE|SYSTEM_ALERT_WINDOW/i.test(p));
      if (ev.installer === "unknown_sideload" && hasAccess) {
        out.push({
          rule: "Abuso de Accesibilidad + Sideloading",
          technique: "T1417",
          severity: "critical",
          target: pkg,
          detail: `Paquete instalado fuera de tienda (${pkg}) solicita permisos de Accesibilidad / Notificaciones (${perms.join(", ")}).`,
        });
      } else if (spyPerms.length >= 2 || spyPerms.some((p) => /BIND_DEVICE_ADMIN|READ_SMS|READ_CALL_LOG/i.test(p))) {
        out.push({
          rule: "Permisos sensibles de posible Stalkerware / Espionaje",
          technique: "T1636",
          severity: ev.installer === "unknown_sideload" || spyPerms.some((p) => /BIND_DEVICE_ADMIN|ACCESSIBILITY/i.test(p)) ? "critical" : "high",
          target: pkg,
          detail: `La aplicación ${pkg} posee permisos intrusivos (${spyPerms.join(", ")}). Verifica si es legítima o revócale el permiso.`,
        });
      }
      if (typeof ev.apk_sha256 === "string" && knownBadIocs.has(ev.apk_sha256.toLowerCase())) {
        out.push({
          rule: "Hash de APK malicioso conocido",
          technique: "T1437",
          severity: "critical",
          target: pkg,
          detail: `El SHA-256 de ${pkg} coincide con un IoC malicioso registrado.`,
        });
      }
    }

    if (ev.category === "sensor_audit" && ev.active_now === true) {
      const sensor = String(ev.sensor ?? "");
      const app = String(ev.app ?? "proceso desconocido");
      const appPath = String(ev.app_path ?? "");
      const suspiciousPath = /temp|appdata\\local\\temp|downloads|public|programdata/i.test(appPath);
      if (sensor === "webcam") {
        out.push({
          rule: `Cámara activa en este instante (${app})`,
          technique: "T1125",
          severity: suspiciousPath ? "critical" : "medium",
          target: app,
          detail: `El registro de privacidad del sistema indica que «${app}» mantiene abierta la cámara ahora mismo${appPath ? ` (${appPath})` : ""}.`,
        });
      } else if (sensor === "microphone") {
        out.push({
          rule: `Micrófono activo en este instante (${app})`,
          technique: "T1123",
          severity: suspiciousPath ? "critical" : "medium",
          target: app,
          detail: `El registro de privacidad del sistema indica que «${app}» mantiene abierto el micrófono ahora mismo${appPath ? ` (${appPath})` : ""}.`,
        });
      }
    }

    if (ev.category === "process_audit" || ev.category === "memory_audit") {
      const path = String(ev.library_path ?? ev.path ?? "");
      const proc = String(ev.process ?? "");
      if (/\/data\/local\/tmp/i.test(path) || /frida|zygisk/i.test(`${path} ${proc}`)) {
        out.push({
          rule: "Inyección en Espacio de Usuario",
          technique: "T1407",
          severity: "critical",
          target: proc || path,
          detail: `Librería sospechosa o artefacto de hooking detectado (${path || proc}).`,
        });
      }
    }

    if (ev.category === "listening_port") {
      const port = Number(ev.port ?? 0);
      const bind = String(ev.bind_ip ?? "");
      const wildcard = bind === "0.0.0.0" || bind === "::" || bind === "*";
      if (wildcard && [23, 445, 3389, 5555, 5900].includes(port)) {
        out.push({
          rule: `Puerto sensible expuesto en red (${port}/TCP)`,
          technique: "T1021",
          severity: port === 5555 || port === 23 ? "high" : "medium",
          target: `${bind}:${port}`,
          detail: `El puerto ${port} (${String(ev.process ?? "proceso del sistema")}) escucha en todas las interfaces (${bind}).`,
        });
      }
    }

    if (ev.category === "network_flow" || ev.category === "dns_query") {
      const dstIp = typeof ev.dst_ip === "string" ? ev.dst_ip.toLowerCase() : "";
      const dstDom = typeof ev.dst_domain === "string" ? ev.dst_domain.toLowerCase() : "";
      if ((dstIp && knownBadIocs.has(dstIp)) || (dstDom && knownBadIocs.has(dstDom))) {
        out.push({
          rule: "Infraestructura Maliciosa / C2",
          technique: "T1437",
          severity: "high",
          target: dstDom || dstIp,
          detail: `Comunicación hacia IoC malicioso conocido: ${dstDom || dstIp}.`,
        });
      }
    }
  }

  if ((payload.posture.user_ca_certs_count ?? 0) > 0 || payload.network_context.dns_hijack_detected || payload.network_context.ja4_mismatch) {
    out.push({
      rule: "Intercepción TLS / Proxy MITM",
      technique: "T1557",
      severity: "high",
      detail: `Indicadores de MITM: CA usuario=${payload.posture.user_ca_certs_count ?? 0}, DNS hijack=${!!payload.network_context.dns_hijack_detected}, JA4 mismatch=${!!payload.network_context.ja4_mismatch}.`,
    });
  }

  if (drift.some((d) => d.kind === "new_magisk_module")) {
    out.push({
      rule: "Persistencia Root no Autorizada",
      technique: "T1624",
      severity: "critical",
      detail: drift.filter((d) => d.kind === "new_magisk_module").map((d) => d.detail).join("; "),
    });
  }

  if (payload.posture.hardware_backed_keystore === false) {
    out.push({
      rule: "Sin bloqueo biométrico/PIN respaldado por hardware (TEE)",
      technique: "Postura",
      severity: "medium",
      detail: "El dispositivo no reportó autenticador de plataforma con verificación de usuario.",
    });
  }
  if (payload.network_context.webrtc_leak_detected) {
    out.push({
      rule: "Fuga de IP local/pública vía WebRTC",
      technique: "Postura Red",
      severity: "medium",
      detail: `Candidatos ICE detectados: ${(payload.network_context.webrtc_candidates ?? []).join(", ") || "sí"}.`,
    });
  }
  if (payload.posture.selinux_status === "Permissive") {
    out.push({
      rule: "SELinux en modo Permissive",
      technique: "Postura SO",
      severity: "high",
      detail: "El control de acceso obligatorio (SELinux) está deshabilitado.",
    });
  }
  if (payload.posture.firewall_enabled === false) {
    out.push({
      rule: "Firewall del sistema desactivado",
      technique: "Postura Host",
      severity: "high",
      detail: "Al menos un perfil del firewall local se reportó en estado OFF.",
    });
  }
  const bp = payload.posture.browser_permissions ?? {};
  if (bp.camera === "granted" || bp.microphone === "granted") {
    const grantedList = [bp.camera === "granted" ? "Cámara" : null, bp.microphone === "granted" ? "Micrófono" : null].filter(Boolean).join(" y ");
    out.push({
      rule: `Permiso persistente de ${grantedList} concedido en navegador`,
      technique: "Postura Privacidad",
      severity: "low",
      detail: `El navegador tiene permiso permanente concedido para ${grantedList}. Revisa los permisos de sitios web si no lo reconoces.`,
    });
  }
  const ipTz = typeof (payload.network_context.ip_intel as any)?.timezone === "string" ? String((payload.network_context.ip_intel as any).timezone) : "";
  if (payload.posture.timezone && ipTz && payload.posture.timezone !== ipTz) {
    out.push({
      rule: "Discrepancia entre Zona Horaria y Red IP",
      technique: "Postura Red",
      severity: "low",
      detail: `El equipo reporta zona horaria ${payload.posture.timezone}, pero su IP pública geolocaliza en ${ipTz} (posible VPN, proxy o viaje).`,
    });
  }

  return out;
}

const iso = (v: unknown) => (v instanceof Date ? v.toISOString() : new Date(String(v)).toISOString());

export async function createEnrollToken(
  store: Store,
  input: z.infer<typeof MobileEnrollCreateIn>,
  actor: string,
) {
  const id = randomUUID();
  const rawToken = newToken();
  const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
  await store.db.query(
    `insert into public.mobile_enroll_tokens (id, token_hash, organization, label, profile, created_by, expires_at)
     values ($1,$2,$3,$4,$5,$6,$7)`,
    [id, sha256(rawToken), input.organization, input.label, input.profile, actor, expiresAt],
  );
  await store.audit({ actor, role: "authorizer", action: "mobile:enroll_token_created", payload: { organization: input.organization, label: input.label, profile: input.profile } });
  return { id, token: rawToken, expiresAt, organization: input.organization, label: input.label, profile: input.profile };
}

export async function enrollDevice(store: Store, input: z.infer<typeof DeviceEnrollIn>) {
  const row = (await store.db.query(
    "select * from public.mobile_enroll_tokens where token_hash=$1",
    [sha256(input.token)],
  ))[0];
  if (!row || row.used_at || new Date(row.expires_at).getTime() < Date.now()) {
    return null;
  }
  const deviceId = randomUUID();
  const deviceToken = newToken();
  const hmacSecret = newToken();
  const label = input.label || row.label;

  await store.db.query("update public.mobile_enroll_tokens set used_at=now() where id=$1", [row.id]);
  await store.db.query(
    `insert into public.mobile_devices (id, organization, label, profile, token_hash, hmac_secret_enc, created_by, last_seen)
     values ($1,$2,$3,$4,$5,$6,$7,now())`,
    [deviceId, row.organization, label, row.profile, sha256(deviceToken), store.sealSecret(hmacSecret), row.created_by],
  );
  await store.audit({ actor: deviceId, role: "agent", action: "mobile:device_enrolled", payload: { organization: row.organization, profile: row.profile, label } });
  return { device_id: deviceId, device_token: deviceToken, hmac_secret_key: hmacSecret, organization: row.organization as string, profile: row.profile as string };
}

async function verifyDeviceHmac(
  store: Store,
  opts: { deviceId: string; bearerToken: string; timestamp: string; signature: string; rawBody: string },
): Promise<{ ok: true; dev: any } | { ok: false; status: number; code: string; message: string }> {
  const dev = (await store.db.query("select * from public.mobile_devices where id=$1", [opts.deviceId]))[0];
  if (!dev) return { ok: false, status: 401, code: "UNAUTHORIZED", message: "Dispositivo no reconocido." };

  const tokenGot = sha256(opts.bearerToken);
  if (tokenGot.length !== dev.token_hash.length || !timingSafeEqual(Buffer.from(tokenGot), Buffer.from(dev.token_hash))) {
    return { ok: false, status: 401, code: "UNAUTHORIZED", message: "Token de dispositivo inválido." };
  }
  if (dev.kill_switch) {
    return { ok: false, status: 403, code: "DEVICE_KILL_SWITCH", message: "El dispositivo tiene el kill switch activo." };
  }

  const tsMs = Date.parse(opts.timestamp);
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > 5 * 60_000) {
    return { ok: false, status: 401, code: "STALE_TIMESTAMP", message: "X-Timestamp ausente o fuera de la ventana de 5 minutos." };
  }
  const secret = store.unsealSecret(dev.hmac_secret_enc);
  const expectedSig = createHmac("sha256", secret).update(opts.timestamp + opts.rawBody).digest("hex");
  const gotSig = opts.signature.trim().toLowerCase();
  if (expectedSig.length !== gotSig.length || !timingSafeEqual(Buffer.from(expectedSig), Buffer.from(gotSig))) {
    return { ok: false, status: 401, code: "BAD_SIGNATURE", message: "Firma HMAC-SHA256 inválida." };
  }
  return { ok: true, dev };
}

export async function verifyAndIngestTelemetry(
  store: Store,
  opts: { bearerToken: string; timestamp: string; signature: string; rawBody: string; payload: z.infer<typeof MobileTelemetryIn> },
): Promise<{ ok: true; drift: DriftItem[]; detections: MitreDetection[]; pendingCommands: any[] } | { ok: false; status: number; code: string; message: string }> {
  const auth = await verifyDeviceHmac(store, {
    deviceId: opts.payload.device_id,
    bearerToken: opts.bearerToken,
    timestamp: opts.timestamp,
    signature: opts.signature,
    rawBody: opts.rawBody,
  });
  if (!auth.ok) return auth;
  return recordTelemetry(store, auth.dev, opts.payload);
}

export async function ackMobileCommand(
  store: Store,
  opts: { bearerToken: string; timestamp: string; signature: string; rawBody: string; payload: z.infer<typeof DeviceCommandAckIn> },
): Promise<{ ok: true; id: string; status: string } | { ok: false; status: number; code: string; message: string }> {
  const auth = await verifyDeviceHmac(store, {
    deviceId: opts.payload.device_id,
    bearerToken: opts.bearerToken,
    timestamp: opts.timestamp,
    signature: opts.signature,
    rawBody: opts.rawBody,
  });
  if (!auth.ok) return auth;
  const rows = await store.db.query(
    `update public.mobile_commands
     set status=$3, acked_at=now(), result_json=$4::jsonb
     where id=$1 and device_id=$2
     returning id, command, status`,
    [opts.payload.command_id, auth.dev.id, opts.payload.status, JSON.stringify(opts.payload.result ?? {})],
  );
  if (!rows.length) return { ok: false, status: 404, code: "COMMAND_NOT_FOUND", message: "Orden no encontrada para este dispositivo." };
  await store.audit({
    actor: auth.dev.id,
    role: "agent",
    action: "mobile:command_acked",
    payload: { deviceId: auth.dev.id, commandId: rows[0].id, command: rows[0].command, status: rows[0].status },
  });
  return { ok: true, id: rows[0].id as string, status: rows[0].status as string };
}

export async function unlinkDeviceSelf(
  store: Store,
  opts: { bearerToken: string; timestamp: string; signature: string; rawBody: string; payload: z.infer<typeof DeviceUnlinkIn> },
): Promise<{ ok: true } | { ok: false; status: number; code: string; message: string }> {
  const auth = await verifyDeviceHmac(store, {
    deviceId: opts.payload.device_id,
    bearerToken: opts.bearerToken,
    timestamp: opts.timestamp,
    signature: opts.signature,
    rawBody: opts.rawBody,
  });
  if (!auth.ok) return auth;
  await store.db.query("delete from public.mobile_devices where id=$1", [auth.dev.id]);
  await store.audit({
    actor: auth.dev.id,
    role: "agent",
    action: "mobile:device_self_unlinked",
    payload: { deviceId: auth.dev.id, organization: auth.dev.organization, label: auth.dev.label },
  });
  return { ok: true };
}

export async function submitWebTriage(
  store: Store,
  token: string,
  payloadInput: Omit<z.infer<typeof MobileTelemetryIn>, "device_id" | "telemetry_source"> & { label?: string },
) {
  const tok = (await store.db.query("select * from public.mobile_enroll_tokens where token_hash=$1", [sha256(token)]))[0];
  if (!tok || tok.used_at || new Date(tok.expires_at).getTime() < Date.now()) {
    return null;
  }
  const deviceId = randomUUID();
  const deviceToken = newToken();
  const hmacSecret = newToken();
  await store.db.query("update public.mobile_enroll_tokens set used_at=now() where id=$1", [tok.id]);
  await store.db.query(
    `insert into public.mobile_devices (id, organization, label, profile, token_hash, hmac_secret_enc, created_by, last_seen)
     values ($1,$2,$3,$4,$5,$6,$7,now())`,
    [deviceId, tok.organization, payloadInput.label || tok.label, "web_triage", sha256(deviceToken), store.sealSecret(hmacSecret), tok.created_by],
  );
  const dev = (await store.db.query("select * from public.mobile_devices where id=$1", [deviceId]))[0];
  const parsed = MobileTelemetryIn.parse({
    ...payloadInput,
    device_id: deviceId,
    telemetry_source: "web_triage",
    telemetry_type: "baseline",
  });
  const res = await recordTelemetry(store, dev, parsed);
  return {
    deviceId,
    deviceToken,
    hmacSecret,
    label: (payloadInput.label || tok.label) as string,
    organization: tok.organization as string,
    ...res,
  };
}

const isPrivateOrCgnat = (ip: string) =>
  /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|fc|fd|fe80)/i.test(ip);

async function enrichPublicIp(ip?: string) {
  const clean = (ip ?? "").trim();
  if (!clean || !isIP(clean) || isPrivateOrCgnat(clean)) return null;
  const out: Record<string, unknown> = { ip: clean };
  try {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 2200);
    try {
      const r = await fetch(`https://ipwho.is/${encodeURIComponent(clean)}`, { signal: ac.signal, headers: { Accept: "application/json" } });
      if (r.ok) {
        const j: any = await r.json();
        if (j?.success !== false) {
          out.country = j.country || null;
          out.countryCode = j.country_code || null;
          out.city = j.city || null;
          out.region = j.region || null;
          out.isp = j.connection?.isp || j.connection?.org || null;
          out.asn = j.connection?.asn ? `AS${j.connection.asn}` : null;
          out.lat = typeof j.latitude === "number" ? j.latitude : null;
          out.lon = typeof j.longitude === "number" ? j.longitude : null;
          out.timezone = j.timezone?.id || null;
        }
      }
    } finally { clearTimeout(t); }
  } catch { /* best-effort */ }
  try {
    const ti = await enrichIocs({ ips: [clean] });
    const item = ti.items[0];
    if (item) {
      out.reputation = item.verdict;
      out.reputationDetail = item.details.join("; ");
    }
  } catch { /* best-effort */ }
  return out;
}

async function recordTelemetry(
  store: Store,
  dev: any,
  payload: z.infer<typeof MobileTelemetryIn>,
): Promise<{ ok: true; drift: DriftItem[]; detections: MitreDetection[]; pendingCommands: any[]; ipIntel?: Record<string, unknown> | null }> {
  const ipIntel = await enrichPublicIp(payload.network_context.public_ip);
  if (ipIntel) payload.network_context.ip_intel = ipIntel;

  const baseline = dev.baseline_json as MobileBaseline | null;
  let drift: DriftItem[] = [];
  if (!baseline) {
    const newBase = buildBaseline(payload);
    await store.db.query("update public.mobile_devices set baseline_json=$2::jsonb where id=$1", [dev.id, JSON.stringify(newBase)]);
  } else {
    drift = evaluateBaselineDrift(baseline, payload);
  }

  const detections = evaluateMitreRules(payload, drift);
  await store.db.query(
    `insert into public.mobile_telemetry (id, device_id, telemetry_source, telemetry_type, payload_json, drift_json, detections_json)
     values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb)`,
    [randomUUID(), dev.id, payload.telemetry_source, payload.telemetry_type, JSON.stringify(payload), JSON.stringify(drift), JSON.stringify(detections)],
  );
  await store.db.query(
    "update public.mobile_devices set last_posture_json=$2::jsonb, last_network_json=$3::jsonb, last_seen=now() where id=$1",
    [dev.id, JSON.stringify(payload.posture), JSON.stringify(payload.network_context)],
  );

  if (detections.some((d) => d.severity === "critical" || d.severity === "high")) {
    await store.audit({
      actor: dev.id,
      role: "agent",
      action: "mobile:threat_detected",
      payload: { organization: dev.organization, device: dev.label, rules: detections.map((d) => `${d.technique}:${d.rule}`) },
    });
    await sendAlertIfDue(store, {
      kind: "finding",
      severity: detections.some((d) => d.severity === "critical") ? "critical" : "high",
      organization: dev.organization,
      title: `Amenaza móvil en ${dev.label}: ${detections[0].rule} (${detections[0].technique})`,
      asset: dev.id,
    });
  }

  const pending = (await store.db.query(
    "select id, command, params_json, created_at from public.mobile_commands where device_id=$1 and status='pending' order by created_at asc",
    [dev.id],
  )).map((c) => ({ id: c.id, command: c.command, params: c.params_json, createdAt: iso(c.created_at) }));

  return { ok: true, drift, detections, pendingCommands: pending, ipIntel };
}

export async function listMobileDevices(store: Store, organization?: string | null) {
  const org = organization?.trim().toLowerCase();
  const rows = org
    ? await store.db.query("select id, organization, label, profile, last_posture_json, last_network_json, status, kill_switch, last_seen, created_by, created_at from public.mobile_devices where lower(trim(organization))=$1 order by coalesce(last_seen, created_at) desc", [org])
    : await store.db.query("select id, organization, label, profile, last_posture_json, last_network_json, status, kill_switch, last_seen, created_by, created_at from public.mobile_devices order by coalesce(last_seen, created_at) desc");
  return rows.map((r) => ({
    id: r.id as string,
    organization: r.organization as string,
    label: r.label as string,
    profile: r.profile as string,
    posture: r.last_posture_json ?? {},
    network: r.last_network_json ?? {},
    status: r.status as string,
    killSwitch: !!r.kill_switch,
    lastSeen: r.last_seen ? iso(r.last_seen) : null,
    createdBy: r.created_by as string,
    createdAt: iso(r.created_at),
  }));
}

export async function getMobileDeviceDetail(store: Store, deviceId: string) {
  const d = (await store.db.query("select id, organization, label, profile, baseline_json, last_posture_json, last_network_json, status, kill_switch, last_seen, created_by, created_at from public.mobile_devices where id=$1", [deviceId]))[0];
  if (!d) return null;
  const telemetry = (await store.db.query("select id, telemetry_source, telemetry_type, received_at, payload_json, drift_json, detections_json from public.mobile_telemetry where device_id=$1 order by received_at desc limit 25", [deviceId]))
    .map((t) => ({ id: t.id, source: t.telemetry_source, type: t.telemetry_type, receivedAt: iso(t.received_at), payload: t.payload_json, drift: t.drift_json, detections: t.detections_json }));
  const commands = (await store.db.query("select id, command, params_json, status, created_by, created_at, acked_at, result_json from public.mobile_commands where device_id=$1 order by created_at desc limit 25", [deviceId]))
    .map((c) => ({ id: c.id, command: c.command, params: c.params_json, status: c.status, createdBy: c.created_by, createdAt: iso(c.created_at), ackedAt: c.acked_at ? iso(c.acked_at) : null, result: c.result_json }));
  return {
    id: d.id as string,
    organization: d.organization as string,
    label: d.label as string,
    profile: d.profile as string,
    baseline: d.baseline_json,
    posture: d.last_posture_json ?? {},
    network: d.last_network_json ?? {},
    status: d.status as string,
    killSwitch: !!d.kill_switch,
    lastSeen: d.last_seen ? iso(d.last_seen) : null,
    createdBy: d.created_by as string,
    createdAt: iso(d.created_at),
    telemetry,
    commands,
  };
}

export async function queueMobileCommand(store: Store, deviceId: string, input: z.infer<typeof MobileCommandIn>, actor: string, role: any) {
  const id = randomUUID();
  await store.db.query(
    "insert into public.mobile_commands (id, device_id, command, params_json, created_by) values ($1,$2,$3,$4::jsonb,$5)",
    [id, deviceId, input.command, JSON.stringify(input.params), actor],
  );
  await store.audit({ actor, role, action: "mobile:command_queued", payload: { deviceId, command: input.command, params: input.params } });
  return { id, command: input.command, params: input.params, status: "pending" };
}

export async function setMobileKillSwitch(store: Store, deviceId: string, active: boolean, actor: string, role: any) {
  const rows = await store.db.query("update public.mobile_devices set kill_switch=$2, status=$3 where id=$1 returning id", [deviceId, active, active ? "halted" : "active"]);
  if (!rows.length) return false;
  await store.audit({ actor, role, action: active ? "mobile:kill_switch_on" : "mobile:kill_switch_off", payload: { deviceId } });
  return true;
}

export async function deleteMobileDevice(store: Store, deviceId: string, actor: string, role: any) {
  const rows = await store.db.query("delete from public.mobile_devices where id=$1 returning id, organization, label", [deviceId]);
  if (!rows.length) return false;
  await store.audit({ actor, role, action: "mobile:device_deleted", payload: { deviceId, organization: rows[0].organization, label: rows[0].label } });
  return true;
}

export function computeDevicePostureScore(posture: any, network: any, detections: any[] = []): { score: number; label: string } {
  let score = 100;
  if (posture?.hardware_backed_keystore === false) score -= 18;
  if (posture?.emulator_suspected) score -= 25;
  if (posture?.firewall_enabled === false) score -= 22;
  if (posture?.selinux_status === "Permissive") score -= 25;
  if (network?.webrtc_leak_detected) score -= 8;
  for (const d of detections) {
    if (d.severity === "critical") score -= 30;
    else if (d.severity === "high") score -= 18;
    else if (d.severity === "medium") score -= 7;
  }
  score = Math.max(0, Math.min(100, score));
  const label = score >= 85 ? "Postura Sólida" : score >= 60 ? "Postura Aceptable" : "Riesgo Elevado";
  return { score, label };
}

export function buildMobileDeviceReport(d: NonNullable<Awaited<ReturnType<typeof getMobileDeviceDetail>>>): string {
  const latest = d.telemetry?.[0];
  const detections: any[] = latest?.detections ?? [];
  const drift: any[] = latest?.drift ?? [];
  const events: any[] = latest?.payload?.events ?? [];
  const p: any = d.posture ?? {};
  const n: any = d.network ?? {};
  const ii: any = n.ip_intel ?? {};
  const { score, label } = computeDevicePostureScore(p, n, detections);

  const flows = events.filter((e) => e.category === "network_flow");
  const ports = events.filter((e) => e.category === "listening_port");
  const pkgs = events.filter((e) => e.category === "package_audit" || e.category === "process_audit");
  const sensors = events.filter((e) => e.category === "sensor_audit");

  const lines: string[] = [
    `# Diagnóstico de Defensa Móvil / Endpoint: ${d.label}`,
    "",
    `- **Organización:** ${d.organization}`,
    `- **ID de Dispositivo:** \`${d.id}\``,
    `- **Perfil de Telemetría:** \`${d.profile}\` (Política estricta Zero-Content)`,
    `- **Puntaje de Postura:** **${score}/100** (${label})`,
    `- **Estado Operativo:** ${d.killSwitch ? "DETENIDO (Kill Switch)" : "Activo"}`,
    `- **Última señal:** ${d.lastSeen ?? "—"}`,
    "",
    "## 1. Sistema, Hardware y Seguridad Local",
    `- **Sistema Operativo / Modelo:** ${p.os_version || "—"} · ${p.model || "—"} (${p.architecture || "—"})`,
    `- **CPU / Memoria / Uptime:** ${p.cpu_cores ? `${p.cpu_cores} núcleos` : "—"} · ${p.memory_gb ? `${p.memory_gb} GB RAM (${p.memory_used_pct ?? "?"}% en uso)` : "—"} · ${p.uptime_hours !== undefined ? `${p.uptime_hours} h activo` : "—"}`,
    `- **SELinux / Firewall:** SELinux=${p.selinux_status || "—"} · Firewall=${p.firewall_enabled === true ? "Activo" : p.firewall_enabled === false ? "DESACTIVADO" : "—"}`,
    `- **TEE / Certificados CA de usuario:** Keystore HW=${p.hardware_backed_keystore === true ? "Sí" : p.hardware_backed_keystore === false ? "No" : "—"} · CAs usuario=${p.user_ca_certs_count ?? 0}`,
    `- **Zona horaria / Pantalla:** ${p.timezone || "—"} · ${p.screen_res || "—"}`,
    "",
    "## 2. Inteligencia de Red y Ubicación",
    `- **IP Pública:** \`${n.public_ip || "—"}\``,
    `- **Operador / ASN:** ${ii.isp || "—"} ${ii.asn ? `(${ii.asn})` : ""}`,
    `- **Ubicación IP:** ${[ii.city, ii.region, ii.country].filter(Boolean).join(", ") || "—"}${ii.lat != null && ii.lon != null ? ` (${ii.lat}, ${ii.lon})` : ""}`,
    `- **Reputación Threat Intel:** ${ii.reputation || "clean"}${ii.reputationDetail ? ` — ${ii.reputationDetail}` : ""}`,
    `- **Exposición WebRTC:** ${n.webrtc_leak_detected ? `IPs visibles (${(n.webrtc_candidates ?? []).join(", ")})` : "Sin exposición"}`,
    "",
    `## 3. Reglas MITRE ATT&CK y Postura (${detections.length})`,
    ...(detections.length
      ? detections.map((x) => `- **[${String(x.severity).toUpperCase()}] ${x.rule}** (\`${x.technique}\`): ${x.detail}`)
      : ["- Sin alertas activas en el último reporte."]),
    "",
    `## 4. Desviaciones respecto al Baseline (${drift.length})`,
    ...(drift.length
      ? drift.map((dr) => `- **[${String(dr.severity).toUpperCase()}]** ${dr.detail}`)
      : ["- Sin desviaciones detectadas frente a la línea base."]),
    "",
    `## 5. Puertos en Escucha (${ports.length}) y Conexiones Activas (${flows.length})`,
    ...(ports.slice(0, 25).map((pt) => `- Puerto \`${pt.bind_ip || "*"}:${pt.port}\` (${pt.protocol || "tcp"}) — Proceso: \`${pt.process || "PID " + (pt.pid ?? "?")}\``)),
    ...(flows.slice(0, 30).map((fl) => `- Conexión \`${fl.dst_ip}:${fl.dst_port}\` (${fl.state || "ESTABLISHED"}) — Proceso: \`${fl.process || "PID " + (fl.pid ?? "?")}\``)),
    ...(ports.length === 0 && flows.length === 0 ? ["- Sin conexiones o puertos reportados en este perfil."] : []),
    "",
    `## 6. Procesos / Paquetes Auditados (${pkgs.length})`,
    ...(pkgs.slice(0, 30).map((pk) => `- \`${pk.package_name || pk.process || "item"}\`${pk.apk_sha256 ? ` · SHA-256: \`${String(pk.apk_sha256).slice(0, 16)}…\`` : ""}${pk.memory_kb ? ` · RAM: ${Math.round(Number(pk.memory_kb) / 1024)} MB` : ""}${Array.isArray(pk.dangerous_permissions) && pk.dangerous_permissions.length ? ` · Permisos sensibles: ${pk.dangerous_permissions.join(", ")}` : ""}`)),
    ...(pkgs.length === 0 ? ["- Sin paquetes/procesos listados en este corte."] : []),
    "",
    `## 7. Escudo Anti-Espionaje: Auditoría de Sensores (Cámara y Micrófono) (${sensors.length})`,
    `- **Estado en vivo:** Cámara=${p.camera_active_now ? "ACTIVA AHORA" : "Libre / Inactiva"} · Micrófono=${p.mic_active_now ? "ACTIVO AHORA" : "Libre / Inactivo"}`,
    ...(sensors.slice(0, 25).map((s) => `- **${s.sensor === "webcam" ? "Cámara" : "Micrófono"}** — App: \`${s.app}\` · Estado: ${s.active_now ? "**EN USO AHORA**" : "Inactivo"} · Último uso: ${s.last_used_utc || "—"}${s.app_path ? ` (\`${s.app_path}\`)` : ""}`)),
    ...(sensors.length === 0 ? ["- Sin registros de acceso a sensores en este perfil."] : []),
    "",
    `## 8. Historial de Movimientos de Red (${d.telemetry.length})`,
    ...d.telemetry.slice(0, 15).map((t) => {
      const nc = t.payload?.network_context ?? {};
      const info = nc.ip_intel ?? {};
      return `- **${t.receivedAt}** — IP \`${nc.public_ip || "—"}\` (${[info.isp, info.city, info.country].filter(Boolean).join(" · ") || "—"}) vía \`${t.source}\``;
    }),
  ];
  return lines.join("\n");
}
