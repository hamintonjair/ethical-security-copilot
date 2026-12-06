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
    architecture: z.string().max(40).optional(),
    security_patch: z.string().max(40).optional(),
    selinux_status: z.string().max(40).optional(),
    adb_tcp_enabled: z.boolean().optional(),
    hardware_backed_keystore: z.boolean().optional(),
    magisk_modules: z.array(z.string().max(120)).max(100).optional(),
    user_ca_certs_count: z.number().int().min(0).max(500).optional(),
    webgl_renderer: z.string().max(240).optional(),
    emulator_suspected: z.boolean().optional(),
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
      if (ev.installer === "unknown_sideload" && hasAccess) {
        out.push({
          rule: "Abuso de Accesibilidad + Sideloading",
          technique: "T1417",
          severity: "critical",
          target: pkg,
          detail: `Paquete instalado fuera de tienda (${pkg}) solicita permisos de Accesibilidad / Notificaciones (${perms.join(", ")}).`,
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

export async function verifyAndIngestTelemetry(
  store: Store,
  opts: { bearerToken: string; timestamp: string; signature: string; rawBody: string; payload: z.infer<typeof MobileTelemetryIn> },
): Promise<{ ok: true; drift: DriftItem[]; detections: MitreDetection[]; pendingCommands: any[] } | { ok: false; status: number; code: string; message: string }> {
  const dev = (await store.db.query("select * from public.mobile_devices where id=$1", [opts.payload.device_id]))[0];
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

  return recordTelemetry(store, dev, opts.payload);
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
  return { deviceId, organization: tok.organization as string, ...res };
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
          out.city = j.city || null;
          out.region = j.region || null;
          out.isp = j.connection?.isp || j.connection?.org || null;
          out.asn = j.connection?.asn ? `AS${j.connection.asn}` : null;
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
