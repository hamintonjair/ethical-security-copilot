import { randomUUID, createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { AssessmentInput, Assessment, type Role } from "./schemas.js";
import { canonical, sha256, sign, verifySignature, newToken, encryptSecret, decryptSecret } from "./crypto.js";
import { createHash } from "node:crypto";
import { canTransition, type State } from "./state.js";
import { redact } from "./redact.js";
import { openDb, type Db } from "./db.js";
import { sendAlertIfDue, type FetchFn as AlertFetchFn } from "./alerts.js";

type AssessmentT = z.infer<typeof Assessment>;
type Role = "authorizer" | "operator" | "analyst" | "agent" | "auditor";
const GENESIS = "0".repeat(64);
const AUDIT_LOCK = 727274; // clave del advisory lock que serializa la cadena de auditoría
const iso = (v: unknown) => (v instanceof Date ? v.toISOString() : new Date(String(v)).toISOString());

export class Store {
  private constructor(readonly db: Db, private signingKey: Buffer) {}

  /** `target`: "memory" (Postgres en proceso, para pruebas) o una URL postgres:// (p. ej. Supabase). */
  static async open(target: string, signingKey: Buffer): Promise<Store> {
    return new Store(await openDb(target), signingKey);
  }
  close() { return this.db.close(); }
  private totpEncKey() { return createHash("sha256").update(Buffer.concat([this.signingKey, Buffer.from("totp-enc-v1")])).digest(); }
  sealSecret(plain: string): string { return encryptSecret(plain, this.totpEncKey()); }
  unsealSecret(enc: string): string { return decryptSecret(enc, this.totpEncKey()); }
  /** Comprobación de disponibilidad: consulta mínima, no devuelve datos. */
  async ping(): Promise<boolean> {
    try { await this.db.query("select 1"); return true; }
    catch (e) { const err = e as { code?: string; message?: string }; console.error("ping a la base de datos falló:", err.code ?? "", err.message ?? ""); return false; } // los errores de pg no incluyen la contraseña ni la URL
  }

  /* ---------- Auditoría (hash chain) ---------- */
  async audit(e: { actor: string; role: Role; action: string; assessmentId?: string | null; decisionId?: string | null; payload?: unknown; ts?: string }) {
    const body = {
      ts: e.ts ?? new Date().toISOString(), actor: e.actor, role: e.role, action: e.action,
      assessment_id: e.assessmentId ?? null, decision_id: e.decisionId ?? null,
      payload_redacted: redact(typeof e.payload === "string" ? e.payload : canonical(e.payload ?? {}), 4000),
    };
    await this.db.tx(async q => {
      await q.query("select pg_advisory_xact_lock($1)", [AUDIT_LOCK]); // un solo escritor a la vez => cadena lineal
      const last = (await q.query<{ hash: string }>("select hash from public.audit_log order by seq desc limit 1"))[0];
      const prevHash = last?.hash ?? GENESIS;
      const hash = sha256(prevHash + canonical(body));
      await q.query(
        `insert into public.audit_log (ts,actor,role,action,assessment_id,decision_id,payload_redacted,prev_hash,hash) values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [body.ts, body.actor, body.role, body.action, body.assessment_id, body.decision_id, body.payload_redacted, prevHash, hash]);
    });
  }

  /** Recorre la cadena; devuelve la primera fila alterada o ok. */
  async verifyAuditChain(): Promise<{ ok: true } | { ok: false; brokenAtSeq: number }> {
    const rows = await this.db.query("select * from public.audit_log order by seq");
    let prev = GENESIS;
    for (const r of rows) {
      const body = { ts: iso(r.ts), actor: r.actor, role: r.role, action: r.action, assessment_id: r.assessment_id, decision_id: r.decision_id, payload_redacted: r.payload_redacted };
      if (r.prev_hash !== prev || r.hash !== sha256(prev + canonical(body))) return { ok: false, brokenAtSeq: Number(r.seq) };
      prev = r.hash;
    }
    return { ok: true };
  }

  /* ---------- Assessments (versionados, firmados) ---------- */
  async createAssessment(input: unknown, createdBy: string, opts: { id?: string } = {}): Promise<AssessmentT> {
    const parsed = AssessmentInput.parse(input);
    const id = opts.id ?? randomUUID();
    const contentJson = canonical(parsed);
    return this.db.tx(async q => {
      const v = (await q.query<{ v: number | null }>("select max(version) v from public.assessments where id=$1", [id]))[0]?.v ?? 0;
      const version = Number(v) + 1;
      const contentHash = sha256(contentJson + `|v${version}|${id}`);
      const signature = sign(this.signingKey, contentHash);
      const createdAt = new Date().toISOString();
      await q.query(`insert into public.assessments (id,version,state,content_json,content_hash,signature,created_by,created_at) values ($1,$2,'draft',$3,$4,$5,$6,$7)`,
        [id, version, contentJson, contentHash, signature, createdBy, createdAt]);
      return { ...parsed, id, version, state: "draft", contentHash, signature, createdBy, createdAt } as AssessmentT;
    });
  }

  async getAssessment(id: string): Promise<{ a: AssessmentT; signatureValid: boolean } | null> {
    const r = (await this.db.query("select * from public.assessments where id=$1 order by version desc limit 1", [id]))[0];
    if (!r) return null;
    const content = JSON.parse(r.content_json);
    const version = Number(r.version);
    const recomputed = sha256(canonical(content) + `|v${version}|${r.id}`);
    const signatureValid = recomputed === r.content_hash && verifySignature(this.signingKey, r.content_hash, r.signature);
    const a = Assessment.parse({ ...content, id: r.id, version, state: r.state, contentHash: r.content_hash, signature: r.signature, createdBy: r.created_by, createdAt: iso(r.created_at) });
    return { a, signatureValid };
  }


  /* ---------- Incidentes (Respuesta a Incidentes / Defensa Activa) ---------- */
  async createIncident(input: { organization: string; contactName: string; contactEmail: string; summary: string; affectedAssets: string[]; types?: string[]; containmentTargets?: string[]; severity?: "low" | "medium" | "high" | "critical"; source?: "manual" | "correlation" }, createdBy: string, fetchImpl: AlertFetchFn = fetch) {
    const id = randomUUID(), createdAt = new Date().toISOString(), types = input.types ?? [], containmentTargets = input.containmentTargets ?? [], severity = input.severity ?? "medium", source = input.source ?? "manual";
    await this.db.query(
      `insert into public.incidents (id, organization, contact_name, contact_email, summary, affected_assets, types, containment_targets, severity, source, created_by, created_at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
      [id, input.organization, input.contactName, input.contactEmail, input.summary, JSON.stringify(input.affectedAssets), types, containmentTargets, severity, source, createdBy, createdAt]);
    await this.audit({ actor: createdBy, role: source === "correlation" ? "agent" : "authorizer", action: source === "correlation" ? "incident:auto_opened_by_correlation" : "incident:open", assessmentId: id, payload: { organization: input.organization, types, containmentTargets, severity, source } });
    await sendAlertIfDue(this, { kind: "incident_open", organization: input.organization, title: `Incidente abierto (${severity}): ${input.organization}`, incidentId: id }, fetchImpl);
    return { id, status: "open" as const, createdAt, createdBy, ...input, types, containmentTargets, severity, source };
  }

  private incidentRow(r: any) {
    return { id: r.id, organization: r.organization, contactName: r.contact_name, contactEmail: r.contact_email, summary: r.summary,
      affectedAssets: r.affected_assets, types: r.types ?? [], containmentTargets: r.containment_targets ?? [], severity: (r.severity ?? "medium") as "low" | "medium" | "high" | "critical", status: r.status, source: r.source ?? "manual", createdBy: r.created_by, createdAt: iso(r.created_at), closedAt: r.closed_at ? iso(r.closed_at) : null };
  }

  async updateIncidentDetails(id: string, patch: { organization?: string; contactName?: string; contactEmail?: string; summary?: string; affectedAssets?: string[]; severity?: "low" | "medium" | "high" | "critical" }, actor: string, role: Role): Promise<boolean> {
    const cur = (await this.db.query("select * from public.incidents where id=$1", [id]))[0];
    if (!cur || cur.status === "closed") return false;
    const organization = patch.organization ?? cur.organization;
    const contactName = patch.contactName ?? cur.contact_name;
    const contactEmail = patch.contactEmail ?? cur.contact_email;
    const summary = patch.summary ?? cur.summary;
    const affectedAssets = patch.affectedAssets !== undefined ? JSON.stringify(patch.affectedAssets) : JSON.stringify(cur.affected_assets ?? []);
    const severity = patch.severity ?? cur.severity ?? "medium";
    await this.db.query(
      "update public.incidents set organization=$2, contact_name=$3, contact_email=$4, summary=$5, affected_assets=$6::jsonb, severity=$7 where id=$1",
      [id, organization, contactName, contactEmail, summary, affectedAssets, severity],
    );
    await this.audit({ actor, role, action: "incident:details_updated", assessmentId: id, payload: { organization, severity } });
    return true;
  }

  /** El humano marca o ajusta los tipos de incidente (check-out); nunca se llama automáticamente desde la detección. */
  async setIncidentTypes(id: string, types: string[], actor: string, role: Role): Promise<boolean> {
    const cur = (await this.db.query("select status from public.incidents where id=$1", [id]))[0];
    if (!cur || cur.status === "closed") return false;
    await this.db.query("update public.incidents set types=$2 where id=$1", [id, types]);
    await this.audit({ actor, role, action: "incident:types_set", assessmentId: id, payload: { types } });
    return true;
  }

  /** El humano marca qué herramientas de bloqueo (firewall/nginx/Cloudflare) ya tiene disponibles para este caso. */
  async setIncidentContainmentTargets(id: string, targets: string[], actor: string, role: Role): Promise<boolean> {
    const cur = (await this.db.query("select status from public.incidents where id=$1", [id]))[0];
    if (!cur || cur.status === "closed") return false;
    await this.db.query("update public.incidents set containment_targets=$2 where id=$1", [id, targets]);
    await this.audit({ actor, role, action: "incident:targets_set", assessmentId: id, payload: { targets } });
    return true;
  }

  async getIncident(id: string) {
    const r = (await this.db.query("select * from public.incidents where id=$1", [id]))[0];
    if (!r) return null;
    const evidence = (await this.db.query("select * from public.incident_evidence where incident_id=$1 order by created_at asc", [id]))
      .map(e => ({ id: e.id, kind: e.kind, description: e.description, redactedContent: e.redacted_content, iocs: e.iocs, patterns: Array.isArray(e.patterns) ? e.patterns : [], contentSha256: (e.content_sha256 ?? null) as string | null, createdBy: e.created_by, createdAt: iso(e.created_at) }));
    const actions = (await this.db.query("select * from public.incident_actions where incident_id=$1 order by created_at asc", [id]))
      .map(a => ({ id: a.id as string, title: a.title as string, category: a.category as string, status: a.status as "pending" | "in_progress" | "done", ticketRef: (a.ticket_ref ?? "") as string, notes: (a.notes ?? "") as string, actor: a.actor as string, createdAt: iso(a.created_at), updatedAt: iso(a.updated_at) }));
    return { incident: this.incidentRow(r), evidence, actions };
  }

  async listIncidents() {
    return (await this.db.query("select i.*, (select count(*) from public.incident_evidence e where e.incident_id = i.id) evidence_count, (select count(*) from public.incident_actions a where a.incident_id = i.id) action_count from public.incidents i order by created_at desc"))
      .map(r => ({ ...this.incidentRow(r), evidenceCount: Number(r.evidence_count), actionCount: Number(r.action_count) }));
  }

  async addIncidentEvidence(incidentId: string, e: { kind: string; description: string; redactedContent: string; iocs: unknown; patterns?: unknown[]; contentSha256?: string | null }, actor: string) {
    const r = (await this.db.query("select status from public.incidents where id=$1", [incidentId]))[0];
    if (!r) return null;
    if (r.status === "closed") return "CLOSED" as const;
    const id = randomUUID(), createdAt = new Date().toISOString();
    await this.db.query("insert into public.incident_evidence (id, incident_id, kind, description, redacted_content, iocs, patterns, content_sha256, created_by, created_at) values ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10)",
      [id, incidentId, e.kind, e.description, e.redactedContent, JSON.stringify(e.iocs), JSON.stringify(e.patterns ?? []), e.contentSha256 ?? null, actor, createdAt]);
    await this.audit({ actor, role: "analyst", action: "incident:evidence_added", assessmentId: incidentId, payload: { kind: e.kind, description: e.description, sha256: e.contentSha256 ?? undefined } });
    return { id, createdAt };
  }

  async addIncidentAction(incidentId: string, input: { title: string; category?: string; status?: "pending" | "in_progress" | "done"; ticketRef?: string; notes?: string }, actor: string, role: Role) {
    const r = (await this.db.query("select status from public.incidents where id=$1", [incidentId]))[0];
    if (!r) return null;
    if (r.status === "closed") return "CLOSED" as const;
    const id = randomUUID(), now = new Date().toISOString();
    const category = input.category ?? "containment", status = input.status ?? "done", ticketRef = input.ticketRef ?? "", notes = input.notes ?? "";
    await this.db.query(
      "insert into public.incident_actions (id, incident_id, title, category, status, ticket_ref, notes, actor, created_at, updated_at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)",
      [id, incidentId, input.title, category, status, ticketRef, notes, actor, now],
    );
    await this.audit({ actor, role, action: "incident:action_added", assessmentId: incidentId, payload: { actionId: id, category, status, ticketRef: ticketRef || undefined } });
    return { id, title: input.title, category, status, ticketRef, notes, actor, createdAt: now, updatedAt: now };
  }

  async updateIncidentAction(incidentId: string, actionId: string, patch: { status?: "pending" | "in_progress" | "done"; ticketRef?: string; notes?: string }, actor: string, role: Role) {
    const inc = (await this.db.query("select status from public.incidents where id=$1", [incidentId]))[0];
    if (!inc || inc.status === "closed") return null;
    const cur = (await this.db.query("select * from public.incident_actions where id=$1 and incident_id=$2", [actionId, incidentId]))[0];
    if (!cur) return null;
    const status = patch.status ?? cur.status;
    const ticketRef = patch.ticketRef !== undefined ? patch.ticketRef : (cur.ticket_ref ?? "");
    const notes = patch.notes !== undefined ? patch.notes : (cur.notes ?? "");
    await this.db.query(
      "update public.incident_actions set status=$3, ticket_ref=$4, notes=$5, updated_at=now() where id=$1 and incident_id=$2",
      [actionId, incidentId, status, ticketRef, notes],
    );
    await this.audit({ actor, role, action: "incident:action_updated", assessmentId: incidentId, payload: { actionId, status, ticketRef: ticketRef || undefined } });
    return { id: actionId, title: cur.title as string, category: cur.category as string, status, ticketRef, notes, actor: cur.actor as string, createdAt: iso(cur.created_at), updatedAt: new Date().toISOString() };
  }

  /* ---------- Historial del Asistente de IA (incidentes y evaluaciones) ---------- */
  async addAiMessage(subjectType: "incident" | "assessment", subjectId: string, question: string, answer: string, actor: string) {
    const id = randomUUID(), createdAt = new Date().toISOString();
    await this.db.query("insert into public.ai_messages (id, subject_type, subject_id, question, answer, actor, created_at) values ($1,$2,$3,$4,$5,$6,$7)",
      [id, subjectType, subjectId, question, answer, actor, createdAt]);
    return { id, createdAt };
  }

  async listAiMessages(subjectType: "incident" | "assessment", subjectId: string) {
    return (await this.db.query("select * from public.ai_messages where subject_type=$1 and subject_id=$2 order by created_at asc", [subjectType, subjectId]))
      .map(r => ({ id: r.id, question: r.question, answer: r.answer, actor: r.actor, createdAt: iso(r.created_at) }));
  }

  async setIncidentStatus(id: string, status: "open" | "contained" | "closed", actor: string, role: Role) {
    const cur = (await this.db.query("select status from public.incidents where id=$1", [id]))[0];
    if (!cur) return false;
    const order = ["open", "contained", "closed"];
    if (order.indexOf(status) < order.indexOf(cur.status) && !(cur.status === "closed")) { /* se permite retroceder de contained a open */ }
    if (cur.status === "closed") return false; // un incidente cerrado no cambia de estado
    await this.db.query("update public.incidents set status=$2, closed_at=case when $2='closed' then now() else closed_at end where id=$1", [id, status]);
    await this.audit({ actor, role, action: "incident:status", assessmentId: id, payload: { from: cur.status, to: status } });
    return true;
  }

  /* ---------- Módulo de IA (API propia) ----------
     La llave se cifra con una subllave derivada de la misma llave de firma (nunca en texto plano en la base). */
  private aiEncKey() { return createHash("sha256").update(Buffer.concat([this.signingKey, Buffer.from("ai-key-enc-v1")])).digest(); }

  async getAiConfig(): Promise<{ enabled: boolean; provider: string; model: string; baseUrl: string | null; hasKey: boolean; keyLast4: string | null; updatedBy: string | null; updatedAt: string | null }> {
    const r = (await this.db.query("select * from public.ai_config where id=1"))[0];
    return { enabled: r?.enabled === true, provider: r?.provider ?? "anthropic", model: r?.model ?? "claude-sonnet-5-5", baseUrl: r?.base_url ?? null, hasKey: !!r?.api_key_enc, keyLast4: r?.api_key_last4 ?? null, updatedBy: r?.updated_by ?? null, updatedAt: r?.updated_at ? iso(r.updated_at) : null };
  }

  /** Solo para uso interno del servidor (módulo de IA); nunca se expone por la API ni por MCP. */
  async getAiSecret(): Promise<{ enabled: boolean; provider: string; model: string; baseUrl: string | null; apiKey: string } | null> {
    const r = (await this.db.query("select * from public.ai_config where id=1"))[0];
    if (!r?.enabled || !r?.api_key_enc) return null;
    try { return { enabled: true, provider: r.provider ?? "anthropic", model: r.model, baseUrl: r.base_url ?? null, apiKey: decryptSecret(r.api_key_enc, this.aiEncKey()) }; }
    catch { return null; } // llave cifrada ilegible (p. ej. cambió ESC_SIGNING_KEY): se trata como "no configurada"
  }

  async setAiConfig(input: { enabled: boolean; provider: string; model: string; baseUrl?: string; apiKey?: string }, actor: string): Promise<void> {
    const baseUrl = input.baseUrl ?? null;
    if (input.apiKey) {
      const enc = encryptSecret(input.apiKey, this.aiEncKey());
      await this.db.query("update public.ai_config set enabled=$1, provider=$2, model=$3, base_url=$4, api_key_enc=$5, api_key_last4=$6, updated_by=$7, updated_at=now() where id=1",
        [input.enabled, input.provider, input.model, baseUrl, enc, input.apiKey.slice(-4), actor]);
    } else {
      await this.db.query("update public.ai_config set enabled=$1, provider=$2, model=$3, base_url=$4, updated_by=$5, updated_at=now() where id=1", [input.enabled, input.provider, input.model, baseUrl, actor]);
    }
    await this.audit({ actor, role: "authorizer", action: "ai:config_updated", payload: { enabled: input.enabled, provider: input.provider, model: input.model, keyChanged: !!input.apiKey } });
  }

  /* ---------- Alertas salientes (webhook) ----------
     Estrictamente informativo: nunca bloquea ni actúa por sí sola. El secreto de firma (si se define)
     se cifra igual que la llave del módulo de IA, con una subllave distinta derivada de la misma llave de firma. */
  private alertsEncKey() { return createHash("sha256").update(Buffer.concat([this.signingKey, Buffer.from("alerts-secret-enc-v1")])).digest(); }
  private orgKey(org?: string | null): string | null { const t = (org ?? "").trim().toLowerCase(); return t ? t : null; }

  async getAlertsConfig(organization?: string | null): Promise<{ organization: string | null; enabled: boolean; webhookUrl: string | null; minSeverity: string; notifyIncidentOpen: boolean; hasSecret: boolean; secretLast4: string | null; updatedBy: string | null; updatedAt: string | null }> {
    const key = this.orgKey(organization);
    const r = key
      ? (await this.db.query("select * from public.org_alerts_config where org_key=$1", [key]))[0]
      : (await this.db.query("select * from public.alerts_config where id=1"))[0];
    return { organization: key ? (r?.organization ?? organization!.trim()) : null, enabled: r?.enabled === true, webhookUrl: r?.webhook_url ?? null, minSeverity: r?.min_severity ?? "high", notifyIncidentOpen: r?.notify_incident_open !== false, hasSecret: !!r?.secret_enc, secretLast4: r?.secret_last4 ?? null, updatedBy: r?.updated_by ?? null, updatedAt: r?.updated_at ? iso(r.updated_at) : null };
  }

  /** Solo para uso interno del servidor (envío de alertas); nunca se expone por la API ni por MCP. */
  async getAlertsSecret(organization?: string | null, allowGlobalFallback = true): Promise<{ webhookUrl: string; minSeverity: "info" | "low" | "medium" | "high" | "critical"; notifyIncidentOpen: boolean; secret: string | null } | null> {
    const key = this.orgKey(organization);
    let r = key ? (await this.db.query("select * from public.org_alerts_config where org_key=$1", [key]))[0] : undefined;
    if (!r && (!key || allowGlobalFallback)) r = (await this.db.query("select * from public.alerts_config where id=1"))[0];
    if (!r?.enabled || !r?.webhook_url) return null;
    let secret: string | null = null;
    if (r.secret_enc) { try { secret = decryptSecret(r.secret_enc, this.alertsEncKey()); } catch { secret = null; } } // llave cifrada ilegible => se trata como "sin firmar"
    return { webhookUrl: r.webhook_url, minSeverity: r.min_severity ?? "high", notifyIncidentOpen: r.notify_incident_open !== false, secret };
  }

  async setAlertsConfig(input: { enabled: boolean; webhookUrl?: string; minSeverity: string; notifyIncidentOpen: boolean; secret?: string; clearSecret?: boolean }, actor: string, organization?: string | null): Promise<void> {
    const webhookUrl = input.webhookUrl ?? null;
    const key = this.orgKey(organization);
    if (key) {
      const prev = (await this.db.query("select secret_enc, secret_last4 from public.org_alerts_config where org_key=$1", [key]))[0];
      const secretEnc = input.secret ? encryptSecret(input.secret, this.alertsEncKey()) : input.clearSecret ? null : (prev?.secret_enc ?? null);
      const secretLast4 = input.secret ? input.secret.slice(-4) : input.clearSecret ? null : (prev?.secret_last4 ?? null);
      await this.db.query(
        `insert into public.org_alerts_config (org_key, organization, enabled, webhook_url, min_severity, notify_incident_open, secret_enc, secret_last4, updated_by, updated_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
         on conflict (org_key) do update set organization=$2, enabled=$3, webhook_url=$4, min_severity=$5, notify_incident_open=$6, secret_enc=$7, secret_last4=$8, updated_by=$9, updated_at=now()`,
        [key, organization!.trim(), input.enabled, webhookUrl, input.minSeverity, input.notifyIncidentOpen, secretEnc, secretLast4, actor],
      );
    } else if (input.secret) {
      const enc = encryptSecret(input.secret, this.alertsEncKey());
      await this.db.query("update public.alerts_config set enabled=$1, webhook_url=$2, min_severity=$3, notify_incident_open=$4, secret_enc=$5, secret_last4=$6, updated_by=$7, updated_at=now() where id=1",
        [input.enabled, webhookUrl, input.minSeverity, input.notifyIncidentOpen, enc, input.secret.slice(-4), actor]);
    } else if (input.clearSecret) {
      await this.db.query("update public.alerts_config set enabled=$1, webhook_url=$2, min_severity=$3, notify_incident_open=$4, secret_enc=null, secret_last4=null, updated_by=$5, updated_at=now() where id=1",
        [input.enabled, webhookUrl, input.minSeverity, input.notifyIncidentOpen, actor]);
    } else {
      await this.db.query("update public.alerts_config set enabled=$1, webhook_url=$2, min_severity=$3, notify_incident_open=$4, updated_by=$5, updated_at=now() where id=1",
        [input.enabled, webhookUrl, input.minSeverity, input.notifyIncidentOpen, actor]);
    }
    await this.audit({ actor, role: "authorizer", action: "alerts:config_updated", payload: { organization: key ? organization!.trim() : null, enabled: input.enabled, minSeverity: input.minSeverity, notifyIncidentOpen: input.notifyIncidentOpen, secretChanged: !!input.secret, secretCleared: !!input.clearSecret } });
  }

  /* ---------- Integraciones entrantes (telemetría defensiva) ---------- */
  private integrationsEncKey() { return createHash("sha256").update(Buffer.concat([this.signingKey, Buffer.from("security-integrations-enc-v1")])).digest(); }

  async createSecurityIntegration(input: { name: string; provider: string; organization?: string; contactName?: string; contactEmail?: string }, actor: string) {
    const id = randomUUID();
    const secret = newToken();
    const enc = encryptSecret(secret, this.integrationsEncKey());
    const row = (await this.db.query("insert into public.security_integrations (id,name,provider,organization,contact_name,contact_email,secret_enc,secret_last4,created_by) values ($1,$2,$3,$4,$5,$6,$7,$8,$9) returning id,name,provider,organization,contact_name,contact_email,enabled,created_at",
      [id, input.name, input.provider, input.organization ?? null, input.contactName ?? null, input.contactEmail ?? null, enc, secret.slice(-4), actor]))[0];
    await this.audit({ actor, role: "authorizer", action: "integration:created", payload: { integrationId: id, name: input.name, provider: input.provider, organization: input.organization ?? null } });
    return { id: row.id, name: row.name, provider: row.provider, organization: row.organization, contactName: row.contact_name, contactEmail: row.contact_email, enabled: row.enabled, createdAt: iso(row.created_at), secret };
  }

  async listSecurityIntegrations(organization?: string | null) {
    const key = this.orgKey(organization);
    const rows = key
      ? await this.db.query("select id,name,provider,organization,contact_name,contact_email,enabled,secret_last4,created_by,created_at,updated_at from public.security_integrations where lower(trim(organization))=$1 order by created_at desc", [key])
      : await this.db.query("select id,name,provider,organization,contact_name,contact_email,enabled,secret_last4,created_by,created_at,updated_at from public.security_integrations order by created_at desc");
    return rows.map(r => ({ id: r.id, name: r.name, provider: r.provider, organization: r.organization, contactName: r.contact_name, contactEmail: r.contact_email, enabled: r.enabled, secretLast4: r.secret_last4, createdBy: r.created_by, createdAt: iso(r.created_at), updatedAt: iso(r.updated_at) }));
  }

  async rotateSecurityIntegrationSecret(id: string, actor: string) {
    const secret = newToken();
    const enc = encryptSecret(secret, this.integrationsEncKey());
    const rows = await this.db.query("update public.security_integrations set secret_enc=$2,secret_last4=$3,updated_at=now() where id=$1 and enabled returning id", [id, enc, secret.slice(-4)]);
    if (!rows.length) return null;
    await this.audit({ actor, role: "authorizer", action: "integration:secret_rotated", payload: { integrationId: id } });
    return secret;
  }

  async setSecurityIntegrationEnabled(id: string, enabled: boolean, actor: string) {
    const rows = await this.db.query("update public.security_integrations set enabled=$2,updated_at=now() where id=$1 returning id", [id, enabled]);
    if (!rows.length) return false;
    await this.audit({ actor, role: "authorizer", action: enabled ? "integration:enabled" : "integration:disabled", payload: { integrationId: id } });
    return true;
  }

  async deleteSecurityIntegration(id: string, actor: string) {
    const cur = (await this.db.query("select name from public.security_integrations where id=$1", [id]))[0];
    if (!cur) return false;
    await this.db.query("delete from public.security_events where integration_id=$1", [id]);
    await this.db.query("delete from public.security_integrations where id=$1", [id]);
    await this.audit({ actor, role: "authorizer", action: "integration:deleted", payload: { integrationId: id, name: cur.name } });
    return true;
  }

  /** Se corrige o completa después de crear la fuente, p. ej. cuando al conectar un cliente todavía no se tenía su contacto. */
  async setSecurityIntegrationAttribution(id: string, input: { organization: string | null; contactName: string | null; contactEmail: string | null }, actor: string) {
    const rows = await this.db.query("update public.security_integrations set organization=$2,contact_name=$3,contact_email=$4,updated_at=now() where id=$1 returning id", [id, input.organization, input.contactName, input.contactEmail]);
    if (!rows.length) return false;
    await this.audit({ actor, role: "authorizer", action: "integration:attribution_set", payload: { integrationId: id, organization: input.organization } });
    return true;
  }

  /** Envía un evento de prueba firmado con HMAC por la propia fuente (severidad info, no abre incidente). */
  async sendTestSecurityEvent(id: string, actor: string) {
    const source = (await this.db.query("select name,secret_enc from public.security_integrations where id=$1 and enabled=true", [id]))[0];
    if (!source) return null;
    let secret: string;
    try { secret = decryptSecret(source.secret_enc, this.integrationsEncKey()); } catch { return null; }
    const ts = String(Math.floor(Date.now() / 1000));
    const event = {
      eventId: `test-${randomUUID()}`,
      observedAt: new Date().toISOString(),
      severity: "info",
      category: "health_check",
      title: `Evento de prueba verificado (${source.name})`,
      summary: `Prueba de recepción y firma HMAC-SHA256 disparada desde la consola por ${actor}. No abre incidente.`,
      data: { test: true, triggeredBy: actor },
    };
    const rawBody = JSON.stringify(event);
    const sig = "sha256=" + createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");
    return this.ingestSecurityEvent(id, ts, sig, rawBody, event);
  }

  /** Verifica firma HMAC antes de validar y almacenar el evento. Rechaza timestamps fuera de ±5 min. */
  async ingestSecurityEvent(id: string, timestamp: string, signature: string, rawBody: string, event: {
    eventId: string; observedAt: string; severity: string; category: string; title: string;
    asset?: string; summary: string; data?: unknown;
  }) {
    const source = (await this.db.query("select provider,organization,contact_name,contact_email,secret_enc from public.security_integrations where id=$1 and enabled=true", [id]))[0];
    if (!source) return { status: "unavailable" as const };
    const ts = Number(timestamp);
    if (!Number.isFinite(ts) || Math.abs(Date.now() - ts * 1000) > 5 * 60_000) return { status: "invalid_timestamp" as const };
    let secret: string;
    try { secret = decryptSecret(source.secret_enc, this.integrationsEncKey()); } catch { return { status: "unavailable" as const }; }
    const expected = createHmac("sha256", secret).update(`${timestamp}.${rawBody}`).digest();
    const supplied = Buffer.from(signature.replace(/^sha256=/, ""), "hex");
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return { status: "invalid_signature" as const };
    const safeData = Object.fromEntries(Object.entries((event.data ?? {}) as Record<string, string | number | boolean | null>).map(([k, v]) => [k, /secret|token|password|authorization|cookie|credential|api.?key/i.test(k) ? "[REDACTED]" : typeof v === "string" ? redact(v, 1000) : v]));
    const safeEventId = sha256(event.eventId);
    const safeCategory = redact(event.category, 100);
    const safeTitle = redact(event.title, 300);
    const safeAsset = event.asset ? redact(event.asset, 300) : undefined;
    const safeSummary = redact(event.summary, 4000);
    const inserted = await this.db.query("insert into public.security_events (integration_id,external_event_id,observed_at,severity,category,title,asset,summary,event_data) values ($1,$2,$3,$4,$5,$6,$7,$8,$9) on conflict (integration_id,external_event_id) do nothing returning id", [id, safeEventId, event.observedAt, event.severity, safeCategory, safeTitle, safeAsset ?? null, safeSummary, JSON.stringify(safeData)]);
    if (!inserted.length) return { status: "duplicate" as const };
    await this.audit({ actor: `integration:${id}`, role: "agent", action: "security:event_received", payload: { integrationId: id, provider: source.provider, eventId: safeEventId, severity: event.severity, category: safeCategory, title: safeTitle, asset: safeAsset } });
    let correlation: { incidentId: string; created: boolean } | null = null;
    if (safeAsset) {
      try { correlation = await this.correlateSecurityEvent({ integrationId: id, organization: source.organization, contactName: source.contact_name, contactEmail: source.contact_email, asset: safeAsset }); }
      catch (e) { console.error("el motor de correlación falló (el evento ya quedó guardado):", (e as Error).message); }
    }
    return { status: "accepted" as const, eventId: inserted[0].id, incidentId: correlation?.incidentId ?? null };
  }

  /**
   * Motor de correlación determinista (nunca la IA): agrupa eventos no resueltos del mismo activo dentro de
   * una ventana de 60 minutos. Una señal aislada se queda en la bandeja de eventos como posible ruido; varias
   * señales coherentes sobre el mismo activo sí abren (o alimentan) un incidente para que una persona investigue.
   * Las acciones de contención siguen exigiendo siempre un plan aprobado por un humano; esto solo decide cuándo
   * vale la pena abrir el expediente, nunca qué hacer con él.
   */
  private async correlateSecurityEvent(ctx: { integrationId: string; organization: string | null; contactName: string | null; contactEmail: string | null; asset: string }) {
    const WINDOW = "60 minutes";
    const related = await this.db.query(
      `select id,severity,category,title,summary,observed_at,incident_id from public.security_events
       where asset=$1 and observed_at > now() - interval '${WINDOW}' order by observed_at asc`, [ctx.asset]);
    const weight = (s: string) => ({ info: 0, low: 1, medium: 2, high: 3, critical: 4 }[s] ?? 0);
    const highPlus = related.filter(r => weight(r.severity) >= 3).length;
    const mediumPlus = related.filter(r => weight(r.severity) >= 2).length;
    const anyCritical = related.some(r => r.severity === "critical");
    const triggered = anyCritical || highPlus >= 2 || mediumPlus >= 4;
    if (!triggered) return null;

    const unlinked = related.filter(r => !r.incident_id);
    if (!unlinked.length) return null; // ya estaban todos atados a un incidente

    const existing = (await this.db.query(
      `select id from public.incidents where status <> 'closed' and affected_assets @> $1::jsonb order by created_at desc limit 1`,
      [JSON.stringify([ctx.asset])]))[0];

    let incidentId: string; let created = false;
    if (existing) {
      incidentId = existing.id;
    } else {
      const count = unlinked.length;
      const worst = unlinked.reduce((a, r) => weight(r.severity) > weight(a.severity) ? r : a, unlinked[0]);
      const summary = `Abierto automáticamente por el motor de correlación: ${count} señal(es) relacionada(s) con "${ctx.asset}" en los últimos 60 minutos (la más grave: ${worst.title}). Revisa la evidencia adjunta y clasifica el incidente.`;
      const incident = await this.createIncident({
        organization: ctx.organization ?? `Fuente sin atribuir (${ctx.integrationId.slice(0, 8)})`,
        contactName: ctx.contactName ?? "Pendiente de asignar",
        contactEmail: ctx.contactEmail ?? "sin-contacto@pendiente.local",
        summary, affectedAssets: [ctx.asset], source: "correlation",
      }, "system:correlation_engine");
      incidentId = incident.id; created = true;
    }
    for (const r of unlinked) {
      await this.db.query("update public.security_events set incident_id=$2 where id=$1", [r.id, incidentId]);
      await this.addIncidentEvidence(incidentId, { kind: "security_event", description: r.title, redactedContent: `[${r.observed_at}] (${r.severity}/${r.category}) ${r.summary}`, iocs: { asset: ctx.asset, securityEventId: r.id } }, "system:correlation_engine");
    }
    if (!created) await this.audit({ actor: "system:correlation_engine", role: "agent", action: "incident:evidence_added_by_correlation", assessmentId: incidentId, payload: { asset: ctx.asset, events: unlinked.length } });
    return { incidentId, created };
  }

  async listSecurityEvents(limit = 100, organization?: string | null) {
    const key = this.orgKey(organization);
    const rows = key
      ? await this.db.query("select e.id,e.external_event_id,e.observed_at,e.severity,e.category,e.title,e.asset,e.summary,e.received_at,e.incident_id,i.name integration_name,i.provider,i.organization from public.security_events e join public.security_integrations i on i.id=e.integration_id where lower(trim(i.organization))=$2 order by e.received_at desc limit $1", [limit, key])
      : await this.db.query("select e.id,e.external_event_id,e.observed_at,e.severity,e.category,e.title,e.asset,e.summary,e.received_at,e.incident_id,i.name integration_name,i.provider,i.organization from public.security_events e join public.security_integrations i on i.id=e.integration_id order by e.received_at desc limit $1", [limit]);
    return rows.map(r => ({ id: r.id, externalEventId: r.external_event_id, observedAt: iso(r.observed_at), severity: r.severity, category: r.category, title: r.title, asset: r.asset, summary: r.summary, receivedAt: iso(r.received_at), incidentId: r.incident_id, integrationName: r.integration_name, provider: r.provider, organization: r.organization }));
  }

  /** Cambia de estado solo por transiciones válidas; atómico (compara el estado previo). */
  async transition(id: string, to: State, actor: string, role: Role): Promise<boolean> {
    const cur = await this.getAssessment(id);
    if (!cur || !canTransition(cur.a.state as State, to)) return false;
    const done = await this.db.query("update public.assessments set state=$3 where id=$1 and version=$2 and state=$4 returning id", [id, cur.a.version, to, cur.a.state]);
    if (!done.length) return false;
    await this.audit({ actor, role, action: `state:${cur.a.state}->${to}`, assessmentId: id });
    return true;
  }

  /* ---------- Kill switch ---------- */
  async killSwitchActive(): Promise<boolean> {
    return (await this.db.query<{ active: boolean }>("select active from public.kill_switch where id=1"))[0]?.active === true;
  }
  async activateKillSwitch(reason: string, actor: string, role: Role, assessmentId?: string) {
    await this.db.query("update public.kill_switch set active=true, reason=$1, activated_at=now() where id=1", [reason]);
    if (assessmentId) await this.transition(assessmentId, "halted", actor, role);
    await this.db.query("update public.plans set status='stopped' where status in ('approved','running','pending_approval')");
    await this.audit({ actor, role, action: "kill_switch:on", assessmentId, payload: { reason } });
  }
  /** Reactivación: solo manual y humana. */
  async releaseKillSwitch(actor: string, role: Role) {
    if (role !== "authorizer") throw new Error("Solo un authorizer humano puede liberar el kill switch");
    await this.db.query("update public.kill_switch set active=false, reason=null where id=1");
    await this.audit({ actor, role, action: "kill_switch:off" });
  }

  /* ---------- Planes y aprobación humana (token de un solo uso) ---------- */
  async createPlan(p: { assessmentId: string; moduleId: string; mode: string; targets: unknown; limits: unknown }): Promise<string> {
    const a = await this.getAssessment(p.assessmentId);
    if (!a) throw new Error("assessment inexistente");
    const id = randomUUID();
    await this.db.query(`insert into public.plans (id,assessment_id,assessment_version,module_id,mode,targets_json,limits_json,status) values ($1,$2,$3,$4,$5,$6,$7,'pending_approval')`,
      [id, p.assessmentId, a.a.version, p.moduleId, p.mode, canonical(p.targets), canonical(p.limits)]);
    return id;
  }

  /** Solo roles humanos. El token se entrega por un canal separado del LLM. */
  async approvePlan(planId: string, approver: string, role: Role): Promise<string> {
    if (role !== "operator" && role !== "authorizer") throw new Error("Solo un humano (operator/authorizer) puede aprobar");
    const token = newToken();
    const done = await this.db.query("update public.plans set status='approved', approved_by=$2, approval_token_hash=$3 where id=$1 and status='pending_approval' returning id", [planId, approver, sha256(token)]);
    if (!done.length) throw new Error("plan no está pendiente de aprobación");
    await this.audit({ actor: approver, role, action: "plan:approved", payload: { planId } });
    return token;
  }

  /** Consume el token (un solo uso, atómico) y valida evaluación, módulo, versión vigente y objetivos aprobados. */
  async consumeApproval(planId: string, token: string, expect: { assessmentId: string; moduleId: string; target?: unknown }): Promise<boolean> {
    const p = (await this.db.query("select * from public.plans where id=$1", [planId]))[0];
    if (!p || p.status !== "approved" || p.assessment_id !== expect.assessmentId || p.module_id !== expect.moduleId) return false;
    const cur = await this.getAssessment(expect.assessmentId);
    if (!cur || cur.a.version !== Number(p.assessment_version)) return false; // cambió el alcance => la aprobación caduca
    if (sha256(token) !== p.approval_token_hash) return false;
    if (expect.target !== undefined && !(JSON.parse(p.targets_json) as unknown[]).some(t => canonical(t) === canonical(expect.target))) return false;
    // El UPDATE condicionado garantiza que, aunque dos llamadas lleguen a la vez, solo una consuma el token.
    const done = await this.db.query("update public.plans set approval_token_hash=null, status='running' where id=$1 and status='approved' and approval_token_hash=$2 returning id", [planId, p.approval_token_hash]);
    return done.length === 1;
  }

  async getPlan(planId: string) {
    const p = (await this.db.query("select * from public.plans where id=$1", [planId]))[0];
    return p ? { ...p, targets: JSON.parse(p.targets_json), limits: JSON.parse(p.limits_json) } : null;
  }

  /* ---------- Consultas para la interfaz web ---------- */
  /** Última versión de cada evaluación, la más reciente primero. */
  async listAssessments(): Promise<{ id: string; version: number; state: string; createdAt: string; createdBy: string; name: string; organization: string; modes: string[]; window: { notBefore: string; notAfter: string } }[]> {
    const rows = await this.db.query("select distinct on (id) id, version, state, content_json, created_by, created_at from public.assessments order by id, version desc");
    return rows.map(r => { const c = JSON.parse(r.content_json); return { id: r.id, version: Number(r.version), state: r.state, createdAt: iso(r.created_at), createdBy: r.created_by, name: c.name, organization: c.authorizer?.organization ?? "", modes: c.allowedModes ?? [], window: { notBefore: c.window?.notBefore, notAfter: c.window?.notAfter } }; })
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
  async listVersions(id: string) {
    return (await this.db.query("select version, state, content_hash, created_by, created_at from public.assessments where id=$1 order by version desc", [id]))
      .map(r => ({ version: Number(r.version), state: r.state as string, contentHash: r.content_hash as string, createdBy: r.created_by as string, createdAt: iso(r.created_at) }));
  }
  async listPlans(f: { assessmentId?: string; status?: string } = {}) {
    const rows = await this.db.query("select * from public.plans where ($1::text is null or assessment_id=$1) and ($2::text is null or status=$2) order by created_at desc limit 200", [f.assessmentId ?? null, f.status ?? null]);
    return rows.map(p => ({ id: p.id as string, assessmentId: p.assessment_id as string, assessmentVersion: Number(p.assessment_version), moduleId: p.module_id as string, mode: p.mode as string, targets: JSON.parse(p.targets_json), limits: JSON.parse(p.limits_json), status: p.status as string, approvedBy: (p.approved_by ?? null) as string | null, createdAt: iso(p.created_at) }));
  }
  async rejectPlan(planId: string, actor: string, role: Role): Promise<boolean> {
    if (role !== "operator" && role !== "authorizer") throw new Error("Solo un humano (operator/authorizer) puede rechazar");
    const done = await this.db.query("update public.plans set status='rejected', approval_token_hash=null where id=$1 and status='pending_approval' returning id", [planId]);
    if (!done.length) return false;
    await this.audit({ actor, role, action: "plan:rejected", payload: { planId } });
    return true;
  }
  async setTriage(findingId: string, triage: string, actor: string, role: Role): Promise<boolean> {
    const r = (await this.db.query("select assessment_id, data_json from public.findings where id=$1", [findingId]))[0];
    if (!r) return false;
    const data = JSON.parse(r.data_json); data.triage = triage;
    await this.db.query("update public.findings set data_json=$2, triage=$3 where id=$1", [findingId, canonical(data), triage]);
    await this.audit({ actor, role, action: "finding:triage", assessmentId: r.assessment_id, payload: { findingId, triage } });
    return true;
  }
  async listAudit(limit: number, offset: number, q?: string, scopeIds?: string[]) {
    const term = q?.trim() ? `%${q.trim()}%` : null;
    if (scopeIds !== undefined) {
      if (!scopeIds.length) return { total: 0, rows: [] };
      const rows = term
        ? await this.db.query("select seq, ts, actor, role, action, assessment_id, decision_id, payload_redacted, prev_hash, hash from public.audit_log where assessment_id = any($4::text[]) and (actor ilike $3 or action ilike $3 or payload_redacted ilike $3) order by seq desc limit $1 offset $2", [limit, offset, term, scopeIds])
        : await this.db.query("select seq, ts, actor, role, action, assessment_id, decision_id, payload_redacted, prev_hash, hash from public.audit_log where assessment_id = any($3::text[]) order by seq desc limit $1 offset $2", [limit, offset, scopeIds]);
      const total = term
        ? Number((await this.db.query("select count(*) n from public.audit_log where assessment_id = any($2::text[]) and (actor ilike $1 or action ilike $1 or payload_redacted ilike $1)", [term, scopeIds]))[0].n)
        : Number((await this.db.query("select count(*) n from public.audit_log where assessment_id = any($1::text[])", [scopeIds]))[0].n);
      return { total, rows: rows.map(r => ({ seq: Number(r.seq), ts: iso(r.ts), actor: r.actor as string, role: r.role as string, action: r.action as string, assessmentId: (r.assessment_id ?? null) as string | null, decisionId: (r.decision_id ?? null) as string | null, payload: r.payload_redacted as string, prevHash: r.prev_hash as string, hash: r.hash as string })) };
    }
    const rows = term
      ? await this.db.query("select seq, ts, actor, role, action, assessment_id, decision_id, payload_redacted, prev_hash, hash from public.audit_log where actor ilike $3 or action ilike $3 or payload_redacted ilike $3 order by seq desc limit $1 offset $2", [limit, offset, term])
      : await this.db.query("select seq, ts, actor, role, action, assessment_id, decision_id, payload_redacted, prev_hash, hash from public.audit_log order by seq desc limit $1 offset $2", [limit, offset]);
    const total = term
      ? Number((await this.db.query("select count(*) n from public.audit_log where actor ilike $1 or action ilike $1 or payload_redacted ilike $1", [term]))[0].n)
      : Number((await this.db.query("select count(*) n from public.audit_log"))[0].n);
    return { total, rows: rows.map(r => ({ seq: Number(r.seq), ts: iso(r.ts), actor: r.actor as string, role: r.role as string, action: r.action as string, assessmentId: (r.assessment_id ?? null) as string | null, decisionId: (r.decision_id ?? null) as string | null, payload: r.payload_redacted as string, prevHash: r.prev_hash as string, hash: r.hash as string })) };
  }
  async killSwitchInfo(): Promise<{ active: boolean; reason: string | null; activatedAt: string | null }> {
    const r = (await this.db.query("select active, reason, activated_at from public.kill_switch where id=1"))[0];
    return { active: r?.active === true, reason: r?.reason ?? null, activatedAt: r?.activated_at ? iso(r.activated_at) : null };
  }

  /* ---------- Hallazgos (la evidencia se redacta en la ingesta) ---------- */
  async addFinding(assessmentId: string, data: Record<string, unknown>): Promise<string> {
    const id = randomUUID();
    await this.db.query("insert into public.findings (id,assessment_id,data_json,triage) values ($1,$2,$3,$4)", [id, assessmentId, canonical(data), String(data.triage ?? "unverified")]);
    return id;
  }
  async listFindings(assessmentId: string): Promise<{ id: string; data: any }[]> {
    return (await this.db.query("select id,data_json from public.findings where assessment_id=$1 order by created_at, id", [assessmentId])).map(r => ({ id: r.id, data: JSON.parse(r.data_json) }));
  }

  /* ---------- Configuración de Cloudflare WAF (bloqueo directo con aprobación humana) ---------- */
  private cfEncKey() { return createHash("sha256").update(Buffer.concat([this.signingKey, Buffer.from("cf-token-enc-v1")])).digest(); }

  async getCloudflareConfig(organization?: string | null): Promise<{ organization: string | null; enabled: boolean; zoneId: string; zoneName: string; hasToken: boolean; tokenLast4: string | null; updatedBy: string | null; updatedAt: string | null }> {
    const key = this.orgKey(organization);
    const r = key
      ? (await this.db.query("select * from public.org_cloudflare_config where org_key=$1", [key]))[0]
      : (await this.db.query("select * from public.cloudflare_config where id=1"))[0];
    return {
      organization: key ? (r?.organization ?? organization!.trim()) : null,
      enabled: r?.enabled === true,
      zoneId: r?.zone_id ?? "",
      zoneName: r?.zone_name ?? "",
      hasToken: !!r?.token_enc,
      tokenLast4: r?.token_last4 ?? null,
      updatedBy: r?.updated_by ?? null,
      updatedAt: r?.updated_at ? iso(r.updated_at) : null,
    };
  }

  async getCloudflareSecret(organization?: string | null, allowGlobalFallback = true): Promise<{ enabled: boolean; zoneId: string; zoneName: string; apiToken: string } | null> {
    const key = this.orgKey(organization);
    let r = key ? (await this.db.query("select * from public.org_cloudflare_config where org_key=$1", [key]))[0] : undefined;
    if (!r && (!key || allowGlobalFallback)) r = (await this.db.query("select * from public.cloudflare_config where id=1"))[0];
    if (!r?.enabled || !r?.zone_id || !r?.token_enc) return null;
    try { return { enabled: true, zoneId: r.zone_id, zoneName: r.zone_name ?? "", apiToken: decryptSecret(r.token_enc, this.cfEncKey()) }; }
    catch { return null; }
  }

  async setCloudflareConfig(input: { enabled: boolean; zoneId: string; zoneName?: string; apiToken?: string }, actor: string, organization?: string | null): Promise<void> {
    const key = this.orgKey(organization);
    if (key) {
      const prev = (await this.db.query("select token_enc, token_last4, zone_name from public.org_cloudflare_config where org_key=$1", [key]))[0];
      const tokenEnc = input.apiToken ? encryptSecret(input.apiToken, this.cfEncKey()) : (prev?.token_enc ?? null);
      const tokenLast4 = input.apiToken ? input.apiToken.slice(-4) : (prev?.token_last4 ?? null);
      const zoneName = input.zoneName !== undefined ? input.zoneName : (prev?.zone_name ?? "");
      await this.db.query(
        `insert into public.org_cloudflare_config (org_key, organization, enabled, zone_id, zone_name, token_enc, token_last4, updated_by, updated_at) values ($1,$2,$3,$4,$5,$6,$7,$8,now())
         on conflict (org_key) do update set organization=$2, enabled=$3, zone_id=$4, zone_name=$5, token_enc=$6, token_last4=$7, updated_by=$8, updated_at=now()`,
        [key, organization!.trim(), input.enabled, input.zoneId, zoneName, tokenEnc, tokenLast4, actor],
      );
    } else {
      const prev = (await this.db.query("select token_enc, token_last4, zone_name from public.cloudflare_config where id=1"))[0];
      const tokenEnc = input.apiToken ? encryptSecret(input.apiToken, this.cfEncKey()) : (prev?.token_enc ?? null);
      const tokenLast4 = input.apiToken ? input.apiToken.slice(-4) : (prev?.token_last4 ?? null);
      const zoneName = input.zoneName !== undefined ? input.zoneName : (prev?.zone_name ?? "");
      await this.db.query(
        `insert into public.cloudflare_config (id, enabled, zone_id, zone_name, token_enc, token_last4, updated_by, updated_at) values (1,$1,$2,$3,$4,$5,$6,now())
         on conflict (id) do update set enabled=$1, zone_id=$2, zone_name=$3, token_enc=$4, token_last4=$5, updated_by=$6, updated_at=now()`,
        [input.enabled, input.zoneId, zoneName, tokenEnc, tokenLast4, actor],
      );
    }
    await this.audit({ actor, role: "authorizer", action: "cloudflare:config_updated", payload: { organization: key ? organization!.trim() : null, enabled: input.enabled, zoneId: input.zoneId, tokenChanged: !!input.apiToken } });
  }

  /* ---------- Auditorías de Postura Preventiva ---------- */
  async createPreventionAudit(input: { organization: string; ownerName: string; notes?: string; controls?: Record<string, unknown> }, actor: string, role: Role) {
    const id = randomUUID();
    await this.db.query(
      "insert into public.prevention_audits (id,organization,owner_name,notes,controls_json,created_by) values ($1,$2,$3,$4,$5::jsonb,$6)",
      [id, input.organization, input.ownerName, input.notes ?? "", JSON.stringify(input.controls ?? {}), actor],
    );
    await this.audit({ actor, role, action: "prevention_audit:created", payload: { auditId: id, organization: input.organization } });
    return this.getPreventionAudit(id);
  }
  async listPreventionAudits() {
    return (await this.db.query("select id,organization,owner_name,notes,controls_json,created_by,created_at,updated_at from public.prevention_audits order by updated_at desc"))
      .map(r => ({ id: r.id as string, organization: r.organization as string, ownerName: r.owner_name as string, notes: r.notes as string, controls: (r.controls_json ?? {}) as Record<string, any>, createdBy: r.created_by as string, createdAt: iso(r.created_at), updatedAt: iso(r.updated_at) }));
  }
  async getPreventionAudit(id: string) {
    const r = (await this.db.query("select id,organization,owner_name,notes,controls_json,created_by,created_at,updated_at from public.prevention_audits where id=$1", [id]))[0];
    if (!r) return null;
    return { id: r.id as string, organization: r.organization as string, ownerName: r.owner_name as string, notes: r.notes as string, controls: (r.controls_json ?? {}) as Record<string, any>, createdBy: r.created_by as string, createdAt: iso(r.created_at), updatedAt: iso(r.updated_at) };
  }
  async updatePreventionAudit(id: string, input: { notes?: string; controls: Record<string, unknown> }, actor: string, role: Role) {
    const cur = await this.getPreventionAudit(id);
    if (!cur) return null;
    await this.db.query(
      "update public.prevention_audits set notes=$2, controls_json=$3::jsonb, updated_at=now() where id=$1",
      [id, input.notes ?? cur.notes, JSON.stringify(input.controls)],
    );
    await this.audit({ actor, role, action: "prevention_audit:updated", payload: { auditId: id, controlsCount: Object.keys(input.controls).length } });
    return this.getPreventionAudit(id);
  }
}

