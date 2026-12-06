import type http from "node:http";
import { timingSafeEqual } from "node:crypto";
import { z, ZodError } from "zod";
import { AssessmentInput, FindingInput, ScanInitiateIn, ScanStopIn } from "../schemas.js";
import type { Store } from "../store.js";
import type { RunRegistry } from "../server.js";
import { builtinModules, type Module } from "../modules.js";
import { createFinding } from "../findings.js";
import { buildReport } from "../report.js";
import { broadScopeProblem, type Target } from "../scope.js";
import type { State } from "../state.js";
import { PolicyEngine } from "../policy.js";
import { Gateway } from "../gateway.js";
import { runScanInitiate, runScanStop } from "../scan.js";
import { OAuth, OAuthError } from "../oauth.js";
import { IncidentCreateIn, IncidentUpdateIn, IncidentActionCreateIn, IncidentActionUpdateIn, IncidentTemplateKind, IncidentEvidenceIn, IncidentContainIn, IncidentTypesIn, IncidentTargetsIn, PreventionCheckIn, TyposquatCheckIn, IocEnrichIn, PostureAuditCreateIn, PostureAuditUpdateIn, CloudflareConfigIn, CloudflareTestIn, CloudflareBlockIn, AiConfigIn, AiModelsIn, AiAssistIn, AiConfigTestIn, SupplyChainAnalyzeIn, AlertsConfigIn, SecurityIntegrationCreateIn, SecurityIntegrationAttributionIn } from "../schemas.js";
import { testCloudflareZone, blockIpsInCloudflare, listCloudflareBlockRules, deleteCloudflareRule } from "../cloudflare.js";
import { containmentRules, buildIncidentReport, buildActionableTemplate, suggestIncidentTypes, TYPE_GUIDANCE, MAX_EVIDENCE_CHARS } from "../incident.js";
import { sha256 } from "../crypto.js";
import { analyzeEvidence, evaluateThreat, PREVENTION_GUIDES } from "../prevention.js";
import { POSTURE_CATEGORIES, POSTURE_CONTROLS, computePostureScore, buildPostureReport } from "../posture.js";
import { checkTyposquatting, enrichIocs } from "../threat_intel.js";
import { parseManifest, checkVulnerabilities } from "../supplychain.js";
import { runIncidentAssistant, runAssessmentAssistant, runIncidentDraftAssistant, runAssessmentDraftAssistant, aiActor, testApiKey, listModels, type Provider } from "../ai.js";
import { sendAlertIfDue } from "../alerts.js";
import { redact } from "../redact.js";
import { markdownToPdf } from "../pdf.js";
import { buildExecutiveSummary, buildExecutiveReportMarkdown } from "../executive_report.js";
import { parseStrixOrSarif } from "../strix_import.js";
import { MobileEnrollCreateIn, MobileCommandIn, createEnrollToken, listMobileDevices, getMobileDeviceDetail, queueMobileCommand, setMobileKillSwitch, deleteMobileDevice, buildMobileDeviceReport } from "../mobile_mtd.js";
import { Auth, WEB_ROLES, type Session, type WebRole } from "./auth.js";

const COOKIE = "esc_session";
const MAX_BODY = 200_000;
const ALL: WebRole[] = ["authorizer", "operator", "analyst", "auditor"];
const HUMAN_OPS: WebRole[] = ["authorizer", "operator"];

/** Quién puede hacer qué. El servidor lo aplica en cada ruta; la interfaz solo oculta lo que no corresponde. */
const CAN = {
  read: ALL,
  createAssessment: ["authorizer"] as WebRole[],
  advance: ["authorizer"] as WebRole[],
  decidePlan: HUMAN_OPS,
  killOn: HUMAN_OPS,
  killOff: ["authorizer"] as WebRole[],
  findings: ["authorizer", "operator", "analyst"] as WebRole[],
  finalizeReport: ["authorizer", "operator", "analyst"] as WebRole[],
  audit: ["authorizer", "operator", "auditor"] as WebRole[],
  users: ["authorizer"] as WebRole[],
  openIncident: ["authorizer", "operator"] as WebRole[],
  incidentWork: ["authorizer", "operator", "analyst"] as WebRole[],
  aiConfig: ["authorizer"] as WebRole[],
  alertsConfig: ["authorizer"] as WebRole[],
  integrationsConfig: ["authorizer"] as WebRole[],
  scanExec: HUMAN_OPS,
  scanStop: HUMAN_OPS,
};

const MODULE_LABELS: Record<string, { title: string; description: string }> = {
  config_audit: { title: "Análisis de configuración", description: "Revisa texto de configuración que tú aportas. No usa la red." },
  tcp_port_check: { title: "Prueba de puertos TCP", description: "Comprueba si hasta 32 puertos de un host aceptan conexiones." },
  http_header_audit: { title: "Cabeceras HTTP", description: "Lee solo las cabeceras de seguridad y los banners de versión." },
  tls_audit: { title: "Cifrado TLS y certificado", description: "Versiones de TLS, cifrado negociado, vigencia y confianza del certificado. Solo el apretón de manos, sin enviar datos." },
  cookie_audit: { title: "Cookies", description: "Revisa Secure, HttpOnly y SameSite de las cookies que establece la página. Nunca guarda sus valores." },
  cors_audit: { title: "CORS", description: "Comprueba si el sitio deja que otros orígenes lean sus respuestas. 3 peticiones inofensivas." },
  http_methods_audit: { title: "Métodos HTTP", description: "Lee los métodos que anuncia el servidor y si TRACE está activo. No envía PUT ni DELETE." },
  dns_email_audit: { title: "DNS y correo (SPF, DKIM, DMARC)", description: "Consulta registros públicos para ver si el dominio se puede suplantar por correo. Solo activo." },
  exposed_files_audit: { title: "Archivos expuestos", description: "Busca 13 rutas sensibles conocidas (.git, .env, copias). Reconoce la firma del archivo sin guardar su contenido." },
  typosquat_audit: { title: "Dominios clonados (Typosquatting)", description: "Detecta variantes de suplantación de tu dominio activas en DNS y con correo MX (riesgo de phishing)." },
  osint_recon: { title: "Reconocimiento OSINT (Subdominios, DNS y WAF)", description: "Descubre subdominios en crt.sh, consulta registros DNS/CAA y detecta WAF/tecnologías en cabeceras HTTP." },
  lab_write_probe: { title: "Escritura de laboratorio", description: "Envía un POST inofensivo con marcador. Cambia estado: exige aprobación." },
};

class HttpError extends Error { constructor(public status: number, public code: string, message: string) { super(message); } }

export interface ApiCtx { store: Store; auth: Auth; runs: RunRegistry; modules?: Map<string, Module>; policy?: PolicyEngine; gateway?: Gateway }

function send(res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string | string[]> = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(JSON.stringify(body));
}

async function readJson(req: http.IncomingMessage): Promise<any> {
  const chunks: Buffer[] = []; let size = 0;
  for await (const c of req) { size += (c as Buffer).length; if (size > MAX_BODY) { req.destroy(); throw new HttpError(413, "BODY_TOO_LARGE", "La petición es demasiado grande."); } chunks.push(c as Buffer); }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { throw new HttpError(400, "INVALID_JSON", "El cuerpo no es JSON válido."); }
}

const cookieOf = (req: http.IncomingMessage, name: string) => (req.headers.cookie ?? "").split(/;\s*/).map(c => c.split("=")).find(([k]) => k === name)?.slice(1).join("=");
const isHttps = (req: http.IncomingMessage) => req.headers["x-forwarded-proto"] === "https" || !!(req.socket as any).encrypted;
const sessionCookie = (req: http.IncomingMessage, token: string, maxAge: number) =>
  `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${isHttps(req) ? "; Secure" : ""}`;
const safeEq = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

function originOk(req: http.IncomingMessage): boolean {
  const o = req.headers.origin;
  if (!o) return true; // clientes sin navegador; la cabecera CSRF sigue siendo obligatoria
  try { return new URL(o).host.toLowerCase() === String(req.headers.host ?? "").toLowerCase(); } catch { return false; }
}

function validationError(e: ZodError) {
  return { error: "VALIDATION", message: "Hay datos que corregir.", issues: e.issues.slice(0, 20).map(i => ({ path: i.path.join("."), message: i.message })) };
}

type Handler = (c: { req: http.IncomingMessage; res: http.ServerResponse; s: Session; body: any; params: string[]; query: URLSearchParams }) => Promise<unknown>;
interface Route { method: string; re: RegExp; roles: WebRole[]; h: Handler }

export function createApi(ctx: ApiCtx) {
  const { store, auth, runs } = ctx;
  const modules = ctx.modules ?? builtinModules();
  const policy = ctx.policy ?? new PolicyEngine(store, { manifests: new Map([...modules].map(([k, m]) => [k, m.manifest])) });
  const gateway = ctx.gateway ?? new Gateway(policy);
  const routes: Route[] = [];
  const route = (method: string, path: string, roles: WebRole[], h: Handler) => routes.push({ method, re: new RegExp(`^${path.replace(/:id/g, "([0-9a-fA-F-]{36})")}$`), roles, h });
  const who = (s: Session) => ({ actor: s.user.username, role: s.user.role as WebRole });
  /** Traslada al caso recién creado el chat que ayudó a armar el borrador, para que "continúe" sin cortes.
   * El caso lo abrió el humano (el clic que confirma el borrador); el historial solo deja constancia de
   * qué conversación lo originó, con el actor marcado como módulo de IA, igual que el resto de acciones de IA. */
  const saveDraftHistory = async (subjectType: "incident" | "assessment", subjectId: string, raw: unknown, username: string) => {
    if (!Array.isArray(raw)) return;
    for (const m of raw.slice(0, 20)) {
      const q = m && typeof (m as any).question === "string" ? (m as any).question.slice(0, 4000) : null;
      const a = m && typeof (m as any).answer === "string" ? (m as any).answer.slice(0, 8000) : null;
      if (q && a) await store.addAiMessage(subjectType, subjectId, q, a, aiActor(username));
    }
  };
  const normOrg = (o?: string | null) => (o ?? "").trim().toLowerCase();
  const isGlobal = (s: Session) => !normOrg(s.user.organization);
  const canAccessOrg = (s: Session, org?: string | null) => isGlobal(s) || (!!normOrg(org) && normOrg(s.user.organization) === normOrg(org));
  const mustGlobal = (s: Session) => { if (!isGlobal(s)) throw new HttpError(403, "ROLE_NOT_ALLOWED", "Solo un autorizador global puede realizar esta acción."); };
  const orgScopeIds = async (s: Session): Promise<string[] | undefined> => {
    if (isGlobal(s)) return undefined;
    const aIds = (await store.listAssessments()).filter(a => canAccessOrg(s, a.organization)).map(a => a.id);
    const iIds = (await store.listIncidents()).filter(i => canAccessOrg(s, i.organization)).map(i => i.id);
    return [...aIds, ...iIds];
  };
  const mustFind = async (id: string, s?: Session) => {
    const r = await store.getAssessment(id);
    if (!r || (s && !canAccessOrg(s, r.a.authorizer.organization))) throw new HttpError(404, "NOT_FOUND", "La evaluación no existe.");
    return r;
  };

  /* ---------- Cuenta ---------- */
  route("GET", "/api/me", ALL, async ({ s }) => ({ user: s.user, csrf: s.csrf, killSwitch: await store.killSwitchInfo(), aiEnabled: (await store.getAiConfig()).enabled, cloudflareEnabled: (await store.getCloudflareConfig(isGlobal(s) ? null : s.user.organization)).enabled }));
  route("POST", "/api/logout", ALL, async ({ s, req, res }) => { await auth.logout(s.id); await store.audit({ ...who(s), action: "auth:logout" }); res.setHeader("Set-Cookie", sessionCookie(req, "", 0)); return { ok: true }; });
  route("POST", "/api/password", ALL, async ({ s, body }) => {
    const r = await auth.changePassword(s.user, String(body.current ?? ""), String(body.next ?? ""), s.id);
    if (!r.ok) throw new HttpError(400, "PASSWORD", r.error);
    return { ok: true };
  });
  route("POST", "/api/me/totp/setup", ALL, async ({ s }) => {
    const r = await auth.beginTotpSetup(s.user);
    if (!r.ok) throw new HttpError(400, "TOTP", r.error);
    return { secret: r.secret, otpauthUri: r.otpauthUri };
  });
  route("POST", "/api/me/totp/enable", ALL, async ({ s, body }) => {
    const r = await auth.enableTotp(s.user, String(body.code ?? ""));
    if (!r.ok) throw new HttpError(400, "TOTP", r.error);
    return { ok: true, recoveryCodes: r.recoveryCodes };
  });
  route("POST", "/api/me/totp/disable", ALL, async ({ s, body }) => {
    const r = await auth.disableTotp(s.user, String(body.currentPassword ?? ""), String(body.code ?? ""), s.id);
    if (!r.ok) throw new HttpError(400, "TOTP", r.error);
    return { ok: true };
  });

  /* ---------- Panel ---------- */
  route("GET", "/api/dashboard", CAN.read, async ({ s }) => {
    const all = await store.listAssessments();
    const list = isGlobal(s) ? all : all.filter(a => canAccessOrg(s, a.organization));
    const allowedIds = new Set(list.map(a => a.id));
    const counts: Record<string, number> = {};
    for (const a of list) counts[a.state] = (counts[a.state] ?? 0) + 1;
    const allPending = await store.listPlans({ status: "pending_approval" });
    const pending = isGlobal(s) ? allPending : allPending.filter(p => allowedIds.has(p.assessmentId));
    const names = new Map(list.map(a => [a.id, a.name]));
    const scopeIds = await orgScopeIds(s);
    const audit = await store.listAudit(8, 0, undefined, scopeIds);
    return {
      killSwitch: await store.killSwitchInfo(), assessments: list.length, counts,
      pendingPlans: pending.map(p => ({ ...p, assessmentName: names.get(p.assessmentId) ?? "" })),
      recentAudit: audit.rows, auditTotal: audit.total,
    };
  });

  route("GET", "/api/reports/executive", CAN.read, async ({ s, query, res }) => {
    const requestedOrg = query.get("organization")?.trim() || null;
    const org = isGlobal(s) ? requestedOrg : s.user.organization!;
    const days = Number(query.get("days") ?? 30) || 30;
    const summary = await buildExecutiveSummary(store, { organization: org, days });
    if (!isGlobal(s)) summary.availableOrganizations = [s.user.organization!];
    const format = query.get("format") ?? "json";
    if (format === "markdown") return { summary, text: buildExecutiveReportMarkdown(summary), format: "markdown" };
    if (format === "pdf") {
      const mdText = buildExecutiveReportMarkdown(summary);
      const title = summary.organization ? `Reporte Ejecutivo — ${summary.organization}` : "Reporte Ejecutivo Global";
      const pdf = await markdownToPdf(title, mdText, { subtitle: `Últimos ${summary.days} días · Generado ${new Date().toLocaleString("es-CO")}` });
      const slug = (summary.organization ?? "global").toLowerCase().replace(/[^a-z0-9_-]+/g, "-").slice(0, 32) || "global";
      res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="reporte-ejecutivo-${slug}.pdf"`, "Cache-Control": "no-store" });
      res.end(pdf);
      return null;
    }
    return summary;
  });

  route("GET", "/api/modules", CAN.read, async () => [...builtinModules().values()].map(m => ({ id: m.manifest.id, category: m.manifest.category, modes: m.manifest.modes, changesState: m.manifest.changesState, ...(MODULE_LABELS[m.manifest.id] ?? { title: m.manifest.id, description: "" }) })));

  /* ---------- Evaluaciones ---------- */
  route("GET", "/api/assessments", CAN.read, async ({ s }) => {
    const list = await store.listAssessments();
    return isGlobal(s) ? list : list.filter(a => canAccessOrg(s, a.organization));
  });

  const parseAssessment = (body: unknown) => {
    const input = AssessmentInput.parse(body);
    if (Date.parse(input.window.notAfter) <= Date.parse(input.window.notBefore)) throw new HttpError(400, "VALIDATION", "La ventana termina antes de empezar.");
    const broad = broadScopeProblem(input.scope); if (broad) throw new HttpError(400, "SCOPE_TOO_BROAD", broad);
    const known = new Set(builtinModules().keys());
    const unknown = input.allowedModules.filter(m => !known.has(m)); if (unknown.length) throw new HttpError(400, "VALIDATION", `Módulos desconocidos: ${unknown.join(", ")}.`);
    return input;
  };

  route("POST", "/api/assessments", CAN.createAssessment, async ({ s, body }) => {
    const input = parseAssessment(body);
    if (!isGlobal(s)) input.authorizer.organization = s.user.organization!;
    const a = await store.createAssessment(input, s.user.username);
    await store.audit({ ...who(s), action: "assessment_create", assessmentId: a.id, payload: { name: a.name, version: a.version, scope: a.scope.length, via: "web" } });
    await saveDraftHistory("assessment", a.id, (body as any).draftHistory, s.user.username);
    return { id: a.id, version: a.version, state: a.state };
  });
  route("POST", "/api/assessments/ai-create", CAN.createAssessment, async ({ s, body }) => {
    const { question } = AiAssistIn.parse(body);
    const r = await runAssessmentDraftAssistant({ store, question, requestedBy: s.user.username, modules });
    if ("error" in r) throw new HttpError(400, r.error, r.message);
    return r;
  });

  route("GET", "/api/assessments/:id", CAN.read, async ({ s, params }) => {
    const { a, signatureValid } = await mustFind(params[0], s);
    const { contentHash: _h, signature: _s, ...content } = a;
    return {
      ...content, contentHash: a.contentHash, signatureValid,
      versions: await store.listVersions(a.id), plans: await store.listPlans({ assessmentId: a.id }),
      findings: await store.listFindings(a.id), killSwitch: (await store.killSwitchInfo()).active,
      aiMessages: await store.listAiMessages("assessment", a.id),
    };
  });

  /** Nueva versión del alcance: vuelve a 'draft' y caduca las aprobaciones anteriores. */
  route("POST", "/api/assessments/:id/versions", CAN.createAssessment, async ({ s, params, body }) => {
    const { a: existing } = await mustFind(params[0], s);
    const input = parseAssessment(body);
    if (!isGlobal(s)) input.authorizer.organization = existing.authorizer.organization;
    const a = await store.createAssessment(input, s.user.username, { id: params[0] });
    await store.audit({ ...who(s), action: "assessment_version", assessmentId: a.id, payload: { version: a.version, via: "web" } });
    return { id: a.id, version: a.version, state: a.state };
  });

  const MANUAL = new Set<State>(["scope_validated", "planned", "approved", "halted", "closed"]);
  route("POST", "/api/assessments/:id/advance", CAN.advance, async ({ s, params, body }) => {
    const to = String(body.to) as State;
    if (!MANUAL.has(to)) throw new HttpError(400, "VALIDATION", "Ese estado no se puede fijar a mano.");
    const { signatureValid } = await mustFind(params[0], s);
    if (!signatureValid && to !== "halted" && to !== "closed") throw new HttpError(409, "SIGNATURE_INVALID", "La firma de la autorización no es válida: no se puede avanzar.");
    if (!(await store.transition(params[0], to, s.user.username, s.user.role))) throw new HttpError(409, "STATE_TRANSITION_INVALID", "Esa transición no está permitida desde el estado actual.");
    return { ok: true };
  });

  /* ---------- Planes ---------- */
  route("GET", "/api/plans", CAN.read, async ({ s, query }) => {
    const plans = await store.listPlans({ status: query.get("status") ?? undefined });
    if (isGlobal(s)) return plans;
    const allowedIds = new Set((await store.listAssessments()).filter(a => canAccessOrg(s, a.organization)).map(a => a.id));
    return plans.filter(p => allowedIds.has(p.assessmentId));
  });

  route("POST", "/api/plans/:id/approve", CAN.decidePlan, async ({ s, params }) => {
    const plan = (await store.listPlans()).find(p => p.id === params[0]);
    if (!plan) throw new HttpError(404, "NOT_FOUND", "El plan no existe.");
    const cur = await mustFind(plan.assessmentId, s);
    if (plan.status !== "pending_approval") throw new HttpError(409, "PLAN_STATE", "El plan ya no está pendiente.");
    if (!cur.signatureValid) throw new HttpError(409, "SIGNATURE_INVALID", "La autorización no es válida.");
    if (cur.a.version !== plan.assessmentVersion) throw new HttpError(409, "PLAN_STALE", "El alcance cambió después de proponer este plan. Recházalo y que se proponga de nuevo.");
    if (!["approved", "executing"].includes(cur.a.state)) throw new HttpError(409, "STATE_TRANSITION_INVALID", "La evaluación no está aprobada para ejecutar.");
    if ((await store.killSwitchInfo()).active) throw new HttpError(409, "KILL_SWITCH_ACTIVE", "El kill switch está activo.");
    const token = await store.approvePlan(params[0], s.user.username, s.user.role);
    return { token, note: "Se muestra una sola vez. Entrégalo al agente por un canal aparte; sirve únicamente para los objetivos de este plan." };
  });

  route("POST", "/api/plans/:id/reject", CAN.decidePlan, async ({ s, params }) => {
    const plan = (await store.listPlans()).find(p => p.id === params[0]);
    if (!plan) throw new HttpError(404, "NOT_FOUND", "El plan no existe.");
    await mustFind(plan.assessmentId, s);
    if (!(await store.rejectPlan(params[0], s.user.username, s.user.role))) throw new HttpError(409, "PLAN_STATE", "El plan ya no está pendiente.");
    return { ok: true };
  });

  /* ---------- Ejecución de módulos ----------
     La misma comprobación que ya hacía el servidor MCP (alcance, ventana, ritmo, plan aprobado):
     si el módulo cambia estado o el modo es "active", esto nunca ejecuta nada — solo crea el plan
     pendiente que un humano (authorizer/operator) debe aprobar antes de que algo corra de verdad. */
  const ScanInitiateWithPlan = ScanInitiateIn.extend({ planId: z.string().uuid().optional(), approvalToken: z.string().optional() });
  route("POST", "/api/assessments/:id/scan", CAN.scanExec, async ({ s, params, body }) => {
    await mustFind(params[0], s);
    const input = ScanInitiateWithPlan.parse({ ...body, assessmentId: params[0] });
    const r = await runScanInitiate({ store, policy, gateway, modules, running: runs }, s.user.role, s.user.username, input);
    if ("error" in r) throw new HttpError(r.error === "MODULE_NOT_FOUND" ? 400 : 404, r.error, r.error === "MODULE_NOT_FOUND" ? "El módulo no existe." : "La evaluación no existe o la firma ya no es válida.");
    return r;
  });
  route("POST", "/api/scan/stop", CAN.scanStop, async ({ s, body }) => {
    const input = ScanStopIn.parse(body);
    if (input.assessmentId) await mustFind(input.assessmentId, s);
    else mustGlobal(s);
    return runScanStop({ store, running: runs }, s.user.role, s.user.username, input.assessmentId, input.reason);
  });

  /* ---------- Hallazgos e informes ---------- */
  route("POST", "/api/assessments/:id/findings", CAN.findings, async ({ s, params, body }) => {
    await mustFind(params[0], s);
    const input = FindingInput.parse({ ...body, assessmentId: params[0] });
    const r = await createFinding(store, input, s.user.username, s.user.role);
    if (!r.ok) throw new HttpError(409, r.error, r.message ?? r.error);
    return { id: r.findingId };
  });

  const StrixImportIn = z.object({ content: z.string().min(2).max(2_000_000), defaultAsset: z.string().max(300).optional() });
  route("POST", "/api/assessments/:id/import-strix", CAN.findings, async ({ s, params, body }) => {
    const rec = await mustFind(params[0], s);
    if (!rec.signatureValid) throw new HttpError(409, "SIGNATURE_INVALID", "La firma de la autorización no es válida.");
    const input = StrixImportIn.parse(body);
    const fallbackAsset = input.defaultAsset?.trim() || String((rec.a.scope[0] as any)?.value ?? "");
    let items;
    try { items = parseStrixOrSarif(input.content, fallbackAsset); }
    catch (e) { throw new HttpError(400, "STRIX_PARSE_ERROR", (e as Error).message); }
    const slice = items.slice(0, 100);
    let imported = 0, skipped = 0;
    const errors: string[] = [];
    for (const item of slice) {
      const parsed = FindingInput.parse({ ...item, assessmentId: params[0] });
      const r = await createFinding(store, parsed, s.user.username, s.user.role);
      if (r.ok) imported++;
      else {
        skipped++;
        if (errors.length < 10) errors.push(`${item.title}: ${r.message ?? r.error}`);
      }
    }
    await store.audit({ ...who(s), action: "strix:imported", assessmentId: params[0], payload: { total: slice.length, imported, skipped, via: "web" } });
    return { total: slice.length, imported, skipped, errors };
  });

  /* ---------- Cadena de suministro (SBOM + OSV.dev) ---------- */
  route("POST", "/api/assessments/:id/supply-chain", CAN.findings, async ({ s, params, body }) => {
    const rec = await mustFind(params[0], s);
    if (!rec.signatureValid) throw new HttpError(409, "SIGNATURE_INVALID", "La firma de la autorización no es válida.");
    const input = SupplyChainAnalyzeIn.parse({ ...body, assessmentId: params[0] });
    let sbom;
    try { sbom = parseManifest(input.kind, input.content, input.osvEcosystem); }
    catch (e) { throw new HttpError(400, "MANIFEST_PARSE_ERROR", (e as Error).message); }
    let results;
    try { results = await checkVulnerabilities(sbom); }
    catch (e) { throw new HttpError(502, "OSV_UPSTREAM_ERROR", (e as Error).message); }
    const vulnerable = results.filter(r => r.vulns.length);
    await store.audit({ ...who(s), action: "supply_chain:analyzed", assessmentId: params[0], payload: { kind: input.kind, deps: sbom.length, vulnerable: vulnerable.length, via: "web" } });
    return { dependencies: sbom.length, vulnerable: vulnerable.length, results };
  });

  const TRIAGE = ["unverified", "confirmed", "false_positive", "accepted_risk"];
  route("POST", "/api/findings/:id/triage", CAN.findings, async ({ s, params, body }) => {
    if (!TRIAGE.includes(body.triage)) throw new HttpError(400, "VALIDATION", "Estado de triaje no válido.");
    if (!(await store.setTriage(params[0], body.triage, s.user.username, s.user.role))) throw new HttpError(404, "NOT_FOUND", "El hallazgo no existe.");
    return { ok: true };
  });

  const ReportIn = z.object({ format: z.enum(["markdown", "json"]).default("markdown"), includeStates: z.array(z.enum(["confirmed", "unverified", "false_positive", "accepted_risk"])).default(["confirmed"]), finalize: z.boolean().default(false) });
  route("POST", "/api/assessments/:id/report", ALL, async ({ s, params, body }) => {
    await mustFind(params[0], s);
    const o = ReportIn.parse(body);
    if (o.finalize && !CAN.finalizeReport.includes(s.user.role as WebRole)) throw new HttpError(403, "FORBIDDEN", "Tu rol no puede cerrar el informe.");
    const r = await buildReport(store, { assessmentId: params[0], format: o.format, includeStates: o.includeStates, advance: o.finalize, actor: s.user.username, role: s.user.role as WebRole });
    if (!r.ok) throw new HttpError(404, r.error, "La evaluación no existe o su firma no es válida.");
    return { text: r.text, findings: r.findings, format: o.format };
  });
  route("GET", "/api/assessments/:id/report", ALL, async ({ s, params, query, res }) => {
    await mustFind(params[0], s);
    const states = (query.get("includeStates") ?? "confirmed").split(",").map((x) => x.trim()).filter(Boolean);
    const o = ReportIn.parse({ format: "markdown", includeStates: states, finalize: false });
    const r = await buildReport(store, { assessmentId: params[0], format: "markdown", includeStates: o.includeStates, advance: false, actor: s.user.username, role: s.user.role as WebRole });
    if (!r.ok) throw new HttpError(404, r.error, "La evaluación no existe o su firma no es válida.");
    const pdf = await markdownToPdf("Informe de evaluación", r.text, { subtitle: `Vista previa · ${r.findings} hallazgo(s) · Generado ${new Date().toLocaleString("es-CO")}` });
    res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="informe-${params[0].slice(0, 8)}.pdf"`, "Cache-Control": "no-store" });
    res.end(pdf);
    return null;
  });

  /* ---------- Kill switch ---------- */
  route("POST", "/api/killswitch", CAN.killOn, async ({ s, body }) => {
    const reason = String(body.reason ?? "").trim();
    if (reason.length < 3 || reason.length > 300) throw new HttpError(400, "VALIDATION", "Indica el motivo (entre 3 y 300 caracteres).");
    const assessmentId = typeof body.assessmentId === "string" && body.assessmentId ? body.assessmentId : undefined;
    if (assessmentId) await mustFind(assessmentId, s);
    else mustGlobal(s);
    let aborted = 0;
    for (const r of runs.values()) if (!assessmentId || r.assessmentId === assessmentId) { r.ctrl.abort(); aborted++; }
    await store.activateKillSwitch(reason, s.user.username, s.user.role, assessmentId);
    return { active: true, abortedRuns: aborted };
  });
  route("POST", "/api/killswitch/release", CAN.killOff, async ({ s }) => {
    mustGlobal(s);
    await store.releaseKillSwitch(s.user.username, s.user.role);
    return { active: false };
  });

  /* ---------- Auditoría ---------- */
  route("GET", "/api/audit", CAN.audit, async ({ s, query }) => {
    const limit = Math.min(200, Math.max(1, Number(query.get("limit") ?? 50) || 50));
    const offset = Math.max(0, Number(query.get("offset") ?? 0) || 0);
    const q = query.get("q")?.trim() || undefined;
    const scopeIds = await orgScopeIds(s);
    return store.listAudit(limit, offset, q, scopeIds);
  });
  route("POST", "/api/audit/verify", CAN.audit, async ({ s }) => {
    mustGlobal(s);
    const r = await store.verifyAuditChain();
    await store.audit({ ...who(s), action: "audit:verify", payload: { ok: r.ok } });
    return { ...r, checked: (await store.listAudit(1, 0)).total };
  });
  route("GET", "/api/audit/export", CAN.audit, async ({ s, query, res }) => {
    const q = query.get("q")?.trim() || undefined;
    const format = query.get("format") === "json" ? "json" : "csv";
    const scopeIds = await orgScopeIds(s);
    const d = await store.listAudit(5000, 0, q, scopeIds);
    await store.audit({ ...who(s), action: "audit:exported", payload: { format, count: d.rows.length, filtered: !!q } });
    const slug = (isGlobal(s) ? "global" : s.user.organization!).toLowerCase().replace(/[^a-z0-9_-]+/g, "-").slice(0, 32) || "global";
    if (format === "json") {
      const body = JSON.stringify({ exportedAt: new Date().toISOString(), organization: isGlobal(s) ? null : s.user.organization, total: d.total, rows: d.rows }, null, 2);
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Content-Disposition": `attachment; filename="auditoria-${slug}.json"`, "Cache-Control": "no-store" });
      res.end(body);
      return null;
    }
    const csvCell = (v: unknown) => {
      const raw = v == null ? "" : String(v);
      const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const header = "seq,ts,actor,role,action,assessment_id,hash,prev_hash,payload";
    const lines = d.rows.map((r: any) => [r.seq, r.ts, r.actor, r.role, r.action, r.assessmentId ?? "", r.hash, r.prevHash, r.payload].map(csvCell).join(","));
    res.writeHead(200, { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="auditoria-${slug}.csv"`, "Cache-Control": "no-store" });
    res.end("\uFEFF" + [header, ...lines].join("\r\n"));
    return null;
  });

  /* ---------- Usuarios ---------- */
  route("GET", "/api/users", CAN.users, async ({ s }) => auth.listUsers(isGlobal(s) ? undefined : s.user.organization!));
  route("POST", "/api/users", CAN.users, async ({ s, body }) => {
    const org = isGlobal(s) ? (typeof body.organization === "string" ? body.organization : null) : s.user.organization!;
    const r = await auth.createUser({ username: String(body.username ?? ""), displayName: String(body.displayName ?? ""), role: body.role, password: String(body.password ?? ""), organization: org }, { actor: s.user.username, role: "authorizer" });
    if (!r.ok) throw new HttpError(400, "USER", r.error);
    return r.user;
  });
  route("POST", "/api/users/:id/update", CAN.users, async ({ s, params, body }) => {
    if (!isGlobal(s)) {
      const target = await auth.getUser(params[0]);
      if (!target || target.organization !== s.user.organization) throw new HttpError(404, "NOT_FOUND", "Usuario no encontrado.");
    }
    const patch: { disabled?: boolean; role?: WebRole; unlock?: boolean; organization?: string | null } = {};
    if (typeof body.disabled === "boolean") patch.disabled = body.disabled;
    if (typeof body.role === "string") patch.role = body.role as WebRole;
    if (body.unlock === true) patch.unlock = true;
    if (isGlobal(s) && "organization" in (body as Record<string, unknown>)) {
      patch.organization = typeof body.organization === "string" ? body.organization : null;
    }
    const r = await auth.updateUser(params[0], patch, { actor: s.user.username, role: "authorizer" });
    if (!r.ok) throw new HttpError(400, "USER", r.error);
    return { ok: true };
  });
  route("POST", "/api/users/:id/reset", CAN.users, async ({ s, params, body }) => {
    if (!isGlobal(s)) {
      const target = await auth.getUser(params[0]);
      if (!target || target.organization !== s.user.organization) throw new HttpError(404, "NOT_FOUND", "Usuario no encontrado.");
    }
    const r = await auth.resetPassword(params[0], String(body.password ?? ""), { actor: s.user.username, role: "authorizer" });
    if (!r.ok) throw new HttpError(400, "USER", r.error);
    return { ok: true };
  });
  route("POST", "/api/users/:id/reset-totp", CAN.users, async ({ s, params }) => {
    if (!isGlobal(s)) {
      const target = await auth.getUser(params[0]);
      if (!target || target.organization !== s.user.organization) throw new HttpError(404, "NOT_FOUND", "Usuario no encontrado.");
    }
    const r = await auth.resetTotp(params[0], { actor: s.user.username, role: "authorizer" });
    if (!r.ok) throw new HttpError(400, "USER", r.error);
    return { ok: true };
  });

  /* ---------- Incidentes (Respuesta a Incidentes / Defensa Activa) ----------
     Solo analiza evidencia que la organización aporta; nunca abre una conexión de red. */
  route("GET", "/api/incidents", CAN.read, async ({ s }) => {
    const list = await store.listIncidents();
    return isGlobal(s) ? list : list.filter(i => canAccessOrg(s, i.organization));
  });
  route("POST", "/api/incidents", CAN.openIncident, async ({ s, body }) => {
    const input = IncidentCreateIn.parse(body);
    if (!isGlobal(s)) input.organization = s.user.organization!;
    const inc = await store.createIncident(input, s.user.username);
    await saveDraftHistory("incident", inc.id, (body as any).draftHistory, s.user.username);
    return { id: inc.id };
  });
  route("POST", "/api/incidents/ai-create", CAN.openIncident, async ({ s, body }) => {
    const { question } = AiAssistIn.parse(body);
    const r = await runIncidentDraftAssistant({ store, question, requestedBy: s.user.username });
    if ("error" in r) throw new HttpError(400, r.error, r.message);
    return r;
  });
  const mustFindIncident = async (id: string, s?: Session) => {
    const r = await store.getIncident(id);
    if (!r || (s && !canAccessOrg(s, r.incident.organization))) throw new HttpError(404, "NOT_FOUND", "El incidente no existe.");
    return r;
  };
  route("GET", "/api/incidents/:id", CAN.read, async ({ s, params }) => {
    const r = await mustFindIncident(params[0], s);
    const guidance = Object.fromEntries((r.incident.types ?? []).map((t: string) => [t, TYPE_GUIDANCE[t as keyof typeof TYPE_GUIDANCE]]));
    return { ...r.incident, evidence: r.evidence, actions: r.actions, guidance, aiMessages: await store.listAiMessages("incident", r.incident.id) };
  });
  route("POST", "/api/incidents/:id/details", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const patch = IncidentUpdateIn.parse(body);
    const ok = await store.updateIncidentDetails(params[0], patch, s.user.username, s.user.role as any);
    if (!ok) throw new HttpError(400, "INVALID", "No se pudo actualizar (¿el incidente no existe o ya está cerrado?).");
    return { ok: true };
  });
  route("POST", "/api/incidents/:id/actions", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const input = IncidentActionCreateIn.parse(body);
    const created = await store.addIncidentAction(params[0], input, s.user.username, s.user.role as any);
    if (created === null) throw new HttpError(404, "NOT_FOUND", "El incidente no existe.");
    if (created === "CLOSED") throw new HttpError(400, "INCIDENT_CLOSED", "Este incidente ya está cerrado.");
    return created;
  });
  route("POST", "/api/incidents/:id/actions/:actionId", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const patch = IncidentActionUpdateIn.parse(body);
    const updated = await store.updateIncidentAction(params[0], params[1], patch, s.user.username, s.user.role as any);
    if (!updated) throw new HttpError(404, "NOT_FOUND", "Acción no encontrada o incidente cerrado.");
    return updated;
  });
  route("GET", "/api/incidents/:id/template", ALL, async ({ s, params, query }) => {
    const r = await mustFindIncident(params[0], s);
    const kind = IncidentTemplateKind.parse(query.get("kind") ?? "abuse_takedown");
    return buildActionableTemplate(r.incident, r.evidence, r.actions, kind);
  });
  route("POST", "/api/incidents/:id/status", CAN.openIncident, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const status = String(body.status ?? "");
    if (!["open", "contained", "closed"].includes(status)) throw new HttpError(400, "VALIDATION", "Estado no válido.");
    const ok = await store.setIncidentStatus(params[0], status as any, s.user.username, s.user.role as any);
    if (!ok) throw new HttpError(400, "INVALID_TRANSITION", "No se pudo cambiar el estado (¿ya está cerrado?).");
    return { ok: true };
  });
  route("POST", "/api/incidents/:id/types", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const { types } = IncidentTypesIn.parse(body);
    const ok = await store.setIncidentTypes(params[0], types, s.user.username, s.user.role as any);
    if (!ok) throw new HttpError(400, "INVALID", "No se pudo guardar (¿el incidente no existe o ya está cerrado?).");
    return { types, guidance: Object.fromEntries(types.map((t) => [t, TYPE_GUIDANCE[t as keyof typeof TYPE_GUIDANCE]])) };
  });
  route("POST", "/api/incidents/:id/targets", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const { targets } = IncidentTargetsIn.parse(body);
    const ok = await store.setIncidentContainmentTargets(params[0], targets, s.user.username, s.user.role as any);
    if (!ok) throw new HttpError(400, "INVALID", "No se pudo guardar (¿el incidente no existe o ya está cerrado?).");
    return { containmentTargets: targets };
  });
  route("POST", "/api/incidents/:id/evidence", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const input = IncidentEvidenceIn.parse({ incidentId: params[0], ...body });
    if (input.content.length > MAX_EVIDENCE_CHARS) throw new HttpError(400, "VALIDATION", `Máximo ${MAX_EVIDENCE_CHARS} caracteres.`);
    const r = analyzeEvidence(input.kind, input.content);
    const contentSha256 = sha256(input.content);
    const redacted = redact(input.content, 8000);
    const saved = await store.addIncidentEvidence(params[0], { kind: input.kind, description: input.description, redactedContent: redacted, iocs: r.iocs, patterns: r.patterns, contentSha256 }, s.user.username);
    if (saved === null) throw new HttpError(404, "NOT_FOUND", "El incidente no existe.");
    if (saved === "CLOSED") throw new HttpError(400, "INCIDENT_CLOSED", "Este incidente ya está cerrado.");
    const suggestedTypes = suggestIncidentTypes(input.kind, r.patterns);
    return { evidenceId: saved.id, contentSha256, facts: r.facts, patterns: r.patterns, iocs: r.iocs,
      suggestedTypes: suggestedTypes.map((s2) => ({ ...s2, guidance: TYPE_GUIDANCE[s2.type] })) };
  });

  /* ---------- Escudo Preventivo (verificación pre-ataque 100% pasiva) ---------- */
  route("GET", "/api/prevention/guides", ALL, async () => ({ guides: PREVENTION_GUIDES }));
  route("POST", "/api/prevention/check", ALL, async ({ s, body }) => {
    const input = PreventionCheckIn.parse(body);
    const result = evaluateThreat(input.category, input.content);
    await store.audit({
      ...who(s),
      action: "prevention:threat_check",
      payload: { category: input.category, score: result.score, riskLevel: result.riskLevel, patterns: result.patterns.length },
    });
    return result;
  });
  route("POST", "/api/prevention/typosquat", ALL, async ({ s, body }) => {
    const input = TyposquatCheckIn.parse(body);
    try {
      const result = await checkTyposquatting(input.domain, { resolveDns: input.resolveDns });
      await store.audit({ ...who(s), action: "prevention:typosquat_check", payload: { domain: result.sourceDomain, checked: result.checked, active: result.activeCount } });
      return result;
    } catch (e) {
      throw new HttpError(400, "INVALID_DOMAIN", (e as Error).message);
    }
  });
  route("POST", "/api/prevention/enrich", ALL, async ({ s, body }) => {
    const input = IocEnrichIn.parse(body);
    const result = await enrichIocs(input);
    await store.audit({ ...who(s), action: "prevention:ioc_enrich", payload: { ips: input.ips.length, domains: input.domains.length, urls: input.urls.length } });
    return result;
  });

  /* ---------- Auditorías de Postura Preventiva (Hardening medible + PDF) ---------- */
  route("GET", "/api/prevention/posture/catalog", ALL, async () => ({ categories: POSTURE_CATEGORIES, controls: POSTURE_CONTROLS }));
  route("GET", "/api/prevention/audits", ALL, async ({ s }) => {
    const all = await store.listPreventionAudits();
    const rows = isGlobal(s) ? all : all.filter(a => canAccessOrg(s, a.organization));
    return rows.map((a) => ({ ...a, summary: computePostureScore(a.controls) }));
  });
  route("POST", "/api/prevention/audits", CAN.incidentWork, async ({ s, body }) => {
    const input = PostureAuditCreateIn.parse(body);
    if (!isGlobal(s)) input.organization = s.user.organization!;
    const created = await store.createPreventionAudit(input, s.user.username, s.user.role as any);
    if (!created) throw new HttpError(500, "CREATE_FAILED", "No se pudo crear la auditoría.");
    return { ...created, summary: computePostureScore(created.controls) };
  });
  route("GET", "/api/prevention/audits/:id", ALL, async ({ s, params }) => {
    const a = await store.getPreventionAudit(params[0]);
    if (!a || !canAccessOrg(s, a.organization)) throw new HttpError(404, "NOT_FOUND", "Auditoría preventiva no encontrada.");
    return { ...a, summary: computePostureScore(a.controls) };
  });
  route("POST", "/api/prevention/audits/:id", CAN.incidentWork, async ({ s, params, body }) => {
    const existing = await store.getPreventionAudit(params[0]);
    if (!existing || !canAccessOrg(s, existing.organization)) throw new HttpError(404, "NOT_FOUND", "Auditoría preventiva no encontrada.");
    const input = PostureAuditUpdateIn.parse(body);
    const updated = await store.updatePreventionAudit(params[0], input, s.user.username, s.user.role as any);
    if (!updated) throw new HttpError(404, "NOT_FOUND", "Auditoría preventiva no encontrada.");
    return { ...updated, summary: computePostureScore(updated.controls) };
  });
  route("GET", "/api/prevention/audits/:id/report", ALL, async ({ s, params, query, res }) => {
    const a = await store.getPreventionAudit(params[0]);
    if (!a || !canAccessOrg(s, a.organization)) throw new HttpError(404, "NOT_FOUND", "Auditoría preventiva no encontrada.");
    const text = buildPostureReport(a);
    if (query.get("format") === "pdf") {
      const pdf = await markdownToPdf(`Postura Preventiva: ${a.organization}`, text, { subtitle: `Generado ${new Date().toLocaleString("es-CO")}` });
      res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="postura-${params[0].slice(0, 8)}.pdf"`, "Cache-Control": "no-store" });
      res.end(pdf);
      return null;
    }
    return { text, format: "markdown" };
  });
  route("POST", "/api/incidents/:id/contain", CAN.incidentWork, async ({ s, params, body }) => {
    const input = IncidentContainIn.parse({ incidentId: params[0], ...body });
    await mustFindIncident(params[0], s);
    const rules = containmentRules(input.ips, input.domains, input.targets, { emails: input.emails, phones: input.phones });
    await store.audit({ ...who(s), action: "incident:contain_plan", assessmentId: params[0], payload: { ips: input.ips.length, domains: input.domains.length, emails: input.emails.length, phones: input.phones.length, targets: input.targets } });
    return { rules };
  });
  route("GET", "/api/incidents/:id/report", ALL, async ({ s, params, query, res }) => {
    const r = await mustFindIncident(params[0], s);
    const aiHistory = await store.listAiMessages("incident", params[0]);
    const q = query.get("format");
    if (q === "pdf") {
      const text = buildIncidentReport(r.incident, r.evidence, "markdown", aiHistory, r.actions);
      const pdf = await markdownToPdf(`Incidente: ${r.incident.organization}`, text, { subtitle: `Generado ${new Date().toLocaleString("es-CO")}` });
      res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="incidente-${params[0].slice(0, 8)}.pdf"`, "Cache-Control": "no-store" });
      res.end(pdf);
      return null;
    }
    const format = q === "json" ? "json" : "markdown";
    return { text: buildIncidentReport(r.incident, r.evidence, format, aiHistory, r.actions), format };
  });

  /* ---------- Módulo de IA (API propia, dentro de la plataforma) ----------
     Actúa con los mismos permisos que ya tiene el rol 'agent' en RolePermissions: nunca abre ni cierra
     un incidente. La llave de API es de la propia organización; se guarda cifrada, nunca se devuelve. */
  route("GET", "/api/ai/config", CAN.aiConfig, async ({ s }) => { mustGlobal(s); return store.getAiConfig(); });
  route("POST", "/api/ai/config", CAN.aiConfig, async ({ s, body }) => {
    mustGlobal(s);
    const input = AiConfigIn.parse(body);
    await store.setAiConfig(input, s.user.username);
    return store.getAiConfig();
  });
  route("POST", "/api/ai/config/models", CAN.aiConfig, async ({ s, body }) => {
    mustGlobal(s);
    const parsed = AiModelsIn.parse(body);
    let { provider, apiKey, baseUrl } = parsed;
    if (!apiKey) {
      const secret = await store.getAiSecret();
      if (!secret) throw new HttpError(400, "NO_KEY", "No hay una llave guardada ni se envió una para consultar los modelos.");
      apiKey = secret.apiKey; provider = provider ?? (secret.provider as Provider); baseUrl = baseUrl ?? (secret.baseUrl ?? undefined);
    }
    try { return { models: await listModels(provider ?? "anthropic", apiKey, baseUrl) }; }
    catch (e) { throw new HttpError(400, "AI_UPSTREAM_ERROR", (e as Error).message || "No se pudo consultar los modelos disponibles."); }
  });
  route("POST", "/api/ai/config/test", CAN.aiConfig, async ({ s, body }) => {
    mustGlobal(s);
    const parsedTest = AiConfigTestIn.parse(body);
    let { apiKey, provider, baseUrl, model } = parsedTest;
    if (!apiKey) {
      const secret = await store.getAiSecret();
      if (!secret) throw new HttpError(400, "NO_KEY", "No hay una llave guardada ni se envió una para probar.");
      apiKey = secret.apiKey; provider = provider ?? (secret.provider as Provider); baseUrl = baseUrl ?? (secret.baseUrl ?? undefined);
      model = model ?? secret.model;
    }
    return testApiKey(provider ?? "anthropic", apiKey, baseUrl, model);
  });

  const targetOrg = (s: Session, raw?: unknown): string | null =>
    isGlobal(s) ? (typeof raw === "string" && raw.trim() ? raw.trim() : null) : s.user.organization!;

  /* ---------- Alertas salientes (webhook) ----------
     Estrictamente informativo: solo un authorizer la configura (global o para su organización); la plataforma
     nunca actúa sola a partir de una alerta, solo avisa. El secreto de firma se guarda cifrado. */
  route("GET", "/api/alerts/config", CAN.alertsConfig, async ({ s, query }) => store.getAlertsConfig(targetOrg(s, query.get("organization"))));
  route("POST", "/api/alerts/config", CAN.alertsConfig, async ({ s, body }) => {
    const org = targetOrg(s, body.organization);
    const input = AlertsConfigIn.parse(body);
    await store.setAlertsConfig(input, s.user.username, org);
    return store.getAlertsConfig(org);
  });
  route("POST", "/api/alerts/test", CAN.alertsConfig, async ({ s, body }) => {
    const org = targetOrg(s, body.organization);
    const cfg = await store.getAlertsConfig(org);
    if (!cfg.enabled || !cfg.webhookUrl) throw new HttpError(400, "ALERTS_NOT_CONFIGURED", "Activa las alertas y guarda una URL de webhook antes de probar.");
    await sendAlertIfDue(store, { kind: "test", organization: org, title: `Alerta de prueba desde Ethical Security Copilot${org ? ` (${org})` : ""}` });
    return { ok: true };
  });

  /* ---------- Cloudflare WAF (bloqueo directo con confirmación humana explícita) ---------- */
  route("GET", "/api/cloudflare/config", CAN.aiConfig, async ({ s, query }) => store.getCloudflareConfig(targetOrg(s, query.get("organization"))));
  route("POST", "/api/cloudflare/config", CAN.aiConfig, async ({ s, body }) => {
    const org = targetOrg(s, body.organization);
    const input = CloudflareConfigIn.parse(body);
    await store.setCloudflareConfig(input, s.user.username, org);
    return store.getCloudflareConfig(org);
  });
  route("POST", "/api/cloudflare/test", CAN.aiConfig, async ({ s, body }) => {
    const org = targetOrg(s, body.organization);
    const input = CloudflareTestIn.parse(body);
    let apiToken = input.apiToken;
    if (!apiToken) {
      const saved = await store.getCloudflareSecret(org, false);
      if (!saved) throw new HttpError(400, "NO_TOKEN", "Guarda un API Token de Cloudflare o pégalo para probar la conexión.");
      apiToken = saved.apiToken;
    }
    return testCloudflareZone({ apiToken, zoneId: input.zoneId });
  });
  route("GET", "/api/cloudflare/rules", CAN.aiConfig, async ({ s, query }) => {
    const org = targetOrg(s, query.get("organization"));
    const cf = await store.getCloudflareSecret(org, false);
    if (!cf) throw new HttpError(400, "CLOUDFLARE_NOT_CONFIGURED", "Activa y configura Cloudflare WAF primero.");
    const r = await listCloudflareBlockRules({ apiToken: cf.apiToken, zoneId: cf.zoneId });
    if (!r.ok) throw new HttpError(400, "CLOUDFLARE_ERROR", r.error || "No se pudieron consultar las reglas.");
    return { zoneName: cf.zoneName || cf.zoneId, rules: r.rules };
  });
  route("POST", "/api/cloudflare/rules/:ruleId/delete", CAN.aiConfig, async ({ s, params, body }) => {
    const org = targetOrg(s, body.organization);
    const cf = await store.getCloudflareSecret(org, false);
    if (!cf) throw new HttpError(400, "CLOUDFLARE_NOT_CONFIGURED", "Activa y configura Cloudflare WAF primero.");
    const r = await deleteCloudflareRule({ apiToken: cf.apiToken, zoneId: cf.zoneId, ruleId: params[0] });
    if (!r.ok) throw new HttpError(400, "CLOUDFLARE_ERROR", r.error || "No se pudo eliminar la regla.");
    await store.audit({ ...who(s), action: "cloudflare:ip_unblocked", payload: { organization: org, zoneId: cf.zoneId, ruleId: params[0], value: String(body?.value ?? "") } });
    return { ok: true };
  });
  route("POST", "/api/incidents/:id/cloudflare-block", CAN.openIncident, async ({ s, params, body }) => {
    const input = CloudflareBlockIn.parse(body);
    const rec = await mustFindIncident(params[0], s);
    if (rec.incident.status === "closed") throw new HttpError(400, "INCIDENT_CLOSED", "No se pueden aplicar bloqueos sobre un incidente cerrado.");
    const cf = await store.getCloudflareSecret(isGlobal(s) ? rec.incident.organization : s.user.organization!, isGlobal(s));
    if (!cf) throw new HttpError(400, "CLOUDFLARE_NOT_CONFIGURED", "Activa y configura Cloudflare WAF en Configuración antes de aplicar bloqueos.");
    const note = `ESC Incidente ${rec.incident.organization} (${params[0].slice(0, 8)}) — aprobado por ${s.user.username}`;
    const results = await blockIpsInCloudflare({ apiToken: cf.apiToken, zoneId: cf.zoneId, ips: input.ips, note });
    const blocked = results.filter((r) => r.ok);
    for (const r of blocked) {
      await store.addIncidentAction(params[0], {
        title: `IP ${r.ip} bloqueada en Cloudflare WAF (${cf.zoneName || cf.zoneId})`,
        category: "containment",
        status: "done",
        ticketRef: r.ruleId ?? "",
        notes: r.alreadyExists ? "La regla ya existía en Cloudflare." : "Aplicado directamente con confirmación humana.",
      }, s.user.username, s.user.role as any);
    }
    await store.audit({
      ...who(s),
      action: "cloudflare:ip_blocked",
      assessmentId: params[0],
      payload: { zoneId: cf.zoneId, requested: input.ips.length, blocked: blocked.length, ips: blocked.map((b) => b.ip) },
    });
    return { zoneName: cf.zoneName || cf.zoneId, results };
  });

  /* ---------- Integraciones entrantes y correlación ---------- */
  route("GET", "/api/integrations", CAN.integrationsConfig, async ({ s }) => {
    const org = isGlobal(s) ? null : s.user.organization!;
    return { integrations: await store.listSecurityIntegrations(org), events: await store.listSecurityEvents(100, org), readOnly: !isGlobal(s) };
  });
  route("POST", "/api/integrations", CAN.integrationsConfig, async ({ s, body, req }) => {
    mustGlobal(s);
    const input = SecurityIntegrationCreateIn.parse(body);
    const created = await store.createSecurityIntegration(input, s.user.username);
    const host = String(req.headers.host ?? "");
    const protocol = req.headers["x-forwarded-proto"] === "https" || (req.socket as any).encrypted ? "https" : "http";
    return { ...created, endpoint: `${protocol}://${host}/hooks/security/${created.id}` };
  });
  route("POST", "/api/integrations/:id/rotate", CAN.integrationsConfig, async ({ s, params }) => {
    mustGlobal(s);
    const secret = await store.rotateSecurityIntegrationSecret(params[0], s.user.username);
    if (!secret) throw new HttpError(404, "NOT_FOUND", "La integración no existe o está desactivada.");
    return { secret };
  });
  route("POST", "/api/integrations/:id/enabled", CAN.integrationsConfig, async ({ s, params, body }) => {
    mustGlobal(s);
    if (typeof body.enabled !== "boolean") throw new HttpError(400, "VALIDATION", "Indica si la integración debe quedar activa.");
    if (!await store.setSecurityIntegrationEnabled(params[0], body.enabled, s.user.username)) throw new HttpError(404, "NOT_FOUND", "La integración no existe.");
    return { ok: true };
  });
  route("POST", "/api/integrations/:id/attribution", CAN.integrationsConfig, async ({ s, params, body }) => {
    mustGlobal(s);
    const input = SecurityIntegrationAttributionIn.parse(body);
    if (!await store.setSecurityIntegrationAttribution(params[0], input, s.user.username)) throw new HttpError(404, "NOT_FOUND", "La integración no existe.");
    return { ok: true };
  });
  route("POST", "/api/integrations/:id/test", CAN.integrationsConfig, async ({ s, params }) => {
    mustGlobal(s);
    const res = await store.sendTestSecurityEvent(params[0], s.user.username);
    if (!res || res.status !== "accepted") throw new HttpError(400, "TEST_FAILED", "La fuente no existe o está desactivada.");
    return { ok: true, eventId: res.eventId };
  });
  route("POST", "/api/integrations/:id/delete", CAN.integrationsConfig, async ({ s, params }) => {
    mustGlobal(s);
    if (!await store.deleteSecurityIntegration(params[0], s.user.username)) throw new HttpError(404, "NOT_FOUND", "La integración no existe.");
    return { ok: true };
  });

  /* ---------- Defensa Móvil (MTD: Telemetría, Triaje Web y Comandos) ---------- */
  route("GET", "/api/mobile/devices", CAN.read, async ({ s }) => listMobileDevices(store, isGlobal(s) ? null : s.user.organization!));
  route("POST", "/api/mobile/enroll-tokens", CAN.openIncident, async ({ s, body }) => {
    const input = MobileEnrollCreateIn.parse({
      ...body,
      organization: isGlobal(s) ? body?.organization : s.user.organization!,
    });
    return createEnrollToken(store, input, s.user.username);
  });
  route("GET", "/api/mobile/devices/:id", CAN.read, async ({ s, params }) => {
    const d = await getMobileDeviceDetail(store, params[0]);
    if (!d || !canAccessOrg(s, d.organization)) throw new HttpError(404, "NOT_FOUND", "Dispositivo no encontrado.");
    return d;
  });
  route("GET", "/api/mobile/devices/:id/report", CAN.read, async ({ s, params, query, res }) => {
    const d = await getMobileDeviceDetail(store, params[0]);
    if (!d || !canAccessOrg(s, d.organization)) throw new HttpError(404, "NOT_FOUND", "Dispositivo no encontrado.");
    const text = buildMobileDeviceReport(d);
    if (query.get("format") === "pdf") {
      const pdf = await markdownToPdf(`Defensa Móvil: ${d.label} (${d.organization})`, text, { subtitle: `Generado ${new Date().toLocaleString("es-CO")}` });
      res.writeHead(200, { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="dispositivo-${params[0].slice(0, 8)}.pdf"`, "Cache-Control": "no-store" });
      res.end(pdf);
      return null;
    }
    return { text, format: "markdown" };
  });
  route("POST", "/api/mobile/devices/:id/commands", CAN.openIncident, async ({ s, params, body }) => {
    const d = await getMobileDeviceDetail(store, params[0]);
    if (!d || !canAccessOrg(s, d.organization)) throw new HttpError(404, "NOT_FOUND", "Dispositivo no encontrado.");
    const input = MobileCommandIn.parse(body);
    return queueMobileCommand(store, params[0], input, s.user.username, s.user.role);
  });
  route("POST", "/api/mobile/devices/:id/kill", CAN.killOn, async ({ s, params, body }) => {
    const d = await getMobileDeviceDetail(store, params[0]);
    if (!d || !canAccessOrg(s, d.organization)) throw new HttpError(404, "NOT_FOUND", "Dispositivo no encontrado.");
    const active = body?.active !== false;
    await setMobileKillSwitch(store, params[0], active, s.user.username, s.user.role);
    return { ok: true, killSwitch: active };
  });
  route("POST", "/api/mobile/devices/:id/delete", CAN.openIncident, async ({ s, params }) => {
    const d = await getMobileDeviceDetail(store, params[0]);
    if (!d || !canAccessOrg(s, d.organization)) throw new HttpError(404, "NOT_FOUND", "Dispositivo no encontrado.");
    await deleteMobileDevice(store, params[0], s.user.username, s.user.role);
    return { ok: true };
  });

  route("POST", "/api/incidents/:id/ai-assist", CAN.incidentWork, async ({ s, params, body }) => {
    await mustFindIncident(params[0], s);
    const { question, authorizeActions } = AiAssistIn.parse(body);
    if (authorizeActions && !HUMAN_OPS.includes(s.user.role)) throw new HttpError(403, "ROLE_NOT_ALLOWED", "Solo un autorizador u operador puede delegar acciones de consola a la IA.");
    if (authorizeActions) await store.audit({ actor: s.user.username, role: s.user.role as any, action: "incident:ai_actions_authorized", assessmentId: params[0], payload: { scope: ["evidence_analyze", "incident_types_set", "incident_targets_set"], oneRequest: true } });
    const r = await runIncidentAssistant({ store, incidentId: params[0], question, requestedBy: s.user.username, authorizeActions });
    if ("error" in r) throw new HttpError(400, r.error, r.message);
    const saved = await store.addAiMessage("incident", params[0], question, r.answer, s.user.username);
    return { ...r, messageId: saved.id, createdAt: saved.createdAt };
  });
  route("POST", "/api/assessments/:id/ai-assist", CAN.findings, async ({ s, params, body }) => {
    await mustFind(params[0], s);
    const { question } = AiAssistIn.parse(body);
    const r = await runAssessmentAssistant({ store, assessmentId: params[0], question, requestedBy: s.user.username, policy, gateway, modules, running: runs });
    if ("error" in r) throw new HttpError(400, r.error, r.message);
    const saved = await store.addAiMessage("assessment", params[0], question, r.answer, s.user.username);
    return { ...r, messageId: saved.id, createdAt: saved.createdAt };
  });

  /* ---------- Conexión de clientes MCP (OAuth) ---------- */
  const oauth = new OAuth(store);
  const OQ = ["client_id", "redirect_uri", "code_challenge", "code_challenge_method", "response_type", "state"];
  const oauthErr = (e: unknown) => { if (e instanceof OAuthError) throw new HttpError(400, "OAUTH", e.message); throw e; };
  route("GET", "/api/oauth/request", ["authorizer"], async ({ query }) => {
    try { const r = await oauth.checkRequest(Object.fromEntries(OQ.map(k => [k, query.get(k) ?? undefined]))); return { clientName: r.clientName, redirectHost: new URL(r.redirectUri).host }; } catch (e) { return oauthErr(e); }
  });
  route("POST", "/api/oauth/approve", ["authorizer"], async ({ s, body }) => {
    const p = Object.fromEntries(OQ.map(k => [k, body[k] === undefined ? undefined : String(body[k])])) as any;
    try {
      const info = await oauth.checkRequest(p);
      const url = new URL(info.redirectUri);
      if (p.state) url.searchParams.set("state", p.state);
      if (body.decision !== "allow") { url.searchParams.set("error", "access_denied"); await store.audit({ ...who(s), action: "oauth:deny", payload: { client: info.clientName } }); return { redirect: url.toString() }; }
      url.searchParams.set("code", await oauth.issueCode(s.user.id, p));
      await store.audit({ ...who(s), action: "oauth:approve", payload: { client: info.clientName, host: url.host } });
      return { redirect: url.toString() };
    } catch (e) { return oauthErr(e); }
  });

  /* ---------- Despacho ---------- */
  return async function handle(req: http.IncomingMessage, res: http.ServerResponse, path: string, query: URLSearchParams) {
    try {
      const mutating = req.method !== "GET" && req.method !== "HEAD";
      if (mutating && !originOk(req)) throw new HttpError(403, "BAD_ORIGIN", "Origen no permitido.");

      if (req.method === "POST" && path === "/api/login") {
        const b = await readJson(req);
        const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "").split(",")[0].trim();
        const r = await auth.login(String(b.username ?? ""), String(b.password ?? ""), { ip, userAgent: String(req.headers["user-agent"] ?? ""), totpCode: typeof b.totpCode === "string" ? b.totpCode : undefined });
        if (!r.ok) {
          if (r.mfaRequired) throw new HttpError(401, "MFA_REQUIRED", r.error ?? "Ingresa el código de 6 dígitos de tu app autenticadora.");
          throw new HttpError(401, "CREDENTIALS", "Usuario o contraseña incorrectos, o la cuenta está bloqueada temporalmente.");
        }
        return send(res, 200, { user: r.session.user, csrf: r.session.csrf, killSwitch: await store.killSwitchInfo(), aiEnabled: (await store.getAiConfig()).enabled, cloudflareEnabled: (await store.getCloudflareConfig()).enabled }, { "Set-Cookie": sessionCookie(req, r.token, 8 * 3600) });
      }

      const match = routes.map(r => ({ r, m: r.re.exec(path) })).find(x => x.m && x.r.method === req.method);
      if (!match) {
        if (routes.some(r => r.re.test(path))) throw new HttpError(405, "METHOD_NOT_ALLOWED", "Método no permitido.");
        throw new HttpError(404, "NOT_FOUND", "No existe.");
      }
      const s = await auth.getSession(cookieOf(req, COOKIE));
      if (!s) { res.setHeader("Set-Cookie", sessionCookie(req, "", 0)); throw new HttpError(401, "UNAUTHENTICATED", "Inicia sesión para continuar."); }
      if (mutating) { const t = String(req.headers["x-csrf-token"] ?? ""); if (!safeEq(t, s.csrf)) throw new HttpError(403, "BAD_CSRF", "Falta o no es válido el token de seguridad. Recarga la página."); }
      if (s.user.mustChange && !["/api/me", "/api/password", "/api/logout"].includes(path)) throw new HttpError(403, "MUST_CHANGE_PASSWORD", "Debes cambiar tu contraseña temporal antes de continuar.");
      if (!match.r.roles.includes(s.user.role as WebRole)) {
        await store.audit({ ...who(s), action: "web:forbidden", payload: { path } });
        throw new HttpError(403, "FORBIDDEN", "Tu rol no tiene permiso para esto.");
      }
      const body = mutating ? await readJson(req) : {};
      const result = await match.r.h({ req, res, s, body, params: match.m!.slice(1), query });
      if (res.writableEnded) return; // el handler ya escribió la respuesta en bruto (p. ej. un PDF)
      return send(res, 200, result);
    } catch (e) {
      if (e instanceof HttpError) return send(res, e.status, { error: e.code, message: e.message });
      if (e instanceof ZodError) return send(res, 400, validationError(e));
      console.error("error en la API web:", (e as Error).message);
      return send(res, 500, { error: "INTERNAL_ERROR", message: "Ocurrió un error inesperado." });
    }
  };
}
export { WEB_ROLES };


