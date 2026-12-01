// Ethical Security Copilot — Etapa B: esquemas (Zod) y contratos del motor de autorización.
import { z } from "zod";

/* ---------- Roles ---------- */
export const Role = z.enum([
  "authorizer",  // humano responsable: crea/versiona autorizaciones y aprueba cambios de alcance
  "operator",    // humano que planifica y aprueba ejecuciones
  "analyst",     // registra hallazgos, genera reportes
  "agent",        // el LLM vía MCP: sin poder de autorizar ni de aprobar
  "auditor",     // solo lectura de logs y reportes
]);

/* ---------- Modos ---------- */
export const Mode = z.enum(["passive", "lab", "active"]);

/* ---------- Scope ---------- */
const Cidr = z.string().regex(/^[0-9a-fA-F:.]+\/\d{1,3}$/);
const Hostname = z.string().max(253).regex(/^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/i);

export const ScopeTarget = z.discriminatedUnion("type", [
  z.object({ type: z.literal("cidr"), value: Cidr }),
  z.object({ type: z.literal("ip"), value: z.string().ip() }),
  z.object({ type: z.literal("domain"), value: Hostname, includeSubdomains: z.boolean().default(false) }),
  z.object({ type: z.literal("url"), value: z.string().url(), pathPrefix: z.string().optional() }),
  z.object({ type: z.literal("device"), value: z.string().min(1).max(128) }),
]);

export const Exclusion = z.object({
  target: ScopeTarget.optional(),                 // activos prohibidos
  technique: z.string().min(1).max(64).optional(), // técnicas/módulos prohibidos
  reason: z.string().max(500),
}).refine(e => e.target || e.technique, "Debe excluir un activo o una técnica");

export const ExecutionWindow = z.object({
  notBefore: z.string().datetime(),
  notAfter: z.string().datetime(),
  allowedHours: z.object({ from: z.string().regex(/^\d{2}:\d{2}$/), to: z.string().regex(/^\d{2}:\d{2}$/), tz: z.string() }).optional(),
  maxRequestsPerSecond: z.number().int().min(1).max(1000),
  maxConcurrency: z.number().int().min(1).max(64),
  maxTotalRequests: z.number().int().min(1).optional(),
});

export const Authorizer = z.object({
  organization: z.string().min(2),
  name: z.string().min(2),
  email: z.string().email(),
  phone: z.string().optional(),
  emergencyContact: z.string().min(2),            // a quién avisar si algo sale mal
});

/* ---------- Assessment (autorización versionada, inmutable) ---------- */
export const AssessmentInput = z.object({
  name: z.string().min(3).max(120),
  authorizer: Authorizer,
  allowedModes: z.array(Mode).min(1),
  scope: z.array(ScopeTarget).min(1),
  exclusions: z.array(Exclusion).default([]),
  window: ExecutionWindow,
  allowedModules: z.array(z.string()).min(1),      // allowlist explícita de módulos
  testAccounts: z.array(z.object({ label: z.string(), secretRef: z.string() })).default([]), // solo referencias, nunca el secreto
  authorizationDocRef: z.string().optional(),     // referencia al documento/contrato firmado
});

export const Assessment = AssessmentInput.extend({
  id: z.string().uuid(),
  version: z.number().int().min(1),
  state: z.enum(["draft", "scope_validated", "planned", "approved", "executing", "verifying", "triage", "reported", "halted", "closed"]),
  contentHash: z.string(),                         // SHA-256 del contenido canónico
  signature: z.string(),                           // Ed25519/HMAC sobre contentHash
  createdBy: z.string(),
  createdAt: z.string().datetime(),
});

/* ---------- Decisión del Policy Engine ---------- */
export const DenyReason = z.enum([
  "NO_ACTIVE_ASSESSMENT", "SIGNATURE_INVALID", "TARGET_OUT_OF_SCOPE", "TARGET_EXCLUDED",
  "TECHNIQUE_EXCLUDED", "OUTSIDE_WINDOW", "RATE_LIMIT", "MODE_NOT_ALLOWED", "MODULE_NOT_ALLOWED",
  "LAB_TARGET_NOT_LOCAL", "KILL_SWITCH_ACTIVE", "APPROVAL_REQUIRED", "STATE_TRANSITION_INVALID",
  "DNS_RESOLVES_OUT_OF_SCOPE", "HARD_LIMIT",
]);

export const PolicyDecision = z.discriminatedUnion("allow", [
  z.object({ allow: z.literal(true), decisionId: z.string().uuid(), expiresAt: z.string().datetime() }),
  z.object({ allow: z.literal(false), decisionId: z.string().uuid(), reasons: z.array(DenyReason).min(1) }),
]);

export interface PolicyEngine {
  /** Se invoca antes de CADA operación; el Gateway revalida IP final al conectar. */
  check(req: {
    assessmentId: string; actor: z.infer<typeof Role>; mode: z.infer<typeof Mode>;
    module: string; target: z.infer<typeof ScopeTarget>; changesState: boolean;
    action?: string; planId?: string; approvalToken?: string; params?: Record<string, unknown>;
  }): Promise<z.infer<typeof PolicyDecision>>;
}

/* ---------- Módulos: capacidades declaradas ---------- */
export const ModuleManifest = z.object({
  id: z.string(),
  category: z.enum(["discovery", "surface", "webmobile", "verification"]),
  modes: z.array(Mode).min(1),
  changesState: z.boolean(),                       // true => confirmación interactiva obligatoria
  intrusive: z.boolean().default(false),
  runner: z.object({ image: z.string(), args: z.array(z.string()), timeoutSec: z.number().int().max(3600) }),
});

/* ---------- Tools MCP ---------- */
export const AssessmentCreateIn = AssessmentInput;
export const ScopeValidateIn = z.object({ assessmentId: z.string().uuid(), target: ScopeTarget });
export const ScanInitiateIn = z.object({
  assessmentId: z.string().uuid(),
  moduleId: z.string(),
  mode: Mode,
  targets: z.array(ScopeTarget).min(1).max(256),
  params: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).default({}),
});
export const ScanStopIn = z.object({
  assessmentId: z.string().uuid().optional(),      // omitido => detiene TODO
  reason: z.string().min(3).max(300),
});

/* ---------- Hallazgos ---------- */
export const Severity = z.enum(["info", "low", "medium", "high", "critical"]);
export const FindingInput = z.object({
  assessmentId: z.string().uuid(),
  title: z.string().min(5).max(200),
  asset: z.string(),
  severity: Severity,
  cvssVector: z.string().regex(/^CVSS:3\.[01]\/.+/),
  cvssScore: z.number().min(0).max(10),
  confidence: z.enum(["high", "medium", "low"]),
  observedFacts: z.array(z.string()).min(1),      // hechos observados
  riskHypotheses: z.array(z.string()).default([]), // hipótesis de riesgo (separadas)
  evidence: z.array(z.object({ description: z.string(), redactedContent: z.string().max(8000), reproSteps: z.array(z.string()) })).min(1),
  businessImpact: z.string(),
  recommendation: z.string(),
  triage: z.enum(["unverified", "confirmed", "false_positive", "accepted_risk"]).default("unverified"),
});
export const ReportGenerateIn = z.object({
  assessmentId: z.string().uuid(),
  format: z.enum(["markdown", "json"]),
  includeStates: z.array(z.enum(["confirmed", "unverified"])).default(["confirmed"]),
});

/* ---------- Incidentes (Respuesta a Incidentes / Defensa Activa) ----------
   Solo analiza evidencia que la organización aporta y genera reglas/informes para que ELLOS
   los apliquen en su propia infraestructura. No abre ninguna conexión de red. */
export const IncidentType = z.enum([
  "phishing_email",
  "network_intrusion",
  "malware_ransomware",
  "ddos",
  "data_breach",
  "unauthorized_access",
  "whatsapp_account_takeover",
  "facebook_account_takeover",
  "social_media_takeover",
  "banking_financial_fraud",
  "vishing_smishing",
  "sim_swapping",
  "bec_social_engineering",
  "mobile_malware_spyware",
  "web_attack",
  "other",
]);
// Herramientas de bloqueo que la organización ya tiene disponibles (firewall/iptables-ufw, nginx, Cloudflare).
// Marcarlas al abrir el caso solo sirve para preseleccionar el plan de contención; no excluye generar para "all".
export const ContainmentTool = z.enum(["firewall", "nginx", "cloudflare", "dns_blocklist", "mail_filter"]);
export const IncidentSeverity = z.enum(["low", "medium", "high", "critical"]);
export const IncidentCreateIn = z.object({
  organization: z.string().min(1).max(200),
  contactName: z.string().min(1).max(200),
  contactEmail: z.string().email(),
  summary: z.string().min(5).max(2000),
  affectedAssets: z.array(z.string().max(200)).max(50).default([]),
  types: z.array(IncidentType).max(16).default([]), // marcados por el humano al abrir el caso; editables después
  containmentTargets: z.array(ContainmentTool).max(5).default([]), // herramientas de bloqueo que usará el equipo; [] = todas
  severity: IncidentSeverity.default("medium"),
});
export const IncidentUpdateIn = z.object({
  organization: z.string().trim().min(1).max(200).optional(),
  contactName: z.string().trim().min(1).max(200).optional(),
  contactEmail: z.string().trim().email().optional(),
  summary: z.string().trim().min(5).max(2000).optional(),
  affectedAssets: z.array(z.string().max(200)).max(50).optional(),
  severity: IncidentSeverity.optional(),
});
export const IncidentActionCategory = z.enum(["containment", "bank_operator", "legal_report", "recovery", "communication", "other"]);
export const IncidentActionStatus = z.enum(["pending", "in_progress", "done"]);
export const IncidentActionCreateIn = z.object({
  title: z.string().trim().min(3).max(300),
  category: IncidentActionCategory.default("containment"),
  status: IncidentActionStatus.default("done"),
  ticketRef: z.string().trim().max(120).default(""),
  notes: z.string().trim().max(1500).default(""),
});
export const IncidentActionUpdateIn = z.object({
  status: IncidentActionStatus.optional(),
  ticketRef: z.string().trim().max(120).optional(),
  notes: z.string().trim().max(1500).optional(),
});
export const IncidentTemplateKind = z.enum(["abuse_takedown", "bank_operator_claim", "csirt_legal"]);
export const IncidentTypesIn = z.object({ types: z.array(IncidentType).max(16) });
export const IncidentTargetsIn = z.object({ targets: z.array(ContainmentTool).max(5) });
export const IncidentEvidenceIn = z.object({
  incidentId: z.string().uuid(),
  kind: z.enum(["log", "email_headers", "suspicious_url", "sms_chat", "call_report", "bank_alert", "other"]),
  description: z.string().min(1).max(300),
  content: z.string().min(1).max(50_000),
});
export const PreventionCategory = z.enum(["url_web", "email", "whatsapp_sms", "call_vishing", "bank_fraud"]);
export const PreventionCheckIn = z.object({
  category: PreventionCategory,
  content: z.string().trim().min(3, "Pega al menos un enlace, correo, mensaje o descripción para analizar.").max(50_000),
});
export const TyposquatCheckIn = z.object({
  domain: z.string().trim().min(3).max(253),
  resolveDns: z.boolean().default(true),
});
export const IocEnrichIn = z.object({
  ips: z.array(z.string().trim().min(3).max(64)).max(6).default([]),
  domains: z.array(z.string().trim().min(3).max(253)).max(6).default([]),
  urls: z.array(z.string().trim().min(5).max(1000)).max(6).default([]),
});
export const PostureControlAnswerIn = z.object({
  status: z.enum(["implemented", "partial", "missing", "na"]),
  note: z.string().max(400).optional(),
});
export const PostureAuditCreateIn = z.object({
  organization: z.string().trim().min(2).max(200),
  ownerName: z.string().trim().min(2).max(200),
  notes: z.string().max(2000).default(""),
  controls: z.record(z.string().max(60), PostureControlAnswerIn).default({}),
});
export const PostureAuditUpdateIn = z.object({
  notes: z.string().max(2000).optional(),
  controls: z.record(z.string().max(60), PostureControlAnswerIn),
});
export const IncidentContainIn = z.object({
  incidentId: z.string().uuid(),
  ips: z.array(z.string()).max(500).default([]),
  domains: z.array(z.string()).max(200).default([]),
  emails: z.array(z.string()).max(200).default([]),
  phones: z.array(z.string()).max(200).default([]),
  targets: z.union([z.enum(["firewall", "nginx", "cloudflare", "dns_blocklist", "mail_filter", "all"]), z.array(ContainmentTool).min(1).max(5)]).default("all"),
});
export const IncidentReportIn = z.object({
  incidentId: z.string().uuid(),
  format: z.enum(["markdown", "json"]).default("markdown"),
});
export const IncidentStatus = z.enum(["open", "contained", "closed"]);

/* ---------- Cadena de suministro (A03) ----------
   Análisis pasivo de manifiestos de dependencias (package-lock.json, package.json, requirements.txt o una
   lista manual) cruzado contra OSV.dev. Nunca instala nada ni ejecuta código de ningún paquete. */
export const ManifestKind = z.enum(["npm_package_lock", "npm_package_json", "pip_requirements", "manual"]);
export const SupplyChainAnalyzeIn = z.object({
  assessmentId: z.string().uuid(),
  kind: ManifestKind,
  content: z.string().min(1).max(2_000_000),
  osvEcosystem: z.string().min(1).max(40).optional(), // solo para kind="manual"; p. ej. "Go", "Maven", "RubyGems", "crates.io", "Packagist", "NuGet"
});

/* ---------- Módulo de IA (API propia, dentro de la plataforma) ----------
   Actúa con los mismos permisos que RolePermissions.agent: nunca abre ni cierra un incidente.
   No tiene que ser Anthropic: también admite cualquier API compatible con OpenAI y con Gemini. */
export const AiProvider = z.enum(["anthropic", "openai", "gemini"]);
export const AiConfigIn = z.object({
  enabled: z.boolean(),
  provider: AiProvider.default("anthropic"),
  model: z.string().min(1).max(200),
  baseUrl: z.string().url().max(300).optional(), // en blanco => URL oficial del proveedor
  apiKey: z.string().min(10).max(300).optional(), // omitido => conserva la llave ya guardada
});
export const AiModelsIn = z.object({
  provider: AiProvider.optional(), // omitido => el del proveedor ya guardado
  apiKey: z.string().min(10).max(300).optional(), // omitido => usa la llave ya guardada
  baseUrl: z.string().url().max(300).optional(),
});
export const AiAssistIn = z.object({ question: z.string().min(1).max(4000), authorizeActions: z.boolean().default(false) });
export const AiConfigTestIn = z.object({
  provider: AiProvider.optional(),
  apiKey: z.string().min(10).max(300).optional(),
  baseUrl: z.string().url().max(300).optional(),
  model: z.string().min(1).max(200).optional(),
});

export const CloudflareConfigIn = z.object({
  enabled: z.boolean(),
  zoneId: z.string().trim().max(64).default(""),
  zoneName: z.string().trim().max(200).optional(),
  apiToken: z.string().trim().min(10).max(300).optional(),
}).refine(v => !v.enabled || v.zoneId.length >= 16, { message: "Hace falta un Zone ID válido para activar Cloudflare WAF.", path: ["zoneId"] });
export const CloudflareTestIn = z.object({
  zoneId: z.string().trim().min(16).max(64),
  apiToken: z.string().trim().min(10).max(300).optional(),
});
export const CloudflareBlockIn = z.object({
  ips: z.array(z.string().trim().min(3).max(64)).min(1).max(25),
  confirmed: z.literal(true, { errorMap: () => ({ message: "Se requiere confirmación humana explícita antes de bloquear en Cloudflare." }) }),
});

/* ---------- Alertas salientes (webhook) ----------
   Estrictamente informativo: nunca bloquea ni actúa por sí sola, solo avisa cuando aparece un
   hallazgo de severidad alta/crítica o se abre un incidente. Solo un authorizer la configura. */
export const AlertSeverity = z.enum(["info", "low", "medium", "high", "critical"]);
export const AlertsConfigIn = z.object({
  enabled: z.boolean(),
  webhookUrl: z.string().url().max(500).optional(), // obligatorio si enabled=true (ver refine)
  minSeverity: AlertSeverity.default("high"),
  notifyIncidentOpen: z.boolean().default(true),
  secret: z.string().min(8).max(300).optional(), // omitido => conserva el secreto ya guardado
  clearSecret: z.boolean().optional(), // true => quita el secreto de firma (deja de firmar el webhook)
}).refine(v => !v.enabled || !!v.webhookUrl, { message: "Hace falta la URL del webhook para activar las alertas.", path: ["webhookUrl"] });

/* ---------- Fuentes de eventos de seguridad ---------- */
export const SecurityIntegrationCreateIn = z.object({
  name: z.string().trim().min(2).max(100),
  provider: z.enum(["generic", "google_workspace", "microsoft", "wazuh", "cloudflare", "other"]),
  organization: z.string().trim().min(2).max(200).optional(),
  contactName: z.string().trim().min(2).max(200).optional(),
  contactEmail: z.string().trim().email().max(200).optional(),
});
// Se asignan o corrigen después de crear la fuente (p. ej. cuando todavía no se conocía el contacto del
// cliente). Sin esta atribución, el motor de correlación no sabe a nombre de quién abrir el incidente y
// deja el evento solo en la bandeja de eventos, sin crear nada automáticamente.
export const SecurityIntegrationAttributionIn = z.object({
  organization: z.string().trim().min(2).max(200).nullable(),
  contactName: z.string().trim().min(2).max(200).nullable(),
  contactEmail: z.string().trim().email().max(200).nullable(),
});
export const SecurityEventIn = z.object({
  eventId: z.string().trim().min(1).max(200),
  observedAt: z.string().datetime({ offset: true }),
  severity: AlertSeverity,
  category: z.string().trim().min(1).max(100),
  title: z.string().trim().min(3).max(300),
  asset: z.string().trim().max(300).optional(),
  summary: z.string().trim().min(1).max(4000),
  data: z.record(z.string().max(100), z.union([z.string().max(2000), z.number(), z.boolean(), z.null()])).refine(v => Object.keys(v).length <= 30, "data admite como máximo 30 campos").optional(),
});

/* ---------- Auditoría (hash chain) ---------- */
export const AuditEntry = z.object({
  seq: z.number().int(),
  ts: z.string().datetime(),
  actor: z.string(),
  role: Role,
  action: z.string(),
  assessmentId: z.string().uuid().nullable(),
  decisionId: z.string().uuid().nullable(),
  payloadRedacted: z.string(),
  prevHash: z.string(),
  hash: z.string(),                                // SHA-256(prevHash || canonical(entry))
});

/* ---------- Permisos por rol ---------- */
export const RolePermissions: Record<z.infer<typeof Role>, string[]> = {
  authorizer: ["assessment_create", "scope_validate", "scan_stop", "incident_open", "incident_types_set", "incident_targets_set", "incident_evidence_analyze", "incident_contain_plan", "incident_report", "supply_chain_analyze", "threat_check", "typosquat_check", "ioc_enrich"],
  operator:   ["scope_validate", "scan_initiate", "scan_stop", "approve_plan", "incident_open", "incident_types_set", "incident_targets_set", "incident_evidence_analyze", "incident_contain_plan", "incident_report", "supply_chain_analyze", "threat_check", "typosquat_check", "ioc_enrich"],
  analyst:    ["scope_validate", "finding_create", "report_generate", "incident_types_set", "incident_targets_set", "incident_evidence_analyze", "incident_contain_plan", "incident_report", "supply_chain_analyze", "threat_check", "typosquat_check", "ioc_enrich"],
  agent:      ["scope_validate", "scan_initiate", "scan_stop", "finding_create", "report_generate", "incident_types_set", "incident_targets_set", "incident_evidence_analyze", "incident_contain_plan", "incident_report", "supply_chain_analyze", "threat_check", "typosquat_check", "ioc_enrich"], // nunca abre el caso ni cierra el incidente: eso lo decide un humano
  auditor:    ["audit_read", "report_generate", "incident_report", "threat_check", "typosquat_check", "ioc_enrich"],
};

