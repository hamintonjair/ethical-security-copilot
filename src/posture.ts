// Auditoría de Postura Preventiva (Hardening medible por cliente/organización o persona).
// Cubre 6 categorías reales de defensa antes del ataque: Correo, Páginas web, Banca/Billeteras,
// WhatsApp/Mensajería, Redes sociales y Telefonía (Vishing / SIM Swapping / Dispositivos).

export type ControlStatus = "implemented" | "partial" | "missing" | "na";
export type ControlPriority = "critical" | "high" | "medium";

export interface PostureControl {
  id: string;
  category: "email" | "web" | "bank" | "whatsapp" | "social" | "calls_sim";
  categoryLabel: string;
  priority: ControlPriority;
  title: string;
  detail: string;
}

export interface ControlAnswer {
  status: ControlStatus;
  note?: string;
}

export const POSTURE_CATEGORIES: { id: PostureControl["category"]; label: string }[] = [
  { id: "email", label: "Correos electrónicos" },
  { id: "web", label: "Páginas web y dominios" },
  { id: "bank", label: "Cuentas bancarias y billeteras" },
  { id: "whatsapp", label: "WhatsApp y mensajería" },
  { id: "social", label: "Facebook, Instagram y redes sociales" },
  { id: "calls_sim", label: "Llamadas (Vishing), SIM Swapping y dispositivos" },
];

export const POSTURE_CONTROLS: PostureControl[] = [
  // 1. Correo
  { id: "email_dmarc", category: "email", categoryLabel: "Correos electrónicos", priority: "critical", title: "SPF (-all), DKIM y DMARC en rechazo (p=reject)", detail: "Impide que atacantes envíen correos suplantando el dominio corporativo." },
  { id: "email_mfa", category: "email", categoryLabel: "Correos electrónicos", priority: "critical", title: "MFA con app autenticadora o llave FIDO2/Passkey (sin SMS)", detail: "Protege los buzones contra robo de contraseñas y SIM Swapping." },
  { id: "email_forwarding", category: "email", categoryLabel: "Correos electrónicos", priority: "high", title: "Bloqueo de reenvío automático externo y auditoría de reglas", detail: "Evita que un atacante oculte respuestas o exfiltre correos silenciosamente." },
  { id: "email_attachments", category: "email", categoryLabel: "Correos electrónicos", priority: "high", title: "Bloqueo de adjuntos peligrosos (.exe, .iso, .lnk, .html, .docm, .apk)", detail: "Frena la entrada de malware, macros maliciosas y formularios de phishing offline." },
  { id: "email_bec", category: "email", categoryLabel: "Correos electrónicos", priority: "critical", title: "Verificación obligatoria por segundo canal para pagos y cambio de cuenta", detail: "Neutraliza fraudes BEC (suplantación de proveedores o gerencia)." },

  // 2. Páginas web y dominios
  { id: "web_headers", category: "web", categoryLabel: "Páginas web y dominios", priority: "high", title: "HTTPS obligatorio con HSTS, CSP y cookies Secure/HttpOnly/SameSite", detail: "Reduce XSS, robo de sesiones y degradación de cifrado." },
  { id: "web_waf", category: "web", categoryLabel: "Páginas web y dominios", priority: "critical", title: "WAF activo con rate limiting en login y recuperación de clave", detail: "Detiene fuerza bruta, credential stuffing y ataques automatizados." },
  { id: "web_exposed", category: "web", categoryLabel: "Páginas web y dominios", priority: "critical", title: "Sin archivos sensibles expuestos (/.git, /.env, backups .sql/.zip)", detail: "Evita fugas inmediatas de credenciales y código fuente." },
  { id: "web_typosquat", category: "web", categoryLabel: "Páginas web y dominios", priority: "medium", title: "Monitoreo periódico de dominios similares (typosquatting)", detail: "Permite detectar y reportar sitios clonados antes de que engañen a clientes." },
  { id: "web_sbom", category: "web", categoryLabel: "Páginas web y dominios", priority: "high", title: "Revisión continua de vulnerabilidades en dependencias (SBOM / OSV)", detail: "Previene compromisos de cadena de suministro y CVEs públicos explotables." },

  // 3. Cuentas bancarias y billeteras
  { id: "bank_email", category: "bank", categoryLabel: "Cuentas bancarias y billeteras", priority: "high", title: "Correo exclusivo para banca protegido con Passkey/App 2FA", detail: "Aísla las notificaciones y recuperaciones bancarias del correo cotidiano." },
  { id: "bank_limits", category: "bank", categoryLabel: "Cuentas bancarias y billeteras", priority: "critical", title: "Topes diarios bajos y alertas en tiempo real por cada transacción", detail: "Limita el daño económico inmediato y permite reaccionar en minutos." },
  { id: "bank_bookmarks", category: "bank", categoryLabel: "Cuentas bancarias y billeteras", priority: "high", title: "Acceso bancario únicamente por app oficial o marcador guardado", detail: "Elimina la caída en phishing por SMS, WhatsApp o anuncios falsos en buscadores." },
  { id: "bank_no_apk", category: "bank", categoryLabel: "Cuentas bancarias y billeteras", priority: "critical", title: "Bloqueo de instalación de APKs externos y auditoría de permisos de Accesibilidad", detail: "Frena troyanos bancarios móviles que leen pantalla y códigos OTP." },
  { id: "bank_no_public_wifi", category: "bank", categoryLabel: "Cuentas bancarias y billeteras", priority: "medium", title: "Sin operaciones bancarias en redes Wi-Fi públicas abiertas", detail: "Reduce ataques de intermediario (MitM) y portales cautivos falsos." },

  // 4. WhatsApp y mensajería
  { id: "wa_2fa", category: "whatsapp", categoryLabel: "WhatsApp y mensajería", priority: "critical", title: "Verificación en dos pasos (PIN de 6 dígitos) con correo de recuperación seguro", detail: "Impide el secuestro de cuenta incluso si alguien intercepta el SMS de registro." },
  { id: "wa_lockscreen", category: "whatsapp", categoryLabel: "WhatsApp y mensajería", priority: "high", title: "Vista previa de SMS oculta en pantalla bloqueada y PIN en buzón de voz", detail: "Evita que terceros lean códigos OTP o los recuperen desde el buzón de voz." },
  { id: "wa_devices", category: "whatsapp", categoryLabel: "WhatsApp y mensajería", priority: "high", title: "Revisión mensual de «Dispositivos vinculados»", detail: "Detecta sesiones web/escritorio espía dejadas abiertas sin autorización." },
  { id: "wa_no_otp", category: "whatsapp", categoryLabel: "WhatsApp y mensajería", priority: "critical", title: "Regla estricta: jamás reenviar códigos de 6 dígitos ni transferir por «cambio de número»", detail: "Bloquea los dos ataques más frecuentes en WhatsApp en Latinoamérica." },

  // 5. Facebook, Instagram y redes sociales
  { id: "social_2fa", category: "social", categoryLabel: "Facebook, Instagram y redes sociales", priority: "critical", title: "2FA con app autenticadora o llave de seguridad (no solo SMS) y códigos offline", detail: "Impide la toma de control por robo de contraseña o SIM Swapping." },
  { id: "social_business", category: "social", categoryLabel: "Facebook, Instagram y redes sociales", priority: "high", title: "Mínimo dos administradores con MFA en Meta Business / páginas empresariales", detail: "Evita la pérdida total de activos comerciales y cuentas publicitarias." },
  { id: "social_apps", category: "social", categoryLabel: "Facebook, Instagram y redes sociales", priority: "medium", title: "Auditoría de sesiones activas, aplicaciones conectadas y socios comerciales", detail: "Elimina accesos persistentes y extensiones de navegador maliciosas." },
  { id: "social_phish", category: "social", categoryLabel: "Facebook, Instagram y redes sociales", priority: "high", title: "Protocolo contra falsos avisos de «cierre por copyright» o «verificación azul»", detail: "Detiene el vector #1 de robo de páginas y cuentas publicitarias de Meta." },

  // 6. Llamadas (Vishing), SIM Swapping y dispositivos
  { id: "sim_pin", category: "calls_sim", categoryLabel: "Llamadas (Vishing), SIM Swapping y dispositivos", priority: "critical", title: "PIN de bloqueo de tarjeta SIM activo en todos los celulares", detail: "Impide usar la SIM en otro equipo si el teléfono es robado." },
  { id: "sim_carrier_lock", category: "calls_sim", categoryLabel: "Llamadas (Vishing), SIM Swapping y dispositivos", priority: "critical", title: "Clave/restricción presencial anti-portabilidad y cambio de SIM con el operador", detail: "Dificulta el SIM Swapping por ingeniería social contra el operador móvil." },
  { id: "calls_codeword", category: "calls_sim", categoryLabel: "Llamadas (Vishing), SIM Swapping y dispositivos", priority: "high", title: "Palabra clave familiar/corporativa contra estafas con clonación de voz (IA)", detail: "Permite validar en segundos si una llamada de emergencia es real." },
  { id: "calls_no_remote", category: "calls_sim", categoryLabel: "Llamadas (Vishing), SIM Swapping y dispositivos", priority: "critical", title: "Política cero: nunca instalar AnyDesk, TeamViewer o RustDesk por llamada entrante", detail: "Bloquea la técnica más usada por falsos asesores bancarios y soporte técnico." },
  { id: "calls_callback", category: "calls_sim", categoryLabel: "Llamadas (Vishing), SIM Swapping y dispositivos", priority: "high", title: "Colgar y devolver la llamada al número oficial verificado (anti Caller ID spoofing)", detail: "Neutraliza llamadas que muestran en pantalla el número real del banco." },
];

const WEIGHT: Record<ControlPriority, number> = { critical: 3, high: 2, medium: 1 };

export interface PostureCategoryScore {
  category: PostureControl["category"];
  label: string;
  score: number;
  implemented: number;
  partial: number;
  missing: number;
  na: number;
  total: number;
}

export interface PostureSummary {
  overallScore: number;
  maturityLevel: "Crítico" | "Básico" | "Intermedio" | "Sólido";
  byCategory: PostureCategoryScore[];
  priorityGaps: PostureControl[];
}

export function computePostureScore(answers: Record<string, ControlAnswer>): PostureSummary {
  let earnedTotal = 0;
  let maxTotal = 0;
  const byCategory: PostureCategoryScore[] = [];
  const priorityGaps: PostureControl[] = [];

  for (const cat of POSTURE_CATEGORIES) {
    const items = POSTURE_CONTROLS.filter((c) => c.category === cat.id);
    let earned = 0;
    let max = 0;
    let implemented = 0, partial = 0, missing = 0, na = 0;

    for (const c of items) {
      const st: ControlStatus = answers[c.id]?.status ?? "missing";
      const w = WEIGHT[c.priority];
      if (st === "na") {
        na++;
        continue;
      }
      max += w;
      if (st === "implemented") { earned += w; implemented++; }
      else if (st === "partial") { earned += w * 0.5; partial++; priorityGaps.push(c); }
      else { missing++; priorityGaps.push(c); }
    }

    earnedTotal += earned;
    maxTotal += max;
    byCategory.push({
      category: cat.id,
      label: cat.label,
      score: max > 0 ? Math.round((earned / max) * 100) : 100,
      implemented,
      partial,
      missing,
      na,
      total: items.length,
    });
  }

  const overallScore = maxTotal > 0 ? Math.round((earnedTotal / maxTotal) * 100) : 100;
  const maturityLevel: PostureSummary["maturityLevel"] =
    overallScore >= 85 ? "Sólido" :
    overallScore >= 60 ? "Intermedio" :
    overallScore >= 35 ? "Básico" : "Crítico";

  priorityGaps.sort((a, b) => WEIGHT[b.priority] - WEIGHT[a.priority]);
  return { overallScore, maturityLevel, byCategory, priorityGaps };
}

export function buildPostureReport(audit: {
  organization: string;
  ownerName: string;
  notes: string;
  controls: Record<string, ControlAnswer>;
  createdAt: string;
  updatedAt: string;
}): string {
  const s = computePostureScore(audit.controls);
  const STATUS_ES: Record<ControlStatus, string> = {
    implemented: "Implementado",
    partial: "Parcial",
    missing: "Pendiente",
    na: "No aplica",
  };
  const lines = [
    `# Auditoría de Postura Preventiva — ${audit.organization}`,
    "",
    `**Responsable / Titular:** ${audit.ownerName}`,
    `**Puntaje global de blindaje:** ${s.overallScore}% (${s.maturityLevel})`,
    `**Última actualización:** ${audit.updatedAt}`,
    ...(audit.notes ? ["", `**Notas:** ${audit.notes}`] : []),
    "",
    "## Resumen por categoría",
    ...s.byCategory.map((c) => `- **${c.label}:** ${c.score}% (${c.implemented} implementado(s), ${c.partial} parcial(es), ${c.missing} pendiente(s))`),
    "",
    "## Brechas prioritarias a corregir primero",
    ...(s.priorityGaps.length
      ? s.priorityGaps.slice(0, 12).map((g) => `- [${g.priority.toUpperCase()}] **${g.categoryLabel}** — ${g.title}: ${g.detail}`)
      : ["- Sin brechas pendientes."]),
    "",
    "## Detalle completo de controles",
  ];

  for (const cat of POSTURE_CATEGORIES) {
    lines.push("", `### ${cat.label}`);
    for (const c of POSTURE_CONTROLS.filter((x) => x.category === cat.id)) {
      const ans = audit.controls[c.id];
      const st = STATUS_ES[ans?.status ?? "missing"];
      lines.push(`- **${c.title}** (${c.priority}) — Estado: ${st}${ans?.note ? ` · Nota: ${ans.note}` : ""}`);
    }
  }
  return lines.join("\n");
}
