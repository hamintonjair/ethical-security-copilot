// Respuesta a Incidentes / Defensa Activa — análisis puramente pasivo de evidencia que la organización
// aporta (logs, cabeceras de correo). Nunca abre una conexión de red ni toca infraestructura ajena:
// genera reglas e informes para que el propio equipo los aplique en SUS sistemas.
import { redact } from "./redact.js";

export interface Iocs { ips: string[]; domains: string[]; urls: string[]; hashes: string[]; emails: string[]; phones?: string[] }
export interface Pattern { title: string; severity: "info" | "low" | "medium" | "high"; detail: string }

export const EvidenceKindValues = ["log", "email_headers", "suspicious_url", "sms_chat", "call_report", "bank_alert", "other"] as const;
export type EvidenceKindT = typeof EvidenceKindValues[number];

/* ---------- Tipos de incidente ----------
   El humano los marca al abrir o editar el caso (check-out). La detección automática solo SUGIERE
   a partir de la evidencia analizada; nunca los marca por sí sola — el humano decide si aceptarlos. */
export const IncidentTypeValues = [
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
] as const;
export type IncidentTypeT = typeof IncidentTypeValues[number];

export const ContainmentToolValues = ["firewall", "nginx", "cloudflare", "dns_blocklist", "mail_filter"] as const;
export type ContainmentToolT = typeof ContainmentToolValues[number];
export const CONTAINMENT_TOOL_LABELS: Record<ContainmentToolT, string> = {
  firewall: "Firewall (iptables / ufw)",
  nginx: "Nginx (deny)",
  cloudflare: "Cloudflare (Firewall Rules / WAF)",
  dns_blocklist: "DNS / Pi-hole / Cloudflare Gateway",
  mail_filter: "Filtro de correo (Google Workspace / M365)",
};

export const INCIDENT_TYPE_LABELS: Record<IncidentTypeT, string> = {
  phishing_email: "Phishing de correo",
  network_intrusion: "Intrusión de red",
  malware_ransomware: "Malware / ransomware",
  ddos: "Denegación de servicio (DDoS)",
  data_breach: "Fuga / robo de datos",
  unauthorized_access: "Acceso no autorizado",
  whatsapp_account_takeover: "Robo de cuenta de WhatsApp",
  facebook_account_takeover: "Robo de cuenta de Facebook / Meta",
  social_media_takeover: "Robo de redes sociales / correo personal (Instagram, X, Gmail…)",
  banking_financial_fraud: "Fraude bancario / billeteras digitales",
  vishing_smishing: "Llamadas o SMS fraudulentos (vishing / smishing)",
  sim_swapping: "Robo o duplicación de SIM (SIM swapping)",
  bec_social_engineering: "Suplantación de directivos / proveedores (BEC)",
  mobile_malware_spyware: "Malware móvil / APK malicioso / spyware",
  web_attack: "Ataque web (inyección, fuerza bruta, escaneo)",
  other: "Otro",
};

/** Opciones de bloqueo/contención específicas de cada tipo — siempre texto para que el humano decida y aplique. */
export const TYPE_GUIDANCE: Record<IncidentTypeT, string[]> = {
  phishing_email: [
    "Bloquear el remitente y el dominio del enlace en tu filtro de correo.",
    "Si el remitente usa tu propio dominio falsificado, endurecer SPF/DKIM/DMARC de inmediato.",
    "Avisar a los usuarios afectados que no hagan clic ni respondan.",
    "Si alguien ya hizo clic o entregó credenciales, rotarlas ya mismo.",
  ],
  network_intrusion: [
    "Bloquear las IPs/rangos de origen en tu firewall perimetral.",
    "Revisar logs de acceso por esas IPs en todos los sistemas expuestos.",
    "Rotar credenciales que pudieron verse comprometidas.",
    "Aumentar temporalmente el nivel de registro (logging) mientras se investiga.",
  ],
  malware_ransomware: [
    "Aislar el equipo afectado de la red (desconectar cable/Wi-Fi) SIN apagarlo, para preservar evidencia en memoria.",
    "Bloquear en tu DNS/proxy/firewall los dominios e IPs de comando y control (C2) identificados.",
    "Restringir el acceso a los backups para que el malware no los alcance.",
    "No pagar ni negociar directamente con el atacante; coordina con las autoridades.",
  ],
  ddos: [
    "Activar o escalar la mitigación de DDoS de tu proveedor (Cloudflare u otro).",
    "Bloquear los rangos de IP con más tráfico anómalo.",
    "Aumentar los límites de conexión (rate limiting) en tu balanceador/WAF.",
    "Avisar a tu proveedor de hosting/tránsito.",
  ],
  data_breach: [
    "Rotar de inmediato todas las credenciales y llaves que pudieron verse expuestas.",
    "Precisar exactamente qué datos y de quiénes se vieron afectados.",
    "Preparar la notificación a los titulares de los datos según la normativa aplicable (en Colombia, Ley 1581 de 2012).",
    "Preservar evidencia de cómo ocurrió el acceso antes de corregir nada.",
  ],
  unauthorized_access: [
    "Bloquear o suspender la cuenta/IP usada para el acceso.",
    "Forzar el cierre de sesión y el cambio de contraseña en la cuenta afectada.",
    "Revisar qué acciones se realizaron con esa cuenta mientras estuvo comprometida.",
    "Activar autenticación multifactor (MFA) si no estaba activa.",
  ],
  whatsapp_account_takeover: [
    "No compartas con nadie el código de registro por SMS o llamada; introdúcelo únicamente en la aplicación oficial de WhatsApp.",
    "Vuelve a registrar tu número desde tu teléfono. Al completar el registro, WhatsApp cierra las sesiones de otros dispositivos.",
    "Si perdiste el acceso a la SIM, contacta a tu operador para bloquearla y recuperar el mismo número.",
    "Si aparece un PIN de verificación en dos pasos que no reconoces, no lo adivines: sigue la recuperación oficial de WhatsApp.",
    "Después de recuperar el acceso, cierra dispositivos vinculados que no reconozcas, activa la verificación en dos pasos y avisa a tus contactos por otro canal.",
  ],
  facebook_account_takeover: [
    "Confirma que el titular está presente y autorizó expresamente la asistencia; no pidas ni guardes contraseñas, códigos, cookies de sesión o documentos de identidad.",
    "Si el titular aún tiene una sesión abierta en un dispositivo suyo, úsala para proteger la cuenta desde los ajustes oficiales: cambia la contraseña, revisa los correos y teléfonos asociados y cierra las sesiones desconocidas.",
    "Si perdió el acceso, inicia el proceso oficial desde https://www.facebook.com/hacked en un dispositivo y red que el titular haya usado antes. El titular debe completar personalmente cualquier contraseña, código, CAPTCHA o verificación de identidad.",
    "Si también perdió el correo o el número vinculado, recupera primero ese medio con su proveedor de correo o compañía móvil; en caso de sospecha de duplicado de SIM, contacta al operador por un canal oficial.",
    "Para una Página o activos empresariales, otro administrador legítimo puede revisar roles y accesos del portafolio comercial; si la cuenta o los anuncios son empresariales, contacta el soporte disponible en Meta Business Support Home.",
    "Tras recuperar acceso, elimina métodos de contacto y sesiones no reconocidos, activa autenticación en dos pasos, revisa administradores, anuncios, pagos y publicaciones, y conserva evidencia del incidente.",
  ],
  social_media_takeover: [
    "Usa el flujo oficial de recuperación de la plataforma (Instagram, X, TikTok, LinkedIn, Gmail/Outlook) desde un dispositivo y red ya conocidos por el titular.",
    "Recupera primero el correo o teléfono vinculado si también fue modificado.",
    "Cierra todas las sesiones activas, revoca aplicaciones de terceros conectadas y elimina correos/teléfonos añadidos por el atacante.",
    "Activa autenticación en dos pasos con app autenticadora o llave de seguridad (no solo SMS) y avisa a tus contactos por otro canal si se publicaron estafas.",
  ],
  banking_financial_fraud: [
    "Bloquea de inmediato tarjetas, banca móvil/web y billeteras digitales llamando a la línea oficial de fraudes del banco (nunca al número de un SMS o llamada sospechosa).",
    "Solicita el número de radicado de bloqueo y reclamación por fraude, anotando fecha, hora exacta y montos comprometidos.",
    "Si tu celular perdió señal al mismo tiempo, reporta SIM Swapping a tu operador móvil desde otra línea.",
    "Si instalaste una app externa (.apk) o diste acceso remoto (AnyDesk/TeamViewer), pon el teléfono en modo avión y no vuelvas a ingresar claves desde ese dispositivo hasta restaurarlo.",
    "Conserva capturas, extractos, SMS y comprobantes; presenta denuncia formal ante el CAI Virtual de la Policía Nacional y, si aplica, reclamación ante la Superintendencia Financiera.",
  ],
  vishing_smishing: [
    "Cuelga la llamada o ignora el mensaje; nunca dictes códigos OTP, claves dinámicas, CVV ni contraseñas.",
    "Si recibiste un enlace en SMS o WhatsApp y ya hiciste clic o ingresaste datos, cambia tus contraseñas desde un equipo seguro y notifica al banco.",
    "Si instalaste AnyDesk, TeamViewer, RustDesk o un archivo .apk durante la llamada, desconecta el equipo de Internet de inmediato.",
    "Bloquea y reporta el número telefónico y advierte a familiares o equipo de trabajo sobre el guion de engaño.",
  ],
  sim_swapping: [
    "Contacta de inmediato a tu operador móvil desde otra línea (o acude presencialmente con tu documento) para bloquear la SIM duplicada y congelar portabilidad/cambios de línea.",
    "Llama a tus bancos y billeteras digitales para bloquear temporalmente transferencias y desactivar SMS como segundo factor.",
    "Revisa tus correos electrónicos (Gmail/Outlook) y cierra sesiones activas, verificando que no hayan creado reglas de reenvío.",
    "Tras recuperar la línea, activa PIN de SIM, cambia tus 2FA de SMS a aplicación autenticadora o Passkey y registra el caso ante el operador y autoridades.",
  ],
  bec_social_engineering: [
    "Detén de inmediato cualquier transferencia o pago en curso y contacta al banco para intentar reversión o congelamiento de fondos.",
    "Confirma cualquier cambio de cuenta bancaria o instrucción de pago mediante llamada a un número previamente verificado (nunca usando los datos del correo sospechoso).",
    "Audita los buzones implicados buscando reglas de reenvío ocultas, inicios de sesión anómalos o dominios lookalike similares al de tu empresa o proveedor.",
    "Avisa internamente al equipo financiero y a los proveedores/clientes afectados para evitar que caigan en la misma suplantación.",
  ],
  mobile_malware_spyware: [
    "Desconecta el dispositivo de Wi-Fi y datos móviles (modo avión) para cortar el control remoto y la exfiltración.",
    "Desde OTRO dispositivo limpio, cambia las contraseñas de correo, banca y redes, y cierra sesiones activas.",
    "Revisa permisos de Accesibilidad, Administrador del dispositivo y apps instaladas recientemente (especialmente APKs externos o apps de acceso remoto).",
    "Preserva capturas y nombres de paquetes como evidencia; para máxima seguridad, respalda solo fotos/documentos (sin apps) y restablece el equipo a valores de fábrica.",
  ],
  web_attack: [
    "Bloquear las IPs atacantes en tu WAF, firewall o nginx.",
    "Parchear cuanto antes la vulnerabilidad explotada (inyección, archivo expuesto, etc.).",
    "Revisar los logs del servidor web por el mismo patrón en otros endpoints.",
    "Rotar credenciales si el ataque llegó a tocar datos de sesión o de base de datos.",
  ],
  other: ["Describe con el mayor detalle posible lo que observaste; entre más evidencia aportes, mejor orientación puede darte el análisis."],
};

export interface TypeSuggestion { type: IncidentTypeT; reason: string }

/** Sugiere tipos de incidente a partir de lo ya detectado en la evidencia. Nunca decide por el humano: solo propone. */
export function suggestIncidentTypes(kind: EvidenceKindT, patterns: Pattern[]): TypeSuggestion[] {
  const out: TypeSuggestion[] = [];
  const add = (type: IncidentTypeT, reason: string) => { if (!out.some(x => x.type === type)) out.push({ type, reason }); };
  const has = (re: RegExp) => patterns.some(p => re.test(`${p.title} ${p.detail}`));

  if (kind === "email_headers") {
    if (has(/no coincide|apunta a un dominio distinto|falló|suplantación/i)) add("phishing_email", "La cabecera o contenido muestra suplantación del remitente o falla de autenticación (SPF/DKIM/DMARC).");
    else add("phishing_email", "La evidencia aportada es un correo electrónico.");
  }
  if (kind === "suspicious_url" && patterns.length) {
    add("phishing_email", "El enlace presenta indicios de phishing, suplantación de marca o destino ofuscado.");
  }
  if (kind === "sms_chat") {
    if (has(/whatsapp|6\s+d[íi]gitos|c[óo]digo\s+de\s+verificaci[óo]n/i)) add("whatsapp_account_takeover", "Se detectaron señales de robo de código de verificación o toma de cuenta de WhatsApp.");
    add("vishing_smishing", "La evidencia corresponde a un mensaje sospechoso por WhatsApp o SMS (smishing).");
  }
  if (kind === "call_report") {
    add("vishing_smishing", "La evidencia corresponde a una llamada sospechosa o intento de vishing.");
  }
  if (kind === "bank_alert" || has(/bancari|nequi|daviplata|bancolombia|davivienda|tarjeta|transferencia\s+no\s+(reconocida|autorizada)/i)) {
    add("banking_financial_fraud", "Se detectaron señales de fraude o suplantación contra cuentas bancarias o billeteras digitales.");
  }
  if (has(/sim\s+swap|duplicado\s+de\s+sim|sin\s+se[ñn]al|portabilidad/i)) {
    add("sim_swapping", "Se detectaron indicios de secuestro o duplicación de SIM (SIM swapping).");
  }
  if (has(/bec|cambio\s+de\s+cuenta\s+bancaria/i)) {
    add("bec_social_engineering", "Se detectaron señales de fraude BEC o suplantación de pagos.");
  }
  if (has(/apk|malware\s+m[óo]vil|accesibilidad|anydesk|teamviewer|rustdesk|acceso\s+remoto|control\s+remoto/i)) {
    add("mobile_malware_spyware", "Se detectaron indicios de APK malicioso o herramienta de control remoto.");
  }
  if (has(/facebook|meta/i)) add("facebook_account_takeover", "La evidencia menciona suplantación o compromiso de cuenta de Facebook / Meta.");
  if (has(/instagram|tiktok|linkedin/i)) add("social_media_takeover", "La evidencia menciona posible compromiso de redes sociales.");
  if (has(/inyección sql|xss|path traversal|inyección de comandos|rastreo de rutas|herramienta de escaneo/i))
    add("web_attack", "Se detectaron patrones de ataque web (inyección, rastreo de rutas o escaneo) en el texto analizado.");
  if (has(/fuerza bruta|fallos de autenticación/i))
    add("unauthorized_access", "Se detectaron múltiples fallos de autenticación, típico de intentos de acceso no autorizado.");
  return out;
}

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;
const URL_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
const HASH = /\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b/gi;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PHONE_RE = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\b3\d{2}[\s.-]?\d{3}[\s.-]?\d{4}\b|\+\d{1,3}[\s.-]?\d{2,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b/g;
const PRIVATE_IP = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|0\.|255\.)/;
const uniq = (a: string[]) => [...new Set(a)];

/** Extrae indicadores de compromiso de un texto. No asume qué significan: solo los reconoce por forma. */
export function extractIocs(text: string): Iocs {
  const ips = uniq((text.match(IPV4) ?? []).filter(ip => !PRIVATE_IP.test(ip)));
  const urls = uniq(text.match(URL_RE) ?? []);
  const domainsFromUrls = urls.map(u => { try { return new URL(u).hostname; } catch { return null; } }).filter((d): d is string => !!d);
  const domains = uniq([...(text.match(DOMAIN) ?? []), ...domainsFromUrls].filter(d => !/\.(png|jpg|jpeg|gif|css|js|svg|woff2?)$/i.test(d)));
  const hashes = uniq((text.match(HASH) ?? []).map(h => h.toLowerCase()));
  const emails = uniq((text.match(EMAIL) ?? []).map(e => e.toLowerCase()));
  const phones = uniq((text.match(PHONE_RE) ?? []).map(p => p.trim().replace(/\s+/g, " ")).filter(p => p.replace(/\D/g, "").length >= 10));
  return { ips, domains: domains.filter(d => !ips.includes(d)), urls, hashes, emails, ...(phones.length ? { phones } : {}) };
}

const LOG_PATTERNS: { re: RegExp; title: string; severity: Pattern["severity"] }[] = [
  { re: /(union\s+select|select\s+.*\s+from|or\s+1\s*=\s*1|'\s*or\s*')/i, title: "Patrón de inyección SQL en las líneas pegadas", severity: "high" },
  { re: /<script[\s>]|javascript:|onerror\s*=/i, title: "Patrón de XSS en las líneas pegadas", severity: "high" },
  { re: /\.\.[\/\\]{1,}.*(etc\/passwd|win\.ini|boot\.ini)/i, title: "Patrón de path traversal en las líneas pegadas", severity: "high" },
  { re: /(;|\||\$\().*(cat|wget|curl|nc|bash|sh|powershell|certutil)\b/i, title: "Patrón de inyección de comandos en las líneas pegadas", severity: "high" },
  { re: /wp-login\.php|xmlrpc\.php|\/\.env\b|\/\.git\/|phpmyadmin/i, title: "Rastreo de rutas sensibles conocidas", severity: "medium" },
  { re: /\b(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|zgrab)\b/i, title: "User-Agent o firma de herramienta de escaneo", severity: "medium" },
];

/** Cuenta repeticiones de "actor → línea" para detectar fuerza bruta/credential stuffing sin asumir nada del formato del log. */
function bruteForceSignal(lines: string[]): Pattern[] {
  const authLines = lines.filter(l => /(login|auth|signin|session).*(fail|denied|invalid|incorrect|401|403)/i.test(l) || /(fail|denied|invalid|incorrect).*(login|auth|password)/i.test(l));
  if (authLines.length < 5) return [];
  const byIp = new Map<string, number>();
  for (const l of authLines) for (const ip of uniq(l.match(IPV4) ?? []).filter(ip => !PRIVATE_IP.test(ip))) byIp.set(ip, (byIp.get(ip) ?? 0) + 1);
  const out: Pattern[] = [];
  for (const [ip, n] of byIp) if (n >= 5) out.push({ title: `Posible fuerza bruta / credential stuffing desde ${ip}`, severity: n >= 20 ? "high" : "medium", detail: `${n} intentos fallidos de autenticación en las líneas pegadas.` });
  if (!out.length && authLines.length >= 10) out.push({ title: "Muchos fallos de autenticación sin un origen dominante", severity: "medium", detail: `${authLines.length} líneas con fallos de autenticación; podría ser credential stuffing distribuido.` });
  return out;
}

export function analyzeLog(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const lines = text.split("\n");
  const patterns = [...LOG_PATTERNS.filter(p => p.re.test(text)).map(p => ({ title: p.title, severity: p.severity, detail: "Coincidencia encontrada en el texto pegado." })), ...bruteForceSignal(lines)];
  const iocs = extractIocs(text);
  return { facts: [`Se analizaron ${lines.length} líneas.`, `IOCs encontrados: ${iocs.ips.length} IP(s), ${iocs.domains.length} dominio(s), ${iocs.urls.length} URL(s), ${iocs.hashes.length} hash(es).`], patterns, iocs };
}

/** Cabeceras de correo: separa el remitente real (Received, Return-Path) del que se muestra (From), base de todo phishing. */
export function analyzeEmailHeaders(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const get = (name: string) => [...text.matchAll(new RegExp(`^${name}:\\s*(.+(?:\\n[ \\t].*)*)`, "gim"))].map(m => m[1].replace(/\s+/g, " ").trim());
  const from = get("From")[0] ?? "", returnPath = get("Return-Path")[0] ?? "", replyTo = get("Reply-To")[0] ?? "";
  const received = get("Received");
  const facts: string[] = [], patterns: Pattern[] = [];
  const domOf = (s: string) => s.match(/@([a-z0-9.-]+\.[a-z]{2,})/i)?.[1]?.toLowerCase();
  const fromDom = domOf(from), rpDom = domOf(returnPath), rtDom = domOf(replyTo);
  facts.push(`From: ${from || "(no encontrado)"}`, `Return-Path: ${returnPath || "(no encontrado)"}`, `Reply-To: ${replyTo || "(no encontrado)"}`, `Saltos Received: ${received.length}`);
  if (fromDom && rpDom && fromDom !== rpDom) patterns.push({ title: "El dominio visible (From) no coincide con el remitente real (Return-Path)", severity: "high", detail: `From: ${fromDom} · Return-Path: ${rpDom}. Indicio clásico de suplantación.` });
  if (fromDom && rtDom && fromDom !== rtDom) patterns.push({ title: "Reply-To apunta a un dominio distinto del remitente", severity: "medium", detail: `From: ${fromDom} · Reply-To: ${rtDom}. Las respuestas no llegan a quien parece enviar el correo.` });
  const authResults = get("Authentication-Results").join(" ");
  if (authResults) {
    facts.push(`Authentication-Results: ${authResults}`);
    for (const [k, label] of [["spf=fail", "SPF falló"], ["dkim=fail", "DKIM falló"], ["dmarc=fail", "DMARC falló"]] as const)
      if (new RegExp(k, "i").test(authResults)) patterns.push({ title: label, severity: "high", detail: `El correo no pasó la verificación (${k}).` });
  } else facts.push("Sin cabecera Authentication-Results: no se puede confirmar si pasó SPF/DKIM/DMARC.");
  const iocs = extractIocs([from, returnPath, replyTo, ...received, ...get("X-Originating-IP")].join("\n") + "\n" + text);
  return { facts, patterns, iocs };
}

const asCidr = (ip: string) => (ip.includes(":") ? `${ip}/128` : `${ip}/32`);

/** Reglas listas para pegar. Nunca se ejecutan aquí: el equipo de la empresa las aplica en SU propio equipo. */
export function containmentRules(
  ips: string[],
  domains: string[],
  targets: "firewall" | "nginx" | "cloudflare" | "dns_blocklist" | "mail_filter" | "all" | ContainmentToolT[],
  extra: { emails?: string[]; phones?: string[] } = {},
): Record<string, string> {
  const out: Record<string, string> = {};
  const emails = uniq(extra.emails ?? []);
  const phones = uniq(extra.phones ?? []);
  const list = Array.isArray(targets) ? targets : [targets];
  const want = (t: string) => list.includes("all") || list.includes(t as ContainmentToolT);
  if (want("firewall") && ips.length) out["iptables.sh"] = ["#!/bin/sh", "# Bloqueo de emergencia — revisar antes de aplicar; usar `iptables -D` con la misma línea para revertir.",
    ...ips.map(ip => `iptables -I INPUT -s ${asCidr(ip)} -j DROP`)].join("\n") + "\n";
  if (want("firewall") && ips.length) out["ufw.sh"] = ["#!/bin/sh", "# Alternativa con ufw.", ...ips.map(ip => `ufw deny from ${ip}`)].join("\n") + "\n";
  if (want("nginx") && (ips.length || domains.length)) out["nginx-deny.conf"] = [
    "# Incluir dentro de server { } o http { } y recargar: nginx -s reload",
    ...ips.map(ip => `deny ${ip};`), domains.length ? `# Dominios (bloquear por Referer/Host si corresponde):\n${domains.map(d => `# ${d}`).join("\n")}` : "",
  ].filter(Boolean).join("\n") + "\n";
  if (want("cloudflare") && ips.length) out["cloudflare-rule.json"] = JSON.stringify({
    description: "Bloqueo de emergencia (Firewall Rules / WAF custom rules)",
    expression: `(ip.src in {${ips.join(" ")}})`, action: "block",
  }, null, 2) + "\n";
  if (want("dns_blocklist") && domains.length) out["dns-blocklist.txt"] = [
    "# Lista de bloqueo DNS (Pi-hole / AdGuard Home / Cloudflare Zero Trust Gateway)",
    "# Añadir en DNS Firewall / Blocklist para impedir que cualquier equipo de la red abra estos dominios.",
    ...domains.map(d => `0.0.0.0 ${d}`),
  ].join("\n") + "\n";
  if (want("mail_filter") && (domains.length || ips.length || emails.length)) out["mail-filter-blocklist.txt"] = [
    "# Reglas de bloqueo para filtro de correo (Google Workspace / Microsoft 365 Exchange Online)",
    "# Google Workspace: Admin Console > Apps > Gmail > Spam, phishing and malware > Blocked senders.",
    "# Microsoft 365: Defender Portal > Policies & rules > Threat policies > Tenant Allow/Block Lists.",
    ...(emails.length ? ["", "# Remitentes (correos) a bloquear:", ...emails] : []),
    ...(domains.length ? ["", "# Dominios a bloquear:", ...domains] : []),
    ...(ips.length ? ["", "# IPs emisoras sospechosas:", ...ips] : []),
  ].join("\n") + "\n";
  if (phones.length) out["telefonos-bloqueo.txt"] = [
    "# Números telefónicos reportados (Vishing / Smishing / WhatsApp)",
    "# Bloquear en teléfonos corporativos, PBX/central telefónica y adjuntar al reporte ante operador móvil y CAI Virtual.",
    ...phones,
  ].join("\n") + "\n";
  if (domains.length) out["dominios-sospechosos.txt"] = domains.join("\n") + "\n# Añadir a listas de bloqueo de DNS/proxy y a la lista negra de correo si corresponde.\n";
  return out;
}

export interface AiHistoryEntry { question: string; answer: string; actor: string; createdAt: string }
export interface IncidentActionEntry { id: string; title: string; category: string; status: string; ticketRef: string; notes: string; actor: string; createdAt: string; updatedAt: string }
export interface IncidentEvidenceEntry { kind: string; description: string; redactedContent: string; iocs: Iocs; patterns?: Pattern[]; contentSha256?: string | null; createdAt: string }

function collectAllIocs(evidence: IncidentEvidenceEntry[]): Iocs {
  const allIocs: Iocs = { ips: [], domains: [], urls: [], hashes: [], emails: [], phones: [] };
  for (const e of evidence) {
    for (const k of ["ips", "domains", "urls", "hashes", "emails", "phones"] as const) {
      allIocs[k] = uniq([...(allIocs[k] ?? []), ...(e.iocs?.[k] ?? [])]);
    }
  }
  if (!allIocs.phones?.length) delete allIocs.phones;
  return allIocs;
}

export function buildIncidentReport(
  inc: { organization: string; contactName: string; contactEmail: string; summary: string; affectedAssets: string[]; severity?: string; status: string; createdAt: string },
  evidence: IncidentEvidenceEntry[],
  format: "markdown" | "json",
  aiHistory: AiHistoryEntry[] = [],
  actions: IncidentActionEntry[] = [],
) {
  const allIocs = collectAllIocs(evidence);
  if (format === "json") return JSON.stringify({ incident: inc, evidenceCount: evidence.length, actionsCount: actions.length, iocs: allIocs, evidence, actions, aiHistory }, null, 2);
  const STATUS_ES: Record<string, string> = { pending: "Pendiente", in_progress: "En curso", done: "Ejecutada" };
  const lines = [
    `# Informe de incidente — ${inc.organization}`, "",
    `**Estado:** ${inc.status} · **Severidad:** ${(inc.severity ?? "medium").toUpperCase()} · **Abierto:** ${inc.createdAt}`,
    `**Reportado por:** ${inc.contactName} (${inc.contactEmail})`,
    `**Activos afectados:** ${inc.affectedAssets.join(", ") || "sin especificar"}`, "",
    `## Resumen`, inc.summary, "",
    `## Indicadores de compromiso (IOCs)`,
    `- IPs (${allIocs.ips.length}): ${allIocs.ips.join(", ") || "—"}`,
    `- Dominios (${allIocs.domains.length}): ${allIocs.domains.join(", ") || "—"}`,
    `- URLs (${allIocs.urls.length}): ${allIocs.urls.join(", ") || "—"}`,
    `- Hashes (${allIocs.hashes.length}): ${allIocs.hashes.join(", ") || "—"}`,
    ...(allIocs.emails.length ? [`- Correos (${allIocs.emails.length}): ${allIocs.emails.join(", ")}`] : []),
    ...(allIocs.phones?.length ? [`- Teléfonos (${allIocs.phones.length}): ${allIocs.phones.join(", ")}`] : []), "",
    `## Línea de tiempo de evidencia y cadena de custodia (${evidence.length})`,
    ...evidence.flatMap(e => [
      `- **${e.createdAt}** · \`${e.kind}\` — ${e.description}${e.contentSha256 ? ` · SHA-256: \`${e.contentSha256}\`` : ""}`,
      ...(e.patterns?.length ? e.patterns.map(p => `  - [${p.severity.toUpperCase()}] ${p.title}: ${p.detail}`) : []),
    ]), "",
    ...(actions.length ? [
      `## Bitácora de acciones de contención y radicados (${actions.length})`,
      ...actions.map(a => `- **${a.createdAt}** · [${STATUS_ES[a.status] ?? a.status}] **${a.title}** (${a.category}, por ${a.actor})${a.ticketRef ? ` · Radicado/Ticket: \`${a.ticketRef}\`` : ""}${a.notes ? ` — ${a.notes}` : ""}`),
      "",
    ] : []),
    `## A quién reportar`,
    `- **Hosting del atacante**: busca el abuse contact del rango de IP con \`whois <ip>\` y repórtalo con la evidencia (logs, fecha/hora en UTC, IOCs).`,
    `- **CSIRT nacional (Colombia)**: colCERT — https://www.colcert.gov.co — y la Policía Nacional (CAI Virtual: https://caivirtual.policia.gov.co) para denuncia formal.`,
    `- **CERT/CSIRT de tu país** si no es Colombia: busca el CSIRT nacional correspondiente.`,
    `- **Tu proveedor de hosting/CDN, banco u operador móvil**: para bloqueo inmediato, preservación de logs y radicado formal.`, "",
    `## Preservar evidencia para una denuncia`,
    `- No alteres los logs originales; trabaja sobre copias.`,
    `- Anota fecha y hora en UTC de cada evento.`,
    `- Guarda los encabezados completos de los correos (no solo el cuerpo).`,
    `- Verifica los hashes SHA-256 registrados en este informe al compartir evidencia con autoridades.`, "",
  ];
  if (aiHistory.length) {
    lines.push(`## Historial del asistente de IA (${aiHistory.length})`,
      `_Análisis asistido por IA para apoyar la revisión humana — no es un hallazgo verificado ni una decisión tomada por la plataforma._`, "",
      ...aiHistory.flatMap(m => [`**${m.createdAt} · ${m.actor} preguntó:**`, m.question, "", m.answer, ""]));
  }
  return lines.join("\n");
}

export type IncidentTemplateKindT = "abuse_takedown" | "bank_operator_claim" | "csirt_legal";

/** Genera cartas/reportes listos para copiar y enviar a registradores/hosting (Takedown), bancos/operadores o CAI Virtual / colCERT. */
export function buildActionableTemplate(
  inc: { organization: string; contactName: string; contactEmail: string; summary: string; affectedAssets: string[]; severity?: string; createdAt: string },
  evidence: IncidentEvidenceEntry[],
  actions: IncidentActionEntry[],
  kind: IncidentTemplateKindT,
): { title: string; filename: string; text: string } {
  const iocs = collectAllIocs(evidence);
  const nowUtc = new Date().toISOString();

  if (kind === "abuse_takedown") {
    return {
      title: "Reporte Abuse / Takedown (Hosting y Registrador)",
      filename: `takedown-abuse-${inc.organization.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24)}.txt`,
      text: [
        `Subject: [URGENT ABUSE / PHISHING TAKEDOWN] Malicious infrastructure targeting ${inc.organization}`,
        ``,
        `Hello Abuse & Trust/Safety Team,`,
        ``,
        `We are formally reporting active malicious activity (phishing / brand impersonation / unauthorized attack) affecting ${inc.organization}.`,
        `Date/Time (UTC): ${nowUtc} (Incident opened: ${inc.createdAt})`,
        `Severity: ${(inc.severity ?? "high").toUpperCase()}`,
        ``,
        `Summary:`,
        inc.summary,
        ``,
        `Indicators of Compromise (IOCs) to suspend / investigate:`,
        `- Malicious URLs: ${iocs.urls.join(", ") || "N/A"}`,
        `- Domains: ${iocs.domains.join(", ") || "N/A"}`,
        `- Source IPs: ${iocs.ips.join(", ") || "N/A"}`,
        `- Sender Emails: ${iocs.emails.join(", ") || "N/A"}`,
        ``,
        `Forensic Evidence Integrity (SHA-256 of raw evidence collected):`,
        ...(evidence.length
          ? evidence.map((e) => `- [${e.createdAt}] ${e.description} (SHA-256: ${e.contentSha256 ?? "N/A"})`)
          : ["- Available upon request."]),
        ``,
        `Requested Action:`,
        `1. Immediately suspend / take down the reported phishing URLs/domains or block abusive traffic from the listed IPs.`,
        `2. Preserve relevant access/registration logs for law enforcement / CSIRT inquiry.`,
        ``,
        `Point of Contact:`,
        `${inc.contactName} — ${inc.contactEmail}`,
      ].join("\n"),
    };
  }

  if (kind === "bank_operator_claim") {
    return {
      title: "Reclamación formal para Banco / Billetera / Operador Móvil",
      filename: `reclamacion-banco-operador-${inc.organization.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24)}.txt`,
      text: [
        `ASUNTO: RECLAMACIÓN FORMAL POR FRAUDE / SUPLANTACIÓN / ACCESO NO AUTORIZADO`,
        `Fecha y hora (UTC): ${nowUtc}`,
        `Titular / Organización: ${inc.organization}`,
        `Contacto: ${inc.contactName} (${inc.contactEmail})`,
        `Activos / Productos afectados: ${inc.affectedAssets.join(", ") || "Especificar producto/línea"}`,
        ``,
        `1. HECHOS REPORTADOS`,
        inc.summary,
        ``,
        `2. INDICADORES Y PRUEBAS RECOPILADAS`,
        `- Números telefónicos involucrados: ${(iocs.phones ?? []).join(", ") || "Ninguno registrado"}`,
        `- Enlaces / dominios fraudulentos: ${[...iocs.urls, ...iocs.domains].join(", ") || "Ninguno registrado"}`,
        `- Correos remitentes: ${iocs.emails.join(", ") || "Ninguno registrado"}`,
        `- IPs detectadas: ${iocs.ips.join(", ") || "Ninguna registrada"}`,
        ``,
        `3. ACCIONES YA EJECUTADAS Y RADICADOS PREVIOS`,
        ...(actions.length
          ? actions.map((a) => `- [${a.createdAt}] ${a.title} — Estado: ${a.status}${a.ticketRef ? ` · Radicado: ${a.ticketRef}` : ""}`)
          : ["- Pendiente de registrar radicados en la bitácora del incidente."]),
        ``,
        `4. CADENA DE CUSTODIA (SHA-256 DE EVIDENCIA)`,
        ...(evidence.length
          ? evidence.map((e) => `- ${e.createdAt} · ${e.description} · SHA-256: ${e.contentSha256 ?? "N/A"}`)
          : ["- Sin evidencia adjunta todavía."]),
        ``,
        `5. SOLICITUD FORMAL`,
        `- Bloqueo inmediato y preventivo de productos, canales digitales y/o línea móvil (en caso de SIM Swapping).`,
        `- Preservación de registros de transacciones, direcciones IP, IMEI/dispositivo y grabaciones.`,
        `- Emisión de número de radicado formal y respuesta escrita dentro de los términos legales vigentes.`,
      ].join("\n"),
    };
  }

  return {
    title: "Paquete de denuncia CAI Virtual / colCERT / Fiscalía",
    filename: `denuncia-csirt-cai-${inc.organization.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24)}.txt`,
    text: [
      `REPORTE TÉCNICO DE INCIDENTE CIBERNÉTICO — CAI VIRTUAL / colCERT / FISCALÍA`,
      `Fecha de generación (UTC): ${nowUtc}`,
      `Víctima / Organización: ${inc.organization}`,
      `Denunciante / Contacto técnico: ${inc.contactName} (${inc.contactEmail})`,
      `Inicio registrado del incidente (UTC): ${inc.createdAt}`,
      `Severidad: ${(inc.severity ?? "high").toUpperCase()}`,
      `Activos afectados: ${inc.affectedAssets.join(", ") || "Sin especificar"}`,
      ``,
      `1. DESCRIPCIÓN DEL ATAQUE`,
      inc.summary,
      ``,
      `2. INDICADORES TÉCNICOS DE COMPROMISO (IOCs)`,
      `- IPs: ${iocs.ips.join(", ") || "—"}`,
      `- Dominios: ${iocs.domains.join(", ") || "—"}`,
      `- URLs: ${iocs.urls.join(", ") || "—"}`,
      `- Correos: ${iocs.emails.join(", ") || "—"}`,
      `- Teléfonos: ${(iocs.phones ?? []).join(", ") || "—"}`,
      `- Hashes de archivos: ${iocs.hashes.join(", ") || "—"}`,
      ``,
      `3. EVIDENCIA PRESERVADA Y HASHES SHA-256 (CADENA DE CUSTODIA)`,
      ...(evidence.length
        ? evidence.flatMap((e, idx) => [
            `${idx + 1}. [${e.createdAt}] (${e.kind}) ${e.description}`,
            `   SHA-256 original: ${e.contentSha256 ?? "No calculado"}`,
            ...(e.patterns?.length ? e.patterns.map((p) => `   Hallazgo [${p.severity.toUpperCase()}]: ${p.title}`) : []),
          ])
        : ["- Sin evidencia registrada."]),
      ``,
      `4. ACCIONES DE CONTENCIÓN Y RADICADOS`,
      ...(actions.length
        ? actions.map((a) => `- [${a.createdAt}] ${a.title} (${a.status})${a.ticketRef ? ` · Radicado: ${a.ticketRef}` : ""}`)
        : ["- Sin acciones registradas en bitácora."]),
      ``,
      `Canales oficiales Colombia:`,
      `- CAI Virtual Policía Nacional: https://caivirtual.policia.gov.co/`,
      `- colCERT: https://www.colcert.gov.co/`,
      `- Fiscalía General de la Nación (ADenunciar): https://adenunciar.policia.gov.co/`,
    ].join("\n"),
  };
}

export const MAX_EVIDENCE_CHARS = 50_000;

