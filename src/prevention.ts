// Motor de prevención pre-ataque (Escudo Preventivo) y analizadores especializados por categoría:
// URLs/páginas web, correos, WhatsApp/SMS (smishing), llamadas (vishing) y alertas/fraude bancario.
// Análisis 100% pasivo y determinista sobre el texto aportado: nunca abre conexiones hacia el atacante
// ni almacena credenciales/códigos sensibles.
import {
  analyzeEmailHeaders,
  analyzeLog,
  extractIocs,
  type EvidenceKindT,
  type Iocs,
  type IncidentTypeT,
  type Pattern,
  type TypeSuggestion,
  TYPE_GUIDANCE,
} from "./incident.js";

export const PreventionCategoryValues = [
  "url_web",
  "email",
  "whatsapp_sms",
  "call_vishing",
  "bank_fraud",
] as const;
export type PreventionCategoryT = typeof PreventionCategoryValues[number];

export type RiskLevel = "low" | "medium" | "high" | "critical";

export interface ThreatAssessment {
  category: PreventionCategoryT;
  riskLevel: RiskLevel;
  score: number;
  summary: string;
  facts: string[];
  patterns: Pattern[];
  iocs: Iocs;
  recommendedActions: string[];
  suggestedTypes: (TypeSuggestion & { guidance: string[] })[];
}

export interface PreventionGuide {
  id: string;
  category: string;
  title: string;
  summary: string;
  rules: string[];
}

/* ---------- Marcas y dominios oficiales frecuentemente suplantados (Colombia / LATAM / Global) ---------- */
const PROTECTED_BRANDS: { name: string; keywords: string[]; officialDomains: string[] }[] = [
  { name: "Bancolombia", keywords: ["bancolombia", "sucursalvirtual"], officialDomains: ["bancolombia.com", "grupobancolombia.com"] },
  { name: "Nequi", keywords: ["nequi"], officialDomains: ["nequi.com.co", "nequi.com"] },
  { name: "Davivienda", keywords: ["davivienda"], officialDomains: ["davivienda.com"] },
  { name: "Daviplata", keywords: ["daviplata"], officialDomains: ["daviplata.com"] },
  { name: "BBVA", keywords: ["bbva"], officialDomains: ["bbva.com.co", "bbva.com", "bbva.es", "bbva.mx"] },
  { name: "Banco de Bogotá", keywords: ["bancodebogota", "bancobogota"], officialDomains: ["bancodebogota.com.co", "bancodebogota.com"] },
  { name: "Banco Popular", keywords: ["bancopopular"], officialDomains: ["bancopopular.com.co"] },
  { name: "AV Villas", keywords: ["avvillas"], officialDomains: ["avvillas.com.co"] },
  { name: "Banco de Occidente", keywords: ["bancodeoccidente"], officialDomains: ["bancodeoccidente.com.co"] },
  { name: "Scotiabank Colpatria", keywords: ["colpatria", "scotiabank"], officialDomains: ["scotiabankcolpatria.com", "scotiabank.com"] },
  { name: "Nu Colombia", keywords: ["nucolombia", "nubank"], officialDomains: ["nu.com.co", "nubank.com.br", "nu.com.mx"] },
  { name: "PSE", keywords: ["pse-pagos", "pagospse"], officialDomains: ["pse.com.co", "achcolombia.com.co"] },
  { name: "DIAN", keywords: ["dian"], officialDomains: ["dian.gov.co"] },
  { name: "RUNT", keywords: ["runt"], officialDomains: ["runt.com.co", "runt.gov.co"] },
  { name: "Servientrega", keywords: ["servientrega"], officialDomains: ["servientrega.com"] },
  { name: "Coordinadora", keywords: ["coordinadora"], officialDomains: ["coordinadora.com"] },
  { name: "4-72", keywords: ["4-72", "472envios"], officialDomains: ["4-72.com.co"] },
  { name: "DHL", keywords: ["dhl"], officialDomains: ["dhl.com", "dhl.co"] },
  { name: "WhatsApp", keywords: ["whatsapp", "whatsap"], officialDomains: ["whatsapp.com", "whatsapp.net", "wa.me"] },
  { name: "Facebook / Meta", keywords: ["facebook", "meta-business", "metaverify"], officialDomains: ["facebook.com", "fb.com", "meta.com", "messenger.com"] },
  { name: "Instagram", keywords: ["instagram"], officialDomains: ["instagram.com"] },
  { name: "Google / Gmail", keywords: ["google", "gmail"], officialDomains: ["google.com", "gmail.com", "accounts.google.com"] },
  { name: "Microsoft / Outlook", keywords: ["microsoft", "outlook", "office365", "onedrive"], officialDomains: ["microsoft.com", "outlook.com", "live.com", "office.com", "microsoftonline.com"] },
  { name: "Apple / iCloud", keywords: ["apple", "icloud"], officialDomains: ["apple.com", "icloud.com"] },
  { name: "PayPal", keywords: ["paypal"], officialDomains: ["paypal.com"] },
  { name: "MercadoLibre / MercadoPago", keywords: ["mercadolibre", "mercadopago"], officialDomains: ["mercadolibre.com.co", "mercadolibre.com", "mercadopago.com.co", "mercadopago.com"] },
  { name: "Netflix", keywords: ["netflix"], officialDomains: ["netflix.com"] },
  { name: "Amazon", keywords: ["amazon"], officialDomains: ["amazon.com", "amazon.es", "amazon.com.mx"] },
];

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "shorturl.at",
  "is.gd", "ow.ly", "rebrand.ly", "tiny.cc", "v.gd", "acortar.link", "s.id", "t.ly",
]);

const RISKY_TLDS = new Set([
  "xyz", "top", "click", "loan", "work", "gq", "ml", "cf", "tk", "ga",
  "buzz", "icu", "rest", "cfd", "sbs", "vip", "online", "site", "shop", "club", "info", "cc",
]);

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com", "hotmail.com", "outlook.com", "live.com", "yahoo.com", "yahoo.es",
  "icloud.com", "proton.me", "protonmail.com", "aol.com", "gmx.com", "yandex.com", "mail.ru",
]);

const DANGEROUS_EXT_RE = /\.(apk|exe|msi|scr|iso|lnk|bat|cmd|ps1|vbs|js|jse|jar|dmg|docm|xlsm|pptm|hta)\b/i;
const PHISHING_PATH_RE = /(login|signin|sign-in|verify|verific|bloqueo|desbloque|actualiz|clave|token|otp|dinamica|seguridad|recuperar|sucursal|validacion|premio|reembolso|multa|comparendo|paquete|factura|soporte|confirmar|cuenta)/i;

function isOfficialDomain(host: string, officialDomains: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return officialDomains.some((d) => h === d || h.endsWith(`.${d}`));
}

/** Distancia de Levenshtein acotada para detectar typosquatting (ej. bancolomb1a, faceb00k). */
function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 3;
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j];
      dp[j] = a[i - 1] === b[j - 1] ? prev : 1 + Math.min(prev, dp[j], dp[j - 1]);
      prev = tmp;
    }
  }
  return dp[b.length];
}

function normalizeLeet(s: string): string {
  return s.toLowerCase().replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/\$/g, "s").replace(/rn/g, "m");
}

function extractCandidateUrls(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.match(/\bhttps?:\/\/[^\s"'<>()]+/gi) ?? []) found.add(m.replace(/[.,;!?]+$/, ""));
  // Si el usuario pegó solo un dominio o ruta sin esquema (ej. "bancolombia-seguro.xyz/login"), añadirlo
  const trimmed = text.trim();
  if (!found.size && /^[a-z0-9][a-z0-9.-]+\.[a-z]{2,24}(?:\/[^\s]*)?$/i.test(trimmed)) {
    found.add(`https://${trimmed}`);
  }
  return [...found];
}

function dedupePatterns(patterns: Pattern[]): Pattern[] {
  const seen = new Set<string>();
  return patterns.filter((p) => {
    const key = `${p.title}::${p.detail}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/* ---------- 1. Analizador de URLs / Páginas web sospechosas ---------- */
export function analyzeSuspiciousUrl(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const urls = extractCandidateUrls(text);
  const iocs = extractIocs(text);
  for (const u of urls) if (!iocs.urls.includes(u)) iocs.urls.push(u);
  const facts: string[] = [];
  const patterns: Pattern[] = [];

  if (!urls.length) {
    facts.push("No se detectó una URL o dominio bien formado en el texto pegado.");
    return { facts, patterns, iocs };
  }

  facts.push(`Se analizaron ${urls.length} enlace(s) de forma pasiva (sin abrir conexión externa).`);

  for (const raw of urls.slice(0, 15)) {
    let parsed: URL;
    try { parsed = new URL(raw); } catch {
      patterns.push({ title: "URL con sintaxis anómala u ofuscada", severity: "medium", detail: `No se pudo interpretar de forma estándar: ${raw.slice(0, 120)}` });
      continue;
    }
    const host = parsed.hostname.toLowerCase();
    const labels = host.split(".").filter(Boolean);
    const tld = labels[labels.length - 1] ?? "";
    const pathAndQuery = `${parsed.pathname}${parsed.search}`;

    if (!iocs.domains.includes(host) && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) iocs.domains.push(host);
    facts.push(`Destino analizado: ${parsed.protocol}//${host}${parsed.pathname.slice(0, 60)}`);

    // 1. Credenciales / truco @ en la URL
    if (parsed.username || parsed.password || raw.includes("@")) {
      patterns.push({
        title: "URL con símbolo «@» (técnica de ofuscación de destino)",
        severity: "high",
        detail: `El navegador ignora lo anterior a «@» y abre realmente el dominio ${host}.`,
      });
    }

    // 2. IP literal
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
      patterns.push({
        title: "El enlace apunta directamente a una dirección IP",
        severity: "high",
        detail: `Un sitio legítimo de bancos, redes o correo no pide credenciales desde una IP (${host}).`,
      });
    }

    // 3. IDN / Punycode (homógrafos)
    if (host.includes("xn--") || /[^\x20-\x7e]/.test(raw)) {
      patterns.push({
        title: "Dominio internacionalizado (Punycode / posible ataque homógrafo)",
        severity: "high",
        detail: `El host «${host}» usa caracteres no ASCII o prefijo xn-- que pueden imitar visualmente letras de otro dominio.`,
      });
    }

    // 4. Acortador de URL
    if (SHORTENERS.has(host)) {
      patterns.push({
        title: `Enlace acortado (${host}) que oculta el destino real`,
        severity: "medium",
        detail: "Los atacantes usan acortadores en SMS/WhatsApp/correo para esconder dominios falsos. No abras el enlace sin inspeccionar a dónde redirige.",
      });
    }

    // 5. Descarga directa de archivo ejecutable / APK
    if (DANGEROUS_EXT_RE.test(parsed.pathname)) {
      patterns.push({
        title: "El enlace apunta a un archivo ejecutable o instalador peligroso",
        severity: "high",
        detail: `Ruta detectada: ${parsed.pathname}. Nunca instales APKs ni ejecutables recibidos por enlace.`,
      });
    }

    // 6. Suplantación de marca / typosquatting
    const mainLabel = labels.length >= 2 ? labels[labels.length - 2] : host;
    const secondLevel = labels.length >= 3 && ["com", "gov", "org", "net", "edu"].includes(mainLabel) ? labels[labels.length - 3] : mainLabel;
    const normHost = normalizeLeet(host);
    const normBase = normalizeLeet(secondLevel);

    for (const brand of PROTECTED_BRANDS) {
      if (isOfficialDomain(host, brand.officialDomains)) continue;
      const keywordHit = brand.keywords.some((kw) => normHost.includes(kw));
      const typoHit = brand.keywords.some((kw) => kw.length >= 5 && (levenshtein(normBase, kw) <= 2 || levenshtein(secondLevel, kw) <= 2));
      if (keywordHit) {
        patterns.push({
          title: `Posible suplantación de ${brand.name} en dominio no oficial`,
          severity: "high",
          detail: `El host «${host}» menciona a ${brand.name}, pero no pertenece a sus dominios oficiales (${brand.officialDomains.join(", ")}).`,
        });
        break;
      } else if (typoHit) {
        patterns.push({
          title: `Posible typosquatting (dominio muy similar a ${brand.name})`,
          severity: "high",
          detail: `«${host}» imita visualmente el nombre de ${brand.name} fuera de sus dominios oficiales (${brand.officialDomains.join(", ")}).`,
        });
        break;
      }
    }

    // 7. TLD de alto riesgo
    if (RISKY_TLDS.has(tld)) {
      patterns.push({
        title: `Dominio con extensión de alto riesgo (.${tld})`,
        severity: PHISHING_PATH_RE.test(pathAndQuery) ? "high" : "medium",
        detail: `El dominio «${host}» usa .${tld}, muy frecuente en campañas de phishing desechables.`,
      });
    }

    // 8. Subdominios excesivos
    if (labels.length >= 4 && !SHORTENERS.has(host)) {
      patterns.push({
        title: "Estructura con demasiados subdominios",
        severity: "medium",
        detail: `«${host}» tiene ${labels.length} niveles; técnica habitual para ocultar el dominio real al final.`,
      });
    }

    // 9. Palabras típicas de robo de credenciales en la ruta
    if (PHISHING_PATH_RE.test(pathAndQuery)) {
      patterns.push({
        title: "Ruta con términos típicos de phishing o robo de credenciales",
        severity: parsed.protocol === "http:" ? "high" : "medium",
        detail: `La ruta «${pathAndQuery.slice(0, 80)}» contiene palabras usadas en páginas falsas de inicio de sesión o desbloqueo.`,
      });
    }

    // 10. HTTP sin cifrado
    if (parsed.protocol === "http:") {
      patterns.push({
        title: "Conexión sin cifrar (HTTP)",
        severity: "medium",
        detail: `El enlace usa http:// en lugar de https://; cualquier dato enviado viajaría en texto claro.`,
      });
    }
  }

  return { facts, patterns: dedupePatterns(patterns), iocs };
}

/* ---------- 2. Analizador completo de Correo (cabeceras + cuerpo + BEC + adjuntos) ---------- */
export function analyzeEmailFull(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const hasHeaders = /^(From|Return-Path|Received|Authentication-Results|Subject):/im.test(text);
  const base = hasHeaders
    ? analyzeEmailHeaders(text)
    : { facts: ["Se analizó el cuerpo/texto del correo sin cabeceras SMTP completas."], patterns: [] as Pattern[], iocs: extractIocs(text) };

  const patterns = [...base.patterns];
  const facts = [...base.facts];
  const iocs = base.iocs;

  // Suplantación de nombre visible (ej. From: "Bancolombia" <algo@gmail.com>)
  const fromLine = text.match(/^From:\s*(.+)$/im)?.[1] ?? "";
  const fromEmailDom = fromLine.match(/@([a-z0-9.-]+\.[a-z]{2,})/i)?.[1]?.toLowerCase();
  if (fromLine && fromEmailDom) {
    for (const brand of PROTECTED_BRANDS) {
      const mentionsBrand = brand.keywords.some((kw) => normalizeLeet(fromLine).includes(kw));
      if (mentionsBrand && !isOfficialDomain(fromEmailDom, brand.officialDomains)) {
        patterns.push({
          title: `El correo dice ser de ${brand.name} pero proviene de un dominio ajeno (${fromEmailDom})`,
          severity: "high",
          detail: FREE_WEBMAIL_DOMAINS.has(fromEmailDom)
            ? `Usa un correo gratuito (${fromEmailDom}) suplantando a ${brand.name}.`
            : `El dominio remitente «${fromEmailDom}» no coincide con los oficiales (${brand.officialDomains.join(", ")}).`,
        });
        break;
      }
    }
  }

  // Señales de ingeniería social / urgencia
  if (/(cuenta\s+(ha\s+sido\s+)?(bloqueada|suspendida|inhabilitada)|último\s+aviso|en\s+las\s+próximas\s+\d+\s+horas|acción\s+inmediata|embargo|comparendo|factura\s+vencida|acceso\s+inusual)/i.test(text)) {
    patterns.push({
      title: "Lenguaje de urgencia o amenaza de bloqueo",
      severity: "medium",
      detail: "Táctica clásica de phishing para forzar a la víctima a hacer clic sin verificar.",
    });
  }

  // Solicitud de credenciales / códigos / datos bancarios
  if (/(clave\s+din[áa]mica|c[óo]digo\s+(de\s+)?verificaci[óo]n|otp|cvv|c[óo]digo\s+de\s+seguridad|n[úu]mero\s+de\s+tarjeta|ingresa\s+tu\s+contrase[ñn]a|actualiza\s+tus\s+datos\s+bancarios)/i.test(text)) {
    patterns.push({
      title: "Solicitud de contraseñas, códigos OTP o datos bancarios",
      severity: "high",
      detail: "Ninguna entidad legítima pide claves, códigos SMS ni CVV por correo.",
    });
  }

  // BEC (Business Email Compromise / fraude de transferencias)
  if (/(cambio\s+de\s+cuenta\s+bancaria|nueva\s+cuenta\s+para\s+(el\s+)?pago|transferencia\s+urgente|confidencial.*(pago|transferencia)|actualizar\s+cuenta\s+del\s+proveedor|wire\s+transfer)/i.test(text)) {
    patterns.push({
      title: "Posible fraude BEC (cambio de cuenta bancaria o pago urgente)",
      severity: "high",
      detail: "Verifica siempre por llamada a un número previamente conocido (segundo canal) antes de aprobar pagos o cambiar cuentas de proveedores.",
    });
  }

  // Adjuntos peligrosos mencionados
  const badAttachment = text.match(/[\w.-]+\.(exe|scr|iso|lnk|bat|cmd|ps1|vbs|js|hta|docm|xlsm|apk|html|htm|svg)\b/i);
  if (badAttachment) {
    patterns.push({
      title: `Posible adjunto de alto riesgo (${badAttachment[0]})`,
      severity: "high",
      detail: "Los archivos ejecutables, scripts, macros (.docm/.xlsm), .iso, .html o .apk en correos suelen distribuir malware o formularios de phishing.",
    });
  }

  // Analizar URLs incrustadas en el correo
  if (/\bhttps?:\/\//i.test(text)) {
    const urlRes = analyzeSuspiciousUrl(text);
    patterns.push(...urlRes.patterns);
    for (const d of urlRes.iocs.domains) if (!iocs.domains.includes(d)) iocs.domains.push(d);
    for (const u of urlRes.iocs.urls) if (!iocs.urls.includes(u)) iocs.urls.push(u);
  }

  return { facts, patterns: dedupePatterns(patterns), iocs };
}

/* ---------- 3. Analizador de Mensajes de WhatsApp / SMS (Smishing) ---------- */
export function analyzeMessage(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const iocs = extractIocs(text);
  const facts: string[] = [
    `Se analizó el mensaje (${text.length} caracteres).`,
    `IOCs detectados: ${iocs.urls.length} enlace(s), ${iocs.domains.length} dominio(s), ${(iocs.phones ?? []).length} teléfono(s).`,
  ];
  const patterns: Pattern[] = [];

  // Robo de código de 6 dígitos / OTP de WhatsApp o banco
  if (/(c[óo]digo\s+de\s+(6|seis)\s+d[íi]gitos|te\s+lleg[óo]\s+un\s+c[óo]digo|env[íi]ame\s+el\s+c[óo]digo|reenv[íi]ame\s+el\s+c[óo]digo|c[óo]digo\s+por\s+error|c[óo]digo\s+de\s+verificaci[óo]n|pin\s+de\s+whatsapp)/i.test(text)) {
    patterns.push({
      title: "Intento de robo de código de verificación (OTP / toma de cuenta de WhatsApp)",
      severity: "high",
      detail: "Nunca compartas códigos recibidos por SMS o llamada. Compartirlo entrega el control total de tu WhatsApp o cuenta bancaria.",
    });
  }

  // Suplantación de familiar o conocido ("cambié de número", "hazme un Nequi")
  if (/(cambi[ée]\s+de\s+n[úu]mero|nuevo\s+n[úu]mero|me\s+robaron\s+el\s+cel|hola\s+(mam[áa]|pap[áa]|t[íi]o|t[íi]a|primo|prima)|necesito\s+que\s+me\s+(prestes|transfieras)|hazme\s+un\s+(nequi|daviplata|favor\s+urgente)|devuelvo\s+ma[ñn]ana)/i.test(text)) {
    patterns.push({
      title: "Patrón de estafa por suplantación de familiar o conocido",
      severity: "high",
      detail: "Llama al número anterior de esa persona o valida por videollamada/palabra clave antes de enviar dinero.",
    });
  }

  // Smishing bancario o de billetera digital
  if (/(bancolombia|nequi|davivienda|daviplata|bbva|colpatria|banco|tarjeta|cuenta\s+bancaria|pse)/i.test(text) &&
      /(bloquead|suspendid|compra\s+inusual|ingresa|verifica|actualiza|cancelar\s+la\s+compra|clave|premio|bono|devoluci[óo]n)/i.test(text)) {
    patterns.push({
      title: "Posible smishing / phishing bancario por mensajería",
      severity: "high",
      detail: "Los bancos no envían enlaces por SMS o WhatsApp para desbloquear cuentas ni cancelar compras. Entra solo desde la app oficial.",
    });
  }

  // Estafa de paquetería / multas / premios / empleo fácil
  if (/(paquete\s+(retenido|pendiente|no\s+pudo)|direcci[óo]n\s+incompleta|4-72|servientrega|coordinadora|dhl|comparendo|multa\s+de\s+tr[áa]nsito|ganaste\s+un\s+premio|trabajo\s+desde\s+casa.*(diarios|tareas|likes))/i.test(text)) {
    patterns.push({
      title: "Señuelo típico de smishing (paquetería, multas, premios o falso empleo)",
      severity: "medium",
      detail: "Verifica cualquier envío o multa únicamente en la web oficial escribiendo la dirección a mano, nunca desde el enlace del mensaje.",
    });
  }

  // Solicitud de instalar APK o apps de acceso remoto
  if (/(\.apk\b|anydesk|teamviewer|rustdesk|quicksupport|airdroid|or[íi]genes\s+desconocidos|permisos?\s+de\s+accesibilidad|descarga\s+esta\s+app)/i.test(text)) {
    patterns.push({
      title: "Intento de instalar malware móvil (APK) o app de control remoto",
      severity: "high",
      detail: "Instalar APKs externos o dar acceso remoto/accesibilidad permite al atacante controlar el teléfono y vaciar cuentas bancarias.",
    });
  }

  // URLs en el mensaje
  if (/\bhttps?:\/\//i.test(text)) {
    const urlRes = analyzeSuspiciousUrl(text);
    patterns.push(...urlRes.patterns);
    for (const d of urlRes.iocs.domains) if (!iocs.domains.includes(d)) iocs.domains.push(d);
  }

  return { facts, patterns: dedupePatterns(patterns), iocs };
}

/* ---------- 4. Analizador de Llamadas sospechosas (Vishing / Clonación de voz / SIM Swap) ---------- */
export function analyzeCall(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const iocs = extractIocs(text);
  const facts: string[] = [
    `Se analizó el reporte de llamada (${text.length} caracteres).`,
    `Teléfonos detectados: ${(iocs.phones ?? []).length}.`,
  ];
  const patterns: Pattern[] = [];

  if (/(c[óo]digo|otp|clave\s+din[áa]mica|clave\s+de\s+4|cvv|n[úu]mero\s+de\s+tarjeta|contrase[ñn]a|pin|token)/i.test(text)) {
    patterns.push({
      title: "Solicitud de claves, códigos OTP o datos de tarjeta en llamada (Vishing)",
      severity: "high",
      detail: "Ningún banco, operador ni entidad oficial pide códigos SMS, claves dinámicas ni CVV por teléfono. Cuelga de inmediato.",
    });
  }

  if (/(anydesk|teamviewer|rustdesk|quicksupport|airdroid|compartir\s+pantalla|instalar\s+una\s+app|aplicaci[óo]n\s+de\s+soporte)/i.test(text)) {
    patterns.push({
      title: "Petición de instalar app de acceso remoto o compartir pantalla",
      severity: "high",
      detail: "Técnica directa de toma de control del dispositivo para vaciar cuentas bancarias o robar sesiones.",
    });
  }

  if (/(actualizaci[óo]n\s+de\s+(sim|esim|5g|red|l[íi]nea)|cambio\s+de\s+(sim|chip)|se\s+va\s+a\s+caer\s+la\s+se[ñn]al|duplicado\s+de\s+sim|sin\s+se[ñn]al)/i.test(text)) {
    patterns.push({
      title: "Posible intento de SIM Swapping (secuestro de línea móvil)",
      severity: "high",
      detail: "Contacta a tu operador móvil desde otra línea para bloquear cambios de SIM/portabilidad y protege tus cuentas bancarias y WhatsApp.",
    });
  }

  if (/(voz\s+(de\s+mi|parecida|clonada|ia)|familiar.*(accidente|secuestro|detenido|polic[íi]a)|no\s+cuelgues|no\s+le\s+digas\s+a\s+nadie|rescate|extorsi[óo]n)/i.test(text)) {
    patterns.push({
      title: "Posible estafa telefónica con urgencia emocional o clonación de voz con IA",
      severity: "high",
      detail: "Cuelga y llama directamente al familiar por su número habitual o usa una palabra clave acordada antes de transferir dinero.",
    });
  }

  if (/(banco|bancolombia|nequi|davivienda|daviplata|bbva|soporte\s+t[ée]cnico|claro|movistar|tigo|wom|dian|fiscal[íi]a|polic[íi]a)/i.test(text)) {
    patterns.push({
      title: "Suplantación de entidad financiera, operador móvil o autoridad",
      severity: "medium",
      detail: "El identificador de llamada puede falsificarse (Caller ID spoofing). Cuelga y llama tú al número oficial del reverso de tu tarjeta.",
    });
  }

  return { facts, patterns: dedupePatterns(patterns), iocs };
}

/* ---------- 5. Analizador de Alertas y Fraude Bancario ---------- */
export function analyzeBankAlert(text: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  const iocs = extractIocs(text);
  const facts: string[] = [
    `Se analizó la alerta o reporte bancario (${text.length} caracteres).`,
    `IOCs detectados: ${iocs.urls.length} enlace(s), ${(iocs.phones ?? []).length} teléfono(s), ${iocs.ips.length} IP(s).`,
  ];
  const patterns: Pattern[] = [];

  if (/(transferencia\s+no\s+(reconocida|autorizada)|retiro\s+no\s+(reconocido|autorizado)|compra\s+(no\s+reconocida|desconocida|fraudulenta)|d[ée]bito\s+desconocido|vaciaron|robaron\s+el\s+dinero|movimiento\s+sospechoso)/i.test(text)) {
    patterns.push({
      title: "Movimiento o transacción bancaria no autorizada",
      severity: "high",
      detail: "Bloquea de inmediato canales digitales y tarjetas llamando al número oficial del banco y solicita el radicado de reclamación por fraude.",
    });
  }

  if (/(sin\s+se[ñn]al|solo\s+llamadas\s+de\s+emergencia|sim\s+desactivada|portabilidad\s+no\s+autorizada|duplicaron\s+la\s+sim)/i.test(text)) {
    patterns.push({
      title: "Pérdida súbita de señal móvil (indicio fuerte de SIM Swapping)",
      severity: "high",
      detail: "Si tu línea perdió señal al mismo tiempo que hubo alertas bancarias, reporta SIM Swap a tu operador y bloquea tus cuentas de inmediato.",
    });
  }

  if (/(nuevo\s+dispositivo|dispositivo\s+desconocido|inscripci[óo]n\s+de\s+cuenta|cambio\s+de\s+clave|clave\s+din[áa]mica\s+(activada|cambiada)|acceso\s+desde\s+otra\s+ciudad)/i.test(text)) {
    patterns.push({
      title: "Toma de control o registro de dispositivo no autorizado en banca",
      severity: "high",
      detail: "Revoca sesiones y dispositivos vinculados, cambia contraseñas desde un equipo limpio y activa bloqueo temporal de transferencias.",
    });
  }

  if (/(\.apk\b|anydesk|teamviewer|rustdesk|pantalla\s+negra|se\s+mov[íi]a\s+solo|app\s+falsa|accesibilidad)/i.test(text)) {
    patterns.push({
      title: "Indicio de malware bancario o control remoto en el dispositivo",
      severity: "high",
      detail: "Desconecta el teléfono de Internet (modo avión), no ingreses claves desde ese equipo y bloquea tus cuentas desde otro dispositivo seguro.",
    });
  }

  if (/\bhttps?:\/\//i.test(text)) {
    const urlRes = analyzeSuspiciousUrl(text);
    patterns.push(...urlRes.patterns);
    for (const d of urlRes.iocs.domains) if (!iocs.domains.includes(d)) iocs.domains.push(d);
  }

  return { facts, patterns: dedupePatterns(patterns), iocs };
}

/** Enruta cualquier tipo de evidencia de incidente a su analizador especializado (100% pasivo). */
export function analyzeEvidence(kind: EvidenceKindT, content: string): { facts: string[]; patterns: Pattern[]; iocs: Iocs } {
  switch (kind) {
    case "email_headers": return analyzeEmailFull(content);
    case "suspicious_url": return analyzeSuspiciousUrl(content);
    case "sms_chat": return analyzeMessage(content);
    case "call_report": return analyzeCall(content);
    case "bank_alert": return analyzeBankAlert(content);
    case "log":
    case "other":
    default: return analyzeLog(content);
  }
}

/* ---------- Motor unificado de evaluación de riesgo pre-ataque ---------- */
function scorePatterns(patterns: Pattern[]): { score: number; riskLevel: RiskLevel } {
  let score = 0;
  for (const p of patterns) {
    if (p.severity === "high") score += 35;
    else if (p.severity === "medium") score += 18;
    else if (p.severity === "low") score += 8;
  }
  score = Math.min(100, score);
  const riskLevel: RiskLevel =
    score >= 70 ? "critical" :
    score >= 35 ? "high" :
    score >= 18 ? "medium" : "low";
  return { score, riskLevel };
}

function buildRecommendedActions(category: PreventionCategoryT, riskLevel: RiskLevel, patterns: Pattern[]): string[] {
  const actions: string[] = [];
  if (riskLevel === "critical" || riskLevel === "high") {
    actions.push("NO hagas clic en enlaces, NO descargues archivos ni compartas códigos o contraseñas.");
  }
  if (category === "url_web") {
    actions.push("Escribe manualmente la dirección oficial en tu navegador en lugar de abrir el enlace recibido.");
    actions.push("Si ya ingresaste contraseñas en esa página, cámbialas de inmediato desde un equipo limpio y activa MFA.");
  } else if (category === "email") {
    actions.push("No respondas ni descargues adjuntos; verifica el remitente por un canal distinto (llamada a número conocido).");
    actions.push("Bloquea el dominio/remitente en tu filtro de correo y reporta el mensaje como phishing.");
  } else if (category === "whatsapp_sms") {
    actions.push("No reenvíes códigos de 6 dígitos ni transfieras dinero sin confirmar por llamada directa al número habitual.");
    actions.push("Activa la verificación en dos pasos en WhatsApp y bloquea/reporta el número remitente.");
  } else if (category === "call_vishing") {
    actions.push("Cuelga inmediatamente; no instales apps de soporte remoto (AnyDesk/TeamViewer) ni dictes códigos OTP.");
    actions.push("Si tienes dudas, llama tú mismo al número oficial del reverso de tu tarjeta o al canal verificado del banco.");
  } else if (category === "bank_fraud") {
    actions.push("Bloquea tus tarjetas y canales digitales de inmediato desde la app oficial o la línea de fraudes del banco.");
    actions.push("Conserva capturas de pantalla, horas exactas y radicados para reclamación formal y denuncia ante CAI Virtual / Fiscalía.");
  }
  if (patterns.some((p) => /sim\s+swap|se[ñn]al/i.test(p.title))) {
    actions.push("Contacta a tu operador móvil desde otra línea para bloquear cambios de SIM y portabilidad.");
  }
  return actions;
}

function suggestTypesFromPrevention(category: PreventionCategoryT, patterns: Pattern[]): TypeSuggestion[] {
  const out: TypeSuggestion[] = [];
  const add = (type: IncidentTypeT, reason: string) => { if (!out.some((x) => x.type === type)) out.push({ type, reason }); };
  const has = (re: RegExp) => patterns.some((p) => re.test(`${p.title} ${p.detail}`));

  if (category === "email") add("phishing_email", "Evaluación preventiva de correo sospechoso.");
  if (category === "url_web" && patterns.length) add("phishing_email", "Enlace o página con indicios de suplantación/phishing.");
  if (category === "whatsapp_sms") {
    if (has(/whatsapp|6\s+d[íi]gitos|otp/i)) add("whatsapp_account_takeover", "Intento de robo de código de verificación o toma de cuenta de WhatsApp.");
    add("vishing_smishing", "Mensaje sospechoso por WhatsApp o SMS (smishing).");
  }
  if (category === "call_vishing") add("vishing_smishing", "Llamada sospechosa o intento de vishing.");
  if (category === "bank_fraud" || has(/bancari|nequi|daviplata|bancolombia|davivienda|tarjeta|transferencia/i)) {
    add("banking_financial_fraud", "Indicios de fraude o suplantación contra cuentas bancarias/billeteras.");
  }
  if (has(/sim\s+swap|duplicado\s+de\s+sim|sin\s+se[ñn]al/i)) add("sim_swapping", "Indicios de secuestro o duplicación de tarjeta SIM.");
  if (has(/bec|cambio\s+de\s+cuenta\s+bancaria|proveedor/i)) add("bec_social_engineering", "Patrón de fraude BEC / ingeniería social en pagos.");
  if (has(/apk|malware\s+m[óo]vil|accesibilidad|anydesk|teamviewer|rustdesk|acceso\s+remoto|control\s+remoto/i)) add("mobile_malware_spyware", "Intento de instalar APK malicioso o herramienta de control remoto.");
  if (has(/facebook|meta|instagram/i)) add("social_media_takeover", "Posible intento de suplantación o robo de cuenta en redes sociales.");

  return out;
}

export function evaluateThreat(category: PreventionCategoryT, content: string): ThreatAssessment {
  const res =
    category === "url_web" ? analyzeSuspiciousUrl(content) :
    category === "email" ? analyzeEmailFull(content) :
    category === "whatsapp_sms" ? analyzeMessage(content) :
    category === "call_vishing" ? analyzeCall(content) :
    analyzeBankAlert(content);

  const { score, riskLevel } = scorePatterns(res.patterns);
  const summary =
    riskLevel === "critical" ? `Riesgo CRÍTICO (${score}/100): se detectaron ${res.patterns.length} señales fuertes de ataque activo o estafa. No interactúes.` :
    riskLevel === "high" ? `Riesgo ALTO (${score}/100): existen ${res.patterns.length} indicios claros de engaño o suplantación.` :
    riskLevel === "medium" ? `Riesgo MEDIO (${score}/100): se hallaron ${res.patterns.length} señal(es) sospechosa(s); verifica por un canal oficial antes de actuar.` :
    `Riesgo BAJO (${score}/100): no se detectaron patrones obvios en el texto analizado, pero mantén precaución si no esperabas este contacto.`;

  const suggestedTypes = suggestTypesFromPrevention(category, res.patterns).map((s) => ({
    ...s,
    guidance: TYPE_GUIDANCE[s.type],
  }));

  return {
    category,
    riskLevel,
    score,
    summary,
    facts: res.facts,
    patterns: res.patterns,
    iocs: res.iocs,
    recommendedActions: buildRecommendedActions(category, riskLevel, res.patterns),
    suggestedTypes,
  };
}

/* ---------- Guías preventivas de endurecimiento por categoría ---------- */
export const PREVENTION_GUIDES: PreventionGuide[] = [
  {
    id: "email",
    category: "Correos electrónicos",
    title: "Blindaje contra phishing y BEC en correo",
    summary: "Cómo evitar suplantación de identidad, robo de credenciales y fraude en transferencias.",
    rules: [
      "Configura SPF (-all), DKIM activo y DMARC en modo reject (p=reject) en tus dominios corporativos.",
      "Activa MFA basado en aplicación autenticadora o llave FIDO2/Passkey (evita SMS como único segundo factor).",
      "Desactiva el reenvío automático externo y audita reglas ocultas de bandeja de entrada.",
      "Verifica siempre por llamada a un número ya registrado cualquier solicitud de cambio de cuenta bancaria o pago urgente.",
      "Bloquea adjuntos ejecutables, scripts, macros (.docm/.xlsm), .iso, .lnk y .html en el filtro de correo.",
    ],
  },
  {
    id: "web",
    category: "Páginas web",
    title: "Prevención de ataques web y sitios clonados",
    summary: "Controles esenciales para proteger tus aplicaciones y detectar suplantación de tu marca.",
    rules: [
      "Exige HTTPS con HSTS (max-age >= 6 meses), CSP estricta, X-Content-Type-Options y cookies Secure + HttpOnly + SameSite.",
      "Coloca un WAF con rate limiting en rutas de login, recuperación de contraseña y APIs críticas.",
      "Bloquea acceso público a /.git, /.env, respaldos .sql/.zip y paneles administrativos por IP o VPN.",
      "Monitorea dominios similares (typosquatting) a tu marca y educa a usuarios para entrar siempre escribiendo la URL o usando marcadores.",
      "Mantén dependencias actualizadas revisando el SBOM en la pestaña Cadena de suministro.",
    ],
  },
  {
    id: "bank",
    category: "Cuentas bancarias y billeteras",
    title: "Protección anti-fraude financiero",
    summary: "Medidas reales para reducir al mínimo el riesgo de vaciado de cuentas y clonación.",
    rules: [
      "Usa un correo exclusivo y protegido con Passkey/App 2FA solo para tus cuentas bancarias.",
      "Configura topes diarios bajos para transferencias, compras internacionales y retiros; activa alertas instantáneas por cada movimiento.",
      "Nunca ingreses al banco desde enlaces de SMS, WhatsApp, correos ni anuncios patrocinados de buscadores.",
      "No instales APKs fuera de tiendas oficiales ni concedas permisos de accesibilidad a aplicaciones desconocidas.",
      "Bloquea tu tarjeta SIM con PIN de SIM y solicita a tu operador clave de seguridad contra portabilidad o cambio de SIM no presencial.",
    ],
  },
  {
    id: "whatsapp",
    category: "WhatsApp y mensajería",
    title: "Blindaje contra robo de WhatsApp y estafas",
    summary: "Evita el secuestro de cuenta y la suplantación a tus contactos.",
    rules: [
      "Activa la verificación en dos pasos (PIN de 6 dígitos) con un correo de recuperación seguro.",
      "Jamás compartas códigos recibidos por SMS o llamada, incluso si el mensaje parece venir de un amigo o familiar.",
      "Desactiva la vista previa de SMS en la pantalla bloqueada y protege el buzón de voz con PIN propio.",
      "Revisa periódicamente «Dispositivos vinculados» y cierra sesiones que no reconozcas.",
      "Si un contacto pide dinero urgente diciendo que cambió de número, confírmalo llamando a su número anterior.",
    ],
  },
  {
    id: "social",
    category: "Facebook, Instagram y redes sociales",
    title: "Prevención de robo de cuentas y activos comerciales",
    summary: "Protege perfiles personales, páginas y cuentas publicitarias (Meta Business).",
    rules: [
      "Activa autenticación en dos pasos con app autenticadora o llave de seguridad (no solo SMS) y guarda los códigos de respaldo fuera de línea.",
      "Desconfía de mensajes que amenazan con «cierre de página por derechos de autor» o «verificación azul» con enlaces externos.",
      "En Meta Business Portfolio, asigna al menos dos administradores de confianza con MFA obligatorio y revisa permisos de socios y apps.",
      "Revisa alertas de inicio de sesión y sesiones activas mensualmente; nunca compartas cookies de navegador ni extensiones desconocidas.",
    ],
  },
  {
    id: "calls",
    category: "Llamadas (Vishing) y SIM Swapping",
    title: "Defensa contra ingeniería social telefónica y clonación de voz",
    summary: "Cómo neutralizar estafas por llamada, suplantación de voz con IA y secuestro de línea.",
    rules: [
      "Acuerda una palabra clave familiar y un protocolo corporativo de verificación por segundo canal para emergencias o pagos.",
      "Cuelga inmediatamente si alguien por teléfono pide códigos SMS/OTP, CVV, clave dinámica o instalar AnyDesk/TeamViewer/RustDesk.",
      "Recuerda que el número en pantalla puede falsificarse (Caller ID spoofing): devuelve siempre la llamada al número oficial verificado.",
      "Si tu celular pierde señal súbitamente sin motivo («Solo llamadas de emergencia»), contacta ya a tu operador desde otra línea para frenar un SIM Swap.",
    ],
  },
];
