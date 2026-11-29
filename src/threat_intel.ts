// Detector de dominios similares (typosquatting) y enriquecimiento pasivo de Threat Intelligence
// (URLhaus de abuse.ch, edad de dominio por RDAP y verificación DNSBL pasiva).
// Solo realiza consultas de lectura con timeouts estrictos; nunca toca ni escanea sistemas de terceros.
import dns from "node:dns/promises";

export interface LookalikeCandidate {
  domain: string;
  technique: "tld_swap" | "brand_lure" | "homoglyph_leet" | "typo_omission" | "typo_transpose";
}

export interface TyposquatFinding extends LookalikeCandidate {
  registered: boolean;
  ips: string[];
  hasMx: boolean;
  risk: "high" | "medium" | "low";
}

export interface TyposquatResult {
  sourceDomain: string;
  checked: number;
  activeCount: number;
  findings: TyposquatFinding[];
}

export interface DnsResolver {
  resolve4(host: string): Promise<string[]>;
  resolveMx(host: string): Promise<{ exchange: string; priority: number }[]>;
}

const DEFAULT_RESOLVER: DnsResolver = {
  resolve4: (h) => dns.resolve4(h),
  resolveMx: (h) => dns.resolveMx(h),
};

function withTimeout<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(fallback), ms);
    p.then((v) => { clearTimeout(t); resolve(v); }).catch(() => { clearTimeout(t); resolve(fallback); });
  });
}

export function normalizeDomainInput(raw: string): string {
  let d = raw.trim().toLowerCase();
  if (/^https?:\/\//.test(d)) {
    try { d = new URL(d).hostname.toLowerCase(); } catch { /* ignore */ }
  }
  d = d.replace(/^www\./, "").replace(/\/.*$/, "").replace(/\.$/, "");
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,24})+$/.test(d)) {
    throw new Error("Dominio inválido. Ejemplo válido: miempresa.com");
  }
  return d;
}

export function generateLookalikeDomains(rawDomain: string): LookalikeCandidate[] {
  const domain = normalizeDomainInput(rawDomain);
  const parts = domain.split(".");
  // Soportar TLDs compuestos como .com.co / .gov.co
  const isTwoPartTld = parts.length >= 3 && ["com", "org", "net", "gov", "edu"].includes(parts[parts.length - 2]) && parts[parts.length - 1].length === 2;
  const tld = isTwoPartTld ? parts.slice(-2).join(".") : parts[parts.length - 1];
  const base = isTwoPartTld ? parts[parts.length - 3] : parts[parts.length - 2];

  const out: LookalikeCandidate[] = [];
  const seen = new Set<string>([domain]);
  const push = (cand: string, technique: LookalikeCandidate["technique"]) => {
    const c = cand.toLowerCase();
    if (!seen.has(c) && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(c)) {
      seen.add(c);
      out.push({ domain: c, technique });
    }
  };

  // 1. TLDs alternativos frecuentes en phishing
  for (const alt of ["xyz", "top", "online", "site", "com", "co", "net", "org", "com.co"]) {
    if (alt !== tld) push(`${base}.${alt}`, "tld_swap");
  }

  // 2. Señuelos con palabras de seguridad/soporte
  for (const lure of [`${base}-seguridad.${tld}`, `${base}-soporte.${tld}`, `${base}-verificacion.${tld}`, `${base}-login.${tld}`, `mi-${base}.${tld}`, `${base}online.${tld}`]) {
    push(lure, "brand_lure");
  }

  // 3. Sustituciones homógrafas / leet
  const leetRules: [RegExp, string][] = [[/o/, "0"], [/l/, "1"], [/i/, "1"], [/e/, "3"], [/a/, "4"], [/m/, "rn"]];
  for (const [re, rep] of leetRules) {
    if (re.test(base)) push(`${base.replace(re, rep)}.${tld}`, "homoglyph_leet");
  }

  // 4. Omisión de una letra (si base >= 5)
  if (base.length >= 5) {
    const mid = Math.floor(base.length / 2);
    push(`${base.slice(0, mid)}${base.slice(mid + 1)}.${tld}`, "typo_omission");
    push(`${base.slice(0, -1)}.${tld}`, "typo_omission");
  }

  // 5. Transposición de letras adyacentes
  if (base.length >= 4) {
    const i = Math.floor(base.length / 2) - 1;
    if (base[i] !== base[i + 1]) {
      push(`${base.slice(0, i)}${base[i + 1]}${base[i]}${base.slice(i + 2)}.${tld}`, "typo_transpose");
    }
  }

  return out.slice(0, 24);
}

export async function checkTyposquatting(
  rawDomain: string,
  opts: { resolveDns?: boolean; resolver?: DnsResolver } = {},
): Promise<TyposquatResult> {
  const sourceDomain = normalizeDomainInput(rawDomain);
  const candidates = generateLookalikeDomains(sourceDomain);
  const resolver = opts.resolver ?? DEFAULT_RESOLVER;
  const shouldResolve = opts.resolveDns !== false;

  const findings: TyposquatFinding[] = [];
  const queue = [...candidates];

  const worker = async () => {
    for (let item = queue.shift(); item; item = queue.shift()) {
      if (!shouldResolve) {
        findings.push({ ...item, registered: false, ips: [], hasMx: false, risk: "low" });
        continue;
      }
      const [ips, mx] = await Promise.all([
        withTimeout(resolver.resolve4(item.domain), 2500, [] as string[]),
        withTimeout(resolver.resolveMx(item.domain), 2500, [] as { exchange: string; priority: number }[]),
      ]);
      const registered = ips.length > 0 || mx.length > 0;
      const hasMx = mx.length > 0;
      const risk: TyposquatFinding["risk"] = registered && hasMx ? "high" : registered ? "medium" : "low";
      findings.push({ ...item, registered, ips: ips.slice(0, 4), hasMx, risk });
    }
  };

  await Promise.all(Array.from({ length: Math.min(6, queue.length) }, worker));

  findings.sort((a, b) => Number(b.registered) - Number(a.registered) || Number(b.hasMx) - Number(a.hasMx));
  return {
    sourceDomain,
    checked: findings.length,
    activeCount: findings.filter((f) => f.registered).length,
    findings,
  };
}

/* ---------- Enriquecimiento en vivo de IOCs (URLhaus + RDAP + DNSBL) ---------- */
export interface IocEnrichmentItem {
  indicator: string;
  kind: "ip" | "domain" | "url";
  verdict: "malicious" | "suspicious" | "clean" | "unknown";
  sources: string[];
  details: string[];
}

export async function enrichIocs(
  input: { ips?: string[]; domains?: string[]; urls?: string[] },
  opts: { fetchImpl?: typeof fetch; resolve4?: (h: string) => Promise<string[]> } = {},
): Promise<{ checkedAt: string; items: IocEnrichmentItem[] }> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const resolve4 = opts.resolve4 ?? ((h) => dns.resolve4(h));
  const items: IocEnrichmentItem[] = [];

  const urls = [...new Set((input.urls ?? []).map((u) => u.trim()).filter(Boolean))].slice(0, 6);
  const domains = [...new Set((input.domains ?? []).map((d) => d.trim().toLowerCase()).filter(Boolean))].slice(0, 6);
  const ips = [...new Set((input.ips ?? []).map((ip) => ip.trim()).filter(Boolean))].slice(0, 6);

  // 1. URLs -> URLhaus (abuse.ch)
  for (const url of urls) {
    const details: string[] = [];
    const sources: string[] = [];
    let verdict: IocEnrichmentItem["verdict"] = "unknown";
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 4000);
      const r = await fetchImpl("https://urlhaus-api.abuse.ch/v1/url/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ url }).toString(),
        signal: ctrl.signal,
      });
      clearTimeout(t);
      if (r.ok) {
        const j: any = await r.json();
        sources.push("URLhaus");
        if (j.query_status === "ok") {
          verdict = "malicious";
          details.push(`Listado en URLhaus (${j.threat ?? "malware"}, estado: ${j.url_status ?? "desconocido"}).`);
        } else {
          verdict = "clean";
          details.push("No aparece listado actualmente en URLhaus.");
        }
      }
    } catch {
      details.push("No se pudo consultar URLhaus en este momento.");
    }
    items.push({ indicator: url, kind: "url", verdict, sources, details });
  }

  // 2. Dominios -> RDAP (edad del dominio) + URLhaus host
  for (const domain of domains) {
    const details: string[] = [];
    const sources: string[] = [];
    let verdict: IocEnrichmentItem["verdict"] = "unknown";

    // RDAP edad del dominio
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 4000);
      const r = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { signal: ctrl.signal });
      clearTimeout(t);
      if (r.ok) {
        const j: any = await r.json();
        sources.push("RDAP");
        const regEvent = (j.events ?? []).find((e: any) => e.eventAction === "registration");
        if (regEvent?.eventDate) {
          const ageDays = Math.floor((Date.now() - new Date(regEvent.eventDate).getTime()) / 86_400_000);
          details.push(`Registrado hace ${ageDays} día(s) (${String(regEvent.eventDate).slice(0, 10)}).`);
          if (ageDays >= 0 && ageDays < 30) {
            verdict = "suspicious";
            details.push("Dominio recién registrado (< 30 días): señal fuerte de campaña temporal de phishing.");
          } else if (verdict === "unknown") {
            verdict = "clean";
          }
        }
      }
    } catch {
      details.push("RDAP no disponible para este dominio.");
    }

    // URLhaus host
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 4000);
      const r = await fetchImpl("https://urlhaus-api.abuse.ch/v1/host/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ host: domain }).toString(),
        signal: ctrl.signal,
      });
      clearTimeout(t);
      if (r.ok) {
        const j: any = await r.json();
        sources.push("URLhaus");
        if (j.query_status === "ok" && Number(j.url_count ?? 0) > 0) {
          verdict = "malicious";
          details.push(`Host reportado en URLhaus con ${j.url_count} URL(s) maliciosa(s).`);
        }
      }
    } catch { /* fallback silencioso */ }

    items.push({ indicator: domain, kind: "domain", verdict, sources, details: details.length ? details : ["Sin datos externos disponibles."] });
  }

  // 3. IPs -> DNSBL pasivo (Spamhaus ZEN)
  for (const ip of ips) {
    const details: string[] = [];
    const sources: string[] = [];
    let verdict: IocEnrichmentItem["verdict"] = "unknown";
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) {
      const rev = ip.split(".").reverse().join(".");
      const hits = await withTimeout(resolve4(`${rev}.zen.spamhaus.org`), 2500, [] as string[]);
      sources.push("Spamhaus ZEN (DNSBL)");
      if (hits.some((h) => h.startsWith("127.0.0.") && !["127.255.255.252", "127.255.255.254", "127.255.255.255"].includes(h))) {
        verdict = "malicious";
        details.push(`IP listada en Spamhaus ZEN (${hits.join(", ")}): asociada a spam, botnet o abuso.`);
      } else {
        verdict = "clean";
        details.push("No aparece listada en Spamhaus ZEN.");
      }
    }
    items.push({ indicator: ip, kind: "ip", verdict, sources, details });
  }

  return { checkedAt: new Date().toISOString(), items };
}
