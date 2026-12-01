// Integración real con Cloudflare WAF (IP Access Rules v4) — siempre ejecutada bajo
// confirmación humana explícita (authorizer/operator). Nunca se llama desde la IA ni por MCP.
import { isIP } from "node:net";

const PRIVATE_IP = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|0\.|255\.|::1$|fc|fd|fe80:)/i;
const CF_BASE = "https://api.cloudflare.com/client/v4";

export type CfFetchFn = typeof fetch;

export function isPublicBlockableIp(ip: string): boolean {
  const v = ip.trim();
  const family = isIP(v);
  if (!family) return false;
  return !PRIVATE_IP.test(v);
}

export async function testCloudflareZone(
  opts: { apiToken: string; zoneId: string; fetchImpl?: CfFetchFn },
): Promise<{ ok: boolean; zoneName?: string; message: string }> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 8000);
    const r = await fetchImpl(`${CF_BASE}/zones/${encodeURIComponent(opts.zoneId)}`, {
      headers: { Authorization: `Bearer ${opts.apiToken}`, "Content-Type": "application/json" },
      signal: ctrl.signal,
    });
    clearTimeout(t);
    const j: any = await r.json().catch(() => null);
    if (!r.ok || !j?.success) {
      const errMsg = j?.errors?.map((e: any) => e.message).join("; ") || `HTTP ${r.status}`;
      return { ok: false, message: `Cloudflare rechazó la conexión: ${errMsg}` };
    }
    return { ok: true, zoneName: j.result?.name ?? opts.zoneId, message: `Zona verificada: ${j.result?.name ?? opts.zoneId}` };
  } catch (e) {
    return { ok: false, message: `Error de red al conectar con Cloudflare: ${(e as Error).message}` };
  }
}

export interface CfBlockItemResult {
  ip: string;
  ok: boolean;
  ruleId?: string;
  alreadyExists?: boolean;
  error?: string;
}

export async function blockIpsInCloudflare(opts: {
  apiToken: string;
  zoneId: string;
  ips: string[];
  note: string;
  fetchImpl?: CfFetchFn;
}): Promise<CfBlockItemResult[]> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const uniqueIps = [...new Set(opts.ips.map((s) => s.trim()))].slice(0, 25);
  const results: CfBlockItemResult[] = [];

  for (const ip of uniqueIps) {
    if (!isPublicBlockableIp(ip)) {
      results.push({ ip, ok: false, error: "IP inválida o privada (bloqueo rechazado por seguridad)." });
      continue;
    }
    const target = isIP(ip) === 6 ? "ip6" : "ip";
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 8000);
      const r = await fetchImpl(`${CF_BASE}/zones/${encodeURIComponent(opts.zoneId)}/firewall/access_rules/rules`, {
        method: "POST",
        headers: { Authorization: `Bearer ${opts.apiToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "block",
          configuration: { target, value: ip },
          notes: opts.note.slice(0, 250),
        }),
        signal: ctrl.signal,
      });
      clearTimeout(t);
      const j: any = await r.json().catch(() => null);
      if (r.ok && j?.success) {
        results.push({ ip, ok: true, ruleId: j.result?.id });
      } else {
        const codes = (j?.errors ?? []).map((e: any) => e.code);
        const msg = (j?.errors ?? []).map((e: any) => e.message).join("; ") || `HTTP ${r.status}`;
        // 10009 = duplicate_of_existing rule in Cloudflare IP Access Rules
        if (codes.includes(10009) || /duplicate/i.test(msg)) {
          results.push({ ip, ok: true, alreadyExists: true, ruleId: "existing" });
        } else {
          results.push({ ip, ok: false, error: msg });
        }
      }
    } catch (e) {
      results.push({ ip, ok: false, error: (e as Error).message });
    }
  }
  return results;
}
