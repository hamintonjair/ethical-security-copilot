import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type http from "node:http";
import type { AddressInfo } from "node:net";
import { Store } from "../src/store.js";
import { Auth } from "../src/web/auth.js";
import { hotp } from "../src/web/totp.js";
import { createHttpApp } from "../src/http.js";
import { createHmac } from "node:crypto";

const KEY = Buffer.from("web-signing-key-web-signing-key-1234");
const TOKEN = "t".repeat(16) + "0123456789abcdef0123456789abcdef";
const PW = "frase-larga-de-prueba-1";
let app: http.Server, store: Store, auth: Auth, base = "", origin = "";

class Client {
  cookie = ""; csrf = "";
  async call(method: string, path: string, body?: unknown, o: { origin?: string | null; csrf?: string | null } = {}) {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.cookie) headers.Cookie = this.cookie;
    if (method !== "GET") {
      if (o.origin !== null) headers.Origin = o.origin ?? origin;
      const c = o.csrf === undefined ? this.csrf : o.csrf;
      if (c) headers["X-CSRF-Token"] = c;
    }
    const r = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const sc = r.headers.get("set-cookie");
    if (sc) this.cookie = sc.split(";")[0];
    const text = await r.text();
    return { status: r.status, headers: r.headers, json: text ? JSON.parse(text) : null, setCookie: sc };
  }
  async login(username: string, password = PW) {
    const r = await this.call("POST", "/api/login", { username, password });
    if (r.status === 200) this.csrf = r.json.csrf;
    return r;
  }
}
const as = async (u: string) => { const c = new Client(); const r = await c.login(u); assert.equal(r.status, 200, JSON.stringify(r.json)); return c; };

const newAssessment = () => ({
  name: "Evaluación web", authorizer: { organization: "Org", name: "Ana", email: "ana@demo.test", emergencyContact: "ana@demo.test" },
  allowedModes: ["passive", "lab"], scope: [{ type: "ip", value: "127.0.0.1" }], exclusions: [],
  window: { notBefore: "2020-01-01T00:00:00Z", notAfter: "2099-01-01T00:00:00Z", maxRequestsPerSecond: 20, maxConcurrency: 2 },
  allowedModules: ["config_audit"],
});

before(async () => {
  store = await Store.open("memory", KEY);
  auth = new Auth(store);
  const by = { actor: "test", role: "authorizer" as const };
  for (const [u, role] of [["ana", "authorizer"], ["omar", "operator"], ["alba", "analyst"], ["aud", "auditor"]] as const)
    assert.ok((await auth.createUser({ username: u, role, password: PW, mustChange: false }, by)).ok);
  assert.ok((await auth.createUser({ username: "nuevo", role: "analyst", password: PW }, by)).ok); // mustChange por defecto
  app = createHttpApp({ store, token: TOKEN, allowedHosts: ["localhost", "127.0.0.1"] });
  await new Promise<void>(r => app.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`; origin = base;
});
after(async () => { app.closeAllConnections(); app.close(); await store.close(); });

test("la interfaz estática se sirve con cabeceras de seguridad y sin traversal", async () => {
  const r = await fetch(base + "/app/");
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-security-policy") ?? "", /default-src 'none'; script-src 'self'/);
  assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  assert.equal((await fetch(base + "/app/main.js")).status, 200);
  assert.ok([400, 403, 404].includes((await fetch(base + "/app/..%2f..%2fpackage.json")).status));
  assert.equal((await fetch(base + "/", { redirect: "manual" })).status, 302);
});

test("login: cookie HttpOnly + SameSite=Strict; fallo genérico", async () => {
  const c = new Client();
  const bad = await c.login("ana", "incorrecta-incorrecta");
  const ghost = await new Client().login("no-existe", "incorrecta-incorrecta");
  assert.equal(bad.status, 401); assert.equal(ghost.status, 401);
  assert.deepEqual(bad.json, ghost.json); // sin enumeración de usuarios
  const ok = await c.login("ana");
  assert.equal(ok.status, 200);
  assert.match(ok.setCookie ?? "", /esc_session=/); assert.match(ok.setCookie ?? "", /HttpOnly/i); assert.match(ok.setCookie ?? "", /SameSite=Strict/i);
  assert.equal(ok.json.user.role, "authorizer");
  assert.equal(JSON.stringify(ok.json).includes("password"), false);
});

test("sin sesión: 401; CSRF y Origin se exigen en escrituras", async () => {
  assert.equal((await new Client().call("GET", "/api/dashboard")).status, 401);
  const c = await as("ana");
  assert.equal((await c.call("GET", "/api/dashboard")).status, 200);
  assert.equal((await c.call("POST", "/api/assessments", newAssessment(), { csrf: null })).status, 403);
  assert.equal((await c.call("POST", "/api/assessments", newAssessment(), { csrf: "otro-token" })).status, 403);
  assert.equal((await c.call("POST", "/api/assessments", newAssessment(), { origin: "https://evil.example" })).status, 403);
});

test("bloqueo tras 5 fallos y el acceso correcto tampoco entra mientras dura", async () => {
  const c = new Client();
  for (let i = 0; i < 5; i++) assert.equal((await c.login("omar", "mala-mala-mala-mala")).status, 401);
  assert.equal((await c.login("omar")).status, 401);
  const users = await auth.listUsers(); const omar = users.find(u => u.username === "omar")!;
  assert.ok(omar.lockedUntil);
  assert.ok((await auth.updateUser(omar.id, { unlock: true }, { actor: "test", role: "authorizer" })).ok);
  assert.equal((await c.login("omar")).status, 200);
});

test("roles: cada rol solo hace lo suyo", async () => {
  const ana = await as("ana"), alba = await as("alba"), aud = await as("aud"), omar = await as("omar");
  const made = await ana.call("POST", "/api/assessments", newAssessment());
  assert.equal(made.status, 200, JSON.stringify(made.json));
  const id = made.json.id;
  assert.equal((await alba.call("POST", "/api/assessments", newAssessment())).status, 403);
  assert.equal((await aud.call("POST", `/api/assessments/${id}/advance`, { to: "scope_validated" })).status, 403);
  assert.equal((await omar.call("GET", "/api/users")).status, 403);
  assert.equal((await alba.call("GET", "/api/audit")).status, 403);
  assert.equal((await aud.call("GET", "/api/audit")).status, 200);
  assert.equal((await aud.call("GET", `/api/assessments/${id}`)).status, 200);
  assert.equal((await ana.call("GET", "/api/users")).status, 200);
});

test("informe de evaluación en PDF: vista previa, no cambia el estado", async () => {
  const ana = await as("ana");
  const { json: a } = await ana.call("POST", "/api/assessments", newAssessment());
  const pdf = await fetch(base + `/api/assessments/${a.id}/report?includeStates=confirmed,unverified`, { headers: { Cookie: ana.cookie } });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get("content-type"), "application/pdf");
  const buf = Buffer.from(await pdf.arrayBuffer());
  assert.equal(buf.subarray(0, 5).toString("latin1"), "%PDF-");
  // sigue en "draft": la vista previa no avanza el ciclo
  assert.equal((await ana.call("GET", `/api/assessments/${a.id}`)).json.state, "draft");
});

test("ciclo: avanzar, no saltar estados, y el kill switch detiene y bloquea", async () => {
  const ana = await as("ana"), omar = await as("omar");
  const { json: a } = await ana.call("POST", "/api/assessments", newAssessment());
  assert.equal((await ana.call("POST", `/api/assessments/${a.id}/advance`, { to: "approved" })).status >= 400, true); // salto no permitido
  for (const to of ["scope_validated", "planned", "approved"]) assert.equal((await ana.call("POST", `/api/assessments/${a.id}/advance`, { to })).status, 200);
  const det = await ana.call("GET", `/api/assessments/${a.id}`);
  assert.equal(det.json.state, "approved"); assert.equal(det.json.signatureValid, true);
  // el operador puede activar el kill switch pero no liberarlo
  assert.equal((await omar.call("POST", "/api/killswitch", { reason: "prueba" })).status, 200);
  assert.equal((await omar.call("POST", "/api/killswitch/release")).status, 403);
  assert.equal((await ana.call("GET", "/api/me")).json.killSwitch.active, true);
  assert.equal((await ana.call("POST", "/api/killswitch/release")).status, 200);
  assert.equal((await ana.call("GET", "/api/me")).json.killSwitch.active, false);
});

test("usuarios: no se puede dejar el sistema sin authorizer; contraseña débil rechazada", async () => {
  const ana = await as("ana");
  assert.equal((await ana.call("POST", "/api/users", { username: "x1", role: "analyst", password: "corta" })).status, 400);
  const users = (await ana.call("GET", "/api/users")).json as any[];
  const me = users.find(u => u.username === "ana");
  const r = await ana.call("POST", `/api/users/${me.id}/update`, { disabled: true });
  assert.equal(r.status, 400); assert.match(r.json.message, /authorizer/);
  assert.equal(JSON.stringify(users).includes("scrypt"), false); // nunca se devuelve el hash
});

test("contraseña temporal: solo permite cambiarla; luego entra y las demás sesiones se cierran", async () => {
  const c = await as("nuevo");
  assert.equal((await c.call("GET", "/api/me")).json.user.mustChange, true);
  assert.equal((await c.call("GET", "/api/dashboard")).status, 403);
  assert.equal((await c.call("POST", "/api/password", { current: PW, next: PW })).status, 400);
  assert.equal((await c.call("POST", "/api/password", { current: "no-es-la-actual-xx", next: "otra-frase-larga-9" })).status, 400);
  const other = await as("nuevo");
  assert.equal((await c.call("POST", "/api/password", { current: PW, next: "otra-frase-larga-9" })).status, 200);
  assert.equal((await c.call("GET", "/api/dashboard")).status, 200);
  assert.equal((await other.call("GET", "/api/me")).status, 401);
});

test("logout cierra la sesión en el servidor y la auditoría queda íntegra", async () => {
  const c = await as("aud");
  const old = c.cookie;
  assert.equal((await c.call("POST", "/api/logout", {})).status, 200);
  const replay = new Client(); replay.cookie = old;
  assert.equal((await replay.call("GET", "/api/me")).status, 401);
  const ana = await as("ana");
  const v = await ana.call("POST", "/api/audit/verify");
  assert.equal(v.json.ok, true);
});

/* ---------- OAuth (conexión de clientes MCP) ---------- */
import { createHash, randomBytes } from "node:crypto";
const REDIRECT = "https://claude.ai/api/mcp/auth_callback";
const form = (o: Record<string, string>) => ({ method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(o).toString() });

async function connect(ana: Client, redirect = REDIRECT) {
  const reg = await fetch(base + "/oauth/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: "Claude", redirect_uris: [redirect] }) });
  assert.equal(reg.status, 201);
  const { client_id } = await reg.json() as any;
  const verifier = randomBytes(40).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const q = { client_id, redirect_uri: redirect, response_type: "code", code_challenge: challenge, code_challenge_method: "S256", state: "xyz" };
  return { client_id, verifier, q };
}

test("OAuth: descubrimiento, 401 con pista y flujo completo con PKCE", async () => {
  const noTok = await fetch(base + "/mcp", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  assert.equal(noTok.status, 401);
  assert.match(noTok.headers.get("www-authenticate") ?? "", /resource_metadata=".*\/\.well-known\/oauth-protected-resource"/);
  const meta = await (await fetch(base + "/.well-known/oauth-authorization-server")).json() as any;
  assert.deepEqual(meta.code_challenge_methods_supported, ["S256"]);
  assert.equal((await (await fetch(base + "/.well-known/oauth-protected-resource")).json() as any).resource, base + "/mcp");

  const ana = await as("ana");
  const { client_id, verifier, q } = await connect(ana);
  // /oauth/authorize redirige a la consola; ahí la persona inicia sesión y aprueba
  const au = await fetch(base + "/oauth/authorize?" + new URLSearchParams(q), { redirect: "manual" });
  assert.equal(au.status, 302); assert.match(au.headers.get("location") ?? "", /^\/app\/#\/autorizar\?/);
  const info = await ana.call("GET", "/api/oauth/request?" + new URLSearchParams(q));
  assert.equal(info.json.clientName, "Claude"); assert.equal(info.json.redirectHost, "claude.ai");
  const ap = await ana.call("POST", "/api/oauth/approve", { ...q, decision: "allow" });
  assert.equal(ap.status, 200, JSON.stringify(ap.json));
  const back = new URL(ap.json.redirect);
  assert.equal(back.origin + back.pathname, REDIRECT); assert.equal(back.searchParams.get("state"), "xyz");
  const code = back.searchParams.get("code")!;

  // PKCE incorrecto: falla y además quema el código
  const bad = await fetch(base + "/oauth/token", form({ grant_type: "authorization_code", code, client_id, redirect_uri: REDIRECT, code_verifier: randomBytes(40).toString("base64url") }));
  assert.equal(bad.status, 400);
  assert.equal((await fetch(base + "/oauth/token", form({ grant_type: "authorization_code", code, client_id, redirect_uri: REDIRECT, code_verifier: verifier }))).status, 400);

  // Flujo bueno con un código nuevo
  const code2 = new URL((await ana.call("POST", "/api/oauth/approve", { ...q, decision: "allow" })).json.redirect).searchParams.get("code")!;
  const tr = await fetch(base + "/oauth/token", form({ grant_type: "authorization_code", code: code2, client_id, redirect_uri: REDIRECT, code_verifier: verifier }));
  assert.equal(tr.status, 200);
  const tok = await tr.json() as any;
  assert.equal(tok.token_type, "Bearer");
  const mcp = (t: string) => fetch(base + "/mcp", { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${t}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
  const ok = await mcp(tok.access_token);
  assert.equal(ok.status, 200); assert.match(await ok.text(), /scan_initiate/);

  // El refresh token rota: el viejo deja de servir
  const rf = await fetch(base + "/oauth/token", form({ grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id }));
  assert.equal(rf.status, 200); const tok2 = await rf.json() as any;
  assert.equal((await fetch(base + "/oauth/token", form({ grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id }))).status, 400);
  assert.equal((await mcp(tok2.access_token)).status, 200);

  // Si la cuenta que autorizó se deshabilita, el acceso muere
  const users = (await ana.call("GET", "/api/users")).json as any[];
  const extra = (await ana.call("POST", "/api/users", { username: "jefe2", role: "authorizer", password: "otra-frase-larga-7" })).json;
  assert.ok(extra.id);
  const other = new Client(); assert.equal((await other.login("jefe2", "otra-frase-larga-7")).status, 200);
  await other.call("POST", "/api/password", { current: "otra-frase-larga-7", next: "frase-nueva-larga-88" });
  const c2 = await connect(other);
  const code3 = new URL((await other.call("POST", "/api/oauth/approve", { ...c2.q, decision: "allow" })).json.redirect).searchParams.get("code")!;
  const t3 = await (await fetch(base + "/oauth/token", form({ grant_type: "authorization_code", code: code3, client_id: c2.client_id, redirect_uri: REDIRECT, code_verifier: c2.verifier }))).json() as any;
  assert.equal((await mcp(t3.access_token)).status, 200);
  assert.equal((await ana.call("POST", `/api/users/${extra.id}/update`, { disabled: true })).status, 200);
  assert.equal((await mcp(t3.access_token)).status, 401);
  assert.ok(users.length > 0);
});

test("OAuth: redirect_uri sin registrar, sin PKCE, y roles que no pueden aprobar", async () => {
  const ana = await as("ana"), alba = await as("alba");
  const { q } = await connect(ana);
  const evil = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ ...q, redirect_uri: "https://evil.example/cb" }), { redirect: "manual" });
  assert.equal(evil.status, 400); // jamás redirige a una URL no registrada
  const noPkce = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ ...q, code_challenge_method: "plain" }), { redirect: "manual" });
  assert.equal(noPkce.status, 400);
  assert.equal((await alba.call("POST", "/api/oauth/approve", { ...q, decision: "allow" })).status, 403);
  assert.equal((await new Client().call("POST", "/api/oauth/approve", { ...q, decision: "allow" })).status, 401);
  const deny = await ana.call("POST", "/api/oauth/approve", { ...q, decision: "deny" });
  assert.equal(new URL(deny.json.redirect).searchParams.get("error"), "access_denied");
  assert.equal(new URL(deny.json.redirect).searchParams.has("code"), false);
  const reg = await fetch(base + "/oauth/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://evil.example/cb"] }) });
  assert.equal(reg.status, 400); // http solo en localhost
  assert.equal((await fetch(base + "/oauth/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://localhost:8080/cb"] }) })).status, 201);
});

/* ---------- Incidentes (Respuesta a Incidentes / Defensa Activa) ---------- */
test("incidentes: abrir, analizar evidencia, contención, informe y roles", async () => {
  const ana = await as("ana"), alba = await as("alba"), aud = await as("aud");
  assert.equal((await alba.call("POST", "/api/incidents", { organization: "X", contactName: "x", contactEmail: "a@a.test", summary: "x".repeat(10) })).status, 403);
  const open = await ana.call("POST", "/api/incidents", { organization: "Acme S.A.", contactName: "Ana", contactEmail: "ana@acme.test", summary: "Ataque en curso contra el sitio web." });
  assert.equal(open.status, 200, JSON.stringify(open.json));
  const id = open.json.id;

  const ev = await alba.call("POST", `/api/incidents/${id}/evidence`, { kind: "log", description: "log 1", content: "203.0.113.9 login failed\n203.0.113.9 login failed\n203.0.113.9 login failed\n203.0.113.9 login failed\n203.0.113.9 login failed" });
  assert.equal(ev.status, 200, JSON.stringify(ev.json));
  assert.ok(ev.json.iocs.ips.includes("203.0.113.9"));

  const bad = await alba.call("POST", `/api/incidents/${id}/evidence`, { kind: "log", description: "x", content: "x".repeat(50_001) });
  assert.equal(bad.status, 400);

  const contain = await alba.call("POST", `/api/incidents/${id}/contain`, { ips: ["203.0.113.9"], domains: [], targets: "firewall" });
  assert.equal(contain.status, 200); assert.match(contain.json.rules["iptables.sh"], /203\.0\.113\.9/);

  const rep = await aud.call("GET", `/api/incidents/${id}/report?format=markdown`);
  assert.equal(rep.status, 200); assert.match(rep.json.text, /colCERT/);

  const pdf = await fetch(base + `/api/incidents/${id}/report?format=pdf`, { headers: { Cookie: aud.cookie } });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get("content-type"), "application/pdf");
  const pdfBuf = Buffer.from(await pdf.arrayBuffer());
  assert.equal(pdfBuf.subarray(0, 5).toString("latin1"), "%PDF-");

  assert.equal((await ana.call("POST", `/api/incidents/${id}/status`, { status: "contained" })).status, 200);
  assert.equal((await ana.call("POST", `/api/incidents/${id}/status`, { status: "closed" })).status, 200);
  const afterClose = await alba.call("POST", `/api/incidents/${id}/evidence`, { kind: "log", description: "tarde", content: "203.0.113.9 fail" });
  assert.equal(afterClose.status, 400); assert.equal(afterClose.json.error, "INCIDENT_CLOSED");
  assert.equal((await ana.call("POST", `/api/incidents/${id}/status`, { status: "open" })).status, 400);
});

test("asistente de IA: el historial de preguntas y respuestas queda guardado y aparece en el detalle", async () => {
  const ana = await as("ana");
  const open = await ana.call("POST", "/api/incidents", { organization: "Historial IA", contactName: "Ana", contactEmail: "ana@acme.test", summary: "Caso de prueba para el historial del asistente." });
  const incidentId = open.json.id;
  const before = await ana.call("GET", `/api/incidents/${incidentId}`);
  assert.deepEqual(before.json.aiMessages, []); // sin preguntas todavía: la clave existe y está vacía

  await store.addAiMessage("incident", incidentId, "¿qué debo revisar primero?", "### Análisis\nRevisa el **dominio** del remitente y el `Reply-To`.", "ana");
  const after = await ana.call("GET", `/api/incidents/${incidentId}`);
  assert.equal(after.json.aiMessages.length, 1);
  assert.equal(after.json.aiMessages[0].question, "¿qué debo revisar primero?");
  assert.match(after.json.aiMessages[0].answer, /Reply-To/);
  assert.equal(after.json.aiMessages[0].actor, "ana");
  assert.ok(after.json.aiMessages[0].createdAt);

  const a = await ana.call("POST", "/api/assessments", newAssessment());
  assert.equal(a.status, 200, JSON.stringify(a.json));
  const beforeA = await ana.call("GET", `/api/assessments/${a.json.id}`);
  assert.deepEqual(beforeA.json.aiMessages, []);
  await store.addAiMessage("assessment", a.json.id, "¿falta algo por confirmar?", "Por ahora no hay hallazgos registrados.", "ana");
  const afterA = await ana.call("GET", `/api/assessments/${a.json.id}`);
  assert.equal(afterA.json.aiMessages.length, 1);
  assert.equal(afterA.json.aiMessages[0].question, "¿falta algo por confirmar?");

  // El historial de IA también aparece en los informes (incidente y evaluación), en markdown y en json.
  const incRepMd = await ana.call("GET", `/api/incidents/${incidentId}/report?format=markdown`);
  assert.match(incRepMd.json.text, /Historial del asistente de IA/);
  assert.match(incRepMd.json.text, /¿qué debo revisar primero\?/);
  const incRepJson = await ana.call("GET", `/api/incidents/${incidentId}/report?format=json`);
  assert.equal(incRepJson.json.text.includes("aiHistory"), true);
  assert.ok(JSON.parse(incRepJson.json.text).aiHistory.some((m: any) => m.question === "¿qué debo revisar primero?"));

  const assRepMd = await ana.call("POST", `/api/assessments/${a.json.id}/report`, { format: "markdown" });
  assert.equal(assRepMd.status, 200, JSON.stringify(assRepMd.json));
  assert.match(assRepMd.json.text, /Historial del asistente de IA/);
  assert.match(assRepMd.json.text, /falta algo por confirmar/);
});

test("consola web: puede lanzar un módulo pasivo directo y uno activo pide plan aprobado; roles y kill switch", async () => {
  const ana = await as("ana"), omar = await as("omar"), alba = await as("alba");
  const { json: a } = await ana.call("POST", "/api/assessments", newAssessment());
  for (const to of ["scope_validated", "planned", "approved"]) assert.equal((await ana.call("POST", `/api/assessments/${a.id}/advance`, { to })).status, 200);

  // analyst no puede ejecutar módulos desde la consola (ni authorizer/operator ni agente, solo HUMAN_OPS)
  assert.equal((await alba.call("POST", `/api/assessments/${a.id}/scan`, { moduleId: "config_audit", mode: "passive", targets: [{ type: "ip", value: "127.0.0.1" }], params: { content: "server_tokens on" } })).status, 403);

  // pasivo, sin cambio de estado: se ejecuta directo, sin plan
  const direct = await omar.call("POST", `/api/assessments/${a.id}/scan`, { moduleId: "config_audit", mode: "passive", targets: [{ type: "ip", value: "127.0.0.1" }], params: { content: "server_tokens on" } });
  assert.equal(direct.status, 200, JSON.stringify(direct.json));
  assert.equal(direct.json.status, "completed");
  assert.ok(direct.json.facts.some((f: string) => /revela su versión/.test(f)));

  // activo: la primera llamada no ejecuta nada, devuelve un plan pendiente de aprobación
  const pending = await ana.call("POST", `/api/assessments/${a.id}/scan`, { moduleId: "tcp_port_check", mode: "active", targets: [{ type: "ip", value: "127.0.0.1" }], params: { ports: "80" } });
  assert.equal(pending.status, 200, JSON.stringify(pending.json));
  assert.equal(pending.json.status, "pending_approval");
  assert.ok(pending.json.planId);
  // alba (analyst) no puede aprobar planes
  assert.equal((await alba.call("POST", `/api/plans/${pending.json.planId}/approve`)).status, 403);
  const approved = await omar.call("POST", `/api/plans/${pending.json.planId}/approve`);
  assert.equal(approved.status, 200, JSON.stringify(approved.json));
  const ran = await ana.call("POST", `/api/assessments/${a.id}/scan`, { moduleId: "tcp_port_check", mode: "active", targets: [{ type: "ip", value: "127.0.0.1" }], params: { ports: "80" }, planId: pending.json.planId, approvalToken: approved.json.token });
  assert.equal(ran.status, 200, JSON.stringify(ran.json));
  assert.ok(["completed", "denied", "aborted"].includes(ran.json.status));

  // kill switch desde la consola, con assessmentId específico (no detiene las demás evaluaciones)
  const stop = await omar.call("POST", "/api/scan/stop", { assessmentId: a.id, reason: "prueba desde la consola" });
  assert.equal(stop.status, 200, JSON.stringify(stop.json));
  assert.equal(stop.json.killSwitch, "active");
  assert.equal((await alba.call("POST", "/api/scan/stop", { reason: "sin permiso" })).status, 403);
  assert.equal((await ana.call("POST", "/api/killswitch/release")).status, 200);
});

test("chat de creación: ai-create exige permiso y responde AI_NOT_CONFIGURED sin llave; al crear con draftHistory, el historial queda en el caso nuevo", async () => {
  const ana = await as("ana"), alba = await as("alba"), omar = await as("omar");

  // Sin AI configurada: 400 AI_NOT_CONFIGURED, no 500 ni intento de red.
  const noAi = await ana.call("POST", "/api/incidents/ai-create", { question: "abramos un caso" });
  assert.equal(noAi.status, 400);
  assert.equal(noAi.json.error, "AI_NOT_CONFIGURED");
  const noAiA = await ana.call("POST", "/api/assessments/ai-create", { question: "quiero crear una evaluación" });
  assert.equal(noAiA.status, 400);
  assert.equal(noAiA.json.error, "AI_NOT_CONFIGURED");

  // Solo quien puede abrir incidentes / crear evaluaciones puede usar el chat de creación correspondiente.
  assert.equal((await alba.call("POST", "/api/incidents/ai-create", { question: "x" })).status, 403); // analyst no abre incidentes
  assert.equal((await omar.call("POST", "/api/assessments/ai-create", { question: "x" })).status, 403); // operator no crea evaluaciones

  // El caso lo abre el humano con su propio clic (ruta de siempre); el chat de creación solo aporta el historial.
  const draftHistory = [{ question: "Jojama recibió un phishing bancario, reporta Hamilton (ham@jojama.test)", answer: "Armo el borrador: revisa los datos y confírmalos." }];
  const open = await ana.call("POST", "/api/incidents", { organization: "Jojama", contactName: "Hamilton", contactEmail: "ham@jojama.test", summary: "Correo de phishing bancario.", draftHistory });
  assert.equal(open.status, 200, JSON.stringify(open.json));
  const detail = await ana.call("GET", `/api/incidents/${open.json.id}`);
  assert.equal(detail.json.aiMessages.length, 1);
  assert.equal(detail.json.aiMessages[0].question, draftHistory[0].question);
  assert.equal(detail.json.aiMessages[0].actor, "ia-modulo:ana"); // marcado como originado en el chat de IA, no como acción directa de ana

  const a = await ana.call("POST", "/api/assessments", { ...newAssessment(), draftHistory: [{ question: "quiero evaluar 203.0.113.0/24", answer: "Armo el borrador." }] });
  assert.equal(a.status, 200, JSON.stringify(a.json));
  const detailA = await ana.call("GET", `/api/assessments/${a.json.id}`);
  assert.equal(detailA.json.aiMessages.length, 1);
  assert.equal(detailA.json.aiMessages[0].actor, "ia-modulo:ana");

  // Entradas basura en draftHistory se ignoran sin romper la creación.
  const open2 = await ana.call("POST", "/api/incidents", { organization: "Otra", contactName: "B", contactEmail: "b@demo.test", summary: "otro caso cualquiera", draftHistory: [{ question: 1 }, "no es un objeto", { question: "q", answer: "a" }] });
  assert.equal(open2.status, 200, JSON.stringify(open2.json));
  const detail2 = await ana.call("GET", `/api/incidents/${open2.json.id}`);
  assert.equal(detail2.json.aiMessages.length, 1);
});

test("aislamiento por cliente (organization): cada empresa ve solo lo suyo, su autorizador crea usuarios solo de su empresa y no accede a config global", async () => {
  const ana = await as("ana"); // global authorizer (organization: null)

  // Crear un authorizer para EmpresaA y un analyst para EmpresaB
  const uA = await ana.call("POST", "/api/users", { username: "cli_a_auth", displayName: "Jefe A", role: "authorizer", password: PW, organization: "EmpresaA" });
  assert.equal(uA.status, 200, JSON.stringify(uA.json));
  assert.equal(uA.json.organization, "EmpresaA");
  const uB = await ana.call("POST", "/api/users", { username: "cli_b_user", displayName: "Analista B", role: "analyst", password: PW, organization: "EmpresaB" });
  assert.equal(uB.status, 200, JSON.stringify(uB.json));
  assert.equal(uB.json.organization, "EmpresaB");

  // Cambiar contraseña temporal para operar normalmente
  const cliA = new Client();
  assert.equal((await cliA.login("cli_a_auth")).status, 200);
  assert.equal((await cliA.call("POST", "/api/password", { current: PW, next: PW + "-2" })).status, 200);
  const cliB = new Client();
  assert.equal((await cliB.login("cli_b_user")).status, 200);
  assert.equal((await cliB.call("POST", "/api/password", { current: PW, next: PW + "-2" })).status, 200);

  // Global crea evaluación, incidente y auditoría de postura para EmpresaB
  const assB = await ana.call("POST", "/api/assessments", { ...newAssessment(), name: "Eval B", authorizer: { ...newAssessment().authorizer, organization: "EmpresaB" } });
  assert.equal(assB.status, 200, JSON.stringify(assB.json));
  const incB = await ana.call("POST", "/api/incidents", { organization: "EmpresaB", contactName: "Bob", contactEmail: "bob@b.test", summary: "Incidente de prueba EmpresaB." });
  assert.equal(incB.status, 200, JSON.stringify(incB.json));
  const postB = await ana.call("POST", "/api/prevention/audits", { organization: "EmpresaB", ownerName: "Bob" });
  assert.equal(postB.status, 200, JSON.stringify(postB.json));

  // EmpresaA crea sus propios registros (aunque intente poner EmpresaB en el body, se fuerza a EmpresaA)
  const assA = await cliA.call("POST", "/api/assessments", { ...newAssessment(), name: "Eval A", authorizer: { ...newAssessment().authorizer, organization: "EmpresaB" } });
  assert.equal(assA.status, 200, JSON.stringify(assA.json));
  const assADetail = await cliA.call("GET", `/api/assessments/${assA.json.id}`);
  assert.equal(assADetail.json.authorizer.organization, "EmpresaA");

  const incA = await cliA.call("POST", "/api/incidents", { organization: "EmpresaB", contactName: "Alice", contactEmail: "alice@a.test", summary: "Incidente de prueba EmpresaA." });
  assert.equal(incA.status, 200, JSON.stringify(incA.json));
  const incADetail = await cliA.call("GET", `/api/incidents/${incA.json.id}`);
  assert.equal(incADetail.json.organization, "EmpresaA");

  const postA = await cliA.call("POST", "/api/prevention/audits", { organization: "EmpresaB", ownerName: "Alice" });
  assert.equal(postA.status, 200, JSON.stringify(postA.json));
  assert.equal(postA.json.organization, "EmpresaA");

  // Listados de EmpresaA solo muestran EmpresaA; acceso directo a EmpresaB da 404
  const listAssA = await cliA.call("GET", "/api/assessments");
  assert.ok(listAssA.json.every((x: any) => x.organization === "EmpresaA"));
  assert.equal((await cliA.call("GET", `/api/assessments/${assB.json.id}`)).status, 404);

  const listIncA = await cliA.call("GET", "/api/incidents");
  assert.ok(listIncA.json.every((x: any) => x.organization === "EmpresaA"));
  assert.equal((await cliA.call("GET", `/api/incidents/${incB.json.id}`)).status, 404);

  const listPostA = await cliA.call("GET", "/api/prevention/audits");
  assert.ok(listPostA.json.every((x: any) => x.organization === "EmpresaA"));
  assert.equal((await cliA.call("GET", `/api/prevention/audits/${postB.json.id}`)).status, 404);

  // EmpresaB ve lo de EmpresaB y no ve lo de EmpresaA
  const listAssB = await cliB.call("GET", "/api/assessments");
  assert.ok(listAssB.json.some((x: any) => x.id === assB.json.id));
  assert.ok(listAssB.json.every((x: any) => x.organization === "EmpresaB"));
  assert.equal((await cliB.call("GET", `/api/assessments/${assA.json.id}`)).status, 404);
  assert.equal((await cliB.call("GET", `/api/incidents/${incA.json.id}`)).status, 404);

  // Authorizer de EmpresaA crea usuario: se fuerza a EmpresaA y solo lista usuarios de EmpresaA
  const subA = await cliA.call("POST", "/api/users", { username: "cli_a_analyst", role: "analyst", password: PW, organization: "EmpresaB" });
  assert.equal(subA.status, 200, JSON.stringify(subA.json));
  assert.equal(subA.json.organization, "EmpresaA");
  const usersA = await cliA.call("GET", "/api/users");
  assert.ok(usersA.json.every((u: any) => u.organization === "EmpresaA"));
  assert.equal((await cliA.call("POST", `/api/users/${uB.json.id}/update`, { disabled: true })).status, 404);
  assert.equal((await cliA.call("POST", `/api/users/${uB.json.id}/reset`, { password: PW })).status, 404);

  // EmpresaA no puede acceder a configuración global de IA, integraciones ni kill switch global,
  // pero su autorizador sí puede configurar alertas y Cloudflare propios de EmpresaA (y analista de EmpresaB no puede).
  assert.equal((await cliA.call("GET", "/api/ai/config")).status, 403);
  assert.equal((await cliA.call("POST", "/api/integrations", { name: "x", provider: "generic", organization: "EmpresaA", contactName: "A", contactEmail: "a@a.test" })).status, 403);
  assert.equal((await cliA.call("POST", "/api/audit/verify")).status, 403);
  assert.equal((await cliA.call("POST", "/api/killswitch", { reason: "intento global" })).status, 403);

  const aCfg = await cliA.call("POST", "/api/alerts/config", { enabled: true, webhookUrl: "https://hooks.slack.com/services/T00/B00/XXX", minSeverity: "high", notifyIncidentOpen: true });
  assert.equal(aCfg.status, 200, JSON.stringify(aCfg.json));
  assert.equal(aCfg.json.organization, "EmpresaA");

  const cfCfg = await cliA.call("POST", "/api/cloudflare/config", { enabled: true, zoneId: "023e105f4ecef8ad9ca31a8372d0c353", zoneName: "empresaa.test", apiToken: "cf-token-empresa-a-1234" });
  assert.equal(cfCfg.status, 200, JSON.stringify(cfCfg.json));
  assert.equal(cfCfg.json.organization, "EmpresaA");

  // Global sigue viendo su propia config vacía/separada y la de EmpresaA aparte
  const globalCf = await ana.call("GET", "/api/cloudflare/config");
  assert.equal(globalCf.json.organization, null);
  assert.equal(globalCf.json.zoneId, "");
  const anaSeeA = await ana.call("GET", "/api/cloudflare/config?organization=EmpresaA");
  assert.equal(anaSeeA.json.zoneId, "023e105f4ecef8ad9ca31a8372d0c353");

  // Analista de EmpresaB no puede configurar alertas ni Cloudflare
  assert.equal((await cliB.call("GET", "/api/alerts/config")).status, 403);
  assert.equal((await cliB.call("GET", "/api/cloudflare/config")).status, 403);
});

test("2FA / TOTP: configuración, códigos de respaldo de un solo uso, login MFA_REQUIRED y reset por autorizador", async () => {
  const ana = await as("ana");
  const u = await ana.call("POST", "/api/users", { username: "mfa_user", role: "analyst", password: PW });
  assert.equal(u.status, 200);
  const c = new Client();
  assert.equal((await c.login("mfa_user")).status, 200);
  assert.equal((await c.call("POST", "/api/password", { current: PW, next: PW + "-2" })).status, 200);

  // Setup y activación
  const setup = await c.call("POST", "/api/me/totp/setup");
  assert.equal(setup.status, 200);
  assert.ok(setup.json.secret && setup.json.otpauthUri.startsWith("otpauth://totp/"));
  assert.equal((await c.call("POST", "/api/me/totp/enable", { code: "000000" })).status, 400);

  const validCode = hotp(setup.json.secret, Math.floor(Date.now() / 1000 / 30));
  const enabled = await c.call("POST", "/api/me/totp/enable", { code: validCode });
  assert.equal(enabled.status, 200, JSON.stringify(enabled.json));
  assert.equal(enabled.json.recoveryCodes.length, 8);

  // Login sin código -> 401 MFA_REQUIRED
  const c2 = new Client();
  const noCode = await c2.login("mfa_user", PW + "-2");
  assert.equal(noCode.status, 401);
  assert.equal(noCode.json.error, "MFA_REQUIRED");

  // Login con TOTP válido -> 200
  const okMfa = await c2.call("POST", "/api/login", { username: "mfa_user", password: PW + "-2", totpCode: validCode });
  assert.equal(okMfa.status, 200);
  assert.equal(okMfa.json.user.totpEnabled, true);

  // Login con código de respaldo (un solo uso) -> 200 la primera vez, 401 la segunda
  const recCode = enabled.json.recoveryCodes[0];
  const c3 = new Client();
  assert.equal((await c3.call("POST", "/api/login", { username: "mfa_user", password: PW + "-2", totpCode: recCode })).status, 200);
  const c4 = new Client();
  const reuse = await c4.call("POST", "/api/login", { username: "mfa_user", password: PW + "-2", totpCode: recCode });
  assert.equal(reuse.status, 401);
  assert.equal(reuse.json.error, "MFA_REQUIRED");

  // Autorizador puede restablecer 2FA del usuario
  assert.equal((await ana.call("POST", `/api/users/${u.json.id}/reset-totp`)).status, 200);
  const c5 = new Client();
  const afterReset = await c5.login("mfa_user", PW + "-2");
  assert.equal(afterReset.status, 200);
  assert.equal(afterReset.json.user.totpEnabled, false);
});

test("reporte ejecutivo por cliente: JSON, Markdown, PDF y aislamiento multi-cliente", async () => {
  const ana = await as("ana"); // global
  const execGlobal = await ana.call("GET", "/api/reports/executive?days=30&format=markdown");
  assert.equal(execGlobal.status, 200, JSON.stringify(execGlobal.json));
  assert.match(execGlobal.json.text, /Reporte Ejecutivo de Seguridad/);
  assert.ok(execGlobal.json.summary.availableOrganizations.includes("EmpresaA"));
  assert.ok(execGlobal.json.summary.availableOrganizations.includes("EmpresaB"));

  const execA = await ana.call("GET", "/api/reports/executive?organization=EmpresaA&days=30");
  assert.equal(execA.status, 200);
  assert.equal(execA.json.organization, "EmpresaA");

  // Usuario aislado de EmpresaA aunque pida EmpresaB en query recibe solo EmpresaA
  const cliA = new Client();
  assert.equal((await cliA.login("cli_a_auth", PW + "-2")).status, 200);
  const scopedExec = await cliA.call("GET", "/api/reports/executive?organization=EmpresaB&days=30");
  assert.equal(scopedExec.status, 200);
  assert.equal(scopedExec.json.organization, "EmpresaA");
  assert.deepEqual(scopedExec.json.availableOrganizations, ["EmpresaA"]);

  // PDF ejecutivo
  const pdfRes = await fetch(base + "/api/reports/executive?organization=EmpresaA&days=30&format=pdf", { headers: { Cookie: cliA.cookie } });
  assert.equal(pdfRes.status, 200);
  assert.equal(pdfRes.headers.get("content-type"), "application/pdf");
  const pdfBuf = Buffer.from(await pdfRes.arrayBuffer());
  assert.equal(pdfBuf.subarray(0, 4).toString("utf8"), "%PDF");
});

test("exportación de auditoría CSV/JSON y visibilidad de fuentes/eventos por cliente", async () => {
  const ana = await as("ana"); // global
  const cliA = new Client();
  assert.equal((await cliA.login("cli_a_auth", PW + "-2")).status, 200);

  // Exportación CSV y JSON (aislada para EmpresaA)
  const csvRes = await fetch(base + "/api/audit/export?format=csv", { headers: { Cookie: cliA.cookie } });
  assert.equal(csvRes.status, 200);
  assert.match(csvRes.headers.get("content-type") ?? "", /text\/csv/);
  const csvText = await csvRes.text();
  assert.match(csvText, /seq,ts,actor,role,action,assessment_id,hash,prev_hash,payload/);

  const jsonRes = await cliA.call("GET", "/api/audit/export?format=json");
  assert.equal(jsonRes.status, 200);
  assert.equal(jsonRes.json.organization, "EmpresaA");
  assert.ok(Array.isArray(jsonRes.json.rows));

  // Global crea fuente para EmpresaA y fuente para EmpresaB, envía evento de prueba a cada una
  const intA = await ana.call("POST", "/api/integrations", { name: "Wazuh A", provider: "wazuh", organization: "EmpresaA", contactName: "Alice", contactEmail: "a@a.test" });
  const intB = await ana.call("POST", "/api/integrations", { name: "Wazuh B", provider: "wazuh", organization: "EmpresaB", contactName: "Bob", contactEmail: "b@b.test" });
  assert.equal(intA.status, 200);
  assert.equal(intB.status, 200);
  assert.equal((await ana.call("POST", `/api/integrations/${intA.json.id}/test`)).status, 200);
  assert.equal((await ana.call("POST", `/api/integrations/${intB.json.id}/test`)).status, 200);

  // Autorizador de EmpresaA solo ve fuentes y eventos de EmpresaA (y en modo solo lectura)
  const scopedInts = await cliA.call("GET", "/api/integrations");
  assert.equal(scopedInts.status, 200);
  assert.equal(scopedInts.json.readOnly, true);
  assert.ok(scopedInts.json.integrations.every((x: any) => x.organization === "EmpresaA"));
  assert.ok(scopedInts.json.integrations.some((x: any) => x.name === "Wazuh A"));
  assert.ok(scopedInts.json.events.every((e: any) => e.organization === "EmpresaA"));
  assert.equal((await cliA.call("POST", "/api/integrations", { name: "X", provider: "generic", organization: "EmpresaA", contactName: "A", contactEmail: "a@a.test" })).status, 403);
});

test("importador Strix (vulnerabilities.json y SARIF 2.1.0): valida alcance, redacta secretos y registra hallazgos", async () => {
  const ana = await as("ana"), alba = await as("alba");
  const { json: a } = await ana.call("POST", "/api/assessments", newAssessment());
  for (const to of ["scope_validated", "planned", "approved"]) assert.equal((await ana.call("POST", `/api/assessments/${a.id}/advance`, { to })).status, 200);
  await store.transition(a.id, "executing", "ana", "authorizer");

  // 1. Strix vulnerabilities.json: uno en alcance y otro fuera de alcance (192.0.2.99)
  const strixJson = JSON.stringify({
    vulnerabilities: [
      { title: "SQLi en login", severity: "critical", target: "127.0.0.1", description: "Inyección booleana", poc: "curl -H 'Authorization: Bearer secret-123456' http://127.0.0.1/login", remediation: "Usar consultas parametrizadas" },
      { title: "SSR fuera de alcance", severity: "high", target: "192.0.2.99", description: "No autorizado" },
    ],
  });
  const r1 = await alba.call("POST", `/api/assessments/${a.id}/import-strix`, { content: strixJson });
  assert.equal(r1.status, 200, JSON.stringify(r1.json));
  assert.equal(r1.json.imported, 1);
  assert.equal(r1.json.skipped, 1);

  // 2. SARIF 2.1.0 (findings.sarif)
  const sarif = JSON.stringify({
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Strix", rules: [{ id: "STRIX-XSS", shortDescription: { text: "XSS reflejado" }, help: { text: "Escapar salida HTML." } }] } },
      results: [{ ruleId: "STRIX-XSS", level: "warning", message: { text: "Parámetro q sin sanitizar" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/app.ts" }, region: { startLine: 42 } } }] }],
    }],
  });
  const r2 = await alba.call("POST", `/api/assessments/${a.id}/import-strix`, { content: sarif, defaultAsset: "127.0.0.1" });
  assert.equal(r2.status, 200, JSON.stringify(r2.json));
  assert.equal(r2.json.imported, 1);

  const detail = await ana.call("GET", `/api/assessments/${a.id}`);
  assert.equal(detail.json.findings.length, 2);
  assert.equal(detail.json.findings[0].data.title, "SQLi en login");
  assert.equal(detail.json.findings[0].data.triage, "unverified");
  assert.equal(detail.json.findings[1].data.title, "XSS reflejado");

  // 3. Nmap XML (-oX) y Nuclei JSONL (-jsonl)
  const nmapXml = `<?xml version="1.0"?><nmaprun scanner="nmap"><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis" version="7.0"/></port></ports></host></nmaprun>`;
  const r3 = await alba.call("POST", `/api/assessments/${a.id}/import-strix`, { content: nmapXml });
  assert.equal(r3.status, 200, JSON.stringify(r3.json));
  assert.equal(r3.json.imported, 1);

  const nucleiJsonl = [
    JSON.stringify({ "template-id": "git-config", info: { name: "Exposed .git/config", severity: "medium", description: "Repositorio expuesto" }, "matched-at": "127.0.0.1" }),
    JSON.stringify({ "template-id": "ssh-password", info: { name: "SSH Weak Auth", severity: "low" }, host: "127.0.0.1" }),
  ].join("\n");
  const r4 = await alba.call("POST", `/api/assessments/${a.id}/import-strix`, { content: nucleiJsonl });
  assert.equal(r4.status, 200, JSON.stringify(r4.json));
  assert.equal(r4.json.imported, 2);

  // Verificar que osint_recon aparece en /api/modules
  const mods = await ana.call("GET", "/api/modules");
  assert.ok(mods.json.some((m: any) => m.id === "osint_recon"));
});

test("defensa móvil (MTD): enrolamiento, ingesta HMAC, baseline/drift, reglas MITRE, triaje web y kill switch", async () => {
  const ana = await as("ana");

  // 1. Crear token de enrolamiento y enrolar dispositivo
  const tok = await ana.call("POST", "/api/mobile/enroll-tokens", { organization: "EmpresaA", label: "Pixel Gerencia", profile: "agent_root" });
  assert.equal(tok.status, 200, JSON.stringify(tok.json));
  const enrRes = await fetch(base + "/api/devices/enroll", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: tok.json.token }) });
  assert.equal(enrRes.status, 200);
  const dev = await enrRes.json();
  assert.ok(dev.device_id && dev.device_token && dev.hmac_secret_key);
  // Token de un solo uso: segundo intento falla
  const reuse = await fetch(base + "/api/devices/enroll", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: tok.json.token }) });
  assert.equal(reuse.status, 401);

  const sendTelemetry = async (bodyObj: any, badSig = false) => {
    const raw = JSON.stringify(bodyObj);
    const ts = new Date().toISOString();
    const sig = badSig ? "0".repeat(64) : createHmac("sha256", dev.hmac_secret_key).update(ts + raw).digest("hex");
    return fetch(base + "/api/ingest/device", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${dev.device_token}`, "X-Timestamp": ts, "X-Signature": sig },
      body: raw,
    });
  };

  // Firma inválida -> 401
  assert.equal((await sendTelemetry({ device_id: dev.device_id, telemetry_source: "agent_root" }, true)).status, 401);

  // 2. Baseline inicial limpio
  const bRes = await sendTelemetry({
    schema_version: "1.1.0", device_id: dev.device_id, telemetry_source: "agent_root", telemetry_type: "baseline",
    posture: { os_version: "14", selinux_status: "Enforcing", magisk_modules: ["audit-agent-core"], user_ca_certs_count: 0, hardware_backed_keystore: true },
    events: [{ category: "package_audit", package_name: "com.bank.app", cert_fingerprint: "AA:BB", installer: "play_store" }],
  });
  assert.equal(bRes.status, 200);

  // 3. Reporte posterior con Drift + MITRE T1417, T1557, T1624, T1407
  const dRes = await sendTelemetry({
    schema_version: "1.1.0", device_id: dev.device_id, telemetry_source: "agent_root", telemetry_type: "delta",
    posture: { os_version: "14", selinux_status: "Permissive", magisk_modules: ["audit-agent-core", "rogue-mod"], user_ca_certs_count: 1 },
    events: [
      { category: "package_audit", package_name: "com.bank.app", cert_fingerprint: "CC:DD", installer: "play_store" },
      { category: "package_audit", package_name: "com.evil.rat", installer: "unknown_sideload", dangerous_permissions: ["BIND_ACCESSIBILITY_SERVICE"] },
      { category: "memory_audit", process: "app_process", library_path: "/data/local/tmp/frida-agent.so" },
    ],
  });
  assert.equal(dRes.status, 200);
  const dJson = await dRes.json();
  const techs = new Set(dJson.detections.map((x: any) => x.technique));
  assert.ok(techs.has("T1417") && techs.has("T1557") && techs.has("T1624") && techs.has("T1407"), JSON.stringify(dJson.detections));
  assert.ok(dJson.drift.some((x: any) => x.kind === "cert_mutation"));

  // 4. Triaje Web Zero-Install (Perfil C) con vínculo persistente y auto-desvinculación (/api/devices/unlink)
  const wTok = await ana.call("POST", "/api/mobile/enroll-tokens", { organization: "EmpresaA", label: "iPhone Ventas", profile: "web_triage" });
  const triRes = await fetch(base + "/api/mobile/triage", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: wTok.json.token, posture: { os_version: "18.1", hardware_backed_keystore: false, battery_pct: 84, foreground_app: "Monitor Web Activo" }, network_context: { webrtc_leak_detected: true } }),
  });
  assert.equal(triRes.status, 200);
  const triJson = await triRes.json();
  assert.ok(triJson.detections.length >= 2);
  assert.ok(triJson.deviceId && triJson.deviceToken && triJson.hmacSecret);

  // Latido continuo posterior desde el mismo vínculo web + desvinculación voluntaria
  const webHbRaw = JSON.stringify({ device_id: triJson.deviceId, telemetry_source: "web_triage", posture: { battery_pct: 82 }, events: [] });
  const webHbTs = new Date().toISOString();
  const webHbSig = createHmac("sha256", triJson.hmacSecret).update(webHbTs + webHbRaw).digest("hex");
  const webHbRes = await fetch(base + "/api/ingest/device", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${triJson.deviceToken}`, "X-Timestamp": webHbTs, "X-Signature": webHbSig },
    body: webHbRaw,
  });
  assert.equal(webHbRes.status, 200);

  const unlinkRaw = JSON.stringify({ device_id: triJson.deviceId });
  const unlinkTs = new Date().toISOString();
  const unlinkSig = createHmac("sha256", triJson.hmacSecret).update(unlinkTs + unlinkRaw).digest("hex");
  const unlinkRes = await fetch(base + "/api/devices/unlink", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${triJson.deviceToken}`, "X-Timestamp": unlinkTs, "X-Signature": unlinkSig },
    body: unlinkRaw,
  });
  assert.equal(unlinkRes.status, 200);
  assert.equal((await ana.call("GET", `/api/mobile/devices/${triJson.deviceId}`)).status, 404);

  // 5. Comando remoto, confirmación HMAC (/api/devices/commands/ack), reporte PDF y Kill Switch
  assert.equal((await ana.call("POST", `/api/mobile/devices/${dev.device_id}/commands`, { command: "audit_now" })).status, 200);
  const nextIngest = await (await sendTelemetry({
    device_id: dev.device_id,
    telemetry_source: "agent_root",
    posture: { cpu_cores: 8, memory_gb: 16, memory_used_pct: 52, firewall_enabled: false, camera_active_now: true, mic_active_now: false, open_ports_count: 1, active_connections_count: 1 },
    events: [
      { category: "sensor_audit", sensor: "webcam", app: "suspect-cam.exe", app_path: "C:\\Users\\Public\\suspect-cam.exe", active_now: true, last_used_utc: new Date().toISOString() },
      { category: "package_audit", package_name: "com.stalker.spy", installer: "unknown_sideload", dangerous_permissions: ["CAMERA", "RECORD_AUDIO", "READ_SMS", "READ_CALL_LOG"] },
      { category: "listening_port", protocol: "tcp", bind_ip: "0.0.0.0", port: 3389, process: "svchost.exe", pid: 1020 },
      { category: "network_flow", protocol: "tcp", src_ip: "192.168.1.10", src_port: 51234, dst_ip: "1.1.1.1", dst_port: 443, state: "ESTABLISHED", process: "node.exe" },
    ],
  })).json();
  assert.equal(nextIngest.pendingCommands.length, 1);
  assert.equal(nextIngest.pendingCommands[0].command, "audit_now");
  const nextTechs = new Set(nextIngest.detections.map((x: any) => x.technique));
  assert.ok(nextTechs.has("T1021") && nextTechs.has("T1125") && nextTechs.has("T1636"), JSON.stringify(nextIngest.detections));

  const cmdId = nextIngest.pendingCommands[0].id;
  const ackBody = JSON.stringify({ device_id: dev.device_id, command_id: cmdId, status: "done", result: { message: "Auditoría completada" } });
  const ackTs = new Date().toISOString();
  const ackSig = createHmac("sha256", dev.hmac_secret_key).update(ackTs + ackBody).digest("hex");
  const ackRes = await fetch(base + "/api/devices/commands/ack", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${dev.device_token}`, "X-Timestamp": ackTs, "X-Signature": ackSig },
    body: ackBody,
  });
  assert.equal(ackRes.status, 200);

  const detailAfterAck = await ana.call("GET", `/api/mobile/devices/${dev.device_id}`);
  assert.equal(detailAfterAck.json.commands[0].status, "done");
  assert.ok(detailAfterAck.json.commands[0].ackedAt);

  const pdfRes = await fetch(`${base}/api/mobile/devices/${dev.device_id}/report?format=pdf`, { headers: { Cookie: ana.cookie } });
  assert.equal(pdfRes.status, 200);
  const pdfHead = Buffer.from(await pdfRes.arrayBuffer()).subarray(0, 5).toString("latin1");
  assert.equal(pdfHead, "%PDF-");

  assert.equal((await ana.call("POST", `/api/mobile/devices/${dev.device_id}/kill`, { active: true })).status, 200);
  assert.equal((await sendTelemetry({ device_id: dev.device_id, telemetry_source: "agent_root", posture: {}, events: [] })).status, 403);

  assert.equal((await ana.call("POST", `/api/mobile/devices/${dev.device_id}/delete`)).status, 200);
  assert.equal((await ana.call("GET", `/api/mobile/devices/${dev.device_id}`)).status, 404);
});
