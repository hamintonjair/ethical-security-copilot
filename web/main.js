import { h, api, setCsrf, ROLE, formDialog, confirmDialog, toast, seal, fmtDate, errorBox, ApiError } from "./lib.js";
import { dashboardView } from "./views/dashboard.js";
import { assessmentsView, newAssessmentView } from "./views/assessments.js";
import { assessmentView } from "./views/assessment.js";
import { auditView } from "./views/audit.js";
import { usersView } from "./views/users.js";
import { manualView } from "./views/manual.js";
import { incidentsView, incidentView } from "./views/incidents.js";
import { preventionView } from "./views/prevention.js";
import { mobileView } from "./views/mobile.js";
import { authorizeView } from "./views/authorize.js";
import { accountView } from "./views/account.js";
import { aiConfigView } from "./views/ai_config.js";

const root = document.getElementById("root");
const ctx = { me: null, kill: null };
const PERM = { kill: ["authorizer", "operator"], release: ["authorizer"], audit: ["authorizer", "operator", "auditor"], users: ["authorizer"], createAssessment: ["authorizer"], advance: ["authorizer"], decidePlan: ["authorizer", "operator"], findings: ["authorizer", "operator", "analyst"], finalize: ["authorizer", "operator", "analyst"], openIncident: ["authorizer", "operator"], incidentWork: ["authorizer", "operator", "analyst"], aiConfig: ["authorizer"] };
ctx.can = (a) => !!ctx.me && PERM[a].includes(ctx.me.user.role) && (!["kill", "release"].includes(a) || !ctx.me.user.organization);
ctx.go = (hash) => { if (location.hash === hash) renderRoute(); else location.hash = hash; };
ctx.refreshKill = async () => { const r = await api("GET", "/api/me"); ctx.kill = r.killSwitch; ctx.aiEnabled = r.aiEnabled; ctx.cloudflareEnabled = r.cloudflareEnabled; paintKill(); };

/* ---------- Inicio de sesión ---------- */
function loginScreen(notice) {
  document.title = "Entrar · Ethical Security Copilot";
  const err = h("p", { class: "err", role: "alert", hidden: !notice }, notice ?? "");
  const user = h("input", { id: "u", type: "text", autocomplete: "username", required: true, autocapitalize: "none", spellcheck: "false" });
  const pass = h("input", { id: "p", type: "password", autocomplete: "current-password", required: true });
  const totp = h("input", { id: "totp", type: "text", autocomplete: "one-time-code", inputmode: "numeric", placeholder: "123456 o código de respaldo" });
  const mfaBox = h("div", { class: "field", hidden: true }, h("label", { for: "totp" }, "Código 2FA"), totp, h("span", { class: "hint" }, "Ingresa el código de 6 dígitos de tu app autenticadora o un código de respaldo."));
  const btn = h("button", { type: "submit", class: "btn primary" }, "Entrar");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); btn.disabled = true; err.hidden = true;
    try {
      const payload = { username: user.value, password: pass.value };
      if (!mfaBox.hidden && totp.value.trim()) payload.totpCode = totp.value.trim();
      const r = await api("POST", "/api/login", payload);
      setCsrf(r.csrf); ctx.me = r; ctx.kill = r.killSwitch; ctx.aiEnabled = r.aiEnabled; ctx.cloudflareEnabled = r.cloudflareEnabled; shell();
    } catch (ex) {
      err.textContent = ex.message; err.hidden = false;
      if (ex.code === "MFA_REQUIRED") { mfaBox.hidden = false; totp.value = ""; totp.focus(); }
      else { pass.value = ""; pass.focus(); }
    }
    finally { btn.disabled = false; }
  } },
    h("div", { class: "field" }, h("label", { for: "u" }, "Usuario"), user),
    h("div", { class: "field" }, h("label", { for: "p" }, "Contraseña"), pass), mfaBox, err, btn);
  root.replaceChildren(h("main", { class: "login" },
    h("section", { class: "lead" },
      h("div", {}, h("p", { class: "brand" }, "Ethical Security Copilot"), h("h1", {}, "Prevención, defensa activa y auditoría bajo control humano."),
        h("p", {}, "Detecta fraudes antes de hacer clic, contiene ataques reales en curso y audita sistemas autorizados con trazabilidad forense.")),
      h("ul", { class: "rules" },
        h("li", {}, "Escudo Preventivo: enlaces, correos, WhatsApp/SMS, llamadas, fraude bancario y dominios clonados."),
        h("li", {}, "Respuesta a Incidentes en tiempo real: evidencia SHA-256, bitácora de radicados y bloqueo Cloudflare WAF."),
        h("li", {}, "Evaluaciones autorizadas: alcance verificado en servidor, aprobación humana y registro encadenado por hash."))),
    h("section", { class: "formside" }, h("h2", {}, "Entrar a la consola"), form)));
  user.focus();
}

/* ---------- Estructura general ---------- */
const NAV = [["#/", "Panel", () => true], ["#/prevencion", "Escudo Preventivo", () => true], ["#/movil", "Defensa Móvil", () => true], ["#/evaluaciones", "Evaluaciones", () => true], ["#/auditoria", "Auditoría", () => ctx.can("audit")], ["#/usuarios", "Usuarios", () => ctx.can("users")], ["#/incidentes", "Incidentes", () => true], ["#/configuracion", "Configuración", () => ctx.can("aiConfig")], ["#/manual", "Manual", () => true], ["#/cuenta", "Mi cuenta", () => true]];
let crumb, killSlot, killBar, content, navEl;

function shell() {
  const u = ctx.me.user;
  let collapsed = false;
  try { collapsed = localStorage.getItem("esc:rail-collapsed") === "1"; } catch {}
  navEl = h("nav", { class: "nav", "aria-label": "Principal" }, NAV.filter(([, , ok]) => ok()).map(([href, label]) => h("a", { href }, label)));
  crumb = h("div", { class: "crumb" });
  killSlot = h("div", { class: "kill" });
  killBar = h("div", { hidden: true });
  content = h("main", { class: "content", id: "main", tabindex: "-1" });
  let appEl;
  const railBtn = h("button", {
    type: "button",
    class: "btn small rail-toggle",
    "aria-expanded": String(!collapsed),
    "aria-label": collapsed ? "Mostrar menú" : "Ocultar menú",
    title: collapsed ? "Mostrar menú" : "Ocultar menú",
    onclick: () => {
      collapsed = !collapsed;
      appEl.classList.toggle("rail-collapsed", collapsed);
      railBtn.setAttribute("aria-expanded", String(!collapsed));
      railBtn.setAttribute("aria-label", collapsed ? "Mostrar menú" : "Ocultar menú");
      railBtn.setAttribute("title", collapsed ? "Mostrar menú" : "Ocultar menú");
      try { localStorage.setItem("esc:rail-collapsed", collapsed ? "1" : "0"); } catch {}
    },
  }, "☰");
  appEl = h("div", { class: collapsed ? "app rail-collapsed" : "app" },
    h("aside", { class: "rail" },
      h("div", { class: "brand" }, "Ethical Security Copilot", h("small", {}, "Autorizar, aprobar, auditar")), navEl,
      h("div", { class: "rail-foot" }, h("strong", {}, u.displayName || u.username), h("span", {}, ROLE[u.role]),
        h("span", { class: "muted" }, u.organization ? `Cliente: ${u.organization}` : "Acceso global"),
        h("button", { class: "btn ghost", onclick: logout }, "Cerrar sesión"))),
    h("div", { class: "main" }, h("header", { class: "topbar" }, railBtn, crumb, killSlot), killBar, content));
  root.replaceChildren(appEl);
  paintKill();
  if (!location.hash) location.hash = "#/"; else renderRoute();
}

function paintKill() {
  if (!killSlot) return;
  const k = ctx.kill; if (!k) return;
  killSlot.replaceChildren(k.active ? seal("Kill switch activo", "bad") : seal("Kill switch inactivo", "ok"),
    !k.active && ctx.can("kill") ? h("button", { class: "btn danger small", onclick: stopAll }, "Detener todo") : null);
  killBar.hidden = !k.active; killBar.className = k.active ? "killbar" : "";
  killBar.replaceChildren(...(k.active ? [
    h("strong", {}, "Todo está detenido."), h("span", {}, `Motivo: ${k.reason ?? "sin motivo registrado"}.`),
    ctx.can("release") ? h("button", { class: "btn small", onclick: release }, "Liberar kill switch") : h("span", {}, "Solo un autorizador puede liberarlo."),
  ] : []));
}

async function stopAll() {
  const v = await formDialog({ title: "Detener todo", danger: true, submit: "Detener todo",
    intro: "Aborta los escaneos en curso, bloquea cualquier ejecución nueva y detiene las evaluaciones. Solo un autorizador puede volver a habilitar el sistema.",
    fields: [{ name: "reason", label: "Motivo", required: true, hint: "Queda en el registro de auditoría." }] });
  if (!v) return;
  try { const r = await api("POST", "/api/killswitch", { reason: v.reason }); toast(`Todo detenido. Ejecuciones abortadas: ${r.abortedRuns}.`); await ctx.refreshKill(); renderRoute(); }
  catch (e) { toast(e.message, true); }
}
async function release() {
  const ok = await confirmDialog({ title: "Liberar el kill switch", confirm: "Liberar",
    body: h("p", { class: "muted" }, "Se permitirán nuevas ejecuciones. Las evaluaciones que quedaron detenidas siguen detenidas: hay que crear una nueva versión de su autorización.") });
  if (!ok) return;
  try { await api("POST", "/api/killswitch/release"); toast("Kill switch liberado."); await ctx.refreshKill(); renderRoute(); } catch (e) { toast(e.message, true); }
}
async function logout() { try { await api("POST", "/api/logout"); } catch { /* da igual */ } ctx.me = null; setCsrf(""); location.hash = ""; loginScreen(); }

/* ---------- Rutas ---------- */
const UUID = "([0-9a-f-]{36})";
const ROUTES = [
  [/^#\/?$/, () => dashboardView(ctx)],
  [/^#\/prevencion$/, () => preventionView(ctx)],
  [/^#\/movil$/, () => mobileView(ctx)],
  [/^#\/evaluaciones$/, () => assessmentsView(ctx)],
  [/^#\/evaluaciones\/nueva(?:\?.*)?$/, () => newAssessmentView(ctx)],
  [new RegExp(`^#/evaluaciones/${UUID}(?:/(\\w+))?$`), (m) => assessmentView(ctx, m[1], m[2])],
  [/^#\/auditoria$/, () => auditView(ctx)],
  [/^#\/usuarios$/, () => usersView(ctx)],
  [/^#\/incidentes$/, () => incidentsView(ctx)],
  [new RegExp(`^#/incidentes/${UUID}$`), (m) => incidentView(ctx, m[1])],
  [/^#\/configuracion$/, () => aiConfigView(ctx)],
  [/^#\/manual$/, () => manualView(ctx)],
  [/^#\/cuenta$/, () => accountView(ctx)],
  [/^#\/autorizar\?/, () => authorizeView(ctx)],
];
let token = 0;
async function renderRoute() {
  if (!ctx.me || !content) return;
  const my = ++token;
  const hash = location.hash || "#/";
  navEl.querySelectorAll("a").forEach((a) => { const on = a.getAttribute("href") === "#/" ? hash === "#/" : hash.startsWith(a.getAttribute("href")); on ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"); });
  if (ctx.me.user.mustChange && hash !== "#/cuenta") { location.hash = "#/cuenta"; return; }
  const hit = ROUTES.map(([re, f]) => [re.exec(hash), f]).find(([m]) => m);
  content.replaceChildren(h("p", { class: "muted" }, "Cargando…"));
  try {
    if (!hit) { crumb.textContent = "No encontrado"; content.replaceChildren(h("p", {}, "Esa página no existe. ", h("a", { href: "#/" }, "Volver al panel"))); return; }
    try { await ctx.refreshKill(); } catch { /* se mantiene el último estado */ }
    const view = await hit[1](hit[0]);
    if (my !== token) return;
    crumb.textContent = view.crumb ?? ""; document.title = `${view.title ?? view.crumb ?? "Consola"} · Ethical Security Copilot`;
    content.replaceChildren(view.node);
    content.focus({ preventScroll: true }); window.scrollTo(0, 0);
  } catch (e) { if (my === token && !(e instanceof ApiError && e.status === 401)) content.replaceChildren(errorBox(e)); }
}

window.addEventListener("hashchange", renderRoute);
window.addEventListener("esc:unauthenticated", () => { if (ctx.me) { ctx.me = null; setCsrf(""); loginScreen("Tu sesión terminó. Inicia sesión de nuevo."); } });

(async () => {
  try { const r = await api("GET", "/api/me"); setCsrf(r.csrf); ctx.me = r; ctx.kill = r.killSwitch; ctx.aiEnabled = r.aiEnabled; ctx.cloudflareEnabled = r.cloudflareEnabled; shell(); }
  catch { loginScreen(); }
})();
