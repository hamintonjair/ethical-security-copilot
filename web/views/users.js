import { h, api, panel, empty, seal, fmtDate, toast, formDialog, confirmDialog, ROLE } from "../lib.js";

const ROLE_HELP = {
  authorizer: "Crea evaluaciones, aprueba planes, abre/cierra incidentes y gestiona usuarios.",
  operator: "Abre/cierra incidentes, aprueba planes y activa el kill switch.",
  analyst: "Trabaja en evaluaciones e incidentes ya creados (hallazgos, evidencia, postura e informes).",
  auditor: "Solo lectura en evaluaciones/incidentes y acceso al registro de auditoría.",
};
const PW_HINT = "Mínimo 12 caracteres. La persona deberá cambiarla al entrar.";

export async function usersView(ctx) {
  const users = await api("GET", "/api/users");
  const isGlobal = !ctx.me.user.organization;
  const reload = () => ctx.go("#/usuarios", true);
  const run = async (p, ok) => { try { await p; toast(ok); await reload(); } catch (e) { toast(e.message, true); } };

  const create = async () => {
    const fields = [
      { name: "username", label: "Usuario", required: true, hint: "Minúsculas, números, punto, guion o guion bajo (3–40)." },
      { name: "displayName", label: "Nombre" },
      ...(isGlobal ? [{ name: "organization", label: "Cliente / Organización", hint: "Déjalo vacío para acceso global a todos los clientes; escribe el nombre exacto de la empresa para aislarlo." }] : []),
      { name: "role", label: "Rol", type: "select", value: "analyst", options: Object.entries(ROLE) },
      { name: "password", label: "Contraseña temporal", type: "password", required: true, autocomplete: "new-password", hint: PW_HINT },
    ];
    const v = await formDialog({
      title: "Nuevo usuario",
      intro: isGlobal ? undefined : `El usuario pertenecerá a tu organización (${ctx.me.user.organization}) y solo verá sus datos.`,
      submit: "Crear usuario",
      fields,
    });
    if (v) {
      const payload = isGlobal ? { ...v, organization: v.organization?.trim() || null } : v;
      await run(api("POST", "/api/users", payload), `Usuario «${v.username}» creado.`);
    }
  };
  const role = async (u) => {
    const v = await formDialog({ title: `Rol de ${u.username}`, intro: "Sus sesiones abiertas se cerrarán.", submit: "Cambiar rol", fields: [{ name: "role", label: "Rol", type: "select", value: u.role, options: Object.entries(ROLE).map(([k, l]) => [k, `${l}: ${ROLE_HELP[k]}`]) }] });
    if (v && v.role !== u.role) await run(api("POST", `/api/users/${u.id}/update`, { role: v.role }), "Rol actualizado.");
  };
  const orgEdit = async (u) => {
    const v = await formDialog({ title: `Organización de ${u.username}`, intro: "Sus sesiones abiertas se cerrarán. Déjalo vacío para darle acceso global.", submit: "Guardar", fields: [{ name: "organization", label: "Cliente / Organización", value: u.organization ?? "" }] });
    if (v) await run(api("POST", `/api/users/${u.id}/update`, { organization: v.organization?.trim() || null }), "Organización actualizada.");
  };
  const reset = async (u) => {
    const v = await formDialog({ title: `Restablecer contraseña de ${u.username}`, intro: "Se cerrarán sus sesiones y deberá cambiarla al entrar.", submit: "Restablecer", fields: [{ name: "password", label: "Contraseña temporal", type: "password", required: true, autocomplete: "new-password", hint: PW_HINT }] });
    if (v) await run(api("POST", `/api/users/${u.id}/reset`, v), "Contraseña restablecida.");
  };
  const toggle = async (u) => {
    if (!u.disabled && !(await confirmDialog({ title: `Deshabilitar a ${u.username}`, danger: true, confirm: "Deshabilitar", body: h("p", { class: "muted" }, "No podrá entrar y sus sesiones se cerrarán. Puedes habilitarlo de nuevo después.") }))) return;
    await run(api("POST", `/api/users/${u.id}/update`, { disabled: !u.disabled }), u.disabled ? "Usuario habilitado." : "Usuario deshabilitado.");
  };
  const unlock = (u) => run(api("POST", `/api/users/${u.id}/update`, { unlock: true }), "Cuenta desbloqueada.");
  const resetTotp = async (u) => {
    if (!(await confirmDialog({ title: `Restablecer 2FA de ${u.username}`, danger: true, confirm: "Restablecer 2FA", body: h("p", { class: "muted" }, "Se desactivará su 2FA y se cerrarán sus sesiones abiertas. Deberá configurarlo de nuevo en Mi cuenta.") }))) return;
    await run(api("POST", `/api/users/${u.id}/reset-totp`), "2FA restablecido.");
  };

  const isLocked = (u) => u.lockedUntil && new Date(u.lockedUntil) > new Date();
  const rows = users.map((u) => h("tr", {},
    h("td", {}, h("strong", {}, u.username), u.displayName ? h("div", { class: "muted" }, u.displayName) : null, u.id === ctx.me.user.id ? h("div", { class: "muted" }, "Eres tú") : null),
    h("td", {}, u.organization ? seal(u.organization, "ok") : seal("Global", "mute")),
    h("td", {}, ROLE[u.role] ?? u.role, u.totpEnabled ? h("div", {}, seal("2FA", "ok")) : null),
    h("td", {}, u.disabled ? seal("Deshabilitado", "bad") : isLocked(u) ? seal("Bloqueado", "warn") : u.mustChange ? seal("Cambio pendiente", "warn") : seal("Activo", "ok")),
    h("td", {}, fmtDate(u.lastLogin)),
    h("td", {}, h("div", { class: "row" },
      h("button", { class: "btn small", onclick: () => role(u) }, "Rol"),
      isGlobal ? h("button", { class: "btn small", onclick: () => orgEdit(u) }, "Organización") : null,
      h("button", { class: "btn small", onclick: () => reset(u) }, "Restablecer contraseña"),
      u.totpEnabled && u.id !== ctx.me.user.id ? h("button", { class: "btn small", onclick: () => resetTotp(u) }, "Restablecer 2FA") : null,
      isLocked(u) ? h("button", { class: "btn small", onclick: () => unlock(u) }, "Desbloquear") : null,
      u.id !== ctx.me.user.id ? h("button", { class: `btn small ${u.disabled ? "" : "danger"}`, onclick: () => toggle(u) }, u.disabled ? "Habilitar" : "Deshabilitar") : null))));
  const guidePanel = panel("Guía de roles y organización", h("div", { class: "body stack" },
    h("div", {},
      h("strong", {}, "Funciones por rol"),
      h("ul", {},
        h("li", {}, h("strong", {}, "Autorizador: "), ROLE_HELP.authorizer),
        h("li", {}, h("strong", {}, "Operador: "), ROLE_HELP.operator),
        h("li", {}, h("strong", {}, "Analista: "), ROLE_HELP.analyst),
        h("li", {}, h("strong", {}, "Auditor: "), ROLE_HELP.auditor))),
    h("div", {},
      h("strong", {}, "Cómo funciona la organización (aislamiento por cliente)"),
      h("ul", {},
        h("li", {}, h("strong", {}, "Global (vacío): "), "Ve y administra todos los clientes, la configuración global (IA, alertas, Cloudflare WAF, fuentes) y la auditoría completa."),
        h("li", {}, h("strong", {}, "Nombre de empresa (ej. jojama): "), "Escribe el nombre real del cliente. Ese usuario solo verá evaluaciones, incidentes, auditorías de postura y usuarios de esa misma empresa."),
        h("li", {}, h("strong", {}, "Autorizador de cliente: "), "Si un usuario tiene organización asignada y rol Autorizador, puede crear y administrar usuarios únicamente dentro de su propia empresa.")))));

  return { crumb: "Usuarios", title: "Usuarios", node: h("div", { class: "stack" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Usuarios"), h("p", {}, isGlobal ? "Quién puede entrar a la consola y qué puede hacer." : `Usuarios de tu organización (${ctx.me.user.organization}).`)), h("button", { class: "btn primary", onclick: create }, "Nuevo usuario")),
    panel(null, users.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Usuario", "Organización", "Rol", "Estado", "Último acceso", ""].map((t) => h("th", {}, t)))), h("tbody", {}, rows))) : empty("Sin usuarios", "Crea el primero.")),
    guidePanel) };
}
