import { h, api, panel, seal, toast, copyText, ROLE } from "../lib.js";

export async function accountView(ctx) {
  const u = ctx.me.user, forced = u.mustChange;
  const err = h("p", { class: "err", hidden: true, role: "alert" });
  let n = 0;
  const f = (label, name, hint) => { const id = `pw${++n}`; return h("div", { class: "field" }, h("label", { for: id }, label), h("input", { id, name, type: "password", required: true, autocomplete: name === "current" ? "current-password" : "new-password" }), hint ? h("span", { class: "hint" }, hint) : null); };
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.hidden = true; const g = (k) => form.elements[k].value;
    if (g("next") !== g("again")) { err.textContent = "Las contraseñas nuevas no coinciden."; err.hidden = false; return; }
    try { await api("POST", "/api/password", { current: g("current"), next: g("next") }); ctx.me.user.mustChange = false; toast("Contraseña cambiada."); ctx.go("#/"); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } }, f("Contraseña actual", "current"), f("Contraseña nueva", "next", "Mínimo 12 caracteres. Una frase larga funciona mejor que una palabra con símbolos."), f("Repite la contraseña nueva", "again"), err,
    h("button", { class: "btn primary", type: "submit" }, "Cambiar contraseña"));

  /* ---------- Autenticación en dos pasos (2FA / TOTP) ---------- */
  const mfaBody = h("div", { class: "body stack" });
  const renderMfa = () => {
    if (ctx.me.user.totpEnabled) {
      const disErr = h("p", { class: "err", hidden: true, role: "alert" });
      const pwIn = h("input", { type: "password", required: true, autocomplete: "current-password" });
      const codeIn = h("input", { type: "text", required: true, placeholder: "123456 o código de respaldo" });
      mfaBody.replaceChildren(
        h("p", {}, "Estado: ", seal("2FA Activado", "ok")),
        h("p", { class: "muted" }, "Tu cuenta solicita un código de 6 dígitos (o un código de respaldo) en cada inicio de sesión."),
        h("form", { onsubmit: async (e) => {
          e.preventDefault(); disErr.hidden = true;
          try {
            await api("POST", "/api/me/totp/disable", { currentPassword: pwIn.value, code: codeIn.value.trim() });
            ctx.me.user.totpEnabled = false;
            toast("2FA desactivado.");
            renderMfa();
          } catch (ex) { disErr.textContent = ex.message; disErr.hidden = false; }
        } },
          h("div", { class: "field" }, h("label", {}, "Contraseña actual"), pwIn),
          h("div", { class: "field" }, h("label", {}, "Código 2FA o código de respaldo"), codeIn),
          disErr,
          h("button", { class: "btn danger", type: "submit" }, "Desactivar 2FA")));
    } else {
      const setupSlot = h("div", { class: "stack" });
      const startBtn = h("button", { class: "btn primary", type: "button", onclick: async () => {
        startBtn.disabled = true;
        try {
          const r = await api("POST", "/api/me/totp/setup");
          const codeIn = h("input", { type: "text", required: true, inputmode: "numeric", placeholder: "123456" });
          const enErr = h("p", { class: "err", hidden: true, role: "alert" });
          setupSlot.replaceChildren(
            h("p", { class: "muted" }, "1. Agrega esta clave manual en Google Authenticator, Authy o 1Password (o copia la URI otpauth://):"),
            h("div", { class: "row" }, h("code", {}, r.secret), h("button", { type: "button", class: "btn small", onclick: () => copyText(r.secret, "Clave 2FA copiada.") }, "Copiar clave"), h("button", { type: "button", class: "btn small", onclick: () => copyText(r.otpauthUri, "URI otpauth:// copiada.") }, "Copiar URI")),
            h("form", { onsubmit: async (e) => {
              e.preventDefault(); enErr.hidden = true;
              try {
                const res = await api("POST", "/api/me/totp/enable", { code: codeIn.value.trim() });
                ctx.me.user.totpEnabled = true;
                toast("2FA activado.");
                mfaBody.replaceChildren(
                  h("p", {}, "Estado: ", seal("2FA Activado", "ok")),
                  h("p", { class: "warn" }, "Guarda estos 8 códigos de respaldo de un solo uso en un lugar seguro. No se volverán a mostrar:"),
                  h("pre", {}, res.recoveryCodes.join("\n")),
                  h("div", { class: "row" },
                    h("button", { type: "button", class: "btn small", onclick: () => copyText(res.recoveryCodes.join("\n"), "Códigos copiados.") }, "Copiar códigos"),
                    h("button", { type: "button", class: "btn primary", onclick: renderMfa }, "Listo")));
              } catch (ex) { enErr.textContent = ex.message; enErr.hidden = false; }
            } },
              h("div", { class: "field" }, h("label", {}, "2. Código de verificación de 6 dígitos"), codeIn),
              enErr,
              h("button", { class: "btn primary", type: "submit" }, "Confirmar y activar 2FA")));
        } catch (ex) { toast(ex.message, true); }
        finally { startBtn.disabled = false; }
      } }, "Configurar 2FA");
      mfaBody.replaceChildren(
        h("p", {}, "Estado: ", seal("Desactivado", "mute")),
        h("p", { class: "muted" }, "Protege tu cuenta exigiendo un código temporal de 6 dígitos además de tu contraseña."),
        h("div", {}, startBtn),
        setupSlot);
    }
  };
  renderMfa();

  return { crumb: "Mi cuenta", title: "Mi cuenta", node: h("div", { class: "stack narrow" },
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, forced ? "Elige tu contraseña" : "Mi cuenta"), forced ? h("p", {}, "Entraste con una contraseña temporal. Cámbiala para continuar.") : null)),
    panel("Cuenta", h("div", { class: "body" }, h("dl", { class: "facts" }, h("dt", {}, "Usuario"), h("dd", {}, u.username), h("dt", {}, "Nombre"), h("dd", {}, u.displayName || "—"), h("dt", {}, "Organización"), h("dd", {}, u.organization || "Global"), h("dt", {}, "Rol"), h("dd", {}, ROLE[u.role] ?? u.role)))),
    panel("Cambiar contraseña", h("div", { class: "body" }, form)),
    forced ? null : panel("Autenticación en dos pasos (2FA / TOTP)", mfaBody)) };
}
