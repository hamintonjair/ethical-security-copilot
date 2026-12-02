import { h, errorBox, panel, seal, copyText, openDialog, ROLE } from "../lib.js";

const ROLE_DESC = {
  authorizer: "Autorizador: creas evaluaciones, apruebas planes, abres/cierras incidentes y administras usuarios.",
  operator: "Operador: abres/cierras incidentes, apruebas planes, bloqueas en Cloudflare y activas el kill switch.",
  analyst: "Analista: trabajas en evaluaciones e incidentes ya creados (hallazgos, evidencia, postura e informes).",
  auditor: "Auditor: acceso de solo lectura y consulta del registro de auditoría.",
};

// Mini renderizador de Markdown: construye nodos con textContent (nunca innerHTML), así que el contenido no puede inyectar HTML.
function inline(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    out.push(t.startsWith("**") ? h("strong", {}, t.slice(2, -2)) : t.startsWith("`") ? h("code", {}, t.slice(1, -1)) : h("em", {}, t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function zoomImage(src, alt) {
  openDialog((close) => h("div", { class: "stack" },
    h("img", { src, alt, style: "max-width:100%;height:auto;border-radius:6px;border:1px solid var(--line)" }),
    alt ? h("p", { class: "muted", style: "text-align:center" }, alt) : null,
    h("div", { class: "actions" }, h("button", { type: "button", class: "btn primary", onclick: () => close() }, "Cerrar"))));
}

export function renderMarkdown(src) {
  const lines = src.replace(/\r/g, "").split("\n");
  const root = h("div", { class: "manual" });
  let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (!l.trim()) { i++; continue; }
    const img = /^!\[([^\]]*)\]\((\/app\/[A-Za-z0-9._\/-]+)\)\s*$/.exec(l.trim());
    if (img) {
      const [, alt, srcPath] = img;
      root.append(h("figure", { class: "manual-fig" },
        h("img", { src: srcPath, alt, loading: "lazy", title: "Haz clic para ampliar", onclick: () => zoomImage(srcPath, alt) }),
        alt ? h("figcaption", {}, alt) : null));
      i++; continue;
    }
    const hd = /^(#{1,3})\s+(.*)$/.exec(l);
    if (hd) { root.append(h(`h${hd[1].length + 1 > 4 ? 4 : hd[1].length === 1 ? 1 : hd[1].length}`, { id: undefined }, inline(hd[2]))); i++; continue; }
    if (/^\|/.test(l)) {
      const rows = [];
      while (i < lines.length && /^\|/.test(lines[i])) { rows.push(lines[i].trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim())); i++; }
      const [head, , ...body] = rows;
      root.append(h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, head.map((c) => h("th", {}, inline(c))))), h("tbody", {}, body.map((r) => h("tr", {}, r.map((c) => h("td", {}, inline(c)))))))));
      continue;
    }
    if (/^\s*[-*]\s+/.test(l) || /^\s*\d+\.\s+/.test(l)) {
      const ordered = /^\s*\d+\./.test(l), items = [];
      while (i < lines.length && (/^\s*[-*]\s+/.test(lines[i]) || /^\s*\d+\.\s+/.test(lines[i]) || (/^\s{2,}\S/.test(lines[i]) && items.length))) {
        const sub = /^\s{2,}[-*]\s+(.*)$/.exec(lines[i]);
        if (sub && items.length) items[items.length - 1].subs.push(sub[1]);
        else items.push({ text: lines[i].replace(/^\s*(?:[-*]|\d+\.)\s+/, ""), subs: [] });
        i++;
      }
      root.append(h(ordered ? "ol" : "ul", {}, items.map((it) => h("li", {}, inline(it.text), it.subs.length ? h("ul", {}, it.subs.map((s) => h("li", {}, inline(s)))) : null))));
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,3}\s|\||\s*[-*]\s+|\s*\d+\.\s+|!\[)/.test(lines[i])) para.push(lines[i++].trim());
    root.append(h("p", {}, inline(para.join(" "))));
  }
  return root;
}

function splitSections(mdText) {
  const parts = mdText.replace(/\r/g, "").split(/\n(?=##\s+)/);
  const intro = parts[0].startsWith("# ") ? parts[0].split("\n").slice(1).join("\n").trim() : "";
  const sections = parts.filter((p) => p.startsWith("## ")).map((p, idx) => {
    const firstNl = p.indexOf("\n");
    const heading = (firstNl === -1 ? p : p.slice(0, firstNl)).replace(/^##\s+/, "").trim();
    return { id: `sec-${idx}`, title: heading, raw: p };
  });
  return { intro, sections };
}

export async function manualView(ctx) {
  let text;
  try { const r = await fetch("/app/manual.md", { cache: "no-cache" }); if (!r.ok) throw new Error("No se pudo cargar el manual."); text = await r.text(); }
  catch (e) { return { crumb: "Manual", node: errorBox(e) }; }

  const u = ctx?.me?.user;
  const isGlobal = !u?.organization;
  const mcpUrl = `${window.location.origin}/mcp`;
  const { sections } = splitSections(text);

  let activeId = "all";
  let query = "";

  const searchInput = h("input", {
    type: "search",
    placeholder: "Buscar en el manual (ej. Cloudflare, 2FA, MCP, postura, PDF…)",
    oninput: (e) => { query = e.target.value; paint(); },
  });
  const navSlot = h("div", { class: "manual-nav" });
  const bodySlot = h("div", { class: "stack" });

  const paint = () => {
    const q = query.trim().toLowerCase();
    navSlot.replaceChildren(
      h("button", { type: "button", class: `btn small${activeId === "all" ? " active" : ""}`, onclick: () => { activeId = "all"; paint(); } }, `Todo (${sections.length})`),
      ...sections.map((s) => h("button", {
        type: "button",
        class: `btn small${activeId === s.id ? " active" : ""}`,
        onclick: () => { activeId = s.id; paint(); },
      }, s.title))
    );

    const visible = sections.filter((s) => {
      if (activeId !== "all" && s.id !== activeId) return false;
      if (q && !s.raw.toLowerCase().includes(q)) return false;
      return true;
    });

    bodySlot.replaceChildren(
      visible.length
        ? renderMarkdown(visible.map((s) => s.raw).join("\n\n"))
        : panel("Sin resultados", h("div", { class: "body" }, h("p", { class: "muted" }, `No se encontraron secciones que coincidan con «${query}».`)))
    );
  };
  paint();

  const contextCard = u ? panel("Tu contexto actual en la plataforma", h("div", { class: "body stack" },
    h("div", { class: "row" },
      seal(`Rol: ${ROLE[u.role] ?? u.role}`, "ok"),
      seal(isGlobal ? "Alcance: Global (todos los clientes)" : `Cliente: ${u.organization}`, isGlobal ? "mute" : "ok"),
      u.totpEnabled ? seal("2FA Activado", "ok") : seal("2FA Desactivado", "warn"),
      !u.totpEnabled ? h("a", { class: "btn small", href: "#/cuenta" }, "Activar 2FA") : null),
    h("p", { class: "muted" }, ROLE_DESC[u.role] ?? ""),
    isGlobal ? h("div", { class: "row" },
      h("span", { class: "muted" }, "Endpoint MCP de esta instancia: "),
      h("code", {}, mcpUrl),
      h("button", { type: "button", class: "btn small", onclick: () => copyText(mcpUrl, "URL MCP copiada.") }, "Copiar URL MCP")) : null)) : null;

  return {
    crumb: "Manual",
    title: "Manual",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {}, h("h1", {}, "Manual interactivo"), h("p", {}, "Guía visual paso a paso con capturas reales de la plataforma. Haz clic en cualquier imagen para ampliarla."))),
      contextCard,
      panel("Explorar secciones", h("div", { class: "body stack" }, searchInput, navSlot)),
      bodySlot),
  };
}
