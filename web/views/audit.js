import { h, api, panel, empty, seal, fmtDate, shortHash, toast, ROLE } from "../lib.js";
import { actionLabel, pagerBar, pageSizeSelect } from "./shared.js";

export async function auditView(ctx) {
  let pageSize = 25;
  let page = 1;
  let query = "";
  let broken = null;

  const topPager = h("div", {});
  const list = h("div", {});
  const status = h("div", {});

  const render = async () => {
    const offset = (page - 1) * pageSize;
    const qs = new URLSearchParams({ limit: String(pageSize), offset: String(offset), ...(query ? { q: query } : {}) });
    const d = await api("GET", `/api/audit?${qs.toString()}`);
    const totalPages = Math.max(1, Math.ceil(d.total / pageSize));
    if (page > totalPages) {
      page = totalPages;
      return render();
    }

    const items = d.rows.map((r) => h("li", { class: broken === r.seq ? "broken" : "" },
      h("div", { class: "what" }, actionLabel(r.action)),
      h("div", { class: "meta" }, h("span", {}, fmtDate(r.ts)), h("span", {}, `${r.actor} (${ROLE[r.role] ?? r.role})`), h("span", { class: "mono", title: r.hash }, `#${r.seq} · ${shortHash(r.hash)}…`)),
      r.payload && r.payload !== "{}" && r.payload !== "null" ? h("details", {}, h("summary", {}, "Detalle"), h("pre", { class: "report" }, pretty(r.payload))) : null));

    const onGo = (p) => { page = Math.max(1, Math.min(totalPages, p)); render(); };
    topPager.replaceChildren(d.total ? pagerBar({ total: d.total, page, pageSize, onGo, noun: "eventos" }) : h("div", {}));
    list.replaceChildren(panel(`Registro (${d.total} eventos)`,
      items.length ? h("ol", { class: `chain${broken ? " bad" : ""}` }, items) : empty("Sin eventos", query ? "No hay registros que coincidan con tu búsqueda." : "Todavía no hay actividad registrada.")));
  };

  const verify = async (btn) => {
    btn.disabled = true;
    try {
      const r = await api("POST", "/api/audit/verify");
      broken = r.ok ? null : r.brokenAtSeq;
      status.replaceChildren(r.ok ? h("p", {}, seal("Cadena íntegra", "ok"), ` Se recalcularon los ${r.checked} eventos y cada uno encadena con el anterior.`)
        : h("p", {}, seal("Cadena rota", "bad"), ` El evento #${r.brokenAtSeq} no coincide con su huella. Alguien modificó el registro: trátalo como un incidente.`));
      await render();
    } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
  };

  const isGlobal = !ctx.me?.user?.organization;
  const exportUrl = (fmt) => {
    const qs = new URLSearchParams({ format: fmt, ...(query ? { q: query } : {}) });
    return `/api/audit/export?${qs.toString()}`;
  };
  const csvLink = h("a", { class: "btn small", href: exportUrl("csv") }, "Exportar CSV");
  const jsonLink = h("a", { class: "btn small", href: exportUrl("json") }, "Exportar JSON");
  const syncExports = () => { csvLink.href = exportUrl("csv"); jsonLink.href = exportUrl("json"); };

  const verifyBtn = h("button", { class: "btn primary", onclick: () => verify(verifyBtn) }, "Verificar cadena");
  const searchIn = h("input", {
    type: "text",
    placeholder: "Filtrar por usuario, acción o detalle…",
    onkeydown: (e) => { if (e.key === "Enter") { query = searchIn.value.trim(); page = 1; syncExports(); render(); } },
  });
  const searchBtn = h("button", { type: "button", class: "btn", onclick: () => { query = searchIn.value.trim(); page = 1; syncExports(); render(); } }, "Buscar");
  const sizeSel = pageSizeSelect(pageSize, (n) => { pageSize = n; page = 1; render(); }, [15, 25, 50, 100]);

  await render();

  return {
    crumb: "Auditoría",
    title: "Auditoría",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {}, h("h1", {}, "Auditoría"), h("p", {}, "Registro de solo-añadir. Cada evento guarda la huella del anterior, así que cualquier cambio posterior se detecta.")),
        h("div", { class: "row" }, csvLink, jsonLink, isGlobal ? verifyBtn : null)
      ),
      h("div", { class: "row" },
        h("div", { class: "grow", style: "min-width:220px" }, searchIn),
        searchBtn,
        h("div", { style: "width:160px" }, sizeSel)
      ),
      status,
      topPager,
      list
    ),
  };
}

function pretty(s) { try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return String(s); } }
