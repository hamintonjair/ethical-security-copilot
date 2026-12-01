import { h, api, panel, empty, seal, fmtDate, shortHash, toast, ROLE } from "../lib.js";
import { actionLabel } from "./shared.js";

export async function auditView(ctx) {
  let pageSize = 25;
  let page = 1;
  let query = "";
  let broken = null;

  const topPager = h("div", {});
  const list = h("div", {});
  const status = h("div", {});

  const pagerBar = (total, currentPage, totalPages, onGo) => {
    const start = total ? (currentPage - 1) * pageSize + 1 : 0;
    const end = Math.min(total, currentPage * pageSize);
    const nums = [];
    const from = Math.max(1, currentPage - 2);
    const to = Math.min(totalPages, currentPage + 2);
    for (let p = from; p <= to; p++) nums.push(p);

    return h("div", { class: "row", style: "justify-content:space-between;width:100%" },
      h("span", { class: "muted" }, total ? `Mostrando ${start}–${end} de ${total} eventos · Página ${currentPage} de ${totalPages}` : "0 eventos"),
      h("div", { class: "row", style: "gap:6px" },
        h("button", { type: "button", class: "btn small", disabled: currentPage <= 1, onclick: () => onGo(1) }, "« Primera"),
        h("button", { type: "button", class: "btn small", disabled: currentPage <= 1, onclick: () => onGo(currentPage - 1) }, "‹ Anterior"),
        ...nums.map((p) =>
          h("button", {
            type: "button",
            class: `btn small${p === currentPage ? " primary" : ""}`,
            onclick: () => onGo(p),
          }, String(p))
        ),
        h("button", { type: "button", class: "btn small", disabled: currentPage >= totalPages, onclick: () => onGo(currentPage + 1) }, "Siguiente ›"),
        h("button", { type: "button", class: "btn small", disabled: currentPage >= totalPages, onclick: () => onGo(totalPages) }, "Última »")
      )
    );
  };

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

    const goPage = (p) => { page = Math.max(1, Math.min(totalPages, p)); render(); };
    topPager.replaceChildren(pagerBar(d.total, page, totalPages, goPage));
    list.replaceChildren(panel(`Registro (${d.total} eventos)`,
      items.length ? h("ol", { class: `chain${broken ? " bad" : ""}` }, items) : empty("Sin eventos", query ? "No hay registros que coincidan con tu búsqueda." : "Todavía no hay actividad registrada."),
      pagerBar(d.total, page, totalPages, goPage)));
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

  const verifyBtn = h("button", { class: "btn primary", onclick: () => verify(verifyBtn) }, "Verificar cadena");
  const searchIn = h("input", {
    type: "text",
    placeholder: "Filtrar por usuario, acción o detalle…",
    onkeydown: (e) => { if (e.key === "Enter") { query = searchIn.value.trim(); page = 1; render(); } },
  });
  const searchBtn = h("button", { type: "button", class: "btn", onclick: () => { query = searchIn.value.trim(); page = 1; render(); } }, "Buscar");
  const sizeSel = h("select", {
    "aria-label": "Eventos por página",
    onchange: () => { pageSize = Number(sizeSel.value); page = 1; render(); },
  }, [15, 25, 50, 100].map((n) => h("option", { value: String(n), selected: n === pageSize }, `${n} por página`)));

  await render();

  return {
    crumb: "Auditoría",
    title: "Auditoría",
    node: h("div", { class: "stack" },
      h("div", { class: "page-head" },
        h("div", {}, h("h1", {}, "Auditoría"), h("p", {}, "Registro de solo-añadir. Cada evento guarda la huella del anterior, así que cualquier cambio posterior se detecta.")),
        verifyBtn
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
