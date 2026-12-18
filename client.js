/**
 * dsh-upload-shield — Browser UI (Apple HIG Upload Shield Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-upload-shield",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-upload-shield-panel";
    const SIDE_ID = "dsh-upload-shield-side";
    const API_BASE = "/dsh-upload-shield/api";
    const STYLE_ID = "dsh-upload-shield-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "Upload Shield",
        "subtitle": "Client MIME Trust · Unbounded Multipart · originalname · Public Webroot · Public ACL",
        "auditTab": "Upload Gaps",
        "guardTab": "Magic-Byte Gen",
        "hits": "Upload Risks",
        "scanBtn": "Audit Uploads",
        "genBtn": "Generate Validator",
        "noScan": "Click Audit Uploads to spot spoofed extensions, disk-filling uploads, and webroot shell writes.",
        "cleanMsg": "Upload handlers enforce magic-byte checks, size caps, and isolated UUID storage."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "Upload Shield 文件上传盾",
        "subtitle": "轻信客户端 MIME · 缺大小上限 · 原文件名写盘 · 存进公开 Webroot · 公开 ACL",
        "auditTab": "上传风险",
        "guardTab": "魔数校验生成",
        "hits": "上传风险",
        "scanBtn": "审计文件上传",
        "genBtn": "生成魔数校验器",
        "noScan": "点击「审计文件上传」，抓出伪造后缀、大文件打爆磁盘以及写进静态目录的漏洞。",
        "cleanMsg": "未发现轻信客户端 MIME、无界上传或暴露原文件名的风险！"
      }
    };

    const CSS = `
.us-root { --us-bg:#f5f5f7; --us-surface:#ffffff; --us-glass:rgba(255,255,255,0.78); --us-fill:rgba(118,118,128,0.12); --us-border:rgba(60,60,67,0.12); --us-text:#1d1d1f; --us-text-2:rgba(29,29,31,0.68); --us-blue:#0071e3; --us-green:#248a3d; --us-red:#d70015; --us-red-tint:rgba(255,59,48,0.14); --us-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --us-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--us-font); color:var(--us-text); background:var(--us-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .us-root,[data-theme="dark"] .us-root,[data-color-mode="dark"] .us-root { --us-bg:#000000; --us-surface:#1c1c1e; --us-glass:rgba(28,28,30,0.78); --us-fill:rgba(118,118,128,0.24); --us-border:rgba(255,255,255,0.12); --us-text:#f5f5f7; --us-text-2:rgba(245,245,247,0.70); --us-blue:#0a84ff; --us-green:#30d158; --us-red:#ff453a; --us-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .us-root { --us-bg:#000000; --us-surface:#1c1c1e; --us-glass:rgba(28,28,30,0.78); --us-fill:rgba(118,118,128,0.24); --us-border:rgba(255,255,255,0.12); --us-text:#f5f5f7; --us-text-2:rgba(245,245,247,0.70); --us-blue:#0a84ff; --us-green:#30d158; --us-red:#ff453a; --us-red-tint:rgba(255,69,58,0.18); } }
.us-num { font-variant-numeric:tabular-nums; }
.us-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--us-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--us-border); flex-wrap:wrap; }
.us-seg { display:inline-flex; padding:2px; gap:2px; background:var(--us-fill); border-radius:10px; }
.us-seg button { border:0; background:transparent; color:var(--us-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.us-seg button[aria-selected="true"] { background:var(--us-surface); color:var(--us-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.us-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--us-fill); color:var(--us-text); }
.us-btn-primary { background:var(--us-blue); color:#fff; }
.us-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.us-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.us-card { background:var(--us-surface); border:1px solid var(--us-border); border-radius:14px; padding:13px 15px; }
.us-kpi-label { font-size:11px; color:var(--us-text-2); font-weight:500; }
.us-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.us-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--us-border); background:var(--us-fill); cursor:pointer; }
.us-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.us-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--us-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--us-text); font-family:var(--us-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M12 16L12 5M8 9L12 5L16 9M5 16L5 19L19 19L19 16" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "us-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("types=png,jpeg,pdf,webp maxMb=5");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "us-root" },
        h("div", { className: "us-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--us-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "us-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "us-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "us-btn us-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "us-body" },
          h("div", { className: "us-bento us-num" },
            h("div", { className: "us-card" }, h("div", { className: "us-kpi-label" }, t.filesScanned), h("div", { className: "us-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "us-card" }, h("div", { className: "us-kpi-label" }, t.hits), h("div", { className: "us-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--us-red)" : "var(--us-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "us-card" }, h("div", { className: "us-kpi-label" }, t.critical), h("div", { className: "us-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--us-red)" : "var(--us-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "us-card" }, h("div", { className: "us-kpi-label" }, t.liveAlerts), h("div", { className: "us-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "us-card", style: { color: "var(--us-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "us-card", style: { color: "var(--us-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "us-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--us-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "us-badge", style: { background: "var(--us-red-tint)", color: "var(--us-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--us-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--us-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "us-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "us-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "us-btn us-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--us-mono)", fontSize: 11.5, background: "var(--us-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "us-pill us-num", onClick, title: "Open Upload Shield" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `UPL · ${c} risks` : "UPL · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 86, label: () => "Upload Shield" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "Upload Shield",
          guide: [{ id: "usguide", order: 76, title: () => "Upload Shield", description: () => "File Upload & Magic-Byte Security Auditor" }],
        }), "dsh-upload-shield: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-upload-shield-hdr", order: 58 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
