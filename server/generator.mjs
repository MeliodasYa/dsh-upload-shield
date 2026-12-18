/**
 * Polyglot-safe magic-byte validator + UUID storage name generator for Node.js & Python.
 */
const MAGIC_RULES = {
  png: { bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], mime: "image/png" },
  jpeg: { bytes: [0xff, 0xd8, 0xff], mime: "image/jpeg" },
  gif: { bytes: [0x47, 0x49, 0x46, 0x38], mime: "image/gif" },
  pdf: { bytes: [0x25, 0x50, 0x44, 0x46, 0x2d], mime: "application/pdf" },
  webp: { riff: true, mime: "image/webp" },
};

export function generate({ input = "types=png,jpeg,pdf,webp maxMb=5" } = {}) {
  let rawTypes = "png,jpeg,pdf,webp";
  let maxMb = 5;

  for (const tok of String(input || "").trim().split(/\s+/).filter(Boolean)) {
    const eq = tok.indexOf("=");
    if (eq <= 0) return { ok: false, error: "Provide key=value tokens, e.g. 'types=png,jpeg,pdf,webp maxMb=5'." };
    const k = tok.slice(0, eq).trim().toLowerCase();
    const v = tok.slice(eq + 1).trim();
    if (k === "types") rawTypes = v;
    else if (k === "maxmb") maxMb = Number(v);
    else return { ok: false, error: `Unknown option '${k}'. Supported: types, maxMb.` };
  }

  if (!Number.isFinite(maxMb) || maxMb <= 0 || maxMb > 500) {
    return { ok: false, error: "maxMb must be between 1 and 500." };
  }
  const types = [...new Set(rawTypes.split(/[,;|]+/).map((t) => t.trim().toLowerCase()).filter(Boolean))];
  const bad = types.filter((t) => !Object.hasOwn(MAGIC_RULES, t));
  if (types.length === 0 || bad.length > 0) {
    return { ok: false, error: `Unsupported upload types: ${bad.join(", ") || "(empty)"}. Supported: png, jpeg, gif, webp, pdf.` };
  }

  const maxBytes = Math.round(maxMb * 1024 * 1024);
  const sigLines = types.map((t) => {
    if (t === "webp") return `  if (buf.length >= 12 && buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 && buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50) return { ok: true, ext: "webp", mime: "image/webp" };`;
    const rule = MAGIC_RULES[t];
    const cond = rule.bytes.map((b, idx) => `buf[${idx}] === 0x${b.toString(16).padStart(2, "0")}`).join(" && ");
    return `  if (buf.length >= ${rule.bytes.length} && ${cond}) return { ok: true, ext: ${JSON.stringify(t)}, mime: ${JSON.stringify(rule.mime)} };`;
  }).join("\n");

  const js = `import crypto from "node:crypto";

export const MAX_UPLOAD_BYTES = ${maxBytes};
export const PRIVATE_UPLOAD_DIR = process.env.PRIVATE_UPLOAD_DIR || "var/private-uploads";
const POLYGLOT_RE = /<\\s*(?:html|script|svg|\\?php)/i;

export function validateMagicBytes(inputBytes, maxBytes = MAX_UPLOAD_BYTES) {
  const buf = inputBytes instanceof Uint8Array ? inputBytes : Uint8Array.from(inputBytes || []);
  if (buf.length === 0 || buf.length > maxBytes) return { ok: false, error: "Upload empty or exceeds MAX_UPLOAD_BYTES" };
  const headText = Buffer.from(buf.subarray(0, Math.min(buf.length, 512))).toString("latin1");
  if (POLYGLOT_RE.test(headText)) return { ok: false, error: "Rejected embedded HTML/script polyglot header" };
${sigLines}
  return { ok: false, error: "Magic bytes do not match any allowed upload type" };
}

export function safeStorageName(ext) {
  return \`\${crypto.randomUUID()}.\${String(ext).replace(/[^a-z0-9]/gi, "")}\`;
}

export const SAFE_DOWNLOAD_HEADERS = Object.freeze({
  "Content-Disposition": "attachment",
  "X-Content-Type-Options": "nosniff",
});
`;

  const pyChecks = types.map((t) => {
    if (t === "png") return '    if head.startswith(b"\\x89PNG\\r\\n\\x1a\\n"): return ("png", "image/png")';
    if (t === "jpeg") return '    if head.startswith(b"\\xff\\xd8\\xff"): return ("jpeg", "image/jpeg")';
    if (t === "gif") return '    if head.startswith(b"GIF8"): return ("gif", "image/gif")';
    if (t === "pdf") return '    if head.startswith(b"%PDF-"): return ("pdf", "application/pdf")';
    return '    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP": return ("webp", "image/webp")';
  }).join("\n");

  const py = `import re
import uuid

MAX_UPLOAD_BYTES = ${maxBytes}
_POLYGLOT_RE = re.compile(rb"<\\s*(?:html|script|svg|\\?php)", re.IGNORECASE)


def validate_magic_bytes(data: bytes, max_bytes: int = MAX_UPLOAD_BYTES):
    if not data or len(data) > max_bytes:
        raise ValueError("Upload empty or exceeds MAX_UPLOAD_BYTES")
    if _POLYGLOT_RE.search(data[:512]):
        raise ValueError("Rejected embedded HTML/script polyglot header")
    head = data[:16]
${pyChecks}
    raise ValueError("Magic bytes do not match any allowed upload type")


def safe_storage_name(ext: str) -> str:
    return f"{uuid.uuid4()}.{re.sub(r'[^a-z0-9]', '', ext.lower())}"
`;

  return { ok: true, types, maxMb, js, py, code: `// ===== Node.js =====\n${js}\n# ===== Python =====\n${py}` };
}
