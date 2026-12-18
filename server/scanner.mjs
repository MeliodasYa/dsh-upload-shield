/**
 * File upload & polyglot security scanner for JS/TS and Python (zero dependencies).
 */
import path from "node:path";

const EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext) {
  let src = String(text || "");
  if (ext !== ".py") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (ext === ".py" ? line.replace(/(^|\s)#.*$/, "$1") : line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1")));
}

export function scanText(rawText, fileLabel = "src/upload.ts") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const fullCode = lines.join("\n");
  const hasMagicCheck = /\b(?:validateMagicBytes|validate_magic_bytes|fileTypeFromBuffer|imghdr|magic\.from_buffer)\b/.test(fullCode);
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  const win = (a, b) => lines.slice(Math.max(0, a), Math.min(lines.length, b)).join("\n");

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;

    // 1. UPLOAD_TRUSTS_CLIENT_MIMETYPE
    if (!hasMagicCheck) {
      const mimeM = /\b(?:req\.file|file|upload|part)\.(?:mimetype|content_type|contentType)\b/.exec(code);
      if (mimeM) {
        push("UPLOAD_TRUSTS_CLIENT_MIMETYPE", "HIGH", i, mimeM.index,
          "Upload relies on client-supplied MIME header without inspecting file header magic bytes: attackers can rename HTML/SVG/PHP payloads as image/png.",
          "Inspect leading file bytes with `validateMagicBytes(buffer)` against strict header signatures and reject embedded HTML/script markers.");
      }
    }

    // 2. UPLOAD_UNBOUNDED_FILE_SIZE
    const mulM = /\b(?:multer|busboy|formidable)\s*\(\s*\{/.exec(code);
    const mulEmpty = /\b(?:multer|busboy|formidable)\s*\(\s*\)/.exec(code);
    const fullReadM = /\bawait\s+(?:file\.arrayBuffer|upload\.read)\s*\(\s*\)/.exec(code);
    if ((mulM && !/\b(?:fileSize|maxFileSize|limits)\b/.test(win(i, i + 8)))
      || mulEmpty
      || (fullReadM && !/\bsize\b|\bMAX_BYTES\b/i.test(win(i - 4, i + 3)))) {
      const idx = (mulM || mulEmpty || fullReadM).index;
      push("UPLOAD_UNBOUNDED_FILE_SIZE", "CRITICAL", i, idx,
        "Multipart upload has no byte limit: an attacker can exhaust server RAM or fill the disk with multi-GB uploads.",
        "Set `limits: { fileSize: MAX_UPLOAD_BYTES }` (or check streaming byte count before buffering).");
    }

    // 3. UPLOAD_ORIGINAL_FILENAME_USED
    const origM = /(?:path\.(?:join|resolve)|os\.path\.join|writeFile\w*|createWriteStream|open)\s*\([^\n]*(?:originalname|originalFilename|\.filename)\b/.exec(code);
    if (origM && !/\b(?:randomUUID|uuid4|safeStorageName)\b/.test(code)) {
      push("UPLOAD_ORIGINAL_FILENAME_USED", "CRITICAL", i, origM.index,
        "Client-controlled `originalname` / `.filename` is used directly in disk storage path, enabling traversal (`../`) and file overwrites.",
        "Discard client filenames and store under `crypto.randomUUID()` + server-verified extension.");
    }

    // 4. UPLOAD_STORED_IN_PUBLIC_WEBROOT
    const pubM = /\b(?:dest|uploadDir|UPLOAD_DIR|destination)\s*[:=][^\n]*["'`](?:[^"'`\n]*[\\/])?(?:public|static|wwwroot)(?:[\\/]|["'`])/.exec(code);
    if (pubM) {
      push("UPLOAD_STORED_IN_PUBLIC_WEBROOT", "HIGH", i, pubM.index,
        "Uploaded user files are stored directly under `public/`/`static/` webroot where static servers may execute/render HTML, SVG, or script uploads.",
        "Store uploads outside the webroot and serve downloads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.");
    }

    // 5. UPLOAD_S3_PUBLIC_ACL_OR_INLINE
    const aclM = /\bACL\s*[:=]\s*["']public-read["']/.exec(code) || /["']?Content-Disposition["']?\s*[:=]\s*["']inline\b/i.exec(code);
    if (aclM) {
      push("UPLOAD_S3_PUBLIC_ACL_OR_INLINE", "MEDIUM", i, aclM.index,
        "Public object ACL or `Content-Disposition: inline` renders uploaded content in the browser origin, turning uploads into stored XSS.",
        "Keep S3 buckets private (signed URLs) and force `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`.");
    }
  }

  return findings;
}
