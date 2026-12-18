import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches all 5 file upload security vulnerabilities", () => {
  const dirty = `
const upload = multer({ dest: "public/uploads" });
app.post("/upload", upload.single("avatar"), async (req, res) => {
  if (req.file.mimetype !== "image/png") return res.status(400).end();
  fs.writeFileSync(path.join(DIR, req.file.originalname), req.file.buffer);
  await s3.putObject({ Bucket: "b", Key: "k", ACL: "public-read", Body: req.file.buffer });
  res.end("ok");
});
`;
  const rules = new Set(scanText(dirty, "src/upload.ts").map((f) => f.ruleId));
  for (const r of [
    "UPLOAD_STORED_IN_PUBLIC_WEBROOT",
    "UPLOAD_UNBOUNDED_FILE_SIZE",
    "UPLOAD_TRUSTS_CLIENT_MIMETYPE",
    "UPLOAD_ORIGINAL_FILENAME_USED",
    "UPLOAD_S3_PUBLIC_ACL_OR_INLINE",
  ]) {
    assert.ok(rules.has(r), r);
  }
});

test("Magic-byte validator recognizes real PNG, rejects polyglots and passes self-audit", async () => {
  assert.equal(generate({ input: "types=svg maxMb=5" }).ok, false);
  const res = generate({ input: "types=png,jpeg,pdf,webp maxMb=5" });
  assert.equal(res.ok, true);
  assert.equal(scanText(res.js, "upload-guard.mjs").length, 0);
  assert.equal(scanText(res.py, "upload_guard.py").length, 0);

  const mod = await import("data:text/javascript," + encodeURIComponent(res.js));
  const realPng = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
  assert.deepEqual(mod.validateMagicBytes(realPng), { ok: true, ext: "png", mime: "image/png" });
  assert.equal(mod.validateMagicBytes(Buffer.from("<html><script>alert(1)</script>")).ok, false);
  assert.match(mod.safeStorageName("png"), /^[0-9a-f-]+\.png$/);
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-upload-shield/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-upload-shield/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
