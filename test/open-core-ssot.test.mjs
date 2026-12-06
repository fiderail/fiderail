import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { FIDERAIL_MANIFEST, getPrimaryAssetContract } from "@fiderail/spec";
import * as corePkg from "@fiderail/core";
import * as guardPkg from "@fiderail/guard";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

function readRootFile(relPath) {
  return fs.readFileSync(path.join(ROOT_DIR, relPath), "utf8");
}

function collectAllFiles() {
  const roots = [
    ".github",
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "TRADEMARK.md",
    "NOTICE",
    "LICENSE",
    "package.json",
    "tsconfig.json",
    "tsconfig.base.json",
    "spec",
    "docs",
    "packages",
    "apps",
    "sdks",
    "examples",
    "test",
  ];
  const out = [];
  const skipDirs = new Set(["node_modules", "dist", ".git", "__pycache__"]);

  function walk(rel) {
    const abs = path.join(ROOT_DIR, rel);
    if (!fs.existsSync(abs)) return;
    const st = fs.statSync(abs);
    if (st.isDirectory()) {
      for (const entry of fs.readdirSync(abs)) {
        if (skipDirs.has(entry) || entry.endsWith(".egg-info")) continue;
        walk(path.join(rel, entry));
      }
      return;
    }
    if (rel.endsWith(".tsbuildinfo") || rel.endsWith(".db")) return;
    out.push(rel);
  }

  for (const r of roots) walk(r);
  return out;
}

test("Open-Core SSOT manifest equals @fiderail/spec and omits proprietary scoring weights", () => {
  const jsonManifest = JSON.parse(readRootFile("spec/fiderail.manifest.json"));
  assert.deepEqual(FIDERAIL_MANIFEST, jsonManifest);
  assert.ok(/^\d+\.\d+\.\d+$/.test(jsonManifest.project.currentRelease));
  assert.equal(jsonManifest.project.license, "Apache-2.0");
  assert.equal(jsonManifest.architecture.controlPlaneModel, "HYBRID_EDGE_CLOUD");
  assert.equal(jsonManifest.scoring.deploymentModel, "PROPRIETARY_CLOUD_VERIFIABLE_OUTPUT");
  assert.equal(jsonManifest.scoring.legacyBaseline, undefined);
  assert.equal(jsonManifest.scoring.activeModel.halfLifeDays, undefined);
  assert.equal(jsonManifest.scoring.activeModel.maturityCaps, undefined);
  assert.equal(jsonManifest.scoring.activeModel.payerWeights, undefined);
  assert.equal(jsonManifest.scoring.activeModel.positiveWeights, undefined);
  assert.equal(jsonManifest.scoring.activeModel.penalties, undefined);

  assert.equal(jsonManifest.networkBoundary.maxChains, 4);
  assert.equal(jsonManifest.networkBoundary.maxAssetsPerChain, 2);
  assert.equal(jsonManifest.networkBoundary.maxTotalAssets, 8);
  assert.ok(getPrimaryAssetContract("base"));
  assert.ok(getPrimaryAssetContract("solana"));
});

test("Runtime purity and Open-Core boundary: zero node:* in pure packages and zero scoring code in public exports", () => {
  for (const relDir of ["packages/spec/dist", "packages/zk-types/dist", "packages/core/dist"]) {
    const absDir = path.join(ROOT_DIR, relDir);
    const files = fs.readdirSync(absDir).filter((f) => f.endsWith(".js"));
    assert.ok(files.length > 0);
    for (const f of files) {
      const code = fs.readFileSync(path.join(absDir, f), "utf8");
      assert.ok(!/from\s+["']node:/.test(code), `${relDir}/${f} must not import node:*`);
    }
  }
  assert.equal(corePkg.createTrustEngine, undefined);
  assert.equal(corePkg.DEFAULT_TRUST_SCORER, undefined);
  assert.equal(guardPkg.createTrustEngine, undefined);
  assert.equal(guardPkg.DEFAULT_TRUST_SCORER, undefined);

  const expectedVersion = FIDERAIL_MANIFEST.project.currentRelease;
  for (const pkgPath of [
    "package.json",
    "packages/spec/package.json",
    "packages/zk-types/package.json",
    "packages/core/package.json",
    "packages/guard/package.json",
    "packages/seller/package.json",
    "apps/mcp/package.json",
    "apps/cli/package.json",
  ]) {
    const pkg = JSON.parse(readRootFile(pkgPath));
    assert.equal(pkg.version, expectedVersion, `${pkgPath} version mismatch`);
    assert.equal(pkg.license, "Apache-2.0", `${pkgPath} license must be Apache-2.0`);
    for (const [dep, ver] of Object.entries(pkg.dependencies || {})) {
      if (dep.startsWith("@fiderail/")) {
        assert.equal(ver, expectedVersion, `${pkgPath} dep ${dep} mismatch`);
      }
    }
  }

  const cliPkg = JSON.parse(readRootFile("apps/cli/package.json"));
  assert.equal(cliPkg.bin?.fiderail, "dist/cli.js");
  assert.equal(cliPkg.dependencies?.["@fiderail/db"], undefined);
  assert.equal(cliPkg.dependencies?.["@fiderail/trust-engine"], undefined);

  const pyToml = readRootFile("sdks/python/pyproject.toml");
  assert.ok(pyToml.includes(`version = "${expectedVersion}"`));
  assert.ok(pyToml.includes('license = "Apache-2.0"'));
  assert.ok(pyToml.includes('fiderail = "fiderail.cli:main"'));
  const readmeMd = readRootFile("README.md");
  assert.ok(readmeMd.includes("npx -y @fiderail/cli install"));
  assert.ok(readmeMd.includes("pipx run fiderail install"));
  const pySpec = readRootFile("sdks/python/fiderail/spec.py");
  assert.ok(pySpec.includes(`SDK_VERSION = "${expectedVersion}"`));
});

test("Public Open-Core hygiene: zero CJK, strictly 2 public emails, and zero private/legacy leaks", () => {
  const cjkRe = /[\u4e00-\u9fff\u3400-\u4dbf\u3000-\u303f\uff00-\uffef]/;
  const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  const allowedEmails = new Set(["founder@fiderail.com", "security@fiderail.com"]);
  const forbiddenPatterns = [
    /@fiderail\/trust-engine/,
    /@fiderail\/db/,
    /@fiderail\/indexer/,
    /@fiderail\/api/,
    /fiderail-cloud/i,
    /cloud\//,
    /halfLifeDays/,
    /under24hMaxScore/,
    /isolatedPayerWeight/,
    /scoreCap/,
    /\b2\.3\.[0-9]\b/,
    /MIT License/,
    /\b3\.0\.0\b/,
    /\bzkTLS\b/i,
    /\bTLSNotary\b/i,
    /\bNoir\b/,
    /\bUltraHonk\b/i,
    /\broadmap\b/i,
    /\bOption[-_ ]?C\b/i,
    /\bHYBRID_C\b/,
  ];

  const files = collectAllFiles();
  assert.ok(files.length >= 30);

  for (const rel of files) {
    const text = readRootFile(rel);
    assert.ok(!cjkRe.test(text), `CJK character found in ${rel}`);
    const foundEmails = text.match(emailRe) || [];
    for (const email of foundEmails) {
      assert.ok(allowedEmails.has(email.toLowerCase()), `Unauthorized email ${email} in ${rel}`);
    }
    if (rel === "test/open-core-ssot.test.mjs") continue;
    for (const re of forbiddenPatterns) {
      assert.ok(!re.test(text), `Forbidden pattern ${re} found in ${rel}`);
    }
  }
});
