// Lokale Näherung für den Policy-Validator (Spike S2).
//
// Parst den YAML-Korpus mit Bun, normalisiert die Kurzformen für Volumes und ruft
// policycheck.py auf. Die echte Auflösung durch `docker compose config` ersetzt dieser
// Test nicht; sie läuft mit spikes/s2-policy/run.sh auf einer VM mit Docker.
// Fälle mit `extends` und `include` werden lokal übersprungen.

import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const root = resolve(import.meta.dir, "../..");
const corpus = join(root, "test/compose-corpus");
const checker = join(import.meta.dir, "policycheck.py");
const manifest = JSON.parse(readFileSync(join(corpus, "manifest.json"), "utf8"));
const tmp = mkdtempSync(join(tmpdir(), "aiploy-s2-"));

function normalizeVolumes(list) {
  if (!Array.isArray(list)) return list;
  return list.map((entry) => {
    if (typeof entry !== "string") return entry;
    if (entry.startsWith("//./pipe/")) {
      const [source, target] = entry.split(":");
      return { type: "npipe", source, target };
    }
    const parts = entry.split(":");
    const source = parts[0];
    const target = parts[1] ?? "";
    const options = parts[2] ?? "";
    const isBind = source.startsWith("/") || source.startsWith(".") || source.startsWith("~");
    return { type: isBind ? "bind" : "volume", source, target, read_only: options.split(",").includes("ro") };
  });
}

function normalize(cfg) {
  if (cfg && typeof cfg === "object" && cfg.services && typeof cfg.services === "object") {
    for (const service of Object.values(cfg.services)) {
      if (service && typeof service === "object") service.volumes = normalizeVolumes(service.volumes);
    }
  }
  return cfg;
}

function run(file, dir) {
  let parsed;
  try {
    parsed = Bun.YAML.parse(readFileSync(file, "utf8"));
  } catch (error) {
    return { status: "parse_error", detail: String(error.message ?? error) };
  }
  const json = join(tmp, "resolved.json");
  writeFileSync(json, JSON.stringify(normalize(parsed)));
  const proc = Bun.spawnSync(["python3", checker, "--repo-root", dir, json]);
  const out = proc.stdout.toString();
  if (proc.exitCode === 2) return { status: "checker_error", detail: out };
  const violations = JSON.parse(out).violations;
  return { status: proc.exitCode === 0 ? "clean" : "violations", rules: violations.map((v) => v.rule), violations };
}

let pass = 0;
let fail = 0;
let skip = 0;
const skipSet = new Set(manifest.local_skip);

for (const [name, rule] of Object.entries(manifest.malicious)) {
  if (skipSet.has(name)) {
    console.log(`SKIP  malicious/${name} (nur mit Compose-Resolver prüfbar)`);
    skip++;
    continue;
  }
  const result = run(join(corpus, "malicious", name), join(corpus, "malicious"));
  if (result.status === "violations" && result.rules.includes(rule)) {
    console.log(`PASS  malicious/${name} → ${rule}`);
    pass++;
  } else {
    console.log(`FAIL  malicious/${name}: erwartet ${rule}, erhalten ${result.status} ${JSON.stringify(result.rules ?? result.detail)}`);
    fail++;
  }
}

for (const name of manifest.benign) {
  const result = run(join(corpus, "benign", name), join(corpus, "benign"));
  if (result.status === "clean") {
    console.log(`PASS  benign/${name}`);
    pass++;
  } else {
    console.log(`FAIL  benign/${name}: ${JSON.stringify(result.violations ?? result.detail)}`);
    fail++;
  }
}

console.log(`\nS2 lokal: ${pass} bestanden, ${fail} fehlgeschlagen, ${skip} übersprungen`);
process.exit(fail === 0 ? 0 : 1);
