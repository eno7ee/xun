import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { readConfig } from "./frontends/config.ts";
import { readChecks } from "./frontends/spec.ts";
import { stateRules } from "./ir.ts";
import { TLC_TOOL } from "./run.ts";

const runnerDir = import.meta.dirname;
const root = path.resolve(runnerDir, "../..");
const tlaDir = path.join(root, "tla");
const jar = path.join(tlaDir, "tools/tla2tools.jar");
const worker = path.join(runnerDir, "worker.ts");
const outBase = path.join(tlaDir, "out");

type Arm = {
  name: string;
  spec: string;
  config: string;
  view: string;
  expected: 0 | 1;
};

type ArmResult = {
  name: string;
  expected: 0 | 1;
  exit: number | null;
  ok: boolean;
  rules: number;
  holds: number;
  broken: number;
  notChecked: number;
  states: number | null;
  dir: string;
  report: string | null;
  failures?: string[];
};

const arms: Arm[] = [
  {
    name: "m1-good",
    spec: "m1/XudpRegistry.tla",
    config: "m1/XudpRegistry.cfg",
    view: "m1/view.mjs",
    expected: 0,
  },
  {
    name: "m3-good",
    spec: "m3/VisionFilter.tla",
    config: "m3/VisionFilter.cfg",
    view: "m3/view.mjs",
    expected: 0,
  },
  {
    name: "m1-Broken",
    spec: "m1/XudpRegistry.tla",
    config: "m1/XudpRegistryBroken.cfg",
    view: "m1/view.mjs",
    expected: 1,
  },
  {
    name: "m3-Broken",
    spec: "m3/VisionFilter.tla",
    config: "m3/VisionFilterBroken.cfg",
    view: "m3/view.mjs",
    expected: 1,
  },
];

const relative = (file: string) => path.relative(root, file).split(path.sep).join("/");
const pinnedSha256 = /checksum=sha256:([0-9a-f]{64})/.exec(TLC_TOOL)?.[1];

function verifyJar() {
  if (!fs.existsSync(jar)) throw new Error(`missing ${relative(jar)}`);
  if (!pinnedSha256) throw new Error("TLC_TOOL has no sha256 checksum");
  const actual = createHash("sha256").update(fs.readFileSync(jar)).digest("hex");
  if (actual !== pinnedSha256)
    throw new Error(`sha256 mismatch for ${relative(jar)}: expected ${pinnedSha256}, got ${actual}`);
}

function declaredRules(configFile: string) {
  const config = readConfig({ file: configFile, text: fs.readFileSync(configFile, "utf8") });
  const checks = readChecks({ configFile, config });
  const spec = { module: path.basename(configFile, ".cfg"), variables: [], ...checks };
  return [...stateRules(spec).map((rule) => rule.name), ...checks.properties];
}

function listAfter(report: string, heading: string) {
  const match = report.match(new RegExp(`^## ${heading}\\s*\\n([^\\n]*)`, "m"));
  return match
    ? match[1]
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean)
    : [];
}

function repeated(names: string[]) {
  return [...new Set(names.filter((name, index) => names.indexOf(name) !== index))];
}

function analyzeReport(report: string, expectedRules: string[], expectedExit: 0 | 1) {
  const broken = [...report.matchAll(/^## (.+) breaks\s*$/gm)].map((m) => m[1].trim());
  const holds = listAfter(report, "Rules that hold");
  const notChecked = listAfter(report, "Rules not checked");
  const stateMatch = report.match(/^TLC reached ([\d,]+) states/m);
  const states = stateMatch ? Number(stateMatch[1].replaceAll(",", "")) : null;
  const failures: string[] = [];

  if (states === null) failures.push("missing state count");
  if (/\bnot checked\b/i.test(report)) failures.push("report contains not-checked rules");
  if (/^## TLC stopped\s*$/m.test(report)) failures.push("report says TLC stopped");

  const duplicateRules = repeated([...holds, ...broken]);
  if (duplicateRules.length) failures.push(`duplicate rules: ${duplicateRules.join(",")}`);
  const overlap = holds.filter((name) => broken.includes(name));
  if (overlap.length) failures.push(`rules both broken and holding: ${overlap.join(",")}`);

  const accounted = new Set([...holds, ...broken]);
  const declared = new Set(expectedRules);
  const missing = expectedRules.filter((name) => !accounted.has(name));
  const extra = [...accounted].filter((name) => !declared.has(name));
  if (missing.length) failures.push(`missing rules: ${missing.join(",")}`);
  if (extra.length) failures.push(`unexpected rules: ${extra.join(",")}`);

  if (expectedExit === 0) {
    if (broken.length) failures.push(`good arm broke: ${broken.join(",")}`);
    const notHolding = expectedRules.filter((name) => !holds.includes(name));
    if (notHolding.length) failures.push(`rules not holding: ${notHolding.join(",")}`);
  } else if (!broken.length) {
    failures.push("Broken arm reported no broken rule");
  }

  return { holds, broken, notChecked, states, failures };
}

function runArm(arm: Arm): ArmResult {
  const stage = fs.mkdtempSync(path.join(outBase, `${arm.name}.`));
  const config = path.join(tlaDir, arm.config);
  const expectedRules = declaredRules(config);
  const child = spawnSync(
    process.execPath,
    [worker, stage, path.join(tlaDir, arm.spec), config, path.join(tlaDir, arm.view)],
    {
      cwd: root,
      env: { ...process.env, TLA2TOOLS: jar },
      encoding: "utf8",
      maxBuffer: 1 << 30,
    },
  );
  const exit = child.status;
  const failures: string[] = [];
  if (child.error) failures.push(`spawn failed: ${child.error.message}`);
  else if (child.signal) failures.push(`worker killed by ${child.signal}`);
  if (exit !== arm.expected) failures.push(`exit ${exit} != expected ${arm.expected}`);
  if (exit === 2) {
    const detail = String(child.stderr || child.stdout || "").trim().split("\n").at(-1);
    failures.push(`tool error: ${detail}`);
  }

  const reportFile = path.join(stage, "done", "report.md");
  let report: string | null = null;
  let analyzed = {
    holds: [] as string[],
    broken: [] as string[],
    notChecked: [] as string[],
    states: null as number | null,
    failures: [] as string[],
  };
  if (fs.existsSync(reportFile)) {
    report = relative(reportFile);
    analyzed = analyzeReport(fs.readFileSync(reportFile, "utf8"), expectedRules, arm.expected);
    failures.push(...analyzed.failures);
    const tlcFile = path.join(stage, "done", "tlc.out");
    if (!fs.existsSync(tlcFile) || fs.statSync(tlcFile).size === 0)
      failures.push("missing done/tlc.out");
  } else {
    failures.push("missing done/report.md");
  }

  return {
    name: arm.name,
    expected: arm.expected,
    exit,
    ok: failures.length === 0,
    rules: expectedRules.length,
    holds: analyzed.holds.length,
    broken: analyzed.broken.length,
    notChecked: analyzed.notChecked.length,
    states: analyzed.states,
    dir: relative(stage),
    report,
    ...(failures.length ? { failures } : {}),
  };
}

function main() {
  try {
    verifyJar();
    fs.mkdirSync(outBase, { recursive: true });
    const results = arms.map(runArm);
    const ok = results.every((result) => result.ok);
    const toolFailure = !ok && results.some((result) => result.exit === null || result.exit === 2);
    const code = ok ? 0 : toolFailure ? 2 : 1;
    process.stdout.write(`${JSON.stringify({ ok, exit: code, arms: results })}\n`);
    process.exit(code);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stdout.write(`${JSON.stringify({ ok: false, exit: 2, error: message })}\n`);
    process.exit(2);
  }
}

main();
