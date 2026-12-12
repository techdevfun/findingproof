import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const ROOT = new URL("..", import.meta.url).pathname;

function run(args) {
  const res = spawnSync("node", [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

test("clean generic findings pass with exit 0", () => {
  const res = run([
    "check",
    "examples/findings-clean.json",
    "--root",
    "examples/app",
  ]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /2 verified/);
  assert.match(res.stdout, /verdict: \[PASS\]/);
});

test("stale findings fail with exit 1 and name every verdict", () => {
  const res = run([
    "check",
    "examples/findings-stale.json",
    "--root",
    "examples/app",
  ]);
  assert.equal(res.status, 1);
  assert.match(res.stdout, /\[MOVED\].*-> line 3/);
  assert.match(res.stdout, /\[UNANCHORED\].*src\/payments\.js:88/);
  assert.match(res.stdout, /\[WEAK\]/);
  assert.match(res.stdout, /duplicate of #0/);
  assert.match(res.stdout, /verdict: \[FAIL\]/);
});

test("SARIF example passes", () => {
  const res = run([
    "check",
    "examples/results.sarif",
    "--root",
    "examples/app",
  ]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /sarif/);
});

test("--json shape carries summary and per-finding verdicts", () => {
  const res = run([
    "check",
    "examples/findings-stale.json",
    "--root",
    "examples/app",
    "--json",
  ]);
  assert.equal(res.status, 1);
  const data = JSON.parse(res.stdout);
  assert.equal(data.verdict, "FAIL");
  assert.equal(data.format, "generic-json");
  assert.equal(data.summary.total, 5);
  assert.equal(data.summary.moved, 1);
  assert.equal(data.summary.unanchored, 1);
  assert.equal(data.summary.weak, 1);
  assert.equal(data.summary.duplicates, 1);
  assert.equal(data.findings[2].foundLine, 3);
});

test("--fail-on unanchored tolerates MOVED but not UNANCHORED", () => {
  const dir = mkdtempSync(join(tmpdir(), "findingproof-e2e-"));
  const movedOnly = join(dir, "moved.json");
  writeFileSync(
    movedOnly,
    JSON.stringify([
      {
        file: "src/db.js",
        line: 7,
        snippet:
          'const query = "SELECT * FROM users WHERE name = \'" + name + "\'";',
        rule: "sql-injection",
        title: "moved",
      },
    ]),
  );
  const strict = run(["check", movedOnly, "--root", "examples/app"]);
  assert.equal(strict.status, 1);
  const lax = run([
    "check",
    movedOnly,
    "--root",
    "examples/app",
    "--fail-on",
    "unanchored",
  ]);
  assert.equal(lax.status, 0);
});

test("--fail-on any fails on duplicates alone", () => {
  const dir = mkdtempSync(join(tmpdir(), "findingproof-e2e-"));
  const dup = join(dir, "dup.json");
  const entry = {
    file: "src/auth.js",
    line: 5,
    snippet: 'return createHash("md5").update(password).digest("hex");',
    rule: "weak-hash",
    title: "md5",
  };
  writeFileSync(dup, JSON.stringify([entry, entry]));
  assert.equal(run(["check", dup, "--root", "examples/app"]).status, 0);
  assert.equal(
    run(["check", dup, "--root", "examples/app", "--fail-on", "any"]).status,
    1,
  );
});

test("usage and input errors exit 2", () => {
  assert.equal(run(["check"]).status, 2);
  assert.equal(run(["check", "no-such-file.json"]).status, 2);
  assert.equal(run(["bogus-command"]).status, 2);
  assert.equal(
    run(["check", "examples/findings-clean.json", "--fail-on", "nope"]).status,
    2,
  );
  const dir = mkdtempSync(join(tmpdir(), "findingproof-e2e-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, "{not json");
  assert.equal(run(["check", bad]).status, 2);
});

test("explain and init work, including --json", () => {
  const explain = run(["explain", "verdicts"]);
  assert.equal(explain.status, 0);
  assert.match(explain.stdout, /UNANCHORED/);
  const explainJson = JSON.parse(run(["explain", "limits", "--json"]).stdout);
  assert.match(explainJson.text, /Anchor verification only/);
  assert.equal(run(["explain", "nope"]).status, 2);
  const init = JSON.parse(run(["init"]).stdout);
  assert.equal(init[0].file, "src/auth.js");
});

test("structurally malformed SARIF exits 2, empty results passes", () => {
  const dir = mkdtempSync(join(tmpdir(), "findingproof-e2e-"));
  const malformed = [
    '{"runs":[{"results":"not-an-array"}]}',
    '{"runs":[{}]}',
    '{"runs":[{"results":[42,null,"x"]}]}',
  ];
  malformed.forEach((text, i) => {
    const file = join(dir, `bad-${i}.sarif`);
    writeFileSync(file, text);
    const res = run(["check", file, "--root", "examples/app"]);
    assert.equal(res.status, 2, text);
    assert.match(res.stderr, /SARIF/);
  });
  const empty = join(dir, "empty.sarif");
  writeFileSync(empty, '{"runs":[{"results":[]}]}');
  const ok = run(["check", empty, "--root", "examples/app"]);
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /0 finding\(s\)/);
  assert.match(ok.stdout, /verdict: \[PASS\]/);
});

test("init and explain reject unknown flags and missing values", () => {
  const cases = [
    ["init", "--bogus-flag"],
    ["init", "--out"],
    ["init", "--out", "--json"],
    ["init", "extra"],
    ["explain", "verdicts", "extra"],
    ["explain", "--bogus-flag"],
    ["check", "examples/findings-clean.json", "--root"],
    ["check", "examples/findings-clean.json", "--root", "--json"],
  ];
  for (const args of cases) {
    const res = run(args);
    assert.equal(res.status, 2, args.join(" "));
    assert.match(res.stderr + res.stdout, /usage: findingproof/);
  }
});

test("init --out writes once and refuses to overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "findingproof-e2e-"));
  const out = join(dir, "findings.json");
  execFileSync("node", [CLI, "init", "--out", out], { cwd: ROOT });
  assert.equal(run(["init", "--out", out]).status, 2);
});
