import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { isFailure, normaliseSnippet, verifyFindings } from "../dist/anchor.js";
import { InputError, parseFindings } from "../dist/findings.js";

function makeTree() {
  const root = mkdtempSync(join(tmpdir(), "findingproof-"));
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(
    join(root, "src", "a.js"),
    [
      "export function a() {",
      "  const   x = 1;",
      "  return eval(x);",
      "}",
      "",
    ].join("\n"),
  );
  return root;
}

function finding(overrides) {
  return {
    index: 0,
    file: "src/a.js",
    line: 3,
    snippet: "return eval(x);",
    rule: "code-injection",
    title: "eval use",
    severity: "high",
    ...overrides,
  };
}

test("parse SARIF extracts uri, line, snippet, rule", () => {
  const sarif = JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        results: [
          {
            ruleId: "weak-hash",
            level: "error",
            message: { text: "MD5" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/auth.js" },
                  region: { startLine: 5, snippet: { text: "md5(x)" } },
                },
              },
            ],
          },
        ],
      },
    ],
  });
  const parsed = parseFindings(sarif);
  assert.equal(parsed.format, "sarif");
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.findings[0].file, "src/auth.js");
  assert.equal(parsed.findings[0].line, 5);
  assert.equal(parsed.findings[0].snippet, "md5(x)");
  assert.equal(parsed.findings[0].rule, "weak-hash");
});

test("parse generic array and findings-object shapes", () => {
  const arr = parseFindings(
    JSON.stringify([{ file: "src/a.js", line: 1, snippet: "x" }]),
  );
  assert.equal(arr.format, "generic-json");
  assert.equal(arr.findings[0].line, 1);
  const obj = parseFindings(
    JSON.stringify({ findings: [{ path: "src/b.js", startLine: 2 }] }),
  );
  assert.equal(obj.findings[0].file, "src/b.js");
  assert.equal(obj.findings[0].line, 2);
});

test("malformed input raises InputError", () => {
  assert.throws(() => parseFindings("not json"), InputError);
  assert.throws(() => parseFindings('{"nope": true}'), InputError);
  assert.throws(() => parseFindings('[{"line": 1}]'), InputError);
});

test("VERIFIED when snippet matches cited line", () => {
  const { results } = verifyFindings([finding({})], makeTree());
  assert.equal(results[0].verdict, "VERIFIED");
  assert.equal(results[0].foundLine, 3);
});

test("whitespace normalisation tolerates re-indentation", () => {
  const { results } = verifyFindings(
    [finding({ line: 2, snippet: "const x = 1;" })],
    makeTree(),
  );
  assert.equal(results[0].verdict, "VERIFIED");
  assert.equal(normaliseSnippet("  a\t b \n c "), "a b\nc");
});

test("MOVED reports the new line", () => {
  const { results } = verifyFindings([finding({ line: 1 })], makeTree());
  assert.equal(results[0].verdict, "MOVED");
  assert.equal(results[0].foundLine, 3);
});

test("UNANCHORED when snippet exists nowhere", () => {
  const { results } = verifyFindings(
    [finding({ snippet: "exec(userInput);" })],
    makeTree(),
  );
  assert.equal(results[0].verdict, "UNANCHORED");
});

test("UNANCHORED when file is missing", () => {
  const { results } = verifyFindings(
    [finding({ file: "src/ghost.js" })],
    makeTree(),
  );
  assert.equal(results[0].verdict, "UNANCHORED");
  assert.match(results[0].reason, /does not exist/);
});

test("line past end of file: MOVED if snippet exists, else UNANCHORED", () => {
  const root = makeTree();
  const moved = verifyFindings([finding({ line: 999 })], root);
  assert.equal(moved.results[0].verdict, "MOVED");
  const gone = verifyFindings(
    [finding({ line: 999, snippet: "nope();" })],
    root,
  );
  assert.equal(gone.results[0].verdict, "UNANCHORED");
  assert.match(gone.results[0].reason, /past end of file/);
});

test("WEAK when no snippet, UNANCHORED when line past end without snippet", () => {
  const root = makeTree();
  const weak = verifyFindings([finding({ snippet: null })], root);
  assert.equal(weak.results[0].verdict, "WEAK");
  const past = verifyFindings([finding({ snippet: null, line: 999 })], root);
  assert.equal(past.results[0].verdict, "UNANCHORED");
});

test("WEAK when snippet exists but no line cited", () => {
  const { results } = verifyFindings([finding({ line: null })], makeTree());
  assert.equal(results[0].verdict, "WEAK");
  assert.equal(results[0].foundLine, 3);
});

test("duplicate detection on file + line + rule", () => {
  const { results, summary } = verifyFindings(
    [
      finding({ index: 0 }),
      finding({ index: 1 }),
      finding({ index: 2, rule: "other" }),
    ],
    makeTree(),
  );
  assert.equal(results[1].duplicateOf, 0);
  assert.equal(results[2].duplicateOf, null);
  assert.equal(summary.duplicates, 1);
});

test("path escaping --root is refused, never read", () => {
  const { results } = verifyFindings(
    [finding({ file: "../outside.js" })],
    makeTree(),
  );
  assert.equal(results[0].verdict, "UNANCHORED");
  assert.match(results[0].reason, /escapes/);
});

test("multi-line snippet window matches", () => {
  const { results } = verifyFindings(
    [finding({ line: 2, snippet: "const x = 1;\nreturn eval(x);" })],
    makeTree(),
  );
  assert.equal(results[0].verdict, "VERIFIED");
});

test("fail-on ladder", () => {
  const base = {
    total: 1,
    verified: 1,
    moved: 0,
    unanchored: 0,
    weak: 0,
    duplicates: 0,
  };
  assert.equal(isFailure(base, "any"), false);
  assert.equal(isFailure({ ...base, unanchored: 1 }, "unanchored"), true);
  assert.equal(isFailure({ ...base, moved: 1 }, "unanchored"), false);
  assert.equal(isFailure({ ...base, moved: 1 }, "moved"), true);
  assert.equal(isFailure({ ...base, weak: 1 }, "moved"), false);
  assert.equal(isFailure({ ...base, weak: 1 }, "weak"), true);
  assert.equal(isFailure({ ...base, duplicates: 1 }, "weak"), false);
  assert.equal(isFailure({ ...base, duplicates: 1 }, "any"), true);
});
