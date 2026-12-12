#!/usr/bin/env node
/**
 * findingproof - verify the evidence anchor of machine-readable audit
 * findings (SARIF or generic JSON) against the real working tree.
 * Exit codes: 0 pass, 1 fail under --fail-on policy, 2 usage/input error.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { isFailure, verifyFindings, type FailOn } from "./anchor.js";
import { explainText } from "./explain.js";
import { InputError, parseFindings } from "./findings.js";

const VERSION = "0.1.0";

const HELP = `findingproof ${VERSION} - do your audit findings point at real code?

Usage:
  findingproof check <findings.sarif|findings.json> [--root dir]
                     [--fail-on unanchored|moved|weak|any] [--json]
  findingproof explain [verdicts|sarif|generic|fail-on|limits] [--json]
  findingproof init [--out findings.json] [--json]
  findingproof --help | --version

check verifies every finding's evidence anchor against the working tree:
file exists, line in range, snippet matches. Verdicts: VERIFIED, MOVED
(snippet found at a new line), UNANCHORED, WEAK (no snippet). Duplicates
are flagged. Default --fail-on is moved. Exit 0 pass, 1 fail, 2 error.

No network, no LLM. Anchor verification only - never a security judgement.`;

const SAMPLE = [
  {
    file: "src/auth.js",
    line: 12,
    snippet: "const token = req.headers.authorization;",
    rule: "example-rule",
    title: "Replace this sample with a real finding",
    severity: "high",
  },
];

function fail(message: string, json: boolean, usage?: string): never {
  if (json) {
    const error = usage === undefined ? message : `${message}\n${usage}`;
    console.log(JSON.stringify({ ok: false, error }, null, 2));
  } else {
    console.error(`error: ${message}`);
    if (usage !== undefined) console.error(usage);
  }
  process.exit(2);
}

const CHECK_USAGE =
  "usage: findingproof check <findings.sarif|findings.json> [--root dir] [--fail-on unanchored|moved|weak|any] [--json]";
const EXPLAIN_USAGE =
  "usage: findingproof explain [verdicts|sarif|generic|fail-on|limits] [--json]";
const INIT_USAGE = "usage: findingproof init [--out findings.json] [--json]";

interface CheckArgs {
  file: string;
  root: string;
  failOn: FailOn;
  json: boolean;
}

function parseCheckArgs(args: string[]): CheckArgs {
  let file: string | null = null;
  let root = ".";
  let failOn: FailOn = "moved";
  let json = args.includes("--json");
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    if (arg === "--json") {
      json = true;
    } else if (arg === "--root") {
      const value = args[i + 1];
      if (value === undefined || value.startsWith("--")) {
        fail("--root needs a directory", json, CHECK_USAGE);
      }
      root = value as string;
      i += 1;
    } else if (arg === "--fail-on") {
      const value = args[i + 1] ?? "";
      if (
        value !== "unanchored" &&
        value !== "moved" &&
        value !== "weak" &&
        value !== "any"
      ) {
        fail(
          "--fail-on must be unanchored, moved, weak or any",
          json,
          CHECK_USAGE,
        );
      }
      failOn = value as FailOn;
      i += 1;
    } else if (arg.startsWith("--")) {
      fail(`unknown option ${arg}`, json, CHECK_USAGE);
    } else if (file === null) {
      file = arg;
    } else {
      fail(`unexpected argument ${arg}`, json, CHECK_USAGE);
    }
  }
  if (file === null) fail("check needs a findings file", json, CHECK_USAGE);
  return { file: file as string, root, failOn, json };
}

function runCheck(args: string[]): void {
  const { file, root, failOn, json } = parseCheckArgs(args);
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    fail(`cannot read findings file ${file}`, json);
  }
  let parsed;
  try {
    parsed = parseFindings(text as string);
  } catch (err) {
    if (err instanceof InputError) fail(err.message, json);
    throw err;
  }
  const { results, summary } = verifyFindings(parsed.findings, root);
  const failed = isFailure(summary, failOn);
  const verdict = failed ? "FAIL" : "PASS";

  if (json) {
    console.log(
      JSON.stringify(
        {
          tool: "findingproof",
          version: VERSION,
          input: file,
          format: parsed.format,
          root,
          failOn,
          verdict,
          summary,
          findings: results.map((r) => ({
            index: r.index,
            file: r.file,
            line: r.line,
            foundLine: r.foundLine,
            rule: r.rule,
            title: r.title,
            severity: r.severity,
            verdict: r.verdict,
            reason: r.reason,
            duplicateOf: r.duplicateOf,
          })),
        },
        null,
        2,
      ),
    );
  } else {
    console.log(
      `findingproof check ${file} (${parsed.format}, root=${root}, fail-on=${failOn})`,
    );
    for (const r of results) {
      const at = r.line === null ? r.file : `${r.file}:${r.line}`;
      const dup =
        r.duplicateOf === null ? "" : ` [duplicate of #${r.duplicateOf}]`;
      const moved = r.verdict === "MOVED" ? ` -> line ${r.foundLine}` : "";
      console.log(
        `[${r.verdict}] #${r.index} ${at}${moved} ${r.rule} - ${r.title}${dup}`,
      );
      if (r.verdict !== "VERIFIED") {
        console.log(`    ${r.reason}`);
      }
    }
    console.log(
      `summary: ${summary.total} finding(s): ${summary.verified} verified, ${summary.moved} moved, ${summary.unanchored} unanchored, ${summary.weak} weak, ${summary.duplicates} duplicate(s)`,
    );
    console.log(`verdict: [${verdict}]`);
  }
  process.exit(failed ? 1 : 0);
}

function runExplain(args: string[]): void {
  const json = args.includes("--json");
  let topic: string | undefined;
  for (const arg of args) {
    if (arg === "--json") continue;
    if (arg.startsWith("--")) {
      fail(`unknown option ${arg}`, json, EXPLAIN_USAGE);
    }
    if (topic !== undefined) {
      fail(`unexpected argument ${arg}`, json, EXPLAIN_USAGE);
    }
    topic = arg;
  }
  const text = explainText(topic);
  if (text === null) {
    fail(`unknown explain topic ${topic}`, json, EXPLAIN_USAGE);
  }
  if (json) {
    console.log(JSON.stringify({ topic: topic ?? null, text }, null, 2));
  } else {
    console.log(text);
  }
}

function runInit(args: string[]): void {
  const json = args.includes("--json");
  let out: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    if (arg === "--json") continue;
    if (arg === "--out") {
      if (out !== undefined) {
        fail("--out given more than once", json, INIT_USAGE);
      }
      const value = args[i + 1];
      if (value === undefined || value.startsWith("--")) {
        fail("--out needs a file path", json, INIT_USAGE);
      }
      out = value;
      i += 1;
      continue;
    }
    if (arg.startsWith("--")) {
      fail(`unknown option ${arg}`, json, INIT_USAGE);
    }
    fail(`unexpected argument ${arg}`, json, INIT_USAGE);
  }
  const body = JSON.stringify(SAMPLE, null, 2) + "\n";
  if (out === undefined) {
    if (json) {
      console.log(JSON.stringify({ sample: SAMPLE }, null, 2));
    } else {
      process.stdout.write(body);
    }
    return;
  }
  if (existsSync(out)) {
    fail(`${out} already exists; refusing to overwrite`, json);
  }
  writeFileSync(out, body);
  if (json) {
    console.log(JSON.stringify({ written: out, findings: 1 }, null, 2));
  } else {
    console.log(`wrote sample findings to ${out}`);
  }
}

function main(): void {
  const [command, ...rest] = process.argv.slice(2);
  if (command === undefined || command === "--help" || command === "-h") {
    if (rest.includes("--json")) {
      console.log(JSON.stringify({ help: HELP }, null, 2));
    } else {
      console.log(HELP);
    }
    return;
  }
  if (command === "--version" || command === "-v") {
    if (rest.includes("--json")) {
      console.log(JSON.stringify({ version: VERSION }, null, 2));
    } else {
      console.log(VERSION);
    }
    return;
  }
  if (command === "check") return runCheck(rest);
  if (command === "explain") return runExplain(rest);
  if (command === "init") return runInit(rest);
  fail(`unknown command ${command} (try --help)`, rest.includes("--json"));
}

main();
