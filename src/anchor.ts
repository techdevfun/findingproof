/**
 * Anchor verification: check each finding's cited evidence against the real
 * working tree. This module never judges whether a finding is a true
 * security issue. It only answers: is the evidence where the finding says?
 */
import { readFileSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import type { Finding } from "./findings.js";

export type Verdict = "VERIFIED" | "MOVED" | "UNANCHORED" | "WEAK";

export interface AnchoredFinding extends Finding {
  verdict: Verdict;
  reason: string;
  foundLine: number | null;
  duplicateOf: number | null;
}

export interface AnchorSummary {
  total: number;
  verified: number;
  moved: number;
  unanchored: number;
  weak: number;
  duplicates: number;
}

/** Collapse all whitespace runs so re-indentation does not break a match. */
export function normaliseSnippet(text: string): string {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim().replace(/\s+/g, " "))
    .filter((line) => line !== "")
    .join("\n");
}

function snippetLineCount(snippet: string): number {
  return normaliseSnippet(snippet).split("\n").length;
}

/**
 * Does the normalised snippet match the file window starting at startIdx
 * (0-based)? A single-line snippet also matches as a substring of the line,
 * because scanners often quote only the interesting fragment.
 */
function matchesAt(
  lines: string[],
  startIdx: number,
  snippet: string,
): boolean {
  const wanted = normaliseSnippet(snippet);
  if (wanted === "") return false;
  const count = snippetLineCount(snippet);
  if (startIdx < 0 || startIdx + count > lines.length) return false;
  const window = normaliseSnippet(
    lines.slice(startIdx, startIdx + count).join("\n"),
  );
  if (window === wanted) return true;
  if (count === 1) {
    const line = normaliseSnippet(lines[startIdx] ?? "");
    return line.includes(wanted);
  }
  return false;
}

/** First 1-based line where the snippet matches, or null. */
function findSnippet(lines: string[], snippet: string): number | null {
  for (let i = 0; i < lines.length; i += 1) {
    if (matchesAt(lines, i, snippet)) return i + 1;
  }
  return null;
}

type FileLoad = { ok: true; lines: string[] } | { ok: false; reason: string };

function loadCitedFile(root: string, cited: string): FileLoad {
  if (cited === "") {
    return { ok: false, reason: "finding cites no file" };
  }
  const rootAbs = resolve(root);
  const target = isAbsolute(cited)
    ? resolve(cited)
    : resolve(join(rootAbs, cited));
  const rel = relative(rootAbs, target);
  if (rel.startsWith(".." + sep) || rel === ".." || isAbsolute(rel)) {
    return {
      ok: false,
      reason: "cited path escapes the --root directory; not read",
    };
  }
  let stat;
  try {
    stat = statSync(target);
  } catch {
    return { ok: false, reason: "cited file does not exist" };
  }
  if (!stat.isFile()) {
    return { ok: false, reason: "cited path is not a file" };
  }
  const text = readFileSync(target, "utf8");
  const lines = text.split(/\r?\n/);
  // A trailing newline produces a phantom empty last line; drop it so line
  // numbers match editors.
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  return { ok: true, lines };
}

export function verifyFindings(
  findings: Finding[],
  root: string,
): { results: AnchoredFinding[]; summary: AnchorSummary } {
  const cache = new Map<string, FileLoad>();
  const seen = new Map<string, number>();
  const results: AnchoredFinding[] = [];

  for (const finding of findings) {
    let load = cache.get(finding.file);
    if (load === undefined) {
      load = loadCitedFile(root, finding.file);
      cache.set(finding.file, load);
    }

    let verdict: Verdict;
    let reason: string;
    let foundLine: number | null = null;

    if (!load.ok) {
      verdict = "UNANCHORED";
      reason = load.reason;
    } else if (finding.snippet === null) {
      if (finding.line === null) {
        verdict = "WEAK";
        reason = "file exists but finding cites no line and no snippet";
      } else if (finding.line > load.lines.length) {
        verdict = "UNANCHORED";
        reason = `cited line ${finding.line} is past end of file (${load.lines.length} lines) and no snippet to search for`;
      } else {
        verdict = "WEAK";
        reason = "file and line exist but no snippet to verify";
        foundLine = finding.line;
      }
    } else if (
      finding.line !== null &&
      matchesAt(load.lines, finding.line - 1, finding.snippet)
    ) {
      verdict = "VERIFIED";
      reason = "snippet matches the cited line";
      foundLine = finding.line;
    } else {
      const elsewhere = findSnippet(load.lines, finding.snippet);
      if (elsewhere !== null && finding.line !== null) {
        verdict = "MOVED";
        reason = `snippet not at cited line ${finding.line}; found at line ${elsewhere}`;
        foundLine = elsewhere;
      } else if (elsewhere !== null) {
        verdict = "WEAK";
        reason = `finding cites no line; snippet found at line ${elsewhere}`;
        foundLine = elsewhere;
      } else {
        verdict = "UNANCHORED";
        reason =
          finding.line !== null && finding.line > load.lines.length
            ? `cited line ${finding.line} is past end of file (${load.lines.length} lines) and snippet not found anywhere in the file`
            : "snippet not found anywhere in the cited file";
      }
    }

    const dupKey = `${finding.file}\n${finding.line ?? ""}\n${finding.rule}`;
    const firstSeen = seen.get(dupKey);
    const duplicateOf = firstSeen === undefined ? null : firstSeen;
    if (firstSeen === undefined) seen.set(dupKey, finding.index);

    results.push({ ...finding, verdict, reason, foundLine, duplicateOf });
  }

  const summary: AnchorSummary = {
    total: results.length,
    verified: results.filter((r) => r.verdict === "VERIFIED").length,
    moved: results.filter((r) => r.verdict === "MOVED").length,
    unanchored: results.filter((r) => r.verdict === "UNANCHORED").length,
    weak: results.filter((r) => r.verdict === "WEAK").length,
    duplicates: results.filter((r) => r.duplicateOf !== null).length,
  };
  return { results, summary };
}

export type FailOn = "unanchored" | "moved" | "weak" | "any";

/**
 * Fail-on is a ladder: each level also fails on everything stricter.
 * unanchored < moved (default) < weak < any (adds duplicates).
 */
export function isFailure(summary: AnchorSummary, failOn: FailOn): boolean {
  if (summary.unanchored > 0) return true;
  if (failOn === "unanchored") return false;
  if (summary.moved > 0) return true;
  if (failOn === "moved") return false;
  if (summary.weak > 0) return true;
  if (failOn === "weak") return false;
  return summary.duplicates > 0;
}
