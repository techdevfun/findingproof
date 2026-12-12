/**
 * Anchor verification: check each finding's cited evidence against the real
 * working tree. This module never judges whether a finding is a true
 * security issue. It only answers: is the evidence where the finding says?
 */
import { readFileSync, realpathSync, statSync } from "node:fs";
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
function normaliseLine(line: string): string {
  return line.trim().replace(/\s+/g, " ");
}

/**
 * Normalise a snippet line by line. Leading and trailing blank lines are
 * dropped, but interior blank lines are kept: they are part of the quoted
 * window, so a snippet spanning a blank line only matches a window that
 * also spans one.
 */
export function normaliseSnippet(text: string): string {
  const lines = text.split(/\r?\n/).map(normaliseLine);
  while (lines.length > 0 && lines[0] === "") lines.shift();
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines.join("\n");
}

/** Prepared snippet: normalised lines, prepared once per finding. */
function prepareSnippet(snippet: string): string[] {
  const wanted = normaliseSnippet(snippet);
  return wanted === "" ? [] : wanted.split("\n");
}

/**
 * Does the prepared snippet match the file window starting at startIdx
 * (0-based)? normalisedLines is the file's lines, normalised once when the
 * file is loaded and cached, so searching never re-normalises per line.
 * A single-line snippet also matches as a substring of the line, because
 * scanners often quote only the interesting fragment.
 */
function matchesAt(
  normalisedLines: string[],
  startIdx: number,
  wanted: string[],
): boolean {
  if (wanted.length === 0) return false;
  if (startIdx < 0 || startIdx + wanted.length > normalisedLines.length) {
    return false;
  }
  if (wanted.length === 1) {
    return (normalisedLines[startIdx] ?? "").includes(wanted[0] ?? "");
  }
  for (let offset = 0; offset < wanted.length; offset += 1) {
    if (normalisedLines[startIdx + offset] !== wanted[offset]) return false;
  }
  return true;
}

/** First 1-based line where the snippet matches, or null. */
function findSnippet(
  normalisedLines: string[],
  wanted: string[],
): number | null {
  for (let i = 0; i < normalisedLines.length; i += 1) {
    if (matchesAt(normalisedLines, i, wanted)) return i + 1;
  }
  return null;
}

type FileLoad =
  | { ok: true; lines: string[]; normalisedLines: string[] }
  | { ok: false; reason: string };

function loadCitedFile(root: string, cited: string): FileLoad {
  if (cited === "") {
    return { ok: false, reason: "finding cites no file" };
  }
  const rootAbs = resolve(root);
  const target = isAbsolute(cited)
    ? resolve(cited)
    : resolve(join(rootAbs, cited));
  const escapes = {
    ok: false as const,
    reason: "cited path escapes the --root directory; not read",
  };
  const rel = relative(rootAbs, target);
  if (rel.startsWith(".." + sep) || rel === ".." || isAbsolute(rel)) {
    return escapes;
  }
  // Lexical containment is not enough: a symlink inside --root can point
  // outside it. Resolve both sides with realpath (the root itself may be
  // reached through a symlink) and re-check containment before reading.
  let realRoot: string;
  let realTarget: string;
  try {
    realTarget = realpathSync(target);
    realRoot = realpathSync(rootAbs);
  } catch {
    return { ok: false, reason: "cited file does not exist" };
  }
  const realRel = relative(realRoot, realTarget);
  if (
    realRel.startsWith(".." + sep) ||
    realRel === ".." ||
    isAbsolute(realRel)
  ) {
    return escapes;
  }
  let stat;
  try {
    stat = statSync(realTarget);
  } catch {
    return { ok: false, reason: "cited file does not exist" };
  }
  if (!stat.isFile()) {
    return { ok: false, reason: "cited path is not a file" };
  }
  const text = readFileSync(realTarget, "utf8");
  const lines = text.split(/\r?\n/);
  // A trailing newline produces a phantom empty last line; drop it so line
  // numbers match editors.
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  // Normalise once per file; the caller caches this load per cited path,
  // so repeated findings on a large file never re-normalise its lines.
  return { ok: true, lines, normalisedLines: lines.map(normaliseLine) };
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
    const wanted =
      finding.snippet === null ? [] : prepareSnippet(finding.snippet);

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
      matchesAt(load.normalisedLines, finding.line - 1, wanted)
    ) {
      verdict = "VERIFIED";
      reason = "snippet matches the cited line";
      foundLine = finding.line;
    } else {
      const elsewhere = findSnippet(load.normalisedLines, wanted);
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
