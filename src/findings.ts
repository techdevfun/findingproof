/**
 * Parsing: turn a findings file (SARIF 2.1.0 or generic JSON) into a flat
 * list of Finding records. Parsing never touches the working tree; anchor
 * verification lives in anchor.ts. Malformed input raises InputError so the
 * CLI can exit 2 instead of guessing.
 */

export interface Finding {
  index: number;
  file: string;
  line: number | null;
  snippet: string | null;
  rule: string;
  title: string;
  severity: string;
}

export type FindingsFormat = "sarif" | "generic-json";

export interface ParsedFindings {
  format: FindingsFormat;
  findings: Finding[];
}

export class InputError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function asLine(value: unknown): number | null {
  if (typeof value === "number" && Number.isInteger(value) && value >= 1) {
    return value;
  }
  return null;
}

/** Normalise a cited path: strip file://, decode URI escapes, use slashes. */
export function normaliseCitedPath(raw: string): string {
  let path = raw.trim();
  if (path.startsWith("file://")) {
    path = path.slice("file://".length);
  }
  try {
    path = decodeURIComponent(path);
  } catch {
    // Keep the raw path; anchor checks will report it as unanchored.
  }
  return path.replace(/\\/g, "/").replace(/^\.\//, "");
}

function parseSarif(root: Record<string, unknown>): Finding[] {
  const runs = root["runs"];
  if (!Array.isArray(runs)) {
    throw new InputError("SARIF input has no runs array");
  }
  const findings: Finding[] = [];
  for (let runIndex = 0; runIndex < runs.length; runIndex += 1) {
    const run = runs[runIndex];
    if (!isRecord(run)) {
      throw new InputError(`SARIF runs[${runIndex}] is not an object`);
    }
    const results = run["results"];
    if (!Array.isArray(results)) {
      throw new InputError(
        `SARIF runs[${runIndex}].results is missing or not an array`,
      );
    }
    for (let resultIndex = 0; resultIndex < results.length; resultIndex += 1) {
      const result = results[resultIndex];
      if (!isRecord(result)) {
        throw new InputError(
          `SARIF runs[${runIndex}].results[${resultIndex}] is not an object`,
        );
      }
      const locations = result["locations"];
      const first = Array.isArray(locations) ? locations[0] : undefined;
      const physical = isRecord(first) ? first["physicalLocation"] : undefined;
      const artifact = isRecord(physical)
        ? physical["artifactLocation"]
        : undefined;
      const region = isRecord(physical) ? physical["region"] : undefined;
      const uri = isRecord(artifact) ? asString(artifact["uri"]) : null;
      const snippetObj = isRecord(region) ? region["snippet"] : undefined;
      const message = result["message"];
      findings.push({
        index: findings.length,
        file: uri === null ? "" : normaliseCitedPath(uri),
        line: isRecord(region) ? asLine(region["startLine"]) : null,
        snippet: isRecord(snippetObj) ? asString(snippetObj["text"]) : null,
        rule: asString(result["ruleId"]) ?? "",
        title:
          (isRecord(message) ? asString(message["text"]) : null) ??
          "(no message)",
        severity: asString(result["level"]) ?? "warning",
      });
    }
  }
  return findings;
}

function parseGenericEntry(entry: unknown, index: number): Finding {
  if (!isRecord(entry)) {
    throw new InputError(`findings[${index}] is not an object`);
  }
  const file = asString(entry["file"]) ?? asString(entry["path"]);
  if (file === null) {
    throw new InputError(`findings[${index}] has no file (or path) field`);
  }
  return {
    index,
    file: normaliseCitedPath(file),
    line: asLine(entry["line"]) ?? asLine(entry["startLine"]),
    snippet: asString(entry["snippet"]) ?? asString(entry["code"]),
    rule:
      asString(entry["rule"]) ??
      asString(entry["ruleId"]) ??
      asString(entry["id"]) ??
      "",
    title:
      asString(entry["title"]) ?? asString(entry["message"]) ?? "(no title)",
    severity: asString(entry["severity"]) ?? asString(entry["level"]) ?? "",
  };
}

export function parseFindings(text: string): ParsedFindings {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new InputError(
      `findings file is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (Array.isArray(data)) {
    return {
      format: "generic-json",
      findings: data.map((entry, i) => parseGenericEntry(entry, i)),
    };
  }
  if (isRecord(data)) {
    if ("runs" in data) {
      return { format: "sarif", findings: parseSarif(data) };
    }
    if (Array.isArray(data["findings"])) {
      return {
        format: "generic-json",
        findings: data["findings"].map((entry, i) =>
          parseGenericEntry(entry, i),
        ),
      };
    }
  }
  throw new InputError(
    "unrecognised findings shape: expected SARIF (runs array), a JSON array of findings, or an object with a findings array",
  );
}
