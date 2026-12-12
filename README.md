# findingproof

Your AI audit skill says its findings are "independently verified". Verified against what - the code as it exists now, or the code as the model remembers it? `findingproof` checks every machine-readable finding's evidence anchor against your real working tree: file exists, line in range, quoted snippet actually there.

![demo](demo/findingproof-demo.gif)

## The problem

Audit skills and scanners now emit findings as SARIF or JSON, each citing a file, a line and usually a snippet. Schema validators check the shape of that file. Nobody checks the anchor. So a finding can cite a file that was deleted, a line that moved three refactors ago, or a snippet that was never written - and it still renders in a dashboard with full authority.

`findingproof` is the deterministic re-check you run after the audit, in CI, on every commit: if a finding no longer points at real code, the gate fails and tells you whether it moved, went weak, or was never anchored at all.

## Install

npm publish is pending; install from source for now.

```sh
git clone https://github.com/techdevfun/findingproof.git
cd findingproof
npm install
npm run build
node dist/cli.js --help
```

Requires Node 20 or later. Zero runtime dependencies. No network, no LLM, no telemetry - cited paths outside `--root` are refused, not read, including symlinks that resolve outside it.

## Usage

```sh
# Check generic JSON findings against a working tree
node dist/cli.js check findings.json --root .

# Check a SARIF 2.1.0 log from a scanner or audit skill
node dist/cli.js check results.sarif --root .

# Stricter gate: also fail on findings with no snippet, and duplicates
node dist/cli.js check findings.json --fail-on any

# Machine-readable report for your own tooling
node dist/cli.js check findings.json --json

# Sample findings file, and the concepts
node dist/cli.js init --out findings.json
node dist/cli.js explain verdicts
```

Real output on the stale example in this repo (one duplicate, one moved, one weak, one invented):

```text
$ node dist/cli.js check examples/findings-stale.json --root examples/app
findingproof check examples/findings-stale.json (generic-json, root=examples/app, fail-on=moved)
[VERIFIED] #0 src/auth.js:5 weak-hash - MD5 used for password hashing
[VERIFIED] #1 src/auth.js:5 weak-hash - MD5 used for password hashing (reported twice) [duplicate of #0]
[MOVED] #2 src/db.js:7 -> line 3 sql-injection - User input concatenated into SQL query
    snippet not at cited line 7; found at line 3
[WEAK] #3 src/auth.js:14 hardcoded-admin - Hardcoded admin user id check
    file and line exist but no snippet to verify
[UNANCHORED] #4 src/payments.js:88 code-injection - Eval of request body in payments handler
    cited file does not exist
summary: 5 finding(s): 2 verified, 1 moved, 1 unanchored, 1 weak, 1 duplicate(s)
verdict: [FAIL]
exit: 1
```

## Verdicts and exit codes

| Verdict | Meaning |
|---|---|
| VERIFIED | File exists and the snippet matches the cited line (whitespace-normalised) |
| MOVED | Snippet is not at the cited line but exists elsewhere in the same file; the new line is reported |
| UNANCHORED | File missing, snippet nowhere in the file, line past end of file, or path escapes `--root` |
| WEAK | File (and line) exist but the finding carries no snippet - or no line - so nothing concrete can be verified |

Duplicates (same file + line + rule) are flagged separately. `--fail-on` is a ladder: `unanchored` < `moved` (default) < `weak` < `any` (adds duplicates). Exit 0 = pass under the policy, 1 = fail, 2 = usage or input error. Every command supports `--json`.

## Input formats

**SARIF 2.1.0** - `runs[].results[]`, first location per result: `physicalLocation.artifactLocation.uri`, `region.startLine`, `region.snippet.text`, plus `ruleId`, `message.text` and `level`. Results without a location are reported UNANCHORED, never silently passed. Structurally malformed SARIF is rejected with exit 2 instead of passing as zero findings: a run that is not an object, a `results` field that is missing or not an array, or a result that is not an object. An empty `results: []` is valid and means zero findings.

**Generic JSON** - an array of findings, or an object with a `findings` array:

```json
[
  {
    "file": "src/auth.js",
    "line": 5,
    "snippet": "return createHash(\"md5\").update(password).digest(\"hex\");",
    "rule": "weak-hash",
    "title": "MD5 used for password hashing",
    "severity": "high"
  }
]
```

`file` is required (`path` also accepted). `line`/`startLine`, `snippet`/`code`, `rule`/`ruleId`/`id`, `title`/`message` and `severity`/`level` are optional - but a finding without a snippet can only ever be WEAK. Run `node dist/cli.js explain generic` for the full schema.

## How it compares (checked 2026-12-12)

| Tool | What it verifies | Anchor vs working tree? |
|---|---|---|
| Microsoft Sarif.Multitool / SARIF validators | SARIF schema and profile rules: required fields, types, rule-id shape | No - never opens cited files |
| Cloudflare security-audit-skill | Findings via adversarial verifier agents, plus a schema validator script | At audit time, by another model; no standalone deterministic re-check |
| GitHub code scanning | Hosted alert lifecycle; `partialFingerprints` match results across runs | Inside GitHub after upload; answers "same alert?", not "snippet at this line now?" |
| sarif-tools / pysarif | Parse, summarise and diff SARIF | No anchor verification in the documented commands |
| findingproof | Evidence anchor of SARIF + generic JSON findings, offline, in CI | Yes - that is the whole tool |

Where the others are better, honestly: Sarif.Multitool validates the full SARIF spec far beyond the subset read here; code scanning gives dismissals, PR annotations and an alert lifecycle this tool does not attempt; an audit skill judges whether a vulnerability is real. `findingproof` never does that. It is a complement that runs after them, not a replacement.

## Honest limits

- Anchor verification only. A VERIFIED finding can still be a false positive; an UNANCHORED one might describe a real bug in renamed or deleted code. This tool checks evidence, not truth.
- Snippet matching is textual: whitespace-normalised, substring match for single lines, window match for multi-line snippets. A rewrite of the quoted text reads as MOVED or UNANCHORED.
- MOVED search stays inside the cited file. Code moved to another file reads as UNANCHORED.
- Only the first SARIF location per result is checked, and SARIF `uriBaseId` / indexed artifacts are not resolved.
- This is not a full SARIF schema validator. It rejects structurally malformed `runs`/`results` (exit 2) rather than passing them as zero findings, but deeper schema validation still belongs to your usual validator. Validate structure first, then check anchors.

## Roadmap

- GitHub Action wrapper with PR annotations for MOVED and UNANCHORED findings
- SARIF output of verdicts, so results can flow back into code scanning
- Cross-file moved search and `partialFingerprints` recomputation
- Baseline mode: accept today's anchors, fail only on new drift

## License

MIT - see [LICENSE](LICENSE).
