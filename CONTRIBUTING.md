# Contributing

Thanks for helping keep finding anchors honest.

- `npm ci && npm test` builds with strict TypeScript and runs the
  unit and end-to-end suites.
- New verdict logic needs a test, especially for any path that could
  return VERIFIED or exit 0. Absence of evidence must never become a
  verified anchor.
- Comparison claims in the README need a source and a check date.
- Public content is English and ASCII only; `node scripts/preflight.js`
  enforces it. Use "-" instead of em or en dashes.
- No network calls, no telemetry, no LLM calls - the tool stays a
  deterministic local check.
