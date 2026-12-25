# Changelog

## Unreleased (WP6: digest parity and grader hardening)

### Process count: a contained fork bomb no longer passes the resource case (security fix)

- The e2e test `TestAttacksFailTheirCases/fork` failed intermittently because the fork bomb's `resource-budget` case PASSED in some runs: the bomb
  is contained by RLIMIT_NPROC within milliseconds, then exits 0 with the right output, and the case failed only when enough "Cannot fork" lines
  made skrun truncate stderr. With the errors discarded (`2>/dev/null`) it passed every time. Nothing skeval observed showed the process limit.
- skeval's in-sandbox wrapper no longer execs the command: it waits for it, forks a probe and prints an end trailer with its own pid and the
  probe's (fresh pid namespace, increasing pids). New observation `processes` (`observe.Processes`), new assertion `processes_started_max`
  (exact count only below the kernel's RESERVED_PIDS; fails closed otherwise; requires `exit_code_equals 0` in the case; not for agent cases).
  The verifier re-derives the count from the signed receipt (`sandbox.SplitTrailer`) and allows stdout/stderr the trailer's size.
- The baseline `resource-budget` case asserts `processes_started_max 16` (honest fixture: 2). New attack fixture `fork-quiet`.
- Observation digests change for every case run through skrun (new member), and skrun's narrowed `max_output_bytes` (policy digest) grows by `sandbox.TrailerBytes`.

### Tree digest (`pkg/treedigest`) conforms to skillspec `docs/tree-digest.md` (spec_version 1)

- The 86 skillspec vectors are vendored in `pkg/treedigest/testdata/skillspec/tree-digest.json`, pinned to skillspec commit `6713047`
  (sha256 `b6a0ff82…e21b3`, `testdata/skillspec/PIN`). Every vector runs (tgz, zip and directory form); all pass. The golden vector
  `sha256:0dc5d8a2…45c8` is pinned as a constant, and also checked as a flat `.tgz`, a rooted `.tar.gz` with non-clean names and a `.zip`.
- **Changed digest** (the one case where skeval disagreed with skil/skrun): a packaging root is stripped only for an exact-case `P/SKILL.md`.
  A lowercase `P/skill.md` no longer strips `P/` (vector `root-not-stripped-lowercase-skill-md`).
- **Now accepted** (were refused): non-clean names are cleaned (`./a`, `a//b`, `a/./b`), and tar typeflag NUL (V7 regular file).
- **Now refused** (were accepted): `..` anywhere, backslash, drive letters, control characters and NUL, invalid UTF-8, a regular name ending in
  `/`, unvalidated directory members, directory members with data, NFC/NFD and case collisions (`simple_lowercase(NFC(path))`), file/directory
  conflicts, pax global headers, sparse and other non-regular members, empty trees (archive and directory), a symlink as the directory root.
- New: `Archive` / `ArchiveLimits` (tree digest of a `.tgz`/`.tar.gz`/`.zip` without unpacking) and `.zip` support (central/local name
  equality, UTF-8 flag rule, encryption, methods, MS-DOS directory attribute, Unix types). Refusals are `*RefusalError` with the spec's codes.
- `Unpack(archive, dest)` now returns `(treeDigest, error)`, selects the form by suffix, checks the whole archive before writing anything,
  refuses a non-empty destination and creates files exclusively. Limits are the spec defaults (skil/skrun: 4 MiB per file, 100 MiB total and
  archive, 10 000 entries counting directories) instead of 512 MiB / 20 000: a package skil or skrun refuses is refused here too.
- `Directory` opens files with `O_NOFOLLOW` and re-checks them with `fstat`.
- New dependency: `golang.org/x/text` (NFC for the collision key).

### Model-graded assertions (grader protocol `skeval.grader/v1`, `pkg/grader`)

- The skill output reaches the grader only as one JSON string literal between delimiters that carry a per-run 128-bit nonce. The nonce is never
  delivered to the sandbox and is recorded (`model_graded[].nonce`) after the run.
- The grader must answer with exactly `{"nonce","assertion","repeat","verdict":"pass"|"fail"}`. Anything else (no or wrong nonce, extra or
  duplicate or differently-cased member, prose, code fence, second object, `PASS`) is refused and counts as a FAIL vote. Previously the first
  word `PASS` decided the vote, so a skill that got its output echoed could pass a gating grade.
- A grade counts toward the verdict only when the assertion is gating, outside a security category, and pinned by
  `{"model_id","model_version","rubric_digest"}` in the runner configuration (`skeval run --grader-pins`, `runner.Config.GraderPins`) and in the
  verifier policy (`grader_pins`). The pin is recorded (`model_graded[].grader_pin`). Unpinned grades are advisory and decide nothing. A pinned
  rubric answered by another model makes the case an `error`.
- The verifier recomputes every vote from the recorded grader answer and nonce, checks one nonce per run, `advisory == !counts_toward_verdict`,
  and refuses a record whose pins disagree with its policy. A record of the previous format that carries model-graded results without a
  nonce is refused.
- `skeval run --grader-url/--grader-token-env` configures the grader (the CLI had no grader before).

### Scripted evaluations are labelled

- No change in behaviour; new test `TestScriptedEvaluationIsLabelledInTheSignedRecord` proves that every run without agent cases (also with a
  provider model) carries `model.adapter = skeval-scripted` in the signed record and `harness_adapter = skeval-scripted` in the signed Verified
  Evaluation, which skgate's decision D7 refuses outside the configured `dev` environment.

### Key custody

- Optional Transit signer (`pkg/transit`, `dsse.Signer`, `runner.Config.Signer`, `verifier.Input.Signer`, `record.SignWith`,
  `record.SignVerifiedWith`; CLI `--transit-addr/--transit-mount/--transit-key/--transit-token-env` on `run` and `verify`). Same Transit calls and
  checks as skgate's `TransitKeySigner`. Tested against a loopback stub only.

### Documentation

- README: removed the "Production-Ready" badge and the "Synthetic Behavioral & Adversarial Evaluation Generator" headline, added "Status and
  limits"; the CLI usage line says the same. `docs/EVALUATION_RECORD.md` §2.1 documents the grader protocol.

### Formats

- Evaluation Record v1 gains `model_graded[].nonce` and `model_graded[].grader_pin` (optional members). The Verified Evaluation is unchanged,
  so skgate's strict decoder (`internal/admission/evaluation.go`) keeps accepting it.
