# skeval

[![CI](https://github.com/domehahn/skeval/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skeval/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skeval)](https://goreportcard.com/report/github.com/domehahn/skeval)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skeval.svg)](https://pkg.go.dev/github.com/domehahn/skeval)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skeval)](https://github.com/domehahn/skeval/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skeval/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-pre--production-orange.svg)](#status-and-limits)

`skeval` is the evaluation stage of the skill supply chain: it runs a versioned evaluation specification against an unpacked skill inside
skrun's sandbox (or, for agent cases, through ADP's agent harness with a real model), signs an Evaluation Record, and verifies that record
independently into a signed Verified Evaluation that skil and skgate consume. It also ships `skeval gen`, a generator of candidate test cases.
Generated cases are never results: nothing in `gen` executes or passes anything.

## Status and limits

skeval is **not production-ready**. What is true today:

- The runner, verifier, evaluation authorization and record formats are implemented and tested, but no evaluation of a real skill with a real
  model has been run through the whole chain yet (inventory E06-R017, E07-R004).
- A run without agent cases is labelled `skeval-scripted`. skgate counts such an evaluation only in an explicitly configured `dev` environment
  (decision D7); staging and production need an `adp-harness` evaluation with a real, attested provider model.
- Model-graded assertions are advisory unless the policy pins grader model and rubric digest; the grader answer must be a nonce-bound verdict
  (`docs/EVALUATION_RECORD.md` §2.1).
- Runner and verifier keys are key files (`skeval keygen`) or, optionally, OpenBao/Vault Transit keys (`--transit-addr`, `--transit-key`,
  token from `SKEVAL_TRANSIT_TOKEN`; `pkg/transit`, same calls as skgate's and skrun's Transit signers). No Transit deployment has been tested
  against a real OpenBao yet (only a loopback stub).
- `pkg/treedigest` conforms to the normative tree digest (skillspec `docs/tree-digest.md`, the 86 shared vectors, `.tgz`/`.tar.gz`/`.zip`).

## `skeval gen` (test-case generator, not an evaluation)

- Generates candidate cases: functional tool calls, parameter validation, boundary refusals and injection probes.
- `pkg/scorer` can score caller-supplied observations against such cases. Its score is not signed, not verified and not admission evidence.
- The output is skeval's own `model.EvalSuite` JSON, not a skillspec format, and not an Evaluation Specification (`skeval.spec/v1`).

## Installation

```bash
go install github.com/domehahn/skeval/cmd/skeval@latest
```

## Quick Start

```bash
# Generate candidate test cases for a skill (nothing is executed)
skeval gen --skill "git-reviewer" --tools "git_diff,git_commit"
```

## Evaluation runner (executed tests, not generated ones)

`skeval gen` only generates test cases; nothing is executed or passed by it. `skeval run` executes a versioned specification
(`skeval.spec/v1`) against an artifact tree inside skrun's sandbox, evaluates deterministic assertions OUTSIDE the skill over recorded
observations, and signs an Evaluation Record. `skeval verify` is the independent verifier; only its output may feed evidence signing.
A skill never decides its own result. Cases run either as a sandboxed command (harness adapter `skeval-scripted`) or, with `run.agent:
"adp-harness"`, through ADP's real agent harness with a real model via a pinned driver (`--agent-driver`, `--agent-driver-digest`; adapter
`adp-harness`); the model is reached only through a runner-owned loopback endpoint under the authorized budget. See `docs/EVALUATION_RECORD.md`
and `docs/EVALUATION_AUTHORIZATION.md`.
