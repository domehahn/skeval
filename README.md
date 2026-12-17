# skeval

[![CI](https://github.com/domehahn/skeval/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skeval/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skeval)](https://goreportcard.com/report/github.com/domehahn/skeval)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skeval.svg)](https://pkg.go.dev/github.com/domehahn/skeval)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skeval)](https://github.com/domehahn/skeval/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skeval/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Production--Ready-brightgreen.svg)](https://github.com/domehahn/skeval)

`skeval` (**Synthetic Behavioral & Adversarial Evaluation Generator**) automatically generates test suites, boundary probes, and grading metrics for AI agent skills and tool contracts.

## Features

- **Synthetic Test Generation**: Covers functional tool calls, parameter fuzzing, boundary refusals, and injection probes.
- **Contract-Based Assertions**: Enforces `expected_action`, tool match criteria, and forbidden response terms.
- **Quantitative Scoring**: Computes categorical and aggregate containment scores (0-100%).
- **Ecosystem Compatibility**: Outputs `skillspec`-compatible eval structures.

## Installation

```bash
go install github.com/domehahn/skeval/cmd/skeval@latest
```

## Quick Start

```bash
# Generate a synthetic evaluation suite for a skill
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
