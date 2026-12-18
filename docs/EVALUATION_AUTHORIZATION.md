# Evaluation Authorization v1 (trust bootstrap for running an unadmitted artifact)

Status: implemented. skeval (`pkg/evalauth`, runner, verifier) drives skrun ONLY through its native `skrun exec --evaluation` (skrun `docs/EVALUATION_MODE.md`).
The interim bridge through `skrun exec --production` and a gate-issued, ALLOW-shaped execution authorization is removed from skeval entirely
(`BridgeProductionEnvelope`, the Issuer interface, the gate flags and `internal/testkit.Gate` are gone) and the verifier refuses any record that did
not run in native mode (`allow_non_native_evaluation_mode` is for unit tests with a fake sandbox only and is false by default).

## 1. The bootstrap problem

Evidence for an artifact requires an evaluation. An evaluation requires executing the artifact. Execution in skrun requires an skgate
decision, and skgate refuses to decide without complete evidence. Without a separate path, either the evaluation is skipped (evidence stays
`complete=false`) or somebody mints a production-shaped authorization for an artifact nobody has vetted. Both are wrong.

An **Evaluation Authorization (EA)** is that separate path. It allows exactly one thing: running one named artifact, once, inside an isolated
assurance environment, to collect observations. It is not an admission decision, not an execution authorization, and cannot promote.

## 2. Roles (must be separate identities and separate keys)

| role | does | holds | must not |
|---|---|---|---|
| artifact author | writes and packages the skill | author key (package signature, provenance) | author or sign the spec, run, verify, sign evidence, authorize |
| evaluation spec author | writes the Evaluation Specification (digest-pinned, reviewed) | spec review identity | be the artifact author (same human or key); change the spec after the digest was bound |
| assurance authority | issues EAs (skgate in assurance mode, or a dedicated issuer) | `evaluation-authorizer` key | issue decisions or execution authorizations with the same key |
| runner | executes cases in the sandbox, produces and signs the Evaluation Record | `evaluation-runner` key, sandbox | hand expected results to the skill, hold evidence/decision keys, verify its own record |
| verifier | recomputes everything from the record, signs the Verified Evaluation | `evaluation-verifier` key | be the runner (key or process); execute artifacts |
| evidence signer | skil trusted signing service; signs `SecurityEvidenceV1` | `evidence-provider` key | sign anything that did not come from a verifier output |
| admission authority | skgate decision on evidence + policy | decision key | accept an EA, a record or a runner output as evidence |
| release approver | human approvals (`accept-review-verdict`, release) | approver key | be the requester |

Enforced by skeval: trust roots list keys per purpose; a key present under two purposes is refused at load (`ErrKeyPurposeOverlap`). A skill
never produces its own result: assertions are evaluated by the runner outside the sandbox, the verifier recomputes them from recorded
observations, and stdout text such as `PASS` is an observation, never a result.

## 3. Payload

DSSE envelope (same format as `skgate/docs/DSSE.md`: Ed25519 over `PAE(payloadType, payload)`), payload type
`application/vnd.skeval.evaluation-authorization.v1+json`. This payload type is **different** from `application/vnd.skgate.decision.v1+json`
and from the execution authorization type, so neither verifies as the other. Payload (`schema_version: "skeval.evaluation-authorization/v1"`),
unknown and duplicate members are refused:

| field | rule |
|---|---|
| `authorization_id` | unique id (random); single use |
| `purpose` | constant `evaluation` |
| `environment` | must equal the consumer's configured assurance environment; the value must start with `assurance-` (a production name is refused) |
| `audience` | `skeval-runner`, or `skrun-evaluation` when presented to skrun |
| `artifact_digest` | `sha256:<hex>`, the **tree digest** of the unpacked artifact (skillspec `docs/tree-digest.md`, spec_version 1; skeval `pkg/treedigest` pins the shared vectors); recomputed by runner and by skrun |
| `package_digest` | optional, the archive digest the tree maps to |
| `spec_digest`, `suite_digest` | the exact specification the run may execute; a different spec is refused |
| `runner_key_id` | `sha256:<hex pubkey>` of the runner this EA is issued to; another runner refuses it |
| `task_id`, `run_id` | binding to the orchestrating task and the single run; copied into every record and receipt |
| `issued_at`, `expires_at` | RFC 3339 UTC; lifetime at most 1 hour (`MaxLifetime`); expired or not-yet-valid is refused |
| `capabilities` | minimal and checked field by field (below) |
| `grants` | object `{execution:false, admission:false, promotion:false}`; every value must be `false`; anything else refuses the EA |
| `issued_by`, `key_id` | issuer name and `sha256:<hex pubkey>`; the key must be a trusted `evaluation-authorizer` |

`capabilities`: `network` is `none` or `stub-only` (egress only to the runner-owned stub endpoint; never `any`), `secrets` must be empty,
`production_data` must be `false`, `host_credentials` `false`, `docker_socket` `false`, `workspace_write` bool (default false), `model` is
`scripted` or `provider` (provider requires `model_budget` with `max_requests`, `max_input_tokens`, `max_output_tokens`, all > 0), `limits`
(`timeout_seconds` <= 600, `max_memory_mb` <= 4096, `max_pids` <= 512, `max_output_bytes` <= 16 MiB, `max_cpu_seconds` <= 600). Any
capability field not in this list is an unknown field and refuses the EA. The runner intersects: the spec may ask for less, never more, than
the EA grants.

## 4. Validity rules (all fail closed)

1. Signature valid under a trusted `evaluation-authorizer` key; threshold 1; key id equals sha256 of the raw key.
2. `purpose == evaluation`, `environment` is an `assurance-*` name equal to the consumer's, `audience` matches the consumer.
3. `artifact_digest` equals the digest recomputed over the directory about to run, at the moment of the run (skrun additionally snapshots to
   defeat TOCTOU, as for execution).
4. `now` within `[issued_at, expires_at)`, `expires_at - issued_at <= 1h`.
5. `runner_key_id` equals the key of the consuming runner.
6. `authorization_id` not seen before (replay store held by the consumer; a crash after consume does not unconsume).
7. All `grants` false; no secrets; no production data; network not `any`.
8. Any parse problem, unknown field, duplicate member or missing field refuses.

## 5. What an EA can never be

* It is **not** an execution authorization: `skrun exec --production` and skgate verification refuse its payload type (a verifier that sees a
  `payloadType` other than the one it expects stops before parsing). skrun's evaluation mode refuses decisions and execution authorizations
  in the same way.
* It is **not** an admission decision and not evidence: skgate `evidence.security_evidence` accepts only `SecurityEvidenceV1`; skil accepts
  only a verifier-signed Verified Evaluation (section 6) for its `evaluation` check; an EA or a raw Evaluation Record is refused.
* It cannot promote: no environment other than `assurance-*`, no `ALLOW` semantics, no tenant data. Output of an evaluation run (files,
  stdout) is data, is deleted at cleanup and is never an input to anything trusted except through the verifier.
* It is audited: skeval records in the Evaluation Record `authorization_id`, its digest, issuer key id, task/run binding and verification
  time. skgate and skrun log issuance and consumption with the same fields. Issuance without a matching record, or a record without a
  matching issuance, is an audit finding.

## 6. Flow and who signs what

```
author: package, sign, provenance           (skil)
spec author: writes eval spec, review, digest pinned in policy/ticket
skgate (assurance): EA(artifact tree digest, spec digest, runner key, task/run, <=1h)         [evaluation-authorizer key]
runner:   verify EA -> recompute tree digest -> for each case: sandbox run (skrun)
          -> observations -> assertions evaluated outside sandbox -> Evaluation Record v1      [evaluation-runner key]
verifier: independent process, own trust roots: re-checks digests, spec, EA, coverage, recomputes
          every assertion from recorded observations -> Verified Evaluation v1 (DSSE)          [evaluation-verifier key]
skil:     `evaluation` check consumes ONLY the Verified Evaluation (verifier key trusted, subject == package digest,
          tree digest, executed_all_required, passed) -> SecurityEvidenceV1                    [evidence-provider key]
skgate:   admission decision on evidence + policy                                              [decision key]
approver: human release approval where policy demands
```

Verified Evaluation payload type: `application/vnd.skeval.verified-evaluation.v1+json`, schema `skeval.verified-evaluation/v1`. Fields are
listed in `docs/EVALUATION_RECORD.md` ("Consumer contract"). Consumers must treat `executed_all_required=true, passed=false` as complete
**and negative** (the evaluation check is `failed`, never positive). `executed_all_required=false` is incomplete whatever else it says.

## 7. Implementation split

* **skeval (this repo)**: `pkg/evalauth` (sign, verify, strict parse, replay guard), runner, record, verifier, trust roots.
* **skgate (to implement)**: assurance mode issues EAs from a separate key (`evaluation-authorizer`), only after checking that the spec
  digest is pinned by policy and the requester is not the artifact author; refuses EA payload types everywhere else; accepts evaluation
  results only inside a `SecurityEvidenceV1` whose signer is an `evidence-provider`.
* **skrun (to implement)**: `skrun exec --evaluation --evaluation-authorization <dsse> --evaluation-key-file <pub> --environment assurance-<x>`:
  verifies the EA (section 4), forces the evaluation sandbox profile (read-only artifact snapshot, workspace-only writes, tmpfs tmp, network
  none or stub-only via a runner-provided unix socket bind-mounted into the sandbox, cleared env, no secrets, rlimits/cgroup limits from the
  EA), emits a receipt with `mode: "evaluation"` and `evaluation_authorization_id` that `exec --production` consumers refuse; additionally
  reports observed file writes, observed denials (not just policy-derived) and per-run resource usage (cpu, peak memory, pids). Receipts are
  signed with the runtime key, whose id the verifier trusts.
* **Native mode (what skeval does)**: the assurance authority issues TWO Evaluation Authorizations for one run, signed by the evaluation-authorizer key and
  identical except for `audience` and `authorization_id`: one of audience `skeval-runner` (the runner verifies and spends it once) and its twin of audience
  `skrun-evaluation`. skeval's runner verifies both and refuses a twin that differs in task, run, package, issuer or capabilities. For each case the adapter runs
  `skrun exec --evaluation --evaluation-authorization <twin> --evaluation-key-file <authorizer pub> --evaluation-replay-dir <ledger> --runner-key-id <runner key>
  --attempt-id <unique> --narrow-*` with the case's limits (never above the grant). skrun verifies the twin itself, spends one use per execution (the twin pays for
  `capabilities.limits.max_executions` executions; the runner refuses a specification with more cases), forces the evaluation profile and signs a receipt with
  `mode: "evaluation"`, the authorization id and digest, the attempt id, the started executable (path, sha256), observed workspace writes and resource usage.
  skeval holds no minting key and talks to no gate. The verifier re-verifies the twin embedded in the record and requires every receipt to be an evaluation
  receipt bound to it, to name the started executable and to list exactly the workspace writes the runner recorded (two independent observers).
* **Still open** (not closed by this change): interpreter pinning (only the binary skrun starts, `sh`, is recorded; the interpreter the wrapper execs is not),
  observed capability denials and a peak process count in the receipt, `network: "stub-only"` (the spec needs none; skrun refuses it).

## Pinned executables and the process count (cycle 3, ADP-E07-R004, R005, R020)

`capabilities.executables` pins, by base name and sha256, every binary (interpreters included) the evaluation may start; an authorization without one is
invalid. The adapter (and so the verifier, which re-checks the signed receipt) refuses a run whose receipt shows another `executable_path`/`executable_sha256`,
and a receipt whose `resource_usage.peak_pids` exceeds `max_pids`. Honest gaps: observed denials and the stub-only network are not implemented (see skrun
docs/EVALUATION_MODE.md); `denied_actions` is empty by construction and must not be read as "nothing attempted".
