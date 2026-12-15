# Evaluation Authorization v1 (trust bootstrap for running an unadmitted artifact)

Status: design plus the skeval side (implemented in `pkg/evalauth`). The skgate side (the Evaluation Issuer: `POST /api/v1/evaluation-authorizations`,
see skgate `docs/EVALUATION_ISSUER.md`) and the skrun side (`skrun exec --evaluation`, see skrun `docs/EVALUATION_MODE.md`) are implemented in those
repositories (skgate PR "Evaluation Issuer", skrun PR "exec --evaluation and resource limits"). skeval's sandbox adapter still uses the documented
interim bridge (section 7) against the real skgate Issuer; switching it to the native skrun mode is the remaining step, and
`e2e/supplychain_test.go` runs the bridge end to end against the real skgate, skil and skrun.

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
| `artifact_digest` | `sha256:<hex>`, the **tree digest** of the unpacked artifact (same algorithm as skrun `DigestDirectory` and skil `treedigest`); recomputed by runner and by skrun |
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
* **Interim bridge (what skeval does today against skrun `main` @ `1bf5ced4`, Decision Contract v1)**: skrun has no evaluation mode, and
  `skrun exec --production` starts only against a signed skgate **execution authorization** that it consumes at a gate (consume/status/complete,
  signed answers). skeval's adapter (`pkg/sandbox.Skrun`) therefore asks an **Issuer** (skgate in assurance mode, `--issuer-url`) for ONE
  execution authorization per case, bound to the tree digest, `run_id`, the single pinned command (`sh`), a runtime policy derived from the EA
  (no network, no secrets, workspace write only if granted, timeout/output limits, **no `resource_limits`**: skrun's bubblewrap flags for them are
  broken, see EVALUATION_RECORD.md section 8) and an `assurance-*` environment, and runs `skrun exec --production --environment assurance-x
  --authorization ... --skgate-url ... --package <archive>`. skeval holds no skgate/decision key and cannot mint anything; the gate that
  consumes the authorization belongs to the assurance authority. Weaknesses, stated plainly: (a) the object skrun consumes is ALLOW-shaped; it is
  mitigated only by the `assurance-*` environment name, by an assurance skrun/skgate that never serve `production`, and by the Issuer refusing to
  issue without a valid, unexpired, single-use EA; (b) skrun's receipt is bound to skgate's authorization, not to the EA (skeval records both and
  the verifier re-verifies the EA itself); (c) only the pinned `sh` is identity-checked, not the interpreter it execs; (d) no observed
  writes outside the workspace and no stub endpoint. The record states `isolation.bridge: "skrun-production-envelope"` so a verifier policy can
  refuse the bridge once native mode exists (`require_native_evaluation_mode`).
* **Issuer contract (implemented in skgate; the member names below are what skeval's `--issuer-url` client sends)**: `POST <issuer-url>` with `{"RunID","ArtifactDigest","PackageDigest","Command","WorkspaceWrite",
  "TimeoutSeconds","MaxOutputBytes"}` and `Authorization: Bearer <token>`; the Issuer must (1) hold the matching EA (not part of this request:
  the assurance deployment correlates it by runner identity/task), (2) refuse when the EA is expired/used/another artifact, (3) answer
  `{"signed_authorization": <DSSE execution authorization>}` with `max_uses: 1`, `environment: assurance-*`, `executables` pinning `sh`, and the
  runtime policy above, (4) serve consume/status/complete for it. Until skgate does, no production deployment of this adapter exists; the tests
  use `internal/testkit.Gate`, a loopback stand-in that is not shipped.
