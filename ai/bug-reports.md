# Bug reports

Open findings from the review of the uncommitted `scale` and optional-Prometheus-`datasource` changes.
Each report is self-contained and meant to be fixed later.

The e2e asset-discovery bug and its missing CI coverage (finding 2) are already fixed separately: see
`e2e/e2e_test.go` and the `e2e` job in `.github/workflows/ci.yaml`.

Severity: **Critical** (data/availability or security boundary broken), **High** (correctness or contract
broken), **Medium** (security/behavior risk or important test/doc gap), **Low** (edge case or polish).

## Prioritized Overview

| ID | Prio | Type | Short title | Status |
|----|------|------|-------------|--------|
| BR-01 | Critical | Correctness | Scale to 0 reports failure after a successful write | Open |
| BR-02 | High | Security | Namespace-marker check races with the scale PUT (TOCTOU) | Open |
| BR-03 | High | Documentation | ADR 0018, spec and docs for scale are missing | Open |
| BR-04 | Medium | Documentation | "Exactly one PUT, never an automatic retry" is inaccurate | Open |
| BR-05 | Medium | Security | Prometheus datasource names disclosed before authorization | Open / decision |
| BR-06 | Medium | Security | `datasource` input unbounded and echoed in errors | Open |
| BR-09 | Medium | Documentation | Scale is an absolute setter; CAS/HPA/admission undocumented | Open |
| BR-10 | Medium | Documentation | Update-only callers get parent state but cannot "re-read" | Open |
| BR-12 | Medium | Dependencies | `go.sum` is not tidy after the dependency update | Open |
| BR-13 | Medium | Security | Prometheus `warnings`/`infos` bypass content redaction | Open |
| BR-18 | Medium | Correctness | Redaction depth cap applies even with no redaction rules | Open |
| BR-07 | Low | Correctness | Scale response budget checked before write with requested value | Open |
| BR-08 | Low | Correctness | Fixed `apps/v1` GVR bypasses the preferred-version contract | Open |
| BR-11 | Low | Correctness | `validateText` reports the value length instead of the limit | Open |
| BR-14 | Low | Correctness | `PrometheusError.Error()` mutates the receiver | Open |
| BR-15 | Low | Documentation | No warning for redaction no-op paths | Open |
| BR-16 | Low | Correctness | Budget guarantees violated with very small limits | Open |
| BR-17 | Low | Robustness | Prometheus JSON parser accepts trailing data and unknown status | Open |

## BR-01 — `scale` to 0 reports failure after a successful write

- **Severity:** Critical
- **Status:** Open
- **Area:** `internal/kube/scale.go:75-84`, `internal/server/scale.go:174-184,257-264`
- **Summary:** `autoscaling/v1.ScaleSpec.Replicas` is an `int32` with `json:"replicas,omitempty"`. A
  successful scale to `0` therefore returns a `Scale` object without `spec.replicas`. `scaleReplicas`
  treats the missing field as a malformed response and returns an error even though the PUT already
  succeeded.
- **Impact:** Authorized scale-to-zero mutates the cluster but the tool reports
  `scale outcome unknown; re-read before retrying`; the caller never sees the actual value (`0`) and may
  issue further writes in response.
- **Reproduction:** `TestEndToEnd/scale_to_zero` in `e2e/e2e_test.go` (with envtest assets) fails with
  `scale returned an error: scale outcome unknown; re-read before retrying`.
- **Fix direction:** Treat an absent `spec.replicas` on a successful `Scale` response as `0` (or decode
  using the typed `autoscaling/v1.Scale` shape), and add a kube-level test covering the empty response
  body for zero. Keep malformed non-zero responses fail-closed.
- **Acceptance criteria:** Scale-to-zero succeeds against envtest, returns `replicas: 0` and
  `previousReplicas`, and the e2e suite is green (after BR-02/BR-03 are also addressed as applicable).

## BR-02 — Namespace-marker check races with the scale PUT (TOCTOU)

- **Severity:** High
- **Status:** Open
- **Area:** `internal/server/scale.go:140-154,174`, `internal/kube/scale.go:29-43`
- **Summary:** The handler checks the namespace marker, then issues the conditional Deployment PUT. The
  PUT preconditions only cover the Deployment's `resourceVersion` and `uid`. Adding the marker label to
  the Namespace between the check and the PUT does not change the Deployment's `resourceVersion`, so the
  write still lands in a now marker-protected namespace.
- **Contrast:** Policy label changes are protected: any Deployment label/spec change alters its
  `resourceVersion`, so the PUT conflicts instead of writing with stale authorization.
- **Fix direction:** Decide and document the contract in ADR 0018: either the marker is a best-effort,
  point-in-time mutation check with an explicit residual race, or the boundary requires admission-time
  enforcement. Re-reading the Namespace immediately before the PUT only narrows the window.
- **Acceptance criteria:** ADR 0018 states the chosen guarantee and residual risk; code and tests match
  the documented behavior.

## BR-03 — Scale feature lacks ADR 0018, spec, threat-model analysis and doc updates

- **Severity:** High
- **Status:** Open
- **Area:** `ai/`, `AGENTS.md`, `README.md`, `configs/config.example.yaml`
- **Summary:** Code references "ADR 0018" in ~24 places, but `ai/adr/0018-*.md` does not exist and there
  is no `ai/method-specs/scale.md`. The docs still describe the server as read-only with only
  `get`/`list` (plus Prometheus), directly contradicting the new mutating tool.
- **Contract impact:** `AGENTS.md` treats `ai/` as the contract; behavior changes require an ADR/spec
  update. A mutating tool needs an explicit security decision, not only code comments.
- **Security analysis needed:** Workload activation/amplification (Pods, ServiceAccounts, Secrets, PVCs,
  external endpoints, cost), scale-to-zero availability loss, `max_scale_replicas` being a per-request
  cap only, RBAC requirements (parent `get` on `apps/deployments`, `update` on
  `apps/deployments/scale`, Namespace `get` for the marker), HPA/admission behavior, conflicts, unknown
  outcomes, and audit trail.
- **Documentation checklist:**
  - Add `ai/adr/0018-*.md` with the full decision (including BR-02, BR-04, BR-08, BR-09, BR-10).
  - Add `ai/method-specs/scale.md` and index it in `ai/method-specs/README.md`.
  - Update `AGENTS.md` (read-only claims, verb list, invariants, authorization flow, commands with
    `make test-e2e`).
  - Update `README.md` (read-only claims, tools table, scale effects, Prometheus `datasource` wording).
  - Update `ai/architecture.md` (eight tools, scale flow) and `ai/threat-model.md` (new assets, mutating
    adversary, marker race, workload activation, retries, audit).
  - Update `ai/config-reference.md` (`max_scale_replicas` default/range, `update` verb and pairing rules,
    note that `apps/deployments:*` deny does not cover `apps/deployments/scale`).
  - Update `ai/method-specs/authorization.md` (verb tuple) and `ai/testing.md` (scale bypass/edge cases).
  - Update `configs/config.example.yaml` (scale grant example, `max_scale_replicas`, deny-scope note).
  - Index this file and ADR 0018 in `ai/README.md`.
- **Acceptance criteria:** No code comment cites a missing ADR; all listed docs agree with the code;
  the scale capability has an explicit, reviewable security decision.

## BR-04 — "Exactly one PUT, never an automatic retry" is inaccurate

- **Severity:** Medium
- **Status:** Open
- **Area:** `internal/kube/scale.go:19-23,43`, `internal/server/scale.go:226-230`,
  `internal/kube/errors.go:18-20`
- **Summary:** The code makes one `dynamic.Resource(...).Update(...)` call, but the client-go REST layer
  can transparently retry retryable failures (for example 429/5xx carrying `Retry-After` or transient
  transport errors). The comments/ADR claim exactly one wire-level PUT and no automatic retry.
- **Impact:** On retryable errors, multiple wire-level PUTs with the same payload can occur; this
  increases API load and widens the BR-02 TOCTOU window. `resourceVersion`/`uid` still prevent blind
  overwrites.
- **Test gap:** `internal/server/scale_test.go:334-352` counts fake interface calls only;
  `internal/kube/scale_test.go:110-146` has no 429/5xx retry sequence.
- **Fix direction:** Either configure/disable client-go retries for the scale update or qualify the
  guarantee in comments/ADR 0018. Add an HTTP-level test with a retryable status proving the chosen
  behavior.
- **Acceptance criteria:** Documented guarantee matches actual client-go behavior; test covers retry.

## BR-05 — Prometheus datasource names are disclosed before authorization

- **Severity:** Medium
- **Status:** Open / needs explicit decision
- **Area:** `internal/server/prometheus.go:285-307,52-60,84-92`, `ai/adr/0017-prometheus-queries.md`
- **Summary:** Datasource resolution runs before the policy pipeline. Omitting `datasource` with several
  configured datasources, or passing an unknown name, returns an error listing every configured name.
  A caller with a valid provider/context gets the names without `prometheus:query`/`:range` and even
  with `policy_read: false` or `names`-filter exclusions.
- **Status of decision:** The edited ADR 0017 accepts this as intentional ("names are not confidential").
  `ai/config-reference.md:95-97` now notes that the error lists configured names, but `README.md`, the
  tool descriptions and `ai/threat-model.md` still present datasource names as only exposed through
  `list_configured_rules`/`policy_read` and omit the pre-authorization error-path disclosure, so code
  and docs still disagree about confidentiality.
- **Process note:** `ai/README.md` and ADR 0001 say accepted ADRs are not edited; ADR 0017 was edited in
  place. If the decision changes, supersede it with a new ADR instead.
- **Fix direction:** Confirm the security decision in the threat model (asset: datasource names;
  exception: configuration errors), update README/config-reference/tool descriptions, or restrict the
  listing (for example only with `policy_read`/after authorization). Add tests for both branches.
- **Acceptance criteria:** Decision documented and consistent across ADR/threat model/user docs; tests
  cover the chosen disclosure behavior.

## BR-06 — `datasource` input is unbounded and echoed in errors

- **Severity:** Medium (low security impact, amplification risk)
- **Status:** Open
- **Area:** `internal/server/prometheus.go:18-36,285-317`
- **Summary:** Unlike `provider`/`context`/`query`, the `datasource` input has no length cap or control
  character check. An unknown value is echoed with `%q` (so control characters are escaped, not raw
  injected), but an arbitrarily large string is reflected in the tool error. The configured-name list is
  also unbounded (`providers[].prometheus` has no max entries) and error responses are not shaped by
  `max_response_bytes`.
- **Fix direction:** Validate `datasource` with the same text bounds as other identifiers before
  resolution, bound the rendered name list (or overall error size), and add tests for oversized/
  control-character inputs.
- **Acceptance criteria:** Input is rejected/truncated to documented bounds; error size is bounded;
  tests cover oversized and control-character values.

## BR-07 — Scale response budget checked only before the write with the requested value

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/server/scale.go:158-184`
- **Summary:** `marshalSize(out)` is checked before the PUT while `out.Replicas` is still `requested`.
  After a successful write, `out.Replicas` is replaced by the API/admission-returned value and the
  envelope is returned without another budget check.
- **Impact:** If admission returns a different value with more digits, the final response can exceed
  `server.max_response_bytes` by a few bytes, violating invariant 13 / ADR 0013 exactly.
- **Fix direction:** Re-check the serialized size after setting the actual value (or size the worst case
  int32 width). Add a test with a tiny limit and an admission-modified value.
- **Acceptance criteria:** Returned envelope never exceeds `max_response_bytes`.

## BR-08 — Fixed `apps/v1` scale GVR bypasses the preferred-version contract

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/kube/scale.go:15-17,43`; contrast `ai/adr/0012-resource-canonicalization.md`
- **Summary:** The tool resolves `apps/deployments/scale` through discovery, but the write always uses
  the hardcoded `apps/v1` GVR. ADR 0012/method spec require the API call to use the resolved preferred
  version.
- **Impact:** No demonstrated authorization bypass (no caller resource input; canonical identity is
  fixed), but behavior can fail on clusters where `apps/v1` is not the preferred served version, and
  the exception is undocumented.
- **Fix direction:** Either resolve the write GVR from discovery after asserting the canonical identity
  is exactly `apps/deployments/scale`, or document the fixed `apps/v1` mapping as an explicit exception
  in ADR 0018.
- **Acceptance criteria:** Code and ADR agree; test covers the resolved GVR / documented exception.

## BR-09 — Scale is an absolute setter; caller-view CAS and HPA/admission semantics undocumented

- **Severity:** Medium
- **Status:** Open
- **Area:** `internal/server/scale.go:107-174`, `internal/server/server.go:167-170`
- **Summary:** The `resourceVersion` is read internally immediately before the PUT. Changes by an HPA
  or operator between the caller's earlier observation and that internal GET are overwritten without a
  conflict; there is no `expectedReplicas`/caller-supplied `resourceVersion` input. Admission can alter
  the returned value and can exceed `max_scale_replicas`; an HPA may immediately overwrite the value.
- **Test gap:** `TestScaleStaleResourceVersionConflicts` covers stale `resourceVersion` only; there is
  no test for a recreated Deployment (wrong UID) or admission-modified return value.
- **Fix direction:** Document the absolute-setter semantics and HPA/admission behavior in ADR 0018 and
  the method spec; optionally add `expectedReplicas` if compare-and-swap is required. Add UID-recreation
  and admission cases.
- **Acceptance criteria:** Contract states exact concurrency semantics; tests cover wrong UID and
  admission-modified responses.

## BR-10 — Update-only callers get parent state and cannot follow "re-read" guidance

- **Severity:** Low / Medium
- **Status:** Open
- **Area:** `internal/server/scale.go:27-38,107-117,179-184,238-264`,
  `internal/policy/types.go:21-24`, `internal/server/scale_test.go:75-88`
- **Summary:** The response exposes `previousReplicas`/`replicas` to a caller holding only
  `apps/deployments/scale:update` (no `apps/deployments:get` grant). Conflict and unknown-outcome errors
  advise "re-read before retrying", but `update` explicitly does not imply `get`, so a minimally
  privileged caller may not be able to re-read through MCP.
- **Fix direction:** Decide and document this capability boundary in ADR 0018/method spec: either accept
  the replicas disclosure and name what the caller should re-read (or via which grant/tool), or omit
  `previousReplicas`/adjust the error text. Add tests for the chosen contract.
- **Acceptance criteria:** ADR/method spec defines the disclosure and retry workflow; messages and tests
  match it.

## BR-11 — `validateText` reports the value length instead of the configured limit

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/server/validate.go:18-25`
- **Summary:** The overlong-text error uses `len(value)` as the limit argument:
  `fmt.Errorf("%s exceeds the %d byte limit", field, len(value))`. A 300-byte provider value reports
  "exceeds the 300 byte limit" instead of the actual `maxIdentifierBytes` (253).
- **Impact:** Misleading client-facing validation errors; the message states the input length, not the
  bound, and leaks the rejected input's length unnecessarily. Existing tests only check the substring
  "byte limit".
- **Fix direction:** Format `maxLen` instead of `len(value)` and add a test that asserts the configured
  limit in the message.
- **Acceptance criteria:** The error message names the configured maximum; a test covers an overlong
  `provider`/`context`/`resource` argument and the exact reported limit.

## BR-12 — `go.sum` is not tidy after the dependency update

- **Severity:** Medium
- **Status:** Open
- **Area:** `go.sum` (dependency bump to `k8s.io/* v0.37.4` and `golang.org/x/*` updates)
- **Summary:** `go mod tidy -diff` exits non-zero after the dependency updates. `go.sum` keeps stale
  checksums for superseded versions (for example `k8s.io/api v0.37.3`, `golang.org/x/net v0.57.0` and
  `v0.62.0`) and lacks checksums such as `golang.org/x/tools v0.52.0/go.mod`.
- **Impact:** Dependency metadata is inconsistent with `go.mod`; strict or offline module verification
  and any CI check that compares tidy output can fail, and the stale entries obscure the actual upgrade.
- **Reproduction:** Run `go mod tidy -diff` in the repository root; it reports a non-empty `go.sum` diff.
- **Fix direction:** Run `go mod tidy` and commit the resulting `go.sum` (and `go.mod` if it changes).
- **Acceptance criteria:** `go mod tidy -diff` prints nothing and exits 0; `go test -count=1 ./...` and
  `go build ./...` remain green.

## BR-13 — Prometheus `warnings` and `infos` bypass content redaction

- **Severity:** Medium
- **Status:** Open
- **Area:** `internal/server/prometheus.go:213-239`; `ai/adr/0017-prometheus-queries.md:146-150`
- **Summary:** `runPrometheus` applies `engine.ApplyObject` only to `response.Data`. The envelope then
  copies `response.Warnings` and `response.Infos` straight from the kube response; those strings were
  only sanitized for control characters and length in `kube/prometheus.go`. ADR 0017 states that
  `replace` applies to every string value in the decoded Prometheus JSON.
- **Impact:** A configured redaction rule for `prometheus` (for example a token pattern) masks matching
  values in `result` but not in warnings/infos returned by the upstream. Redaction is best-effort, but
  this contradicts the documented contract and can leak configured text matches.
- **Fix direction:** Run the matching rules' replacements over `Warnings` and `Infos` too (for example
  via a string-list helper or by applying the engine to a small envelope object containing them), and
  keep the existing caps.
- **Acceptance criteria:** A test with a `replace` rule for `prometheus` and a warning/info containing
  the matched text returns the marker in both lists.

## BR-14 — `PrometheusError.Error()` mutates the receiver

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/kube/errors.go:104-113`
- **Summary:** `PrometheusError.Error()` assigns `e.ErrorType = "unknown"` when the field is empty.
  `error.Error()` is expected to be read-only; concurrent rendering/logging of the same error value can
  race, and a second call observes mutated state.
- **Impact:** Data race under concurrent logging/handling of a shared error and surprising side effects
  for a value that implements `error`.
- **Fix direction:** Use a local `errorType` variable initialized from `e.ErrorType`, defaulting to
  `"unknown"` without writing to the receiver.
- **Acceptance criteria:** `Error()` does not mutate `PrometheusError`; a test covers an empty
  `ErrorType` and repeated calls (ideally under `-race` with concurrent calls).

## BR-15 — No-op redaction paths are not warned despite the documented contract

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/redact/redact.go:152-176,534` (and `applyPath`), `internal/server/redaction.go`
- **Summary:** `ai/method-specs/redaction.md:68`, `ai/adr/0015-content-redaction.md:65` and
  `ai/testing.md:44` promise that a field path matching nothing is a no-op "logged once per rule".
  `applyPath` returns only the rewritten node, `applyPath` callers in `ApplyObject` discard whether a
  match happened, and the `redact` package has no logger; nothing is warned at runtime.
- **Impact:** A typo'd path or schema change silently fails to redact with no server-side signal,
  exactly the operational risk the docs claim is mitigated by a warning.
- **Fix direction:** Have `applyPath` report whether it matched, track per-rule match state in
  `ApplyObject` (or expose it via a result/callback), and log one warning per rule through the server
  logger.
- **Acceptance criteria:** A test configures a non-matching field path and asserts one warning is logged
  per rule per request; matching paths do not warn.

## BR-16 — Budget guarantees can be violated with very small configured limits

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/server/output.go:109-151`, `internal/server/logs.go:214-244`,
  `internal/config/config.go:459-462`
- **Summary:** Config validation only requires `max_object_bytes > 0` and `max_response_bytes > 0` (and
  `max_log_bytes < max_response_bytes`). `shapeGet` and `fitObject` still return `objectMinimal` when
  even that exceeds `max_object_bytes` or `max_response_bytes`; `truncateLog` can reduce content to
  empty but the fixed envelope can still exceed a tiny `max_response_bytes`.
- **Impact:** A valid configuration can produce responses larger than `max_response_bytes` or objects
  larger than `max_object_bytes`, violating invariant 13 / ADR 0013 in exactly the same way as BR-07.
- **Fix direction:** Validate a feasible minimum for the server limits (accounting for the envelope
  overhead and worst-case identifier sizes) or fail closed with an error when the reduced response
  still does not fit, before returning it. Add tests with very small limits.
- **Acceptance criteria:** Either config load rejects infeasible limits or every tool guarantees the
  serialized response/object respects its configured limit.

## BR-17 — Prometheus JSON parser accepts trailing data and unknown status

- **Severity:** Low
- **Status:** Open
- **Area:** `internal/kube/prometheus.go:309-330` (`parsePrometheusResponse`)
- **Summary:** `json.Decoder.Decode(&doc)` reads only the first JSON value and ignores trailing bytes.
  The status check treats every value other than `"error"` as success, including a missing or unknown
  `status` field (for example `{}`).
- **Impact:** A malformed or truncated/padded upstream response is accepted as a successful empty or
  partial result instead of being mapped to `ErrPrometheusUpstream`, weakening the "only valid
  Prometheus JSON" boundary.
- **Fix direction:** Require `status == "success"` for the success path, reject an unknown status as
  `ErrPrometheusUpstream`, and ensure a second `Decode` returns `io.EOF` (no trailing JSON data).
- **Acceptance criteria:** Unit tests cover trailing garbage, a missing/unknown `status`, and a valid
  success response; malformed payloads return `ErrPrometheusUpstream`.

## BR-18 — Redaction depth cap applies even with no redaction rules

- **Severity:** Medium
- **Status:** Open
- **Area:** `internal/redact/redact.go:152-160,345-390`, `internal/server/get.go:117-125`,
  `internal/server/list.go`
- **Summary:** `Engine.ApplyObject` calls `copyObject`/`deepCopy` before checking
  `len(matched) == 0`. `deepCopy` enforces `MaxDepth` (64), so a provider without any `redactions`
  (or with only non-matching rules) still rejects objects nested deeper than 64: `get` answers
  "not found" and `list` drops the item and sets `truncated`.
- **Impact:** Behavior contradicts ADR 0015's opt-in contract ("a provider without `redactions`
  returns content as stored") and can hide legitimate deeply nested CRD objects or fail availability
  in exactly the providers that opted out of redaction.
- **Fix direction:** When no rules match (or the engine has no rules), return the object without the
  bounded redaction copy/walk, or separate a plain deep copy from the depth-limited walk and enforce
  the caps only when redaction is actually applied. Add a test with no redactions configured and a
  deeply nested object.
- **Acceptance criteria:** With no `redactions` configured, `get`/`list` return a >64-deep object as
  stored; cap enforcement remains for matching redaction rules.
