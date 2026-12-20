# Bug reports

Open findings from the review of the uncommitted `scale` and optional-Prometheus-`datasource` changes.
Each report is self-contained and meant to be fixed later.

The e2e asset-discovery bug and its missing CI coverage (finding 2) are already fixed separately: see
`e2e/e2e_test.go` and the `e2e` job in `.github/workflows/ci.yaml`.

Severity: **Critical** (data/availability or security boundary broken), **High** (correctness or contract
broken), **Medium** (security/behavior risk or important test/doc gap), **Low** (edge case or polish).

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
- **Status of decision:** The edited ADR 0017 accepts this as intentional ("names are not confidential"),
  but `README.md`, `ai/config-reference.md`, tool descriptions and `ai/threat-model.md` do not reflect
  the error-path disclosure, so code and docs disagree about confidentiality.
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
