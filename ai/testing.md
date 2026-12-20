# Testing strategy

Authorization is the product, so the tests must prove the invariants and the fail-closed boundaries, and
catch bypasses. The policy engine is backend-agnostic, so most of it is testable without a cluster.

## Layers

1. **Policy engine unit tests** (`internal/policy`): table-driven evaluation of first-match-wins,
   `deny` with and without capabilities, `allow`/`deny` with `labels`/`names` filters and fall-through, the
   `""` cluster marker, and the namespace-marker exemption. Backend dependencies are injected interfaces,
   so fakes suffice.
2. **Canonicalization tests** (ADR 0012): the test vectors from `method-specs/resource-canonicalization.md`,
   including alias, case, `core/`, group-vs-subresource and ambiguity.
3. **Config tests**: strict parsing (unknown keys rejected), validation errors, defaults, and golden valid
   configurations.
4. **Server/tool tests** with a fake cluster (`k8s.io/client-go/dynamic/fake` plus a fake RESTMapper):
   per-item `list` filtering, the output envelope, truncation and the response budget, and error hygiene.
5. **Pod-log tests**: the fixed `pods/log` canonicalisation, explicit-grant denial, the pod fetch that
   supplies labels, container selection, `tailLines`/`max_log_bytes` bounds and `truncated`, and that no
   `follow` input is accepted.
6. **Redaction tests** (`internal/redact`): path grammar, phase order, `replace` interval union, the hard
   caps, and placement over `get`, `list` and `logs`.
7. **Race tests**: `go test -race ./...`.
8. **Fail-closed boundary tests**: discovery failure, **partial** discovery failure, marker-check failure,
   and unknown/ambiguous resources.

## Bypass attempts and their required outcome

| Attempt | Required outcome |
|---------|------------------|
| deny on `apps/deployments`, request `deploy` / `Deployment` | denied (same canonical form) |
| `*:get` | never reaches secrets, RBAC objects, config maps or subresources |
| `*:get` for pod logs | denied: `logs` needs the explicit `pods/log:get` |
| multi-container pod without `container` | validation error, no log text |
| a `follow` argument on `logs` | rejected as unknown input; no stream |
| a log larger than `max_log_bytes` | bounded text, `truncated: true` |
| `namespaces: ["*"]` or `["**"]` | never matches cluster-scoped (`""`) |
| broad `allow` above a specific `deny` | the deny is shadowed (documented; no warning in v1) |
| namespace marker whose check fails | denied (fail-closed) |
| a denied / filter-excluded object | reported exactly like a non-existent one |
| hidden list items | the count is never returned |
| an oversized object | valid JSON, reduced, flagged `truncated` |
| server credentials | never present in output or logs |
| a redacted field path matches nothing | no-op, warned once (best-effort, not fail-closed) |
| a redaction cap breached | object not returned (`get`/`logs`: not found; `list`: item dropped) |
| a redaction `fields` path against log text | no effect; only `replace` applies to text |
| overlapping `replace` matches | the first matching rule's marker wins (deterministic) |
| a plaintext secret value in `Secret.data` | NOT caught by `replace` (base64); only `fields: remove data` protects |
| a redaction rule with an unresolvable/ambiguous resource | skipped + warned (capability logic) |
| a redaction `replace`/`text` literal | never returned by `list_configured_rules`, never logged |
| pod logs for a denied, filtered or missing pod | reported exactly like a non-existent pod |
| `*:query` / `*:range` in config | rejected at load (query/range only with exact `prometheus`) |
| `*:get` or `prometheus:get` for a query | denied: only `prometheus:query`/`:range` grant the tools |
| `prometheus:query` for a `prometheus:range` request | denied: query and range are separate grants |
| `prometheus` datasource via `list_configured_rules` | names exposed; namespace/service/port not exposed |
| a `deny prometheus:*` without a CRD / under partial discovery | still denies the synthetic query/range half |
| Prometheus `timeout`/`stats`/`url`/`path`/`port`/`limit` inputs | rejected as unknown input; server sets timeout |
| a query with control characters or above the length cap | validation error, no API call |
| a range with `end < start`, too-fine `step` or too-long range | validation error before the API call |
| a redirect (3xx) from the proxy | error; the bearer token is never forwarded to another host |
| an oversized Prometheus response | error (`query failed (response too large)`), never truncated JSON |
| a non-JSON 200 response | generic upstream error; the body is never returned |
| large Prometheus numbers (> 2^53) | preserved via `json.Number` |
| more than `max_prometheus_concurrency` queries | rejected immediately, not queued |
| an unknown `datasource` | configuration error, not an object-existence oracle |
| an omitted `datasource` with one configured datasource | resolved automatically; the envelope reports the name |
| an omitted `datasource` with several configured datasources | configuration error that lists the names |
| a 403 on the Service fetch or the proxy | `forbidden` with HTTP status (accepted rights oracle) |
| a Prometheus error JSON | sanitized, length-capped, control chars stripped |
| a credential-plugin failure during a query | secret-free classification, never plugin output |

## Commands

```bash
go test ./...
go test -race ./...
go test -tags=e2e -count=1 ./e2e/...   # end-to-end tests; need envtest assets
go vet ./...
gofmt -l .        # must print nothing
```

The end-to-end tests locate the envtest assets via `KUBEBUILDER_ASSETS` or the setup-envtest default
directory; they are run in CI.

## Notes

- Tests must not require a real cluster; use the dynamic fake and a fake RESTMapper.
- Every security-relevant behavior change should add or update a case in the bypass table.
