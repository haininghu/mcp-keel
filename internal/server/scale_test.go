package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/haininghu/mcp-keel/internal/config"
	"github.com/haininghu/mcp-keel/internal/kube"
	"github.com/haininghu/mcp-keel/internal/policy"
)

func scaleAllowRule(namespaces ...string) []config.RuleConfig {
	return []config.RuleConfig{allowRule(namespaces, grant("apps/deployments/scale", policy.VerbUpdate))}
}

func scaleEnv(t *testing.T, cfg *config.Config, cluster *fakeCluster) *testEnv {
	t.Helper()
	return newTestEnv(t, cfg, cluster)
}

// scaleNum reads an int32 field that the test harness decodeJSON turned into a
// JSON float64.
func scaleNum(t *testing.T, v any) float64 {
	t.Helper()
	n, ok := v.(float64)
	if !ok {
		t.Fatalf("value type = %T, want float64", v)
	}
	return n
}

func TestScaleSuccessEnvelope(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", map[string]string{"app": "web"}, 2)
	env := scaleEnv(t, cfg, cluster)

	out := env.callOK("scale", scaleArgs("ns", "web", 3))
	if out["provider"] != "test" || out["context"] != "ctx" {
		t.Errorf("provider/context = %v/%v", out["provider"], out["context"])
	}
	if out["resource"] != "apps/deployments/scale" {
		t.Errorf("resource = %v, want apps/deployments/scale", out["resource"])
	}
	if out["namespace"] != "ns" || out["name"] != "web" {
		t.Errorf("namespace/name = %v/%v", out["namespace"], out["name"])
	}
	if prev := scaleNum(t, out["previousReplicas"]); prev != 2 {
		t.Errorf("previousReplicas = %v, want 2", prev)
	}
	if rep := scaleNum(t, out["replicas"]); rep != 3 {
		t.Errorf("replicas = %v, want 3 (the actual value returned)", rep)
	}
	if _, present := out["object"]; present {
		t.Error("scale response must not carry object content")
	}

	if cluster.scaleCalls != 1 {
		t.Fatalf("scaleCalls = %d, want exactly 1 PUT", cluster.scaleCalls)
	}
	if cluster.lastScaleNS != "ns" || cluster.lastScaleName != "web" || cluster.lastScaleReplicas != 3 {
		t.Errorf("scale args = %s/%s/%d", cluster.lastScaleNS, cluster.lastScaleName, cluster.lastScaleReplicas)
	}
	if cluster.lastScaleRV != "760" || cluster.lastScaleUID != "deploy-uid" {
		t.Errorf("scale rv/uid = %q/%q, want the parent's resourceVersion and uid",
			cluster.lastScaleRV, cluster.lastScaleUID)
	}
}

func TestScaleNeedsNoSeparateDeploymentsGetGrant(t *testing.T) {
	// Only apps/deployments/scale:update is granted; there is no
	// apps/deployments:get. The parent fetch is an internal read that needs no
	// additional policy grant (ADR 0018).
	cfg := baseConfig(scaleAllowRule("ns"))
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	out := env.callOK("scale", scaleArgs("ns", "web", 4))
	if scaleNum(t, out["replicas"]) != 3 {
		t.Errorf("replicas = %v, want the fake actual 3", out["replicas"])
	}
}

func TestScaleReplicasValidation(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cases := map[string]struct {
		replicas any
		want     string
	}{
		"omitted":       {replicas: nil, want: "replicas"},
		"null":          {replicas: nil, want: ""}, // handled below
		"negative":      {replicas: -5, want: "negative"},
		"over cap":      {replicas: 101, want: "server limit"},
		"fractional":    {replicas: 2.5, want: ""}, // rejected by the schema
		"zero allowed?": {replicas: 0, want: ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cluster := baseCluster()
			cluster.getObj = deployment("web", "ns", nil, 2)
			env := scaleEnv(t, cfg, cluster)
			args := map[string]any{"provider": "test", "context": "ctx", "namespace": "ns", "name": "web"}
			if name != "omitted" {
				args["replicas"] = tc.replicas
			}
			if name == "zero allowed?" {
				out := env.callOK("scale", args)
				if scaleNum(t, out["replicas"]) != 3 {
					t.Errorf("replicas = %v", out["replicas"])
				}
				if cluster.scaleCalls != 1 {
					t.Errorf("scaleCalls = %d, want 1 (scale-to-zero is allowed)", cluster.scaleCalls)
				}
				return
			}
			msg := env.callErr("scale", args)
			if tc.want != "" && !strings.Contains(msg, tc.want) {
				t.Errorf("error = %q, want it to contain %q", msg, tc.want)
			}
			if cluster.scaleCalls != 0 {
				t.Fatalf("scaleCalls = %d, want 0 (invalid replicas must not write)", cluster.scaleCalls)
			}
		})
	}
}

func TestScaleUnknownFieldsRejected(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	for _, field := range []string{"resourceVersion", "expectedReplicas", "patch", "timeout"} {
		args := scaleArgs("ns", "web", 3)
		args[field] = "x"
		if msg := env.callErr("scale", args); msg == "" {
			t.Errorf("unknown field %q was not rejected", field)
		}
	}
	if cluster.scaleCalls != 0 {
		t.Fatalf("scaleCalls = %d, want 0 (unknown fields rejected before any write)", cluster.scaleCalls)
	}
}

func TestScalePreCheckDenyAvoidsClusterCalls(t *testing.T) {
	cfg := baseConfig([]config.RuleConfig{
		{Namespaces: []string{"ns"}, Effect: policy.EffectDeny},
		allowRule([]string{"ns"}, grant("apps/deployments/scale", policy.VerbUpdate)),
	})
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "not found") {
		t.Fatalf("error = %q, want not found", msg)
	}
	if cluster.getCalls != 0 {
		t.Errorf("getCalls = %d, want 0 (pre-check deny avoids the parent fetch)", cluster.getCalls)
	}
	if cluster.scaleCalls != 0 {
		t.Errorf("scaleCalls = %d, want 0", cluster.scaleCalls)
	}
}

func TestScaleLabelDenyAfterFetchWritesNothing(t *testing.T) {
	cfg := baseConfig([]config.RuleConfig{
		{Namespaces: []string{"ns"}, Effect: policy.EffectDeny, Capabilities: []config.CapabilityGrant{
			{
				Resource: "apps/deployments/scale",
				Verb:     policy.VerbUpdate,
				Filter:   policy.CapabilityFilter{Labels: policy.LabelFilter{Require: []string{"noai"}}},
			},
		}},
		allowRule([]string{"ns"}, grant("apps/deployments/scale", policy.VerbUpdate)),
	})
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", map[string]string{"noai": "true"}, 2)
	env := scaleEnv(t, cfg, cluster)

	if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "not found") {
		t.Fatalf("error = %q, want not found", msg)
	}
	if cluster.getCalls != 1 {
		t.Errorf("getCalls = %d, want 1 (labels force the fetch)", cluster.getCalls)
	}
	if cluster.scaleCalls != 0 {
		t.Errorf("scaleCalls = %d, want 0", cluster.scaleCalls)
	}
}

func TestScaleNameDenyAfterFetchWritesNothing(t *testing.T) {
	cfg := baseConfig([]config.RuleConfig{
		{Namespaces: []string{"ns"}, Effect: policy.EffectDeny, Capabilities: []config.CapabilityGrant{
			{
				Resource: "apps/deployments/scale",
				Verb:     policy.VerbUpdate,
				Filter:   policy.CapabilityFilter{Names: policy.NameFilter{Include: []string{"blocked-*"}}},
			},
		}},
		allowRule([]string{"ns"}, grant("apps/deployments/scale", policy.VerbUpdate)),
	})
	cluster := baseCluster()
	cluster.getObj = deployment("blocked-web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	if msg := env.callErr("scale", scaleArgs("ns", "blocked-web", 3)); !strings.Contains(msg, "not found") {
		t.Fatalf("error = %q, want not found", msg)
	}
	if cluster.scaleCalls != 0 {
		t.Errorf("scaleCalls = %d, want 0", cluster.scaleCalls)
	}
}

func TestScaleNamespaceMarkerDenies(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cfg.Server.NamespaceMarker.Enabled = true
	cluster := baseCluster()
	cluster.marked["ns"] = true
	cluster.getObj = deployment("web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "not found") {
		t.Fatalf("error = %q, want not found", msg)
	}
	if cluster.scaleCalls != 0 {
		t.Errorf("scaleCalls = %d, want 0", cluster.scaleCalls)
	}
}

func TestScaleNamespaceMarkerCheckFailureFailsClosed(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cfg.Server.NamespaceMarker.Enabled = true
	cluster := baseCluster()
	cluster.markerErr = errors.New("namespaces get forbidden")
	cluster.getObj = deployment("web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "not found") {
		t.Fatalf("error = %q, want not found", msg)
	}
	if cluster.scaleCalls != 0 {
		t.Errorf("scaleCalls = %d, want 0", cluster.scaleCalls)
	}
}

func TestScaleDiscoveryFailuresWriteNothing(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))

	t.Run("ambiguous", func(t *testing.T) {
		cluster := baseCluster()
		cluster.ambiguous["apps/deployments/scale"] = true
		cluster.getObj = deployment("web", "ns", nil, 2)
		env := scaleEnv(t, cfg, cluster)
		if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "ambiguous resource") {
			t.Fatalf("error = %q, want ambiguous resource", msg)
		}
		if cluster.scaleCalls != 0 || cluster.getCalls != 0 {
			t.Fatalf("get/scale calls = %d/%d, want 0/0", cluster.getCalls, cluster.scaleCalls)
		}
	})

	t.Run("unknown", func(t *testing.T) {
		cluster := baseCluster()
		cluster.canonicalErr = map[string]error{
			"apps/deployments/scale": errors.New("unknown resource"),
		}
		cluster.getObj = deployment("web", "ns", nil, 2)
		env := scaleEnv(t, cfg, cluster)
		if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "could not resolve resource") {
			t.Fatalf("error = %q, want could not resolve resource", msg)
		}
		if cluster.scaleCalls != 0 {
			t.Fatalf("scaleCalls = %d, want 0", cluster.scaleCalls)
		}
	})

	t.Run("unsupported update verb", func(t *testing.T) {
		cluster := baseCluster()
		cluster.supportsVerb = map[string]bool{"apps/deployments/scale|update": false}
		cluster.getObj = deployment("web", "ns", nil, 2)
		env := scaleEnv(t, cfg, cluster)
		if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "does not support update") {
			t.Fatalf("error = %q, want does not support update", msg)
		}
		if cluster.scaleCalls != 0 || cluster.getCalls != 0 {
			t.Fatalf("get/scale calls = %d/%d, want 0/0", cluster.getCalls, cluster.scaleCalls)
		}
	})
}

func TestScaleMissingParentFieldsBlocksWrite(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))

	cases := map[string]func(*unstructured.Unstructured){
		"missing resourceVersion": func(o *unstructured.Unstructured) {
			meta, _ := o.Object["metadata"].(map[string]any)
			meta["resourceVersion"] = ""
		},
		"missing uid": func(o *unstructured.Unstructured) {
			meta, _ := o.Object["metadata"].(map[string]any)
			meta["uid"] = ""
		},
		"missing spec.replicas": func(o *unstructured.Unstructured) {
			delete(o.Object, "spec")
		},
		"fractional spec.replicas": func(o *unstructured.Unstructured) {
			spec, _ := o.Object["spec"].(map[string]any)
			spec["replicas"] = 2.5
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cluster := baseCluster()
			parent := deployment("web", "ns", nil, 2)
			mutate(parent)
			cluster.getObj = parent
			env := scaleEnv(t, cfg, cluster)
			if msg := env.callErr("scale", scaleArgs("ns", "web", 3)); !strings.Contains(msg, "not found") {
				t.Fatalf("error = %q, want not found", msg)
			}
			if cluster.scaleCalls != 0 {
				t.Fatalf("scaleCalls = %d, want 0", cluster.scaleCalls)
			}
		})
	}
}

func TestScaleConflictExactlyOnePutNoRetry(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", nil, 2)
	// A stale resourceVersion (a concurrent write or HPA) is a conflict; the
	// tool must not retry or blind-overwrite.
	cluster.scaleErr = &kube.StatusError{Sentinel: kube.ErrConflict, Code: 409}
	env := scaleEnv(t, cfg, cluster)

	msg := env.callErr("scale", scaleArgs("ns", "web", 3))
	if !strings.Contains(msg, "conflict") || !strings.Contains(msg, "HTTP 409") || !strings.Contains(msg, "re-read") {
		t.Fatalf("error = %q, want conflict (HTTP 409); re-read before retrying", msg)
	}
	if cluster.scaleCalls != 1 {
		t.Fatalf("scaleCalls = %d, want exactly 1 PUT (no retry)", cluster.scaleCalls)
	}
	if cluster.getCalls != 1 {
		t.Fatalf("getCalls = %d, want 1", cluster.getCalls)
	}
}

func TestScaleErrorMapping(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))

	cases := []struct {
		name   string
		err    error
		want   string
		absent []string
	}{
		{name: "forbidden", err: &kube.StatusError{Sentinel: kube.ErrForbidden, Code: 403}, want: "forbidden (HTTP 403)"},
		{name: "unauthorized", err: &kube.StatusError{Sentinel: kube.ErrUnauthorized, Code: 401}, want: "unauthorized (HTTP 401)"},
		{name: "not found", err: kube.ErrNotFound, want: "not found"},
		{name: "unprocessable", err: &kube.StatusError{Sentinel: kube.ErrRequestFailed, Code: 422}, want: "request failed (HTTP 422)"},
		{name: "bad request", err: &kube.StatusError{Sentinel: kube.ErrRequestFailed, Code: 400}, want: "request failed (HTTP 400)"},
		{name: "server error", err: &kube.StatusError{Sentinel: kube.ErrRequestFailed, Code: 500}, want: "scale outcome unknown"},
		{name: "timeout", err: &kube.StatusError{Sentinel: kube.ErrRequestFailed}, want: "scale outcome unknown"},
		{name: "malformed success", err: errors.New("kube: malformed scale response"), want: "scale outcome unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cluster := baseCluster()
			cluster.getObj = deployment("web", "ns", nil, 2)
			cluster.scaleErr = tc.err
			env := scaleEnv(t, cfg, cluster)
			msg := env.callErr("scale", scaleArgs("ns", "web", 3))
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("error = %q, want it to contain %q", msg, tc.want)
			}
			for _, absent := range []string{"response", "body", "StatusReason", "{\\n"} {
				if strings.Contains(msg, absent) {
					t.Errorf("error = %q leaked %q", msg, absent)
				}
			}
			if cluster.scaleCalls != 1 {
				t.Fatalf("scaleCalls = %d, want 1 (the PUT was attempted)", cluster.scaleCalls)
			}
		})
	}
}

func TestScaleCredentialPluginFailureIsActionable(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", nil, 2)
	cluster.scaleErr = &kube.CredentialError{Plugin: "gcloud"}
	env := scaleEnv(t, cfg, cluster)

	msg := env.callErr("scale", scaleArgs("ns", "web", 3))
	if !strings.Contains(msg, "gcloud auth login") {
		t.Fatalf("error = %q, want the gcloud re-authentication hint", msg)
	}
	if strings.Contains(msg, "exec") {
		t.Fatalf("error = %q leaked plugin output", msg)
	}
}

func TestScaleOversizedEnvelopeRejectedBeforePut(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cfg.Server.MaxResponseBytes = 1 // impossibly small: any envelope is over-budget
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", nil, 2)
	env := scaleEnv(t, cfg, cluster)

	msg := env.callErr("scale", scaleArgs("ns", "web", 3))
	if !strings.Contains(msg, "response too large") {
		t.Fatalf("error = %q, want response too large", msg)
	}
	if cluster.scaleCalls != 0 {
		t.Fatalf("scaleCalls = %d, want 0 (budget rejected before the PUT)", cluster.scaleCalls)
	}
}

func TestScaleLogsAllowedResultWithoutBodies(t *testing.T) {
	cfg := baseConfig(scaleAllowRule("ns"))
	cluster := baseCluster()
	cluster.getObj = deployment("web", "ns", map[string]string{"app": "web"}, 2)
	env := scaleEnv(t, cfg, cluster)

	env.callOK("scale", scaleArgs("ns", "web", 3))

	logs := env.logs.String()
	if !strings.Contains(logs, "scale completed") {
		t.Errorf("logs missing the scale completed line: %s", logs)
	}
	if !strings.Contains(logs, "previousReplicas=2") || !strings.Contains(logs, "requestedReplicas=3") ||
		!strings.Contains(logs, "actualReplicas=3") {
		t.Errorf("logs missing the from/to replicas: %s", logs)
	}
	for _, secret := range []string{"app=web", "labels", "resourceVersion", "deploy-uid", "spec"} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs leaked %q: %s", secret, logs)
		}
	}
}

func TestScaleSchemaRequiresMandatoryFields(t *testing.T) {
	env := scaleEnv(t, baseConfig(scaleAllowRule("ns")), baseCluster())
	tools, err := env.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var schema any
	for _, tool := range tools.Tools {
		if tool.Name == "scale" {
			schema = tool.InputSchema
		}
	}
	if schema == nil {
		t.Fatal("scale tool not found")
	}
	data, err := json.Marshal(schema)
	if err != nil {
		t.Fatalf("marshal schema: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}
	required, _ := parsed["required"].([]any)
	for _, field := range []string{"provider", "context", "namespace", "name", "replicas"} {
		found := false
		for _, entry := range required {
			if entry == field {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s is not required in the scale input schema: %s", field, data)
		}
	}
}
