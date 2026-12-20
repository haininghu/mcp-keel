package config

import (
	"testing"

	"github.com/haininghu/mcp-keel/internal/policy"
)

// scaleConfig renders a minimal valid configuration with a single rule whose
// capabilities are provided, for the update-verb pairing tests.
func scaleConfig(effect, capabilities, serverExtra string) string {
	server := "server: {}"
	if serverExtra != "" {
		server = "server:\n" + serverExtra
	}
	return `version: 1
` + server + `
providers:
  - name: p
    contexts: ["*"]
    rules:
      - namespaces: ["*"]
        effect: ` + effect + `
        capabilities:
          ` + capabilities + `
`
}

func TestParseScaleValidGrants(t *testing.T) {
	// A deny rule with no capabilities (scope-only deny) is already covered by
	// existing tests; the cases here exercise the exact pairings ADR 0018
	// accepts.
	cases := map[string]struct {
		effect       string
		caps         string
		verb         policy.Verb
		verbWildcard bool
	}{
		"allow exact": {
			effect: "allow", caps: `- apps/deployments/scale:update`, verb: policy.VerbUpdate,
		},
		"allow exact with filter": {
			effect: "allow", verb: policy.VerbUpdate,
			caps: `- "apps/deployments/scale:update":
              labels:
                require: ["app=web"]
              names:
                include: ["web-*"]`,
		},
		"deny exact": {
			effect: "deny", caps: `- apps/deployments/scale:update`, verb: policy.VerbUpdate,
		},
		"deny verb wildcard": {
			effect: "deny", caps: `- "apps/deployments/scale:*"`, verbWildcard: true,
		},
		"deny resource wildcard": {
			effect: "deny", caps: `- "*:update"`, verb: policy.VerbUpdate,
		},
		"deny total": {
			effect: "deny", caps: `- "*:*"`, verbWildcard: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse([]byte(scaleConfig(tc.effect, tc.caps, "")))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			grants := cfg.Providers[0].Rules[0].Capabilities
			if len(grants) != 1 {
				t.Fatalf("capabilities = %d, want 1", len(grants))
			}
			if tc.verbWildcard {
				if !grants[0].VerbWildcard {
					t.Errorf("VerbWildcard = false, want true")
				}
				return
			}
			if grants[0].Verb != policy.VerbUpdate {
				t.Errorf("verb = %q, want update", grants[0].Verb)
			}
		})
	}
}

func TestParseScaleRejectsInvalidPairings(t *testing.T) {
	cases := map[string]struct {
		effect string
		caps   string
	}{
		"allow base resource":      {effect: "allow", caps: `- apps/deployments:update`},
		"allow pods":               {effect: "allow", caps: `- pods:update`},
		"allow statefulsets scale": {effect: "allow", caps: `- apps/statefulsets/scale:update`},
		"allow alias":              {effect: "allow", caps: `- deployments/scale:update`},
		"allow wildcard resource":  {effect: "allow", caps: `- "*:update"`},
		"deny base resource":       {effect: "deny", caps: `- apps/deployments:update`},
		"deny pods":                {effect: "deny", caps: `- pods:update`},
		"deny alias":               {effect: "deny", caps: `- deployments/scale:update`},
		"deny statefulsets scale":  {effect: "deny", caps: `- apps/statefulsets/scale:update`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(scaleConfig(tc.effect, tc.caps, ""))); err == nil {
				t.Fatalf("Parse() error = nil, want a rejection for %q", tc.caps)
			}
		})
	}
}

func TestParseScaleMaxReplicasValidation(t *testing.T) {
	bad := map[string]string{
		"zero":     "  max_scale_replicas: 0",
		"negative": "  max_scale_replicas: -1",
		"too big":  "  max_scale_replicas: 10001",
	}
	for name, extra := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(scaleConfig("allow", `- apps/deployments/scale:update`, extra))); err == nil {
				t.Fatalf("Parse() error = nil, want a max_scale_replicas rejection")
			}
		})
	}
}

func TestParseScaleMaxReplicasDefaultsAndOverride(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		cfg, err := Parse([]byte(scaleConfig("allow", `- apps/deployments/scale:update`, "")))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Server.MaxScaleReplicas != defaultMaxScaleReplicas {
			t.Fatalf("MaxScaleReplicas = %d, want default %d", cfg.Server.MaxScaleReplicas, defaultMaxScaleReplicas)
		}
	})

	t.Run("explicit", func(t *testing.T) {
		cfg, err := Parse([]byte(scaleConfig("allow", `- apps/deployments/scale:update`, "  max_scale_replicas: 500")))
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if cfg.Server.MaxScaleReplicas != 500 {
			t.Fatalf("MaxScaleReplicas = %d, want 500", cfg.Server.MaxScaleReplicas)
		}
	})
}
