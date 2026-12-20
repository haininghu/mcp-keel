package policy

import "testing"

var (
	scaleRes  = Resource{Group: "apps", Name: "deployments", Subresource: "scale"}
	deployRes = Resource{Group: "apps", Name: "deployments"}
)

// scaleRequest builds a namespaced update request against the scale subresource.
func scaleRequest(namespace, name string) Request {
	return Request{Namespace: namespace, Namespaced: true, Resource: scaleRes, Verb: VerbUpdate, Name: name}
}

func mustBuild(t *testing.T, specs []RuleSpec) *Policy {
	t.Helper()
	p, err := Build(specs, nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return p
}

func allowRuleSpec(ns string, grants ...CapabilityGrant) RuleSpec {
	return RuleSpec{Namespaces: []string{ns}, Effect: EffectAllow, Capabilities: grants}
}

func TestVerbUpdateDoesNotImplyOtherVerbs(t *testing.T) {
	p := mustBuild(t, []RuleSpec{allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate})})

	req := scaleRequest("ns", "web")
	if !p.Evaluate(&req).Allowed {
		t.Fatal("apps/deployments/scale:update was not granted")
	}
	for _, verb := range []Verb{VerbGet, VerbList, VerbQuery, VerbRange} {
		r := scaleRequest("ns", "web")
		r.Verb = verb
		if p.Evaluate(&r).Allowed {
			t.Errorf("verb %q was implied by an update grant", verb)
		}
	}
}

func TestOtherVerbsDoNotImplyUpdate(t *testing.T) {
	// A pods:get grant never satisfies scale update, and a scale:get grant (a
	// valid-but-unused capability) never satisfies the update verb either.
	p := mustBuild(t, []RuleSpec{allowRuleSpec("ns",
		CapabilityGrant{Resource: Resource{Name: "pods"}, Verb: VerbGet},
		CapabilityGrant{Resource: scaleRes, Verb: VerbGet},
	)})

	req := scaleRequest("ns", "web")
	if p.Evaluate(&req).Allowed {
		t.Fatal("an update request was granted by read-only verbs")
	}
	if p.GrantsAnywhere(scaleRes, VerbUpdate) {
		t.Fatal("GrantsAnywhere(scale, update) = true with only read grants")
	}
}

func TestAllowResourceWildcardNeverGrantsScale(t *testing.T) {
	// Defense in depth: an allow "*:update" is rejected at config load, but the
	// engine must still never let a resource wildcard grant a subresource.
	p := mustBuild(t, []RuleSpec{allowRuleSpec("ns", CapabilityGrant{ResourceWildcard: true, Verb: VerbUpdate})})

	req := scaleRequest("ns", "web")
	if p.Evaluate(&req).Allowed {
		t.Fatal("an allow resource wildcard granted the scale subresource")
	}
	if p.GrantsAnywhere(scaleRes, VerbUpdate) {
		t.Fatal("GrantsAnywhere(scale, update) = true for an allow resource wildcard")
	}
}

func TestBaseResourceVerbWildcardDoesNotCoverScale(t *testing.T) {
	// apps/deployments:* on a deny rule covers the base resource, not the scale
	// subresource; the update grant must be evaluated independently.
	p := mustBuild(t, []RuleSpec{
		{
			Namespaces:   []string{"ns"},
			Effect:       EffectDeny,
			Capabilities: []CapabilityGrant{{Resource: deployRes, VerbWildcard: true}},
		},
		allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
	})

	req := scaleRequest("ns", "web")
	if !p.Evaluate(&req).Allowed {
		t.Fatal("apps/deployments:* deny incorrectly covered apps/deployments/scale:update")
	}

	d := p.Evaluate(&Request{Namespace: "ns", Namespaced: true, Resource: deployRes, Verb: VerbGet, Name: "web"})
	if d.Allowed || !d.Matched {
		t.Fatal("apps/deployments:* deny did not deny the base resource")
	}
}

func TestScaleDenyForms(t *testing.T) {
	cases := []struct {
		name string
		spec RuleSpec
	}{
		{
			name: "exact update deny",
			spec: RuleSpec{Namespaces: []string{"ns"}, Effect: EffectDeny,
				Capabilities: []CapabilityGrant{{Resource: scaleRes, Verb: VerbUpdate}}},
		},
		{
			name: "verb wildcard deny",
			spec: RuleSpec{Namespaces: []string{"ns"}, Effect: EffectDeny,
				Capabilities: []CapabilityGrant{{Resource: scaleRes, VerbWildcard: true}}},
		},
		{
			name: "resource wildcard update deny",
			spec: RuleSpec{Namespaces: []string{"ns"}, Effect: EffectDeny,
				Capabilities: []CapabilityGrant{{ResourceWildcard: true, Verb: VerbUpdate}}},
		},
		{
			name: "total deny",
			spec: RuleSpec{Namespaces: []string{"ns"}, Effect: EffectDeny,
				Capabilities: []CapabilityGrant{{ResourceWildcard: true, VerbWildcard: true}}},
		},
		{
			name: "scope-only deny",
			spec: RuleSpec{Namespaces: []string{"ns"}, Effect: EffectDeny},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustBuild(t, []RuleSpec{tc.spec, allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate})})
			req := scaleRequest("ns", "web")
			if d := p.Evaluate(&req); d.Allowed {
				t.Fatalf("scale update was granted despite a %s deny", tc.name)
			}
		})
	}
}

func TestScaleFirstMatchWins(t *testing.T) {
	t.Run("deny before allow", func(t *testing.T) {
		p := mustBuild(t, []RuleSpec{
			{Namespaces: []string{"ns"}, Effect: EffectDeny,
				Capabilities: []CapabilityGrant{{Resource: scaleRes, Verb: VerbUpdate}}},
			allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
		})
		req := scaleRequest("ns", "web")
		if p.Evaluate(&req).Allowed {
			t.Fatal("a later allow shadowed an earlier specific deny")
		}
	})

	t.Run("allow before deny", func(t *testing.T) {
		p := mustBuild(t, []RuleSpec{
			allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
			{Namespaces: []string{"ns"}, Effect: EffectDeny,
				Capabilities: []CapabilityGrant{{Resource: scaleRes, Verb: VerbUpdate}}},
		})
		req := scaleRequest("ns", "web")
		if !p.Evaluate(&req).Allowed {
			t.Fatal("an earlier allow was shadowed by a later deny")
		}
	})
}

func TestScaleFilterFallThrough(t *testing.T) {
	specs := []RuleSpec{
		{
			Namespaces: []string{"ns"},
			Effect:     EffectDeny,
			Capabilities: []CapabilityGrant{{
				Resource: scaleRes,
				Verb:     VerbUpdate,
				Filter:   CapabilityFilter{Labels: LabelFilter{Require: []string{"noai"}}},
			}},
		},
		allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
	}
	p := mustBuild(t, specs)

	// The deny's label filter does not match, so it falls through to the allow.
	req := scaleRequest("ns", "web")
	req.Labels = LabelSet{Known: true, Values: map[string]string{"app": "web"}}
	if !p.Evaluate(&req).Allowed {
		t.Fatal("a non-matching label filter on a deny did not fall through")
	}

	// The matching label is denied.
	req.Labels = LabelSet{Known: true, Values: map[string]string{"app": "web", "noai": "true"}}
	if p.Evaluate(&req).Allowed {
		t.Fatal("a matching label filter on a deny was not applied")
	}
}

func TestScalePreCheck(t *testing.T) {
	cases := []struct {
		name        string
		specs       []RuleSpec
		req         Request
		wantProceed bool
		wantReason  string
	}{
		{
			name:        "exact update allow proceeds",
			specs:       []RuleSpec{allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate})},
			req:         scaleRequest("ns", "web"),
			wantProceed: true,
		},
		{
			name: "scope-only deny short-circuits",
			specs: []RuleSpec{
				{Namespaces: []string{"ns"}, Effect: EffectDeny},
				allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
			},
			req:         scaleRequest("ns", "web"),
			wantProceed: false,
			wantReason:  ReasonDenied,
		},
		{
			name: "name filter deny matching the name",
			specs: []RuleSpec{
				{Namespaces: []string{"ns"}, Effect: EffectDeny,
					Capabilities: []CapabilityGrant{{Resource: scaleRes, Verb: VerbUpdate,
						Filter: CapabilityFilter{Names: NameFilter{Include: []string{"blocked-*"}}}}}},
				allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
			},
			req:         scaleRequest("ns", "blocked-web"),
			wantProceed: false,
			wantReason:  ReasonDenied,
		},
		{
			name: "label filter deny is not pre-evaluable",
			specs: []RuleSpec{
				{Namespaces: []string{"ns"}, Effect: EffectDeny,
					Capabilities: []CapabilityGrant{{Resource: scaleRes, Verb: VerbUpdate,
						Filter: CapabilityFilter{Labels: LabelFilter{Require: []string{"noai"}}}}}},
				allowRuleSpec("ns", CapabilityGrant{Resource: scaleRes, Verb: VerbUpdate}),
			},
			req:         scaleRequest("ns", "web"),
			wantProceed: true,
		},
		{
			name:        "only base deployment get granted",
			specs:       []RuleSpec{allowRuleSpec("ns", CapabilityGrant{Resource: deployRes, Verb: VerbGet})},
			req:         scaleRequest("ns", "web"),
			wantProceed: false,
			wantReason:  ReasonNoMatchingRule,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustBuild(t, tc.specs)
			proceed, reason := p.PreCheck(&tc.req)
			if proceed != tc.wantProceed {
				t.Fatalf("proceed = %v (%q), want %v", proceed, reason, tc.wantProceed)
			}
			if !tc.wantProceed && tc.wantReason != "" && reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
			}
		})
	}
}
