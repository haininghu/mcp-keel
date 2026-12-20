package server

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/haininghu/mcp-keel/internal/kube"
	"github.com/haininghu/mcp-keel/internal/policy"
)

// scaleInput is the argument object of the scale tool. Replicas is a pointer so
// an omitted value is distinguishable from an explicit zero; scale-to-zero is
// allowed, but an omitted replicas is rejected (ADR 0018).
type scaleInput struct {
	Provider  string `json:"provider" jsonschema:"logical provider name"`
	Context   string `json:"context" jsonschema:"kubeconfig context; must match the provider's contexts"`
	Namespace string `json:"namespace" jsonschema:"namespace of the Deployment"`
	Name      string `json:"name" jsonschema:"Deployment name"`
	Replicas  *int32 `json:"replicas" jsonschema:"desired number of replicas; at least 0 and at most server.max_scale_replicas"`
}

// scaleOutput is the minimal scale response envelope (ADR 0018). It carries no
// object content; previousReplicas is the parent's spec.replicas before the
// write and replicas is the actual spec.replicas of the returned Scale object.
type scaleOutput struct {
	Provider         string `json:"provider"`
	Context          string `json:"context"`
	Resource         string `json:"resource"`
	Namespace        string `json:"namespace"`
	Name             string `json:"name"`
	PreviousReplicas int32  `json:"previousReplicas"`
	Replicas         int32  `json:"replicas"`
}

// handleScale implements the scale tool (ADR 0018): the single narrow mutating
// tool. It resolves the fixed apps/deployments/scale resource through
// discovery, pre-checks, fetches the parent Deployment for its labels,
// resourceVersion and uid, authorizes with those labels and the namespace
// marker, and issues exactly one conditional PUT. The Deployment object is never
// returned. Denials are reported like a non-existent Deployment.
//
//nolint:gocritic // hugeParam: MCP SDK handler signature
func (s *Server) handleScale(ctx context.Context, _ *mcp.CallToolRequest, in scaleInput) (*mcp.CallToolResult, any, error) {
	cluster, err := s.resolveRegistry(in.Provider, in.Context)
	if err != nil {
		return nil, nil, err
	}

	requested, err := validateScaleReplicas(in.Replicas, s.cfg.Server.MaxScaleReplicas)
	if err != nil {
		return nil, nil, err
	}

	// The scale tool addresses exactly one fixed resource, canonicalised through
	// discovery exactly like get/list (ADR 0018); it is never a synthetic
	// no-discovery resource.
	res, err := canonicalizeResolve(ctx, cluster, policy.ScaleResourceName)
	if err != nil {
		return nil, nil, err
	}

	namespaced, err := cluster.Namespaced(ctx, res)
	if err != nil {
		return nil, nil, resourceInspectionError(policy.ScaleResourceName, err)
	}
	if !namespaced {
		return nil, nil, errors.New("unknown resource: does not support update")
	}
	if err = validateNamespace(in.Namespace); err != nil {
		return nil, nil, err
	}
	if err = validateName(in.Name); err != nil {
		return nil, nil, err
	}

	supported, err := cluster.SupportsVerb(ctx, res, policy.VerbUpdate)
	if err != nil {
		return nil, nil, resourceInspectionError(policy.ScaleResourceName, err)
	}
	if !supported {
		return nil, nil, errors.New("unknown resource: does not support update")
	}

	compiled, err := s.policyFor(ctx, in.Provider, in.Context, cluster)
	if err != nil {
		return nil, nil, err
	}
	proceed, reason := compiled.PreCheck(&policy.Request{
		Namespace:  in.Namespace,
		Namespaced: true,
		Resource:   res,
		Verb:       policy.VerbUpdate,
		Name:       in.Name,
	})
	if !proceed {
		s.logger.Info("scale denied by pre-check",
			"provider", in.Provider, "context", in.Context, "resource", res.String(),
			"namespace", in.Namespace, "name", in.Name, "reason", reason)
		return nil, nil, errNotFound
	}

	// Fetch the parent Deployment for its labels, resourceVersion, uid and
	// current replicas. The Deployment is never returned (ADR 0018).
	parent, err := cluster.Get(ctx, parentResource(res), in.Namespace, in.Name)
	if err != nil {
		return nil, nil, mapKubeError(err)
	}
	if parent == nil {
		return nil, nil, errNotFound
	}

	resourceVersion, uid, previousReplicas := scaleParentFields(parent)
	if resourceVersion == "" || uid == "" || previousReplicas < 0 {
		s.logger.Info("scale parent missing required fields; denying",
			"provider", in.Provider, "context", in.Context, "resource", res.String(),
			"namespace", in.Namespace, "name", in.Name)
		return nil, nil, errNotFound
	}

	decision := compiled.Evaluate(&policy.Request{
		Namespace:  in.Namespace,
		Namespaced: true,
		Resource:   res,
		Verb:       policy.VerbUpdate,
		Name:       in.Name,
		Labels:     policy.LabelSet{Known: true, Values: parent.GetLabels()},
	})
	if !decision.Allowed {
		s.logger.Info("scale denied",
			"provider", in.Provider, "context", in.Context, "resource", res.String(),
			"namespace", in.Namespace, "name", in.Name, "reason", decision.Reason)
		return nil, nil, errNotFound
	}

	if s.markerEnabled() && !decision.NamespaceMarkerExempt {
		marked, markerErr := cluster.NamespaceMarked(ctx, in.Namespace, s.markerLabel())
		if markerErr != nil {
			s.logger.Error("scale namespace marker check failed; denying",
				"provider", in.Provider, "context", in.Context,
				"namespace", in.Namespace, "error", markerErr.Error())
			return nil, nil, errNotFound
		}
		if marked {
			s.logger.Info("scale denied by namespace marker",
				"provider", in.Provider, "context", in.Context,
				"namespace", in.Namespace, "name", in.Name)
			return nil, nil, errNotFound
		}
	}

	// The worst-case success envelope must fit the response budget before the
	// write (ADR 0018): fail closed without mutating when it cannot.
	out := scaleOutput{
		Provider:         in.Provider,
		Context:          in.Context,
		Resource:         res.String(),
		Namespace:        in.Namespace,
		Name:             in.Name,
		PreviousReplicas: previousReplicas,
		Replicas:         requested,
	}
	if marshalSize(out) > s.cfg.Server.MaxResponseBytes {
		s.logger.Error("scale response exceeds budget; failing closed",
			"provider", in.Provider, "context", in.Context, "resource", res.String(),
			"namespace", in.Namespace, "name", in.Name)
		return nil, nil, errors.New("scale failed (response too large)")
	}

	actual, err := cluster.ScaleDeployment(ctx, in.Namespace, in.Name, requested, resourceVersion, uid)
	if err != nil {
		return nil, nil, s.mapScaleError(in.Provider, in.Context, res.String(), in.Namespace, in.Name, previousReplicas, requested, err)
	}

	out.Replicas = actual
	s.logger.Info("scale completed",
		"provider", in.Provider, "context", in.Context, "resource", res.String(),
		"namespace", in.Namespace, "name", in.Name,
		"previousReplicas", previousReplicas, "requestedReplicas", requested, "actualReplicas", actual)
	return jsonResult(out)
}

// validateScaleReplicas rejects an omitted, nil, negative or over-cap replicas
// value. It returns the validated value; scale-to-zero (0) is allowed
// (ADR 0018).
func validateScaleReplicas(replicas *int32, cap int) (int32, error) {
	if replicas == nil {
		return 0, errors.New("replicas is required")
	}
	if *replicas < 0 {
		return 0, errors.New("replicas must not be negative")
	}
	if int64(*replicas) > int64(cap) {
		return 0, fmt.Errorf("replicas exceeds the server limit of %d", cap)
	}
	return *replicas, nil
}

// parentResource returns the base resource of a subresource: the same group and
// name with an empty subresource. The scale parent is the Deployment itself.
func parentResource(res policy.Resource) policy.Resource {
	return policy.Resource{Group: res.Group, Name: res.Name}
}

// scaleParentFields extracts the fields the conditional PUT needs from the
// parent Deployment. A field that is absent or malformed yields its zero value;
// the caller verifies them and fails closed.
func scaleParentFields(obj *unstructured.Unstructured) (resourceVersion, uid string, replicas int32) {
	if obj == nil {
		return "", "", -1
	}
	resourceVersion = obj.GetResourceVersion()
	uid = string(obj.GetUID())

	n, found, err := unstructured.NestedInt64(obj.Object, "spec", "replicas")
	if err != nil || !found || n < 0 || n > math.MaxInt32 {
		return resourceVersion, uid, -1
	}
	return resourceVersion, uid, int32(n)
}

// mapScaleError maps a ScaleDeployment failure to its safe message and logs the
// outcome distinctly (ADR 0018). The raw error, response bodies and plugin
// output are never logged or returned. A conflict and an unknown outcome both
// tell the caller to re-read before retrying; there is exactly one PUT, never
// an automatic retry.
func (s *Server) mapScaleError(provider, contextName, resource, namespace, name string, previousReplicas, requestedReplicas int32, err error) error {
	attrs := []any{
		"provider", provider, "context", contextName, "resource", resource,
		"namespace", namespace, "name", name,
		"previousReplicas", previousReplicas, "requestedReplicas", requestedReplicas,
	}
	switch {
	case errors.Is(err, kube.ErrConflict):
		s.logger.Info("scale conflict", attrs...)
		code := kube.HTTPStatus(err)
		if code == 0 {
			code = 409
		}
		return fmt.Errorf("conflict (HTTP %d); re-read before retrying", code)
	case errors.Is(err, kube.ErrNotFound):
		s.logger.Info("scale deployment not found", attrs...)
		return errNotFound
	case errors.Is(err, kube.ErrForbidden):
		s.logger.Info("scale forbidden", attrs...)
		return withStatus("forbidden", kube.HTTPStatus(err))
	case errors.Is(err, kube.ErrUnauthorized):
		s.logger.Info("scale unauthorized", attrs...)
		return withStatus("unauthorized", kube.HTTPStatus(err))
	case errors.Is(err, kube.ErrCredentialsUnavailable):
		s.logger.Info("scale credentials unavailable", attrs...)
		return credentialError(err)
	default:
		code := kube.HTTPStatus(err)
		if code >= 400 && code < 500 {
			s.logger.Info("scale request rejected", append(attrs, "status", code)...)
			return withStatus("request failed", code)
		}
		s.logger.Info("scale outcome unknown", attrs...)
		return errors.New("scale outcome unknown; re-read before retrying")
	}
}
