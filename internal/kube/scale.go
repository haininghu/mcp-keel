package kube

import (
	"context"
	"errors"
	"fmt"
	"math"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
)

// deploymentScaleGVR is the wire identity of the deployments/scale subresource
// (ADR 0018): always apps/v1, fixed in the tool, never caller-supplied.
var deploymentScaleGVR = schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}

// ScaleDeployment sets spec.replicas of an apps/v1 Deployment through the
// deployments/scale subresource (ADR 0018). It performs exactly one conditional
// PUT carrying the parent object's resourceVersion and uid, so a concurrent
// write is a conflict rather than an overwrite. The returned value is the actual
// spec.replicas of the returned Scale object; a malformed response is an error.
func (c *Cluster) ScaleDeployment(ctx context.Context, namespace, name string, replicas int32, resourceVersion, uid string) (int32, error) {
	if err := validateScaleInputs(namespace, name, replicas, resourceVersion, uid); err != nil {
		return 0, err
	}

	scale := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "autoscaling/v1",
		"kind":       "Scale",
		"metadata": map[string]any{
			"name":            name,
			"namespace":       namespace,
			"resourceVersion": resourceVersion,
			"uid":             uid,
		},
		"spec": map[string]any{
			"replicas": int64(replicas),
		},
	}}

	result, err := c.dynamic.Resource(deploymentScaleGVR).Namespace(namespace).Update(ctx, scale, metav1.UpdateOptions{}, "scale")
	if err != nil {
		return 0, c.safeAPIError(err)
	}
	return scaleReplicas(result)
}

// validateScaleInputs rejects malformed wire inputs before any request is built.
// The server validates first; this is defense in depth (ADR 0018).
func validateScaleInputs(namespace, name string, replicas int32, resourceVersion, uid string) error {
	if len(validation.IsDNS1123Label(namespace)) != 0 {
		return errors.New("kube: invalid scale namespace")
	}
	if len(validation.IsDNS1123Subdomain(name)) != 0 {
		return errors.New("kube: invalid scale name")
	}
	if replicas < 0 {
		return errors.New("kube: scale replicas must not be negative")
	}
	if resourceVersion == "" {
		return errors.New("kube: scale resourceVersion must not be empty")
	}
	if uid == "" {
		return errors.New("kube: scale uid must not be empty")
	}
	return nil
}

// scaleReplicas decodes the returned spec.replicas as a non-negative int32. A
// malformed response (missing, fractional or out-of-range replicas) is an error;
// the write may have succeeded, so the caller keeps the outcome unknown
// (ADR 0018).
func scaleReplicas(result *unstructured.Unstructured) (int32, error) {
	if result == nil {
		return 0, fmt.Errorf("kube: malformed scale response")
	}
	n, found, err := unstructured.NestedInt64(result.Object, "spec", "replicas")
	if err != nil || !found || n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("kube: malformed scale response: missing spec.replicas")
	}
	return int32(n), nil
}
