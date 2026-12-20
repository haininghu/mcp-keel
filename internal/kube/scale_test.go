package kube

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// scaleRequest is what the test server observed, handed over a channel so the
// test reads it without racing the handler goroutine.
type scaleRequest struct {
	method string
	path   string
	body   map[string]any
}

func newScaleTestCluster(t *testing.T, handler http.HandlerFunc) *Cluster {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client, err := dynamic.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatalf("dynamic client: %v", err)
	}
	return &Cluster{dynamic: client}
}

func TestScaleDeploymentRequestShape(t *testing.T) {
	requests := make(chan scaleRequest, 1)
	cluster := newScaleTestCluster(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)
		requests <- scaleRequest{method: r.Method, path: r.URL.Path, body: decoded}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"web","namespace":"ns","resourceVersion":"761","uid":"deploy-uid"},"spec":{"replicas":5}}`))
	})

	actual, err := cluster.ScaleDeployment(context.Background(), "ns", "web", 3, "760", "deploy-uid")
	if err != nil {
		t.Fatalf("ScaleDeployment: %v", err)
	}
	if actual != 5 {
		t.Fatalf("actual = %d, want 5 (decoded from the returned Scale)", actual)
	}

	req := <-requests
	if req.method != http.MethodPut {
		t.Fatalf("method = %q, want PUT", req.method)
	}
	if want := "/apis/apps/v1/namespaces/ns/deployments/web/scale"; req.path != want {
		t.Fatalf("path = %q, want %q", req.path, want)
	}

	// The request body is an autoscaling/v1 Scale carrying only the allowed
	// metadata and spec.replicas.
	if req.body["apiVersion"] != "autoscaling/v1" || req.body["kind"] != "Scale" {
		t.Errorf("body apiVersion/kind = %v/%v", req.body["apiVersion"], req.body["kind"])
	}
	meta, _ := req.body["metadata"].(map[string]any)
	if len(meta) != 4 || meta["name"] != "web" || meta["namespace"] != "ns" ||
		meta["resourceVersion"] != "760" || meta["uid"] != "deploy-uid" {
		t.Errorf("metadata = %v, want only name/namespace/resourceVersion/uid", meta)
	}
	spec, _ := req.body["spec"].(map[string]any)
	if len(spec) != 1 {
		t.Errorf("spec = %v, want only replicas", spec)
	}
	if rep, ok := spec["replicas"].(float64); !ok || rep != 3 {
		t.Errorf("spec.replicas = %v, want 3", spec["replicas"])
	}
}

func TestScaleDeploymentInputValidation(t *testing.T) {
	called := false
	cluster := newScaleTestCluster(t, func(http.ResponseWriter, *http.Request) {
		called = true
	})

	cases := map[string]struct {
		namespace, name, rv, uid string
		replicas                 int32
	}{
		"empty namespace":       {namespace: "", name: "web", rv: "760", uid: "u", replicas: 1},
		"empty name":            {namespace: "ns", name: "", rv: "760", uid: "u", replicas: 1},
		"negative replicas":     {namespace: "ns", name: "web", rv: "760", uid: "u", replicas: -1},
		"empty resourceVersion": {namespace: "ns", name: "web", rv: "", uid: "u", replicas: 1},
		"empty uid":             {namespace: "ns", name: "web", rv: "760", uid: "", replicas: 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := cluster.ScaleDeployment(context.Background(), tc.namespace, tc.name, tc.replicas, tc.rv, tc.uid); err == nil {
				t.Fatal("ScaleDeployment() error = nil, want it to fail closed on invalid inputs")
			}
		})
	}
	if called {
		t.Fatal("a request was made for invalid inputs")
	}
}

func TestScaleDeploymentErrorMapping(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		reason   string
		want     error
		noStatus bool
	}{
		{name: "conflict", status: http.StatusConflict, reason: "Conflict", want: ErrConflict},
		{name: "forbidden", status: http.StatusForbidden, reason: "Forbidden", want: ErrForbidden},
		{name: "unauthorized", status: http.StatusUnauthorized, reason: "Unauthorized", want: ErrUnauthorized},
		// not-found maps to a bare ErrNotFound sentinel that carries no HTTP
		// status, matching the existing existence-hiding behavior (ADR 0008).
		{name: "not found", status: http.StatusNotFound, reason: "NotFound", want: ErrNotFound, noStatus: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cluster := newScaleTestCluster(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				body := `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"x","reason":"` + tc.reason + `","code":` + strconv.Itoa(tc.status) + `}`
				_, _ = w.Write([]byte(body))
			})

			_, err := cluster.ScaleDeployment(context.Background(), "ns", "web", 3, "760", "u")
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if tc.noStatus {
				return
			}
			if got := HTTPStatus(err); got != tc.status {
				t.Fatalf("HTTPStatus = %d, want %d", got, tc.status)
			}
		})
	}
}

func TestScaleDeploymentMalformedSuccess(t *testing.T) {
	cluster := newScaleTestCluster(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A 200 response whose Scale body is missing spec.replicas. The write
		// may have happened, so the error must keep the outcome unknown.
		_, _ = w.Write([]byte(`{"apiVersion":"autoscaling/v1","kind":"Scale","metadata":{"name":"web","namespace":"ns"}}`))
	})

	if _, err := cluster.ScaleDeployment(context.Background(), "ns", "web", 3, "760", "u"); err == nil {
		t.Fatal("ScaleDeployment() error = nil, want a malformed-response error")
	}
}
