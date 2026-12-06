package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFluxList(t *testing.T) {
	data := []byte(`{"items":[{"metadata":{"name":"f1","namespace":"flux"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}]}`)
	var got fluxList
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].Metadata.Name != "f1" {
		t.Errorf("unexpected result: %v", got)
	}
}

func TestFluxListEmpty(t *testing.T) {
	var got fluxList
	if err := json.Unmarshal([]byte(`{"items":[]}`), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 0 {
		t.Errorf("expected empty, got %v", got)
	}
}

// TestResolveRepoPathsFluxKustomization exercises the Flux Kustomization
// → GitRepository path. The kube is wired to a test server that returns
// matching Kustomization and GitRepository specs.
func TestResolveRepoPathsFluxKustomization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/"):
			_, _ = io.WriteString(w, `{"spec":{"path":"clusters/staging","sourceRef":{"name":"flux-system","kind":"GitRepository"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/staging-repo"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "flux-system",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	cfg := &Config{}
	got, _ := k.resolveRepoPaths(context.Background(), pods, cfg)
	if len(got) != 1 {
		t.Fatalf("expected 1 resolved path, got %#v", got)
	}
	if got[0] != "https://github.com/example/staging-repo/clusters/staging" {
		t.Fatalf("unexpected entry: %q", got[0])
	}
}

// TestResolveRepoPathsFluxPath exercises the fluxPath branch via
// resolveRepoPaths: the pod carries both the kustomize.toolkit.fluxcd.io/name
// and the kustomize.toolkit.fluxcd.io/namespace annotations, so resolveRepoPaths
// routes the lookup through k.fluxPath(annotation-ns, kustomization-name) and
// resolves the repo+path from the Kustomization + GitRepository pair.
func TestResolveRepoPathsFluxPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"name":"payments-repo","kind":"GitRepository"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/payments"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p2",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got, _ := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 1 || got[0] != "https://github.com/example/payments/apps/payments" {
		t.Fatalf("unexpected paths: %#v", got)
	}
}

// TestResolveRepoPathsFluxSourceRefNamespace covers the cross-namespace
// sourceRef (issue #296): the Kustomization names a source that lives in
// another namespace, so the source must be read there. A same-named source
// in the Kustomization's own namespace must never be read — resolving it
// would put the wrong repository in the digest.
func TestResolveRepoPathsFluxSourceRefNamespace(t *testing.T) {
	var localHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/kustomizations/demo"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"kind":"GitRepository","name":"config","namespace":"sources"}}}`)
		case strings.HasSuffix(r.URL.Path, "/namespaces/sources/gitrepositories/config"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/right"}}`)
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/gitrepositories/config"):
			// The same-named local source: reading it would resolve the
			// wrong repository.
			localHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/wrong"}}`)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "demo",
			"kustomize.toolkit.fluxcd.io/namespace": "workloads",
		},
	}}
	got, _ := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 1 || got[0] != "https://github.com/example/right/apps/demo" {
		t.Fatalf("unexpected paths: %#v", got)
	}
	if localHits.Load() != 0 {
		t.Fatalf("the same-named local source must not be read, got %d hits", localHits.Load())
	}
}

// TestResolveRepoPathsFluxSourceRefNamespaceMissingSource covers the
// degraded case: the referenced source does not exist in the namespace the
// Kustomization declares. The lookup must fail rather than fall back to a
// same-named source in the Kustomization's own namespace, because that
// source is not the one the Kustomization uses (issue #296).
func TestResolveRepoPathsFluxSourceRefNamespaceMissingSource(t *testing.T) {
	var localHits, kuzHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/kustomizations/demo"):
			kuzHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"kind":"GitRepository","name":"config","namespace":"sources"}}}`)
		case strings.HasSuffix(r.URL.Path, "/namespaces/sources/gitrepositories/config"):
			// The declared source is absent.
			http.NotFound(w, r)
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/gitrepositories/config"):
			localHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/wrong"}}`)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "demo",
			"kustomize.toolkit.fluxcd.io/namespace": "workloads",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path when the declared source is missing, got %#v", got)
	}
	// A missing source object is a lookup failure, not a refusal: the
	// service never got to decide anything about a value it read, so the
	// output stays exactly what it was before issue #318 — no path and
	// no marker.
	if len(refusals) != 0 {
		t.Fatalf("a missing source object must not produce a refusal marker, got %#v", refusals)
	}
	if localHits.Load() != 0 {
		t.Fatalf("must not fall back to the same-named local source, got %d hits", localHits.Load())
	}
	// The Kustomization itself must have been read: without this the test
	// would also pass if the lookup stopped at the Kustomization, which is a
	// different failure than the one it pins.
	if kuzHits.Load() == 0 {
		t.Fatalf("expected the Kustomization to be read before the source lookup")
	}
}

// TestResolveRepoPathsFluxSourceRefNamespaceOmitted pins the default: a
// sourceRef without a namespace is resolved in the Kustomization's own
// namespace, as Flux does (issue #296).
func TestResolveRepoPathsFluxSourceRefNamespaceOmitted(t *testing.T) {
	var localHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/kustomizations/demo"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"kind":"GitRepository","name":"config"}}}`)
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/gitrepositories/config"):
			localHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/local"}}`)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "demo",
			"kustomize.toolkit.fluxcd.io/namespace": "workloads",
		},
	}}
	got, _ := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 1 || got[0] != "https://github.com/example/local/apps/demo" {
		t.Fatalf("unexpected paths: %#v", got)
	}
	if localHits.Load() == 0 {
		t.Fatalf("expected the source in the Kustomization's own namespace to be read")
	}
}

// TestFluxSourceURLGroup pins that the source object is read in the API
// group spec.sourceRef.group names (issue #307): a HelmChart declared in the
// helm toolkit group exists only there, and asking the source toolkit group
// for it requests an object no cluster has. An absent group keeps the source
// toolkit group, the default Flux itself applies.
func TestFluxSourceURLGroup(t *testing.T) {
	cases := []struct {
		name  string
		group string
		kind  string
		src   string
		want  string
	}{
		{
			name:  "absent group keeps the source toolkit default",
			group: "",
			kind:  "GitRepository",
			src:   "config",
			want:  "/apis/source.toolkit.fluxcd.io/v1/namespaces/sources/gitrepositories/config",
		},
		{
			name:  "explicit source toolkit group reads identically",
			group: "source.toolkit.fluxcd.io",
			kind:  "GitRepository",
			src:   "config",
			want:  "/apis/source.toolkit.fluxcd.io/v1/namespaces/sources/gitrepositories/config",
		},
		{
			name:  "helm group reads the version that served HelmChart",
			group: "helm.toolkit.fluxcd.io",
			kind:  "HelmChart",
			src:   "podinfo",
			want:  "/apis/helm.toolkit.fluxcd.io/v2beta1/namespaces/sources/helmcharts/podinfo",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/right"}}`)
			}))
			defer srv.Close()
			k := &kube{hc: srv.Client(), base: srv.URL}
			gotURL, err := k.fluxSourceURL(context.Background(), "sources", tc.group, tc.kind, tc.src)
			if err != nil {
				t.Fatalf("fluxSourceURL: %v", err)
			}
			if gotURL != "https://github.com/example/right" {
				t.Fatalf("unexpected url %q", gotURL)
			}
			if gotPath != tc.want {
				t.Fatalf("source read addressed %s, want %s", gotPath, tc.want)
			}
		})
	}
}

// TestFluxSourceURLGroupHostile pins the guards on the declared group and on
// the plural of the declared kind: both are interpolated into an apiserver
// path, so a value that is not one path segment must fail the lookup without
// any request. The errors are fixed text and must not echo the hostile value
// (issue #307).
func TestFluxSourceURLGroupHostile(t *testing.T) {
	cases := []struct {
		name    string
		group   string
		kind    string
		hostile string
	}{
		{
			name:    "group",
			group:   "source.toolkit.fluxcd.io/../../other",
			kind:    "GitRepository",
			hostile: "source.toolkit.fluxcd.io/../../other",
		},
		{
			// The pluraliser lowercases and appends, so a traversal in the
			// kind arrives in the resource segment with its ".." pair.
			name:    "kind",
			group:   "",
			kind:    "GitRepository/../helmreleases",
			hostile: "GitRepository/../helmreleases",
		},
	}
	for _, tc := range cases {
		t.Run("refuses hostile "+tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				http.NotFound(w, r)
			}))
			defer srv.Close()
			k := &kube{hc: srv.Client(), base: srv.URL}
			_, err := k.fluxSourceURL(context.Background(), "sources", tc.group, tc.kind, "config")
			if err == nil {
				t.Fatal("a value that is not one path segment must fail the lookup")
			}
			if strings.Contains(err.Error(), tc.hostile) {
				t.Fatalf("error must not echo the refused value: %v", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("a refused value must not be requested, got %d hits", hits.Load())
			}
		})
	}
}

// TestResolveRepoPathsFluxNonGitSourceConfiguredFallback pins what an
// OCI-sourced workload does when the operator configured a default: the Flux
// lookup reports no path, and the existing fallback for unresolved pods
// applies the configured GITOPS_REPO. This is the same degradation a failed
// lookup already had. The alternative was an oci:// URL in the GitOps paths,
// which is the wrong sentence this lookup must not say (issue #307).
func TestResolveRepoPathsFluxNonGitSourceConfiguredFallback(t *testing.T) {
	var srcHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/kustomizations/demo"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"kind":"OCIRepository","name":"demo-src"}}}`)
		default:
			srcHits.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "demo",
			"kustomize.toolkit.fluxcd.io/namespace": "workloads",
		},
	}}
	cfg := &Config{GitOpsRepo: "https://github.com/example/configs", GitOpsPath: "clusters/staging"}
	got, _ := k.resolveRepoPaths(context.Background(), pods, cfg)
	if len(got) != 1 || got[0] != "https://github.com/example/configs/clusters/staging" {
		t.Fatalf("expected only the configured fallback, got %#v", got)
	}
	if srcHits.Load() != 0 {
		t.Fatalf("the non-Git source must not be read for a repo path, got %d hits", srcHits.Load())
	}
}

// TestResolveRepoPathsFluxNonGitSource pins that only a Git source produces a
// GitOps repo path (issue #307): an OCIRepository spec.url names an OCI
// artifact, and joining it with spec.path put strings such as
// oci://registry.example.com/base/apps/demo in the digest as if they were
// browsable repository paths. Non-Git kinds produce no path, and their source
// objects are not read at all for this lookup.
func TestResolveRepoPathsFluxNonGitSource(t *testing.T) {
	cases := []struct {
		name  string
		kind  string
		group string
	}{
		{name: "OCIRepository", kind: "OCIRepository"},
		{name: "Bucket", kind: "Bucket"},
		{name: "HelmChart", kind: "HelmChart"},
		{name: "GitRepository in a foreign group", kind: "GitRepository", group: "helm.toolkit.fluxcd.io"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srcHits atomic.Int32
			group := ""
			if tc.group != "" {
				group = `"group":"` + tc.group + `",`
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasSuffix(r.URL.Path, "/kustomizations/demo"):
					_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{`+group+`"kind":"`+tc.kind+`","name":"demo-src"}}}`)
				default:
					// Any source read — whichever group or plural it asks —
					// is a hit this lookup must not make.
					srcHits.Add(1)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			k := &kube{hc: srv.Client(), base: srv.URL}
			pods := []podRef{{
				Name:      "p1",
				Namespace: "ns-a",
				Annotations: map[string]string{
					"kustomize.toolkit.fluxcd.io/name":      "demo",
					"kustomize.toolkit.fluxcd.io/namespace": "workloads",
				},
			}}
			got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
			if got != nil {
				t.Fatalf("a %s source must produce no GitOps path, got %#v", tc.kind, got)
			}
			if refusals != nil {
				t.Fatalf("a non-Git owner is not a refusal, got %#v", refusals)
			}
			if srcHits.Load() != 0 {
				t.Fatalf("the non-Git source must not be read for a repo path, got %d hits", srcHits.Load())
			}
		})
	}
}

// TestResolveCommitRelevanceFluxSourceRefGroup pins the group fix on the path
// that still dereferences non-Git sources: the commit question is only
// answerable for GitHub, but the lookup must ask the group the reference
// names (issue #307) and degrade to a complete one-line reason. A HelmChart
// read in its own group succeeds with no spec.url — the reason must not end
// in a dangling "not readable: " — and an OCIRepository is still read in the
// source group and classified by host.
func TestResolveCommitRelevanceFluxSourceRefGroup(t *testing.T) {
	cases := []struct {
		name       string
		sourceRef  string
		sourceBody string
		wantPath   string
		wantReason string
	}{
		{
			name:       "HelmChart is read in the group the reference names",
			sourceRef:  `{"kind":"HelmChart","group":"helm.toolkit.fluxcd.io","name":"podinfo"}`,
			sourceBody: `{"spec":{"chart":"podinfo","sourceRef":{"kind":"HelmRepository","name":"podinfo"}}}`,
			wantPath:   "/apis/helm.toolkit.fluxcd.io/v2beta1/namespaces/workloads/helmcharts/podinfo",
			wantReason: "source spec carries no url",
		},
		{
			name:       "OCIRepository is still read in the source group",
			sourceRef:  `{"kind":"OCIRepository","name":"demo-src"}`,
			sourceBody: `{"spec":{"url":"oci://registry.example.com/org/app"}}`,
			wantPath:   "/apis/source.toolkit.fluxcd.io/v1/namespaces/workloads/ocirepositories/demo-src",
			wantReason: "host is not github.com",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/workloads/kustomizations/demo":
					_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":`+tc.sourceRef+`},"status":{"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567"}}`)
				case r.URL.Path == tc.wantPath:
					_, _ = io.WriteString(w, tc.sourceBody)
				default:
					// A read at any other address — including the old
					// hardcoded source-group path for the same kind — is the
					// bug this test pins.
					t.Errorf("unexpected API hit for %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			k := &kube{hc: srv.Client(), base: srv.URL}
			gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
			pods := []podRef{{
				Name:      "p1",
				Namespace: "ns-a",
				Annotations: map[string]string{
					"kustomize.toolkit.fluxcd.io/name":      "demo",
					"kustomize.toolkit.fluxcd.io/namespace": "workloads",
				},
			}}
			rel := k.resolveCommitRelevance(context.Background(), gh, pods)
			if len(rel) != 1 {
				t.Fatalf("expected 1 CommitRelevance, got %d", len(rel))
			}
			if rel[0].State != commitRelevanceUnknown {
				t.Fatalf("state = %q, want %q", rel[0].State, commitRelevanceUnknown)
			}
			if !strings.Contains(rel[0].Reason, tc.wantReason) {
				t.Fatalf("reason = %q, want it to contain %q", rel[0].Reason, tc.wantReason)
			}
			if strings.Contains(rel[0].Reason, "\n") || strings.HasSuffix(rel[0].Reason, ": ") {
				t.Fatalf("reason must be one complete line: %q", rel[0].Reason)
			}
		})
	}
}

// TestFluxSourceNamespaceHostile pins the guard on the declared source
// namespace: it is interpolated into an apiserver path, so a value carrying
// a separator must be refused outright rather than addressed as something
// else. The refusal is fixed text — the hostile value must not travel into
// the digest.
func TestFluxSourceNamespaceHostile(t *testing.T) {
	const hostile = "sources/../workloads"
	var sourceHits, kuzHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/kustomizations/demo"):
			kuzHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"kind":"GitRepository","name":"config","namespace":"`+hostile+`"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			sourceHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/wrong"}}`)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "demo",
			"kustomize.toolkit.fluxcd.io/namespace": "workloads",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path for a refused source namespace, got %#v", got)
	}
	// The refusal is a decision by this service about a source the
	// Kustomization declares, so it must not read as "declares no GitOps
	// source": one fixed marker naming the field (issue #318).
	if len(refusals) != 1 || refusals[0] != fluxSourceNamespaceRefusal {
		t.Fatalf("expected exactly the fixed namespace refusal marker, got %#v", refusals)
	}
	// The marker repeats neither the whole value nor a recognisable piece
	// of it: Kustomization spec text stays out of the digest (#308).
	if strings.Contains(refusals[0], hostile) || strings.Contains(refusals[0], "workloads") {
		t.Fatalf("the marker must never repeat the refused value, got %q", refusals[0])
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("a refused source namespace must not be requested, got %d hits", sourceHits.Load())
	}
	// With a fallback configured the refusal degrades to that fallback,
	// and the marker travels alongside it: a configured fallback does not
	// make the refused declaration disappear (issue #318).
	cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "deploy/staging"}
	got, refusals = k.resolveRepoPaths(context.Background(), pods, cfg)
	if len(got) != 1 || got[0] != "https://github.com/example/fallback/deploy/staging" {
		t.Fatalf("expected the configured fallback, got %#v", got)
	}
	if len(refusals) != 1 || refusals[0] != fluxSourceNamespaceRefusal {
		t.Fatalf("the marker must survive the fallback, got %#v", refusals)
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("a refused source namespace must not be requested, got %d hits", sourceHits.Load())
	}
	if kuzHits.Load() == 0 {
		t.Fatalf("expected the Kustomization to be read before the source lookup")
	}
	// The relevance path degrades to "unknown" with a one-line reason that
	// does not carry the refused value.
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
	rel := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(rel) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(rel))
	}
	if rel[0].State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q", rel[0].State, commitRelevanceUnknown)
	}
	if strings.Contains(rel[0].Reason, hostile) {
		t.Fatalf("reason must not echo the refused namespace: %q", rel[0].Reason)
	}
	if strings.Contains(rel[0].Reason, "\n") {
		t.Fatalf("reason must be one line: %q", rel[0].Reason)
	}
	// The reason must name the source lookup, not the Kustomization read:
	// "Kustomization not found" would satisfy the assertions above for the
	// wrong reason, since a Kustomization that is never read fails the same way.
	if !strings.Contains(rel[0].Reason, "not readable") {
		t.Fatalf("reason must name the unreadable source: %q", rel[0].Reason)
	}
}

// TestResolveRepoPathsFluxSourceNameHostile pins the sourceRef.name twin
// of the namespace guard (issue #318): a Kustomization whose declared
// source name is not one path segment yields no path, no source request,
// and exactly one fixed marker naming spec.sourceRef.name — one line for
// many pods of one Kustomization, never the refused value.
func TestResolveRepoPathsFluxSourceNameHostile(t *testing.T) {
	const hostile = "payments-repo/../../other"
	var sourceHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/flux-system/kustomizations/payments"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"kind":"GitRepository","name":"`+hostile+`"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			sourceHits.Add(1)
			t.Errorf("a refused source name must not be requested")
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	// Two pods of one deployment share the Kustomization: the marker
	// names the field, not the value, so every refusal of it collapses
	// to one line — never one per replica.
	pods := []podRef{
		{
			Name:      "p1",
			Namespace: "ns-a",
			Annotations: map[string]string{
				"kustomize.toolkit.fluxcd.io/name":      "payments",
				"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
			},
		},
		{
			Name:      "p2",
			Namespace: "ns-a",
			Annotations: map[string]string{
				"kustomize.toolkit.fluxcd.io/name":      "payments",
				"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
			},
		},
	}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path for a refused source name, got %#v", got)
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("a refused source name must not be requested, got %d hits", sourceHits.Load())
	}
	if len(refusals) != 1 || refusals[0] != fluxSourceNameRefusal {
		t.Fatalf("expected one fixed name refusal marker for two pods of one Kustomization, got %#v", refusals)
	}
	if strings.Contains(refusals[0], hostile) || strings.Contains(refusals[0], "payments") {
		t.Fatalf("the marker must never repeat the refused value, got %q", refusals[0])
	}
	// The relevance path degrades to "unknown" with a one-line reason that
	// carries neither the refused value nor the pod's own names.
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
	rel := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(rel) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(rel))
	}
	if rel[0].State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q", rel[0].State, commitRelevanceUnknown)
	}
	if !strings.Contains(rel[0].Reason, "not readable") {
		t.Fatalf("reason must name the unreadable source: %q", rel[0].Reason)
	}
	if strings.Contains(rel[0].Reason, hostile) {
		t.Fatalf("reason must not echo the refused name: %q", rel[0].Reason)
	}
	if strings.Contains(rel[0].Reason, "\n") {
		t.Fatalf("reason must be one line: %q", rel[0].Reason)
	}
}

// TestResolveRepoPathsFluxSourceRefAbsent pins the absence case (issue
// #318): a Kustomization that declares no sourceRef, or declares one with
// no name, is an object that declares no GitOps source — not one whose
// source this service refused. The output must stay exactly what it was
// before the marker existed: no path, no marker, the configured fallback
// still replacing the missing path, and the pre-#318 relevance reason.
func TestResolveRepoPathsFluxSourceRefAbsent(t *testing.T) {
	cases := []struct {
		name string
		spec string
	}{
		{"no sourceRef", `{"spec":{"path":"apps/payments"}}`},
		{"sourceRef without a name", `{"spec":{"path":"apps/payments","sourceRef":{"kind":"GitRepository"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sourceHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/namespaces/flux-system/kustomizations/payments"):
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, tc.spec)
				case strings.Contains(r.URL.Path, "/gitrepositories/"):
					sourceHits.Add(1)
					t.Errorf("an undeclared source must not be requested: %s", r.URL.Path)
					http.NotFound(w, r)
				default:
					t.Errorf("unexpected API hit for %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			k := &kube{hc: srv.Client(), base: srv.URL}
			pods := []podRef{{
				Name:      "p1",
				Namespace: "ns-a",
				Annotations: map[string]string{
					"kustomize.toolkit.fluxcd.io/name":      "payments",
					"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
				},
			}}
			got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
			if len(got) != 0 {
				t.Fatalf("expected no GitOps path for an undeclared source, got %#v", got)
			}
			// Nothing was refused, so nothing is stated about a refusal:
			// an absent sourceRef must not read as a source the service
			// rejected (issue #318).
			if len(refusals) != 0 {
				t.Fatalf("an undeclared source must not produce a refusal marker, got %#v", refusals)
			}
			if sourceHits.Load() != 0 {
				t.Fatalf("an undeclared source must not be requested, got %d hits", sourceHits.Load())
			}
			// The fallback still applies, as it did before issue #318.
			cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "deploy/staging"}
			got, refusals = k.resolveRepoPaths(context.Background(), pods, cfg)
			if len(got) != 1 || got[0] != "https://github.com/example/fallback/deploy/staging" {
				t.Fatalf("expected the configured fallback, got %#v", got)
			}
			if len(refusals) != 0 {
				t.Fatalf("the fallback must not turn an absence into a refusal marker, got %#v", refusals)
			}
			if sourceHits.Load() != 0 {
				t.Fatalf("an undeclared source must not be requested, got %d hits", sourceHits.Load())
			}
			// The relevance path degrades to "unknown" with the reason
			// byte-identical to what the segment check returned before
			// issue #318: a simply absent sourceRef keeps its current
			// output. It is a lookup failure, not a refusal — no refusal
			// marker is emitted for it.
			gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
			rel := k.resolveCommitRelevance(context.Background(), gh, pods)
			if len(rel) != 1 {
				t.Fatalf("expected 1 CommitRelevance, got %d", len(rel))
			}
			if rel[0].State != commitRelevanceUnknown {
				t.Fatalf("state = %q, want %q", rel[0].State, commitRelevanceUnknown)
			}
			if want := "Flux GitRepository not readable: flux source name is not a valid path segment"; rel[0].Reason != want {
				t.Fatalf("reason = %q, want the unchanged pre-#318 reason %q", rel[0].Reason, want)
			}
			if strings.Contains(rel[0].Reason, "\n") {
				t.Fatalf("reason must be one line: %q", rel[0].Reason)
			}
		})
	}
}

// TestResolveRepoPathsFluxSourceRefAbsentDoesNotMaskRefusal pins the
// other side of the absence rule (issue #318): a sourceRef that declares
// no name still leaves a declared hostile namespace to be refused. An
// absence must not swallow the refusal of another value, or the digest
// would state that a declared owner reference was absent when this
// service had in fact refused to read it.
func TestResolveRepoPathsFluxSourceRefAbsentDoesNotMaskRefusal(t *testing.T) {
	const hostile = "sources/../workloads"
	var sourceHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/flux-system/kustomizations/payments"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"kind":"GitRepository","namespace":"`+hostile+`"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			sourceHits.Add(1)
			t.Errorf("a refused source namespace must not be requested: %s", r.URL.Path)
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path for a refused source namespace, got %#v", got)
	}
	if len(refusals) != 1 || refusals[0] != fluxSourceNamespaceRefusal {
		t.Fatalf("expected the namespace refusal marker, got %#v", refusals)
	}
	if strings.Contains(refusals[0], hostile) {
		t.Fatalf("the marker must never repeat the refused value, got %q", refusals[0])
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("a refused source namespace must not be requested, got %d hits", sourceHits.Load())
	}
}

// TestResolveRepoPathsFluxSourceKindRefused pins the digest side of the
// kind refusal (issue #327): a Kustomization whose declared
// spec.sourceRef.kind is not one path segment must not drive a source
// request through the pluralised kind, and the refusal must surface as the
// fixed kind marker so it does not read as a workload that declares no
// GitOps source. The marker is fixed text — the refused value is
// object-authored and never reaches the digest or the logs.
func TestResolveRepoPathsFluxSourceKindRefused(t *testing.T) {
	const hostile = "GitRepository/../other"
	var sourceHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/namespaces/flux-system/kustomizations/payments"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"kind":"`+hostile+`","name":"payments-repo"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			sourceHits.Add(1)
			t.Errorf("a refused source kind must not be requested: %s", r.URL.Path)
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path for a refused source kind, got %#v", got)
	}
	if len(refusals) != 1 || refusals[0] != fluxSourceKindRefusal {
		t.Fatalf("expected the kind refusal marker, got %#v", refusals)
	}
	if strings.Contains(refusals[0], hostile) {
		t.Fatalf("the marker must never repeat the refused value, got %q", refusals[0])
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("a refused source kind must not be requested, got %d hits", sourceHits.Load())
	}
	// The relevance path degrades to "not readable" with the refusal
	// sentinel's fixed message, exactly as a refused name or namespace
	// does: a decision about a declared value, not an absence.
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
	rel := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(rel) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(rel))
	}
	if want := "Flux GitRepository not readable: flux source kind is not a valid path segment"; rel[0].Reason != want {
		t.Fatalf("reason = %q, want %q", rel[0].Reason, want)
	}
}

// TestFluxSourceURLClassifiesAbsenceAndRefusal pins the classification
// the markers rest on (issues #318, #327): a value that is present and not
// one path segment is refused, and a value that is absent returns the exact
// error the segment checks returned before issue #318 — never a refusal
// sentinel, so it can never earn a marker. A refusal is decided even when
// the other value is absent, so an absence can never mask a refusal. The
// kind is refused through the plural pluralLower interpolates: the check
// judges the segment actually sent, and a hostile kind is refused with its
// own sentinel rather than silently defaulted away.
func TestFluxSourceURLClassifiesAbsenceAndRefusal(t *testing.T) {
	cases := []struct {
		name    string
		ns      string
		srcName string
		srcKind string
		want    error  // refusal sentinel, or nil for the pre-#318 absence errors
		wantMsg string // exact message when want == nil
	}{
		{"declared namespace refused", "sources/../workloads", "config", "GitRepository", errFluxSourceNamespaceRefused, ""},
		{"declared name refused", "workloads", "payments/../other", "GitRepository", errFluxSourceNameRefused, ""},
		{"declared kind refused", "workloads", "config", "GitRepository/../other", errFluxSourceKindRefused, ""},
		{"absent name", "workloads", "", "GitRepository", nil, "flux source name is not a valid path segment"},
		{"absent namespace", "", "config", "GitRepository", nil, "flux source namespace is not a valid path segment"},
		{"absent namespace, refused name", "", "payments/../other", "GitRepository", errFluxSourceNameRefused, ""},
		{"refused namespace, absent name", "sources/../workloads", "", "GitRepository", errFluxSourceNamespaceRefused, ""},
		{"refused kind, absent name", "workloads", "", "GitRepository/../other", errFluxSourceKindRefused, ""},
		{"refused kind, absent namespace", "", "config", "GitRepository/../other", errFluxSourceKindRefused, ""},
		{"refused namespace and kind", "sources/../workloads", "config", "GitRepository/../other", errFluxSourceNamespaceRefused, ""},
		{"refused name and kind", "workloads", "payments/../other", "GitRepository/../other", errFluxSourceNameRefused, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				http.NotFound(w, r)
			}))
			defer srv.Close()

			k := &kube{hc: srv.Client(), base: srv.URL}
			_, err := k.fluxSourceURL(context.Background(), tc.ns, "", tc.srcKind, tc.srcName)
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
			} else {
				// An absence returns the pre-#318 error verbatim and is
				// never classified as a refusal (issue #318).
				if err == nil || err.Error() != tc.wantMsg {
					t.Fatalf("err = %v, want exactly %q", err, tc.wantMsg)
				}
				if errors.Is(err, errFluxSourceNameRefused) || errors.Is(err, errFluxSourceNamespaceRefused) || errors.Is(err, errFluxSourceKindRefused) {
					t.Fatalf("an absent value must not be reported as a refusal: %v", err)
				}
			}
			if hits.Load() != 0 {
				t.Fatalf("a refused or absent source must not be requested, got %d hits", hits.Load())
			}
		})
	}
}

// TestFluxSourceURLAbsentKindStillDefaults pins the other half of the kind
// contract (issue #327): an absent kind is Flux's own default, not an
// absence failure, so the lookup still proceeds against the GitRepository
// plural exactly as before. Declared CamelCase kinds must pass the segment
// check through their plurals — the check judges the segment that is sent,
// not the declared spelling — so each known kind still reaches its own
// plural path.
func TestFluxSourceURLAbsentKindStillDefaults(t *testing.T) {
	cases := []struct {
		kind string
		path string
	}{
		{"", "/namespaces/workloads/gitrepositories/config"},
		{"GitRepository", "/namespaces/workloads/gitrepositories/config"},
		{"OCIRepository", "/namespaces/workloads/ocirepositories/config"},
		{"Bucket", "/namespaces/workloads/buckets/config"},
		{"HelmChart", "/namespaces/workloads/helmcharts/config"},
		{"HelmRelease", "/namespaces/workloads/helmreleases/config"},
	}
	for _, tc := range cases {
		t.Run("kind="+tc.kind, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, tc.path) {
					hits.Add(1)
					http.NotFound(w, r)
					return
				}
				t.Errorf("unexpected API hit for %s", r.URL.Path)
				http.NotFound(w, r)
			}))
			defer srv.Close()

			k := &kube{hc: srv.Client(), base: srv.URL}
			if _, err := k.fluxSourceURL(context.Background(), "workloads", "", tc.kind, "config"); err == nil {
				t.Fatalf("expected the 404 the fake apiserver returns, got nil")
			}
			if hits.Load() != 1 {
				t.Fatalf("kind %q must resolve to %s, got %d hits", tc.kind, tc.path, hits.Load())
			}
		})
	}
}

// TestResolveRepoPathsFluxInheritedNamespaceNotMarked pins the marker
// attribution (issue #318): when spec.sourceRef declares no namespace and
// the value refused as not one path segment is the Kustomization namespace
// inherited from the pod annotation, the lookup failed on the service's own
// locator, not on an object-declared field — so it yields no marker and no
// source request, keeping the pre-#318 output. The fake apiserver answers a
// path the real apiserver would never match (Go sends dot segments raw and
// the apiserver matches on raw segments, so a read through such a namespace
// cannot succeed in anger); the contract pinned here is that even for that
// shape nothing marks and nothing re-requests through the refused value.
func TestResolveRepoPathsFluxInheritedNamespaceNotMarked(t *testing.T) {
	const hostile = "x/../flux-system"
	var sourceHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/kustomizations/payments"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"kind":"GitRepository","name":"payments-repo"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			sourceHits.Add(1)
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p1",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": hostile,
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path for a refused inherited namespace, got %#v", got)
	}
	if len(refusals) != 0 {
		t.Fatalf("a refused inherited namespace must not mark spec.sourceRef.namespace, got %#v", refusals)
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("the source object must not be requested through a refused namespace, got %d hits", sourceHits.Load())
	}
}

// TestFluxPathSegment pins the segment check that guards the values
// interpolated into an apiserver path. The refused set is what keeps a
// request aimed at the object the Kustomization declares.
func TestFluxPathSegment(t *testing.T) {
	valid := []string{"sources", "flux-system", "config", "config.prod", "a1", "s0urces-2"}
	for _, v := range valid {
		if !fluxPathSegment(v) {
			t.Errorf("fluxPathSegment(%q) = false, want true", v)
		}
	}
	invalid := []string{
		"",
		".",
		"..",
		"a..b",
		"a b",
		"a\tb",
		"a/b",
		`a\b`,
		"a%2f",
		"a?b",
		"a#b",
		"Sources",
		"-sources",
		"sources-",
		".sources",
		"sources.",
		"sources\x00",
	}
	for _, v := range invalid {
		if fluxPathSegment(v) {
			t.Errorf("fluxPathSegment(%q) = true, want false", v)
		}
	}
}

// TestResolveRepoPathsMissingKustomization asserts that when a pod carries
// the Flux annotations but the referenced Kustomization is missing (the
// API returns 404), resolveRepoPaths still ships (returns cleanly
// without error) and no spurious GitOps path is attached. This is the
// regression test for #92: the now-removed fluxHelmPath "Helm release"
// rescue branch would have re-issued an identical fluxPath call against
// the same kustomization+namespace, fabricating a hit count of two for
// the kustomization lookup and masking the failure.
func TestResolveRepoPathsMissingKustomization(t *testing.T) {
	var kuzHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/ghost-payments"):
			// Simulate the Kustomization being absent.
			kuzHits++
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected API hit for %s; resolveRepoPaths must not retry after a 404", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	// Pod carries the Flux annotations, but the Kustomization does not
	// exist in the cluster (404). The digest must still ship and the
	// function must return without attaching a fabricated GitOps path.
	pods := []podRef{{
		Name:      "p2",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "ghost-payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps paths when Kustomization is missing, got: %#v", got)
	}
	// A missing Kustomization keeps its pre-#318 output: the service
	// read nothing it could refuse, so no marker either.
	if len(refusals) != 0 {
		t.Fatalf("a missing Kustomization must not produce a refusal marker, got %#v", refusals)
	}
	// fluxHelmPath used to make a second, identical kustomization lookup
	// that always failed identically. Pin this contract: the
	// kustomization endpoint is hit at most once.
	if kuzHits > 1 {
		t.Fatalf("expected at most one kustomization lookup after 404, got %d", kuzHits)
	}
	if kuzHits == 0 {
		t.Fatalf("expected the kustomization lookup to be attempted once, got 0")
	}
}

// TestResolveRepoPathsArgoApplication exercises the ArgoCD branch: the
// pod carries an argocd.argoproj.io/instance annotation, and the API
// returns a matching Application spec.
func TestResolveRepoPathsArgoApplication(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"spec":{"source":{"repoURL":"https://github.com/example/argo","path":"manifests/web"}}}`)
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{
		Name:      "p3",
		Namespace: "ns-b",
		Annotations: map[string]string{
			"argocd.argoproj.io/instance": "guestbook",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 1 || got[0] != "https://github.com/example/argo/manifests/web" {
		t.Fatalf("unexpected paths: %#v", got)
	}
	if len(refusals) != 0 {
		t.Fatalf("a resolved Application must yield no refusal marker, got %#v", refusals)
	}
}

// TestResolveRepoPathsArgoMissingApplicationNoMarker pins that an
// Application which does not exist (every lookup 404s) keeps today's
// output: no path and no refusal marker. The service refused nothing —
// the pod's declaration was honoured and simply found no object, which
// must stay distinguishable from a refused reference (issue #312).
func TestResolveRepoPathsArgoMissingApplicationNoMarker(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	pods := []podRef{{
		Name:      "p3",
		Namespace: "ns-b",
		Annotations: map[string]string{
			"argocd.argoproj.io/instance": "guestbook",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no paths for a missing Application, got %#v", got)
	}
	if len(refusals) != 0 {
		t.Fatalf("a missing Application is not a refusal and must carry no marker, got %#v", refusals)
	}
	if hits.Load() == 0 {
		t.Fatalf("a valid instance must still be looked up, got 0 hits")
	}
}

// TestResolveRepoPathsArgoInstanceHostile pins the guard on the Argo
// Application instance: the instance is interpolated into the Application
// path, so a value carrying a separator must be refused outright rather
// than addressed as a different Application. Nothing may be requested - not
// even the cluster-wide retry - and the result degrades to "no path from
// this annotation", so the caller can fall back to the configured GitOps
// repository. The refusal is a decision by the service, so it is reported:
// exactly one fixed marker line naming the field, never repeating the
// workload-authored value (issue #312).
func TestResolveRepoPathsArgoInstanceHostile(t *testing.T) {
	const hostile = "demo/../../other"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// The path is not echoed: a hit would carry the refused value
		// into the test output.
		t.Errorf("unexpected API hit; a refused instance must not be requested")
		http.NotFound(w, r)
	}))
	defer srv.Close()
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	// Two pods of the same deployment carry the same hostile annotation and
	// a third carries a different refused value: the marker names the
	// field, not the value, so every refusal of this field collapses to one
	// line — never one per replica, never one per distinct value.
	pods := []podRef{
		{
			Name:      "p1",
			Namespace: "ns-a",
			Annotations: map[string]string{
				"argocd.argoproj.io/instance": hostile,
			},
		},
		{
			Name:      "p2",
			Namespace: "ns-a",
			Annotations: map[string]string{
				"argocd.argoproj.io/instance": hostile,
			},
		},
		{
			Name:      "p3",
			Namespace: "ns-a",
			Annotations: map[string]string{
				"argocd.argoproj.io/instance": "api%2Felsewhere",
			},
		},
	}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 0 {
		t.Fatalf("expected no GitOps path for a refused instance, got %#v", got)
	}
	if hits.Load() != 0 {
		t.Fatalf("a refused instance must not be requested, got %d hits", hits.Load())
	}
	if len(refusals) != 1 || refusals[0] != argoInstanceRefusal {
		t.Fatalf("expected exactly the fixed refusal marker, got %#v", refusals)
	}
	// The refused value is workload-authored annotation text; issue #308
	// keeps it out of the digest, so the marker repeats neither the whole
	// value nor any recognisable piece of it.
	if strings.Contains(refusals[0], hostile) || strings.Contains(refusals[0], "demo") {
		t.Fatalf("the marker must never repeat the refused value, got %q", refusals[0])
	}
	// The lookup itself reports "no GitOps path", so the caller keeps
	// whatever else it knows about the workload's source.
	if repo, path, ok := k.argocdPath(context.Background(), hostile); ok || repo != "" || path != "" {
		t.Fatalf("a refused instance must yield no path, got %q %q", repo, path)
	}
	if hits.Load() != 0 {
		t.Fatalf("a refused instance must not be requested, got %d hits", hits.Load())
	}
	// With a fallback configured the refusal degrades to that fallback,
	// which is what "no path from this annotation" means — and the marker
	// travels alongside it, because a fallback path does not make the
	// refused declaration disappear.
	cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "deploy/staging"}
	got, refusals = k.resolveRepoPaths(context.Background(), pods, cfg)
	if len(got) != 1 || got[0] != "https://github.com/example/fallback/deploy/staging" {
		t.Fatalf("expected the configured fallback, got %#v", got)
	}
	if len(refusals) != 1 || refusals[0] != argoInstanceRefusal {
		t.Fatalf("the marker must survive the fallback, got %#v", refusals)
	}
	if hits.Load() != 0 {
		t.Fatalf("a refused instance must not be requested, got %d hits", hits.Load())
	}
}

// TestResolveRepoPathsFluxResolvedHidesArgoRefusal pins that a pod whose
// Flux annotation resolves never reaches the Argo branch: its (hostile)
// argocd.argoproj.io/instance is neither requested nor marked. The pod's
// GitOps owner was found; a second annotation the service never consulted
// is not a refusal the digest should announce.
func TestResolveRepoPathsFluxResolvedHidesArgoRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/applications/"):
			t.Errorf("a pod whose Flux annotation resolved must not trigger an Application lookup: %s", r.URL.Path)
			http.NotFound(w, r)
		case strings.Contains(r.URL.Path, "/kustomizations/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/web","sourceRef":{"name":"web-repo","kind":"GitRepository"}}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/web"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	pods := []podRef{{
		Name:      "p6",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name": "web",
			"argocd.argoproj.io/instance":      "web/../../other",
		},
	}}
	got, refusals := k.resolveRepoPaths(context.Background(), pods, &Config{})
	if len(got) != 1 || got[0] != "https://github.com/example/web/apps/web" {
		t.Fatalf("expected the Flux-resolved path, got %#v", got)
	}
	if len(refusals) != 0 {
		t.Fatalf("a consulted-and-refused reference is the marker's subject; an unconsulted one must not mark, got %#v", refusals)
	}
}

// TestResolveRepoPathsGitOpsFallback exercises the GITOPS_REPO +
// GITOPS_PATH fallback: pods without GitOps annotations but with the
// fallback configured should still resolve to a repo path.
func TestResolveRepoPathsGitOpsFallback(t *testing.T) {
	// No server should be hit for this branch — the API would 404 but
	// we'd notice.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected API hit for %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{{Name: "plain", Namespace: "ns", Annotations: map[string]string{}}}
	cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "deploy/staging"}
	got, _ := k.resolveRepoPaths(context.Background(), pods, cfg)
	if len(got) != 1 || got[0] != "https://github.com/example/fallback/deploy/staging" {
		t.Fatalf("unexpected fallback paths: %#v", got)
	}
}

// TestResolveRepoPathsEmpty exercises the empty-result case: no pods, or
// pods with no annotations and no fallback configured.
func TestResolveRepoPathsEmpty(t *testing.T) {
	k := &kube{}
	if got, refusals := k.resolveRepoPaths(context.Background(), nil, &Config{}); got != nil || refusals != nil {
		t.Fatalf("expected nil, got %#v / %#v", got, refusals)
	}
	cfg := &Config{}
	// A pod with no GitOps annotations declares nothing, so it gets no
	// refusal marker either: the marker is only for a reference that was
	// present and refused (issue #312).
	if got, refusals := k.resolveRepoPaths(context.Background(), []podRef{{Annotations: map[string]string{}}}, cfg); got != nil || refusals != nil {
		t.Fatalf("expected nil when nothing resolves and no fallback configured, got %#v / %#v", got, refusals)
	}
}

// fluxKustomizationAPIHarness serves one Kustomization (by name, when
// kuzJSON is non-empty) and one GitRepository (when repoJSON is non-empty).
// A null Kustomization simulates the object being absent.
func fluxKustomizationAPIHarness(t *testing.T, kuzName, kuzJSON, repoJSON string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/kustomizations/") {
			if kuzJSON == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, kuzJSON)
			return
		}
		if strings.Contains(r.URL.Path, "/gitrepositories/") {
			if repoJSON == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, repoJSON)
			return
		}
		http.NotFound(w, r)
	}))
}

func fluxAnnotatedPod(name, ns, kuz, kuzNs string) []podRef {
	ann := map[string]string{"kustomize.toolkit.fluxcd.io/name": kuz}
	if kuzNs != "" {
		ann["kustomize.toolkit.fluxcd.io/namespace"] = kuzNs
	}
	return []podRef{{Name: name, Namespace: ns, Annotations: ann}}
}

// TestResolveKustomizationTopologyWithComponentsAndDependencies is the
// motivating case: the resolved Kustomization pulls in a reusable component
// and a dependency, so the topology record must surface all three: the
// Kustomization name, its source/path, the component paths as declared, and
// the dependsOn names (with any foreign namespace made explicit).
func TestResolveKustomizationTopologyWithComponentsAndDependencies(t *testing.T) {
	srv := fluxKustomizationAPIHarness(t, "web",
		`{"spec":{"path":"apps/web","sourceRef":{"kind":"GitRepository","name":"main","namespace":"flux-system"},
		 "components":["../base/common"],
		 "dependsOn":[{"name":"base-common"},{"name":"db","namespace":"databases"}]}}`,
		`{"spec":{"url":"https://github.com/example/web"}}`)
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("web-0", "apps", "web", ""))
	if len(got) != 1 {
		t.Fatalf("expected exactly one topology record, got %#v", got)
	}
	rec := got[0]
	for _, want := range []string{
		"kustomization apps/web (path: apps/web)",
		"GitRepository/main (flux-system)",
		"components: ../base/common",
		"dependsOn: base-common, databases/db",
	} {
		if !strings.Contains(rec, want) {
			t.Errorf("record missing %q: %s", want, rec)
		}
	}
}

// TestResolveKustomizationTopologyNoComposition covers a Kustomization with
// no spec.components and no spec.dependsOn: both subsections render as an
// explicit "none declared" rather than being silently dropped, and the
// sourceRef without an explicit kind renders under its default kind.
func TestResolveKustomizationTopologyNoComposition(t *testing.T) {
	srv := fluxKustomizationAPIHarness(t, "bare",
		`{"spec":{"path":"apps/bare","sourceRef":{"kind":"GitRepository","name":"main"}}}`,
		`{"spec":{"url":"https://github.com/example/bare"}}`)
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("bare-0", "apps", "bare", ""))
	if len(got) != 1 {
		t.Fatalf("expected exactly one topology record, got %#v", got)
	}
	rec := got[0]
	for _, want := range []string{"kustomization apps/bare (path: apps/bare)", "components: none declared", "dependsOn: none declared"} {
		if !strings.Contains(rec, want) {
			t.Errorf("record missing %q: %s", want, rec)
		}
	}
}

// TestResolveKustomizationTopologyFailedLookup is the lookup-failure case:
// the pod carries the Flux annotations but the Kustomization does not exist
// (404). The function must return no record at all — not a record with "none"
// subsections, which would claim the spec was read and found nothing.
func TestResolveKustomizationTopologyFailedLookup(t *testing.T) {
	srv := fluxKustomizationAPIHarness(t, "ghost", "", "")
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("p", "ns", "ghost", ""))
	if len(got) != 0 {
		t.Fatalf("expected no topology record when the Kustomization is missing, got %#v", got)
	}
}

// TestResolveKustomizationTopologyScopedToResolvedWorkload asserts the record
// follows the pod's own Kustomization annotation: other Kustomizations in the
// namespace are never read, and two pods resolving to the same Kustomization
// yield one record, not two.
func TestResolveKustomizationTopologyScopedToResolvedWorkload(t *testing.T) {
	var kuzGets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/kustomizations/") {
			name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			kuzGets = append(kuzGets, name)
			if name == "web" {
				_, _ = io.WriteString(w, `{"spec":{"path":"apps/web","sourceRef":{"kind":"GitRepository","name":"main"}},"components":null,"dependsOn":null}`)
				return
			}
			http.NotFound(w, r)
			return
		}
		if strings.Contains(r.URL.Path, "/gitrepositories/") {
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/web"}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	pods := []podRef{
		{Name: "web-0", Namespace: "apps", Annotations: map[string]string{"kustomize.toolkit.fluxcd.io/name": "web"}},
		// A second pod resolving to the same Kustomization.
		{Name: "web-1", Namespace: "apps", Annotations: map[string]string{"kustomize.toolkit.fluxcd.io/name": "web"}},
		// A third pod whose annotations name a Kustomization that does not
		// exist in the cluster.
		{Name: "stray", Namespace: "apps", Annotations: map[string]string{"kustomize.toolkit.fluxcd.io/name": "unrelated"}},
	}
	got := k.resolveKustomizationTopology(context.Background(), pods)
	if len(got) != 1 {
		t.Fatalf("expected exactly one record (deduped), got %#v", got)
	}
	if !strings.Contains(got[0], "kustomization apps/web") {
		t.Fatalf("record must be for the resolved Kustomization, got %q", got[0])
	}
	// Only the Kustomizations the pods actually resolved to may be read,
	// and at most once each (deduped): two pods resolving to "web" cost
	// one GET, and "unrelated" costs the single failed GET it always will.
	counts := map[string]int{}
	for _, n := range kuzGets {
		counts[n]++
	}
	if len(kuzGets) != 2 || counts["web"] != 1 || counts["unrelated"] != 1 {
		t.Fatalf("kustomization GETs = %v, want web=1 and unrelated=1", kuzGets)
	}
}

// TestResolveKustomizationTopologyOciComponent covers a component that is not
// a relative path: the value is quoted as-is under its own label, so the
// record never presents it as a path this service resolved or read.
func TestResolveKustomizationTopologyOciComponent(t *testing.T) {
	srv := fluxKustomizationAPIHarness(t, "oci",
		`{"spec":{"path":"apps/oci","sourceRef":{"kind":"GitRepository","name":"main"},"components":["oci://registry.example.com/base"]}}`,
		`{"spec":{"url":"https://github.com/example/oci"}}`)
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("oci-0", "apps", "oci", ""))
	if len(got) != 1 {
		t.Fatalf("expected exactly one topology record, got %#v", got)
	}
	if !strings.Contains(got[0], "components: oci://registry.example.com/base") {
		t.Errorf("component must be rendered verbatim under its own label: %s", got[0])
	}
}

// TestResolveKustomizationTopologyRejectsUnsafePaths asserts sanitiser
// parity with resolveRepoPaths: the same class of value (a path-like field
// quoted from a cluster object) is dropped on the same hostile character set
// — NUL, backslash, percent — the survivors render verbatim, and the record
// is flattened and fence-inert at construction. Unlike resolveRepoPaths, no
// path.Clean runs here, so a legitimate `..` segment in a surviving
// component is preserved.
func TestResolveKustomizationTopologyRejectsUnsafePaths(t *testing.T) {
	// The JSON is a raw string so the hostile bytes arrive through JSON
	// escapes: \u0000 decodes to NUL, \\ to a single backslash, % is
	// literal.
	srv := fluxKustomizationAPIHarness(t, "web",
		`{"spec":{"path":"apps\\web","sourceRef":{"kind":"GitRepository","name":"main","namespace":"flux-system"},
		 "components":["../base/common","pods\u0000evil","pods\\..\\..","pods%2F..%2F"],
		 "dependsOn":[{"name":"base-common"},{"name":"evil\\name","namespace":"apps"}]}}`,
		`{"spec":{"url":"https://github.com/example/web"}}`)
	defer srv.Close()

	k := &kube{hc: srv.Client(), base: srv.URL}
	got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("web-0", "apps", "web", ""))
	if len(got) != 1 {
		t.Fatalf("expected exactly one topology record, got %#v", got)
	}
	rec := got[0]
	// (b) The safe values survive verbatim, including the `..` segment a
	// path.Clean (deliberately not applied here) would have collapsed.
	for _, want := range []string{
		"components: ../base/common",
		"dependsOn: base-common",
	} {
		if !strings.Contains(rec, want) {
			t.Errorf("record missing %q: %s", want, rec)
		}
	}
	// (c) The unsafe spec.path renders an explicit refused marker instead of
	// vanishing: a refused path must not read as an absent one, and the
	// hostile value itself must not appear.
	if !strings.Contains(rec, "(path: refused)") {
		t.Errorf("refused spec.path must render a refused marker: %s", rec)
	}
	if strings.Contains(rec, `apps\web`) {
		t.Errorf("unsafe spec.path value leaked into the record: %s", rec)
	}
	// (c,d) Every hostile byte class, the percent-encoding forms
	// (case-insensitive), a newline, and a triple-dash run are absent.
	for _, hostile := range []string{"\x00", `\`, "\n", "---"} {
		if strings.Contains(rec, hostile) {
			t.Errorf("record carries hostile value %q: %s", hostile, rec)
		}
	}
	if lower := strings.ToLower(rec); strings.Contains(lower, "%2f") || strings.Contains(lower, "%2e") {
		t.Errorf("percent-encoded traversal survived: %s", rec)
	}
	if strings.Contains(rec, "pods") {
		t.Errorf("unsafe component values leaked into the record: %s", rec)
	}
	if strings.Contains(rec, "evil") {
		t.Errorf("unsafe dependency name leaked into the record: %s", rec)
	}
}

// TestResolveKustomizationTopologyNoneSafeVersusNoneDeclared pins the
// explicit negative: a subsection whose declared values were all refused
// reads "none safe", while an empty spec reads "none declared" — two
// different findings that a shared "none" would collapse.
func TestResolveKustomizationTopologyNoneSafeVersusNoneDeclared(t *testing.T) {
	run := func(t *testing.T, kuzJSON string) string {
		t.Helper()
		srv := fluxKustomizationAPIHarness(t, "kuz", kuzJSON,
			`{"spec":{"url":"https://github.com/example/kuz"}}`)
		defer srv.Close()

		k := &kube{hc: srv.Client(), base: srv.URL}
		got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("p-0", "apps", "kuz", ""))
		if len(got) != 1 {
			t.Fatalf("expected exactly one topology record, got %#v", got)
		}
		return got[0]
	}
	t.Run("all components unsafe", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"GitRepository","name":"main"},
			"components":["pods\u0000evil","pods\\..\\..","pods%2F..%2F"]}}`)
		if !strings.Contains(rec, "components: none safe") {
			t.Errorf("record must say none safe when every component was refused: %s", rec)
		}
		if strings.Contains(rec, "components: none declared") {
			t.Errorf("refused components must not read as undeclared: %s", rec)
		}
	})
	t.Run("none declared", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"GitRepository","name":"main"}}}`)
		if !strings.Contains(rec, "components: none declared") {
			t.Errorf("record must say none declared for an empty components list: %s", rec)
		}
		if strings.Contains(rec, "components: none safe") {
			t.Errorf("an empty spec must not read as refused: %s", rec)
		}
	})
	t.Run("all dependencies unsafe", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"GitRepository","name":"main"},
			"dependsOn":[{"name":"evil\\name"},{"name":"ok","namespace":"bad\\ns"}]}}`)
		if !strings.Contains(rec, "dependsOn: none safe") {
			t.Errorf("record must say none safe when every dependency was refused: %s", rec)
		}
		if strings.Contains(rec, "dependsOn: none declared") {
			t.Errorf("refused dependencies must not read as undeclared: %s", rec)
		}
	})
}

// TestResolveKustomizationTopologyRefusedSingularFields pins the singular
// half of the refused-value rule: a sourceRef name, a declared sourceRef
// kind, or a spec.path that fails the safe() check renders an explicit
// "refused" marker in its fragment, so a refused value is never
// indistinguishable from an absent one — the same distinction the list
// subsections already make with "none safe". A safe value keeps its exact
// composed fragment.
func TestResolveKustomizationTopologyRefusedSingularFields(t *testing.T) {
	run := func(t *testing.T, kuzJSON string) string {
		t.Helper()
		srv := fluxKustomizationAPIHarness(t, "kuz", kuzJSON,
			`{"spec":{"url":"https://github.com/example/kuz"}}`)
		defer srv.Close()

		k := &kube{hc: srv.Client(), base: srv.URL}
		got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("p-0", "apps", "kuz", ""))
		if len(got) != 1 {
			t.Fatalf("expected exactly one topology record, got %#v", got)
		}
		return got[0]
	}
	// The JSON is a raw string so the hostile bytes arrive through JSON
	// escapes: \u0000 decodes to NUL, \\ to a single backslash.
	t.Run("refused sourceRef name", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"GitRepository","name":"main\u0000evil"}}}`)
		if !strings.Contains(rec, "source: refused") {
			t.Errorf("refused sourceRef name must render source: refused: %s", rec)
		}
		if strings.Contains(rec, "main") {
			t.Errorf("refused sourceRef name leaked into the record: %s", rec)
		}
		if strings.Contains(rec, "GitRepository/main") {
			t.Errorf("refused sourceRef must not compose a source fragment: %s", rec)
		}
		if strings.Contains(rec, "\x00") {
			t.Errorf("record carries a NUL byte: %s", rec)
		}
	})
	t.Run("refused spec.path", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps\\web","sourceRef":{"kind":"GitRepository","name":"main"}}}`)
		if !strings.Contains(rec, "(path: refused)") {
			t.Errorf("refused spec.path must render (path: refused): %s", rec)
		}
		if strings.Contains(rec, `apps\web`) {
			t.Errorf("refused spec.path value leaked into the record: %s", rec)
		}
	})
	t.Run("refused sourceRef kind alone", func(t *testing.T) {
		// Since #326 a declared kind that fails safe() refuses the
		// fragment like a refused name: it must not drop out silently,
		// composing name (namespace) as if no kind had been declared.
		// Each value is written as it must appear in the JSON document,
		// so the hostile bytes arrive through JSON escapes: \\ decodes
		// to a single backslash, \u0000 to NUL, % stays literal.
		for _, kind := range []string{`Git\\Repository`, `Repo\u0000evil`, `Repo%2F..%2F`} {
			rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"`+kind+`","name":"main","namespace":"flux-system"}}}`)
			if !strings.Contains(rec, "source: refused") {
				t.Errorf("refused sourceRef.kind %q must render source: refused: %s", kind, rec)
			}
			if strings.Contains(rec, "GitRepository/main") || strings.Contains(rec, "main (flux-system)") {
				t.Errorf("refused sourceRef.kind %q must not compose a source fragment: %s", kind, rec)
			}
			if strings.Contains(rec, "Repo") || strings.Contains(rec, `\`) || strings.Contains(rec, "\x00") {
				t.Errorf("refused sourceRef.kind value %q leaked into the record: %s", kind, rec)
			}
		}
	})
	t.Run("refused sourceRef kind alongside a declared group", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"group":"helm.toolkit.fluxcd.io","kind":"Helm\\Chart","name":"web"}}}`)
		if !strings.Contains(rec, "source: refused") {
			t.Errorf("refused sourceRef.kind must render source: refused: %s", rec)
		}
		if strings.Contains(rec, "helm.toolkit.fluxcd.io/web") || strings.Contains(rec, "//") {
			t.Errorf("refused sourceRef.kind must not compose a source fragment: %s", rec)
		}
		if strings.Contains(rec, "Chart") || strings.Contains(rec, `\`) {
			t.Errorf("refused sourceRef.kind value leaked into the record: %s", rec)
		}
	})
	t.Run("safe values render verbatim", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"GitRepository","name":"main","namespace":"flux-system"}}}`)
		for _, want := range []string{"(path: apps/kuz)", "source: GitRepository/main (flux-system)"} {
			if !strings.Contains(rec, want) {
				t.Errorf("record missing %q: %s", want, rec)
			}
		}
	})
}

// TestResolveKustomizationTopologySourceRefGroup pins the declared
// spec.sourceRef.group in the source fragment (#323): since #307 the same
// kind and name can exist in two API groups, so the fragment must carry the
// group that says which object the Kustomization actually uses. An absent
// group renders as before, and a refused group value never composes a
// fragment that presents an ambiguous reference as identified.
func TestResolveKustomizationTopologySourceRefGroup(t *testing.T) {
	run := func(t *testing.T, kuzJSON string) string {
		t.Helper()
		srv := fluxKustomizationAPIHarness(t, "kuz", kuzJSON,
			`{"spec":{"url":"https://github.com/example/kuz"}}`)
		defer srv.Close()

		k := &kube{hc: srv.Client(), base: srv.URL}
		got := k.resolveKustomizationTopology(context.Background(), fluxAnnotatedPod("p-0", "apps", "kuz", ""))
		if len(got) != 1 {
			t.Fatalf("expected exactly one topology record, got %#v", got)
		}
		return got[0]
	}
	t.Run("declared group renders", func(t *testing.T) {
		// The pre-move Flux case: a HelmChart source in the Helm group
		// rather than the source group.
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"group":"helm.toolkit.fluxcd.io","kind":"HelmChart","name":"web","namespace":"flux-system"}}}`)
		if !strings.Contains(rec, "source: helm.toolkit.fluxcd.io/HelmChart/web (flux-system)") {
			t.Errorf("declared sourceRef.group must render in the source fragment: %s", rec)
		}
	})
	t.Run("absent group renders as before", func(t *testing.T) {
		rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"kind":"GitRepository","name":"main","namespace":"flux-system"}}}`)
		if !strings.Contains(rec, "source: GitRepository/main (flux-system)") {
			t.Errorf("an absent group must not change the fragment shape: %s", rec)
		}
	})
	t.Run("refused group value", func(t *testing.T) {
		// Each value is written as it must appear in the JSON document,
		// so the hostile bytes arrive through JSON escapes: \\ decodes to
		// a single backslash, \u0000 to NUL, % stays literal.
		for _, g := range []string{`evil\\group`, `pods\u0000evil`, `pods%2F..%2F`} {
			rec := run(t, `{"spec":{"path":"apps/kuz","sourceRef":{"group":"`+g+`","kind":"GitRepository","name":"main","namespace":"flux-system"}}}`)
			if !strings.Contains(rec, "source: refused") {
				t.Errorf("refused sourceRef.group %q must render source: refused: %s", g, rec)
			}
			if strings.Contains(rec, "evil") || strings.Contains(rec, `\`) || strings.Contains(rec, "\x00") {
				t.Errorf("refused sourceRef.group value %q leaked into the record: %s", g, rec)
			}
			if strings.Contains(rec, "GitRepository/main") {
				t.Errorf("refused sourceRef.group %q must not compose a source fragment: %s", g, rec)
			}
		}
	})
}

// TestResolveRepoPathsEdgeCaseInputs exercises the elevated must-check
// for edge-case inputs that could lead to path injection if a future
// regression lets annotation values or GitOps config flow unchecked into
// the kube URL builder. Each case asserts the call does not panic and
// that the resulting entries do not smuggle a `..` traversal segment or
// a null byte into the URL that becomes a clickable Discord link.
func TestResolveRepoPathsEdgeCaseInputs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Distinguish the Kustomization lookup from the GitRepository
		// lookup so fluxPath receives both `spec.path` (from the
		// Kustomization) and `spec.url` (from the GitRepository) — the
		// only combination that makes fluxPath return (url, path, true).
		if strings.Contains(r.URL.Path, "/gitrepositories/") {
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/flux-helm"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"spec":{"path":"clusters/staging","sourceRef":{"name":"podinfo","kind":"GitRepository"}}}`)
	}))
	defer srv.Close()

	cases := []struct {
		name string
		ann  map[string]string
	}{
		{"dotdot", map[string]string{"kustomize.toolkit.fluxcd.io/name": "podinfo", "kustomize.toolkit.fluxcd.io/namespace": "../../etc"}},
		{"nullbyte", map[string]string{"kustomize.toolkit.fluxcd.io/name": "podinfo\x00evil", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"}},
		{"absnamespace", map[string]string{"kustomize.toolkit.fluxcd.io/name": "podinfo", "kustomize.toolkit.fluxcd.io/namespace": "/etc/passwd"}},
		{"percentencoded", map[string]string{"kustomize.toolkit.fluxcd.io/name": "podinfo%2F..%2F..", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"}},
		{"backslash", map[string]string{"kustomize.toolkit.fluxcd.io/name": "podinfo\\..\\..", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("resolveRepoPaths panicked on %s: %v", tc.name, r)
				}
			}()
			k := &kube{hc: srv.Client(), base: srv.URL}
			pods := []podRef{{Name: "p", Namespace: "ns", Annotations: tc.ann}}
			got, _ := k.resolveRepoPaths(context.Background(), pods, &Config{})
			t.Logf("%s -> %#v", tc.name, got)
			assertRepoURLsSafe(t, tc.name, got)
		})
	}

	t.Run("gitops_fallback_traversal", func(t *testing.T) {
		// GITOPS_PATH with `..` segments is a common misconfiguration.
		// The fallback must not panic, and the produced URL must not
		// contain an unescaped `..` segment — a clickable Discord link
		// that resolved to a directory the operator did not configure
		// would be a user-visible bug at 03:00. resolveRepoPaths
		// sanitises with path.Clean, so `../../etc/secrets` collapses
		// to `etc/secrets`.
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("resolveRepoPaths panicked on traversal fallback: %v", r)
			}
		}()
		k := &kube{}
		cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "../../etc/secrets"}
		got, _ := k.resolveRepoPaths(context.Background(), []podRef{{Name: "p", Namespace: "ns", Annotations: map[string]string{}}}, cfg)
		t.Logf("fallback -> %#v", got)
		assertRepoURLsSafe(t, "gitops_fallback_traversal", got)
		if len(got) != 1 {
			t.Fatalf("expected exactly one fallback entry, got %#v", got)
		}
		if got[0] != "https://github.com/example/fallback/etc/secrets" {
			t.Fatalf("traversal segments not collapsed: got %q", got[0])
		}
	})

	t.Run("gitops_fallback_nullbyte", func(t *testing.T) {
		// A null byte in GITOPS_PATH must not produce an entry at all;
		// the result would otherwise be a clickable link with a NUL
		// smuggled into the rendered URL.
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("resolveRepoPaths panicked on null-byte fallback: %v", r)
			}
		}()
		k := &kube{}
		cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "pods\x00evil"}
		got, _ := k.resolveRepoPaths(context.Background(), []podRef{{Name: "p", Namespace: "ns", Annotations: map[string]string{}}}, cfg)
		t.Logf("nullbyte fallback -> %#v", got)
		assertRepoURLsSafe(t, "gitops_fallback_nullbyte", got)
		if len(got) != 0 {
			t.Fatalf("gitops_fallback_nullbyte: expected entry to be omitted when GitOpsPath contains NUL, got %#v", got)
		}
	})

	t.Run("gitops_fallback_percentencoded", func(t *testing.T) {
		// Percent-encoded traversal such as `%2F..%2F` is not collapsed
		// by path.Clean and would be emitted verbatim. The sanitiser
		// must drop the entry rather than render an unsafe URL.
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("resolveRepoPaths panicked on percent-encoded fallback: %v", r)
			}
		}()
		k := &kube{}
		cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: "podinfo%2F..%2F.."}
		got, _ := k.resolveRepoPaths(context.Background(), []podRef{{Name: "p", Namespace: "ns", Annotations: map[string]string{}}}, cfg)
		t.Logf("percentencoded fallback -> %#v", got)
		assertRepoURLsSafe(t, "gitops_fallback_percentencoded", got)
		if len(got) != 0 {
			t.Fatalf("gitops_fallback_percentencoded: expected entry to be omitted when GitOpsPath contains '%%', got %#v", got)
		}
	})

	t.Run("gitops_fallback_backslash", func(t *testing.T) {
		// Backslashes are Windows separators that path.Clean (a
		// Unix-style package) leaves untouched. The sanitiser must
		// drop the entry rather than emit a URL GitHub will 404.
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("resolveRepoPaths panicked on backslash fallback: %v", r)
			}
		}()
		k := &kube{}
		cfg := &Config{GitOpsRepo: "https://github.com/example/fallback", GitOpsPath: `podinfo\..\..`}
		got, _ := k.resolveRepoPaths(context.Background(), []podRef{{Name: "p", Namespace: "ns", Annotations: map[string]string{}}}, cfg)
		t.Logf("backslash fallback -> %#v", got)
		assertRepoURLsSafe(t, "gitops_fallback_backslash", got)
		if len(got) != 0 {
			t.Fatalf("gitops_fallback_backslash: expected entry to be omitted when GitOpsPath contains backslash, got %#v", got)
		}
	})

	// Absolute paths (e.g. `/etc/secrets`) — GitOpsPath is operator-supplied
	// and an absolute path would normally be a misconfiguration, but the
	// sanitiser must not emit a URL like `https://github.com/example/etc/secrets`
	// because that would route the operator to the wrong repo subtree. The
	// contract: leading slashes are stripped (joining onto the repo's
	// subtree), so the resulting URL lands on the same default branch
	// root as an operator who left GitOpsPath empty.
	t.Run("gitops_fallback_absolutepath", func(t *testing.T) {
		k := &kube{}
		cfg := &Config{GitOpsRepo: "https://github.com/example/fallback"}
		cfg.GitOpsPath = "/etc/secrets"
		pods := []podRef{{Namespace: "ns", Name: "pod"}}
		got, _ := k.resolveRepoPaths(context.Background(), pods, cfg)
		if len(got) != 1 {
			t.Fatalf("gitops_fallback_absolutepath: want one entry, got %#v", got)
		}
		const want = "https://github.com/example/fallback/etc/secrets"
		if got[0] != want {
			t.Fatalf("gitops_fallback_absolutepath: leading-slash not stripped, want %q got %q", want, got[0])
		}
		assertRepoURLsSafe(t, "gitops_fallback_absolutepath", got)
	})
}

// fluxKustomizationHostileFixture serves a Kustomization read for every
// path and records how many requests arrived. It is the fixture for the
// hostile annotation regressions: a refused namespace or name must not
// produce a request at all, so any hit means the value was interpolated
// into the path instead of being refused.
func fluxKustomizationHostileFixture(t *testing.T) (*kube, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("unexpected API hit for %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return &kube{hc: srv.Client(), base: srv.URL}, &hits
}

// assertHostileKustomizationDegrades checks the shared contract for a
// refused namespace or name: the read fails without a request, the GitOps
// path and the topology record are dropped, and the commit relevance stays
// unknown with a one-line reason that names the refused field and does not
// repeat the refused value.
//
// The refused value is author-controlled text, so a reason that repeats it
// would put pod-controlled text into the digest.
func assertHostileKustomizationDegrades(t *testing.T, k *kube, hits *atomic.Int32, ns, name, hostile, wantReason string) {
	t.Helper()
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      name,
			"kustomize.toolkit.fluxcd.io/namespace": ns,
		},
	}}

	if _, _, err := k.fluxKustomization(context.Background(), ns, name); err == nil {
		t.Fatalf("expected the Kustomization read of %q/%q to fail", ns, name)
	}

	if paths, _ := k.resolveRepoPaths(context.Background(), pods, &Config{}); len(paths) != 0 {
		t.Fatalf("expected no GitOps path for a refused Kustomization, got %#v", paths)
	}

	if recs := k.resolveKustomizationTopology(context.Background(), pods); len(recs) != 0 {
		t.Fatalf("expected no topology record for a refused Kustomization, got %#v", recs)
	}

	rel := k.fluxKustomizationRelevance(context.Background(), nil, ns, name)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceUnknown, rel.Reason)
	}
	if strings.ContainsAny(rel.Reason, "\n") {
		t.Fatalf("reason must be one line, got %q", rel.Reason)
	}
	// The reason names the field that was refused, so a swap of the two
	// messages cannot pass, and it says the read did not happen instead of
	// claiming the Kustomization is absent.
	if rel.Reason != wantReason {
		t.Fatalf("reason = %q, want %q", rel.Reason, wantReason)
	}
	if strings.Contains(rel.Reason, hostile) {
		t.Fatalf("reason repeats the refused value: %q", rel.Reason)
	}

	if n := hits.Load(); n != 0 {
		t.Fatalf("expected no API request for a refused value, got %d", n)
	}
}

// TestFluxKustomizationHostileNamespace covers a pod annotation whose
// Kustomization namespace carries a path separator (issue #306). The
// namespace is interpolated into the request path, so the value would
// address a different object than the one the pod names. The read must be
// refused before the request is built.
func TestFluxKustomizationHostileNamespace(t *testing.T) {
	k, hits := fluxKustomizationHostileFixture(t)
	assertHostileKustomizationDegrades(t, k, hits, "workloads/../../other", "demo",
		"workloads/../../other", "Flux Kustomization not read: kustomization namespace is not a valid path segment")
}

// TestFluxKustomizationHostileName covers a pod annotation whose
// Kustomization name carries a path separator (issue #306). The name is
// interpolated into the request path as well, so it is refused the same way
// as the namespace.
func TestFluxKustomizationHostileName(t *testing.T) {
	k, hits := fluxKustomizationHostileFixture(t)
	assertHostileKustomizationDegrades(t, k, hits, "workloads", "demo/../../other",
		"demo/../../other", "Flux Kustomization not read: kustomization name is not a valid path segment")
}

// assertRepoURLsSafe fails the test if any entry contains a null byte,
// an unescaped `..` traversal segment, a percent-encoded traversal
// segment (the literal substring `%2F` or `%2E` after percent-decoding
// by a URL consumer), or a backslash separator. These are the safety
// invariants the resolveRepoPaths sanitiser is responsible for: the
// output is rendered as a clickable link in the digest, and any of
// these would render a link the operator did not intend.
func assertRepoURLsSafe(t *testing.T, name string, entries []string) {
	t.Helper()
	for _, e := range entries {
		if strings.Contains(e, "\x00") {
			t.Fatalf("%s: entry contains null byte: %q", name, e)
		}
		if strings.Contains(e, `\`) {
			t.Fatalf("%s: entry contains backslash separator: %q", name, e)
		}
		// Reject percent-encoded traversal segments such as `%2F..%2F`
		// or `%2E%2E`. A consumer that decodes the URL before routing
		// would see `..` segments after decoding, which the link the
		// operator intended did not contain.
		lower := strings.ToLower(e)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%2e") {
			t.Fatalf("%s: entry contains percent-encoded traversal: %q", name, e)
		}
		// Split on `/` and reject any segment that is `..`. The path
		// part of a GitHub URL is what path.Clean collapses against the
		// leading-slash wrapper; any unescaped `..` surviving here
		// means the sanitiser let an operator-controlled traversal
		// slip through.
		for _, seg := range strings.Split(e, "/") {
			if seg == ".." {
				t.Fatalf("%s: entry contains unescaped `..` segment: %q", name, e)
			}
		}
	}
}

// fluxItem is one Flux object in a test apiserver. kind routes it to the
// helmreleases or kustomizations endpoint; status is the Ready condition's
// status value.
func fluxItem(t *testing.T, ns, name, kind, rev, transition, status string) map[string]any {
	t.Helper()
	return map[string]any{
		"kind":     kind,
		"metadata": map[string]any{"name": name, "namespace": ns},
		"status": map[string]any{
			"lastAppliedRevision": rev,
			"conditions": []map[string]any{{
				"type":               "Ready",
				"status":             status,
				"reason":             "Succeeded",
				"lastTransitionTime": transition,
			}},
		},
	}
}

// fluxServer builds a test apiserver that serves one Flux list for each of
// the helmreleases and kustomizations endpoints, routing each item to the
// endpoint named by its "kind" (as the real apiserver would).
func fluxServer(t *testing.T, items ...map[string]any) *httptest.Server {
	t.Helper()
	helm, kust := []map[string]any{}, []map[string]any{}
	for _, it := range items {
		if it["kind"] == "helmreleases" {
			helm = append(helm, it)
		} else {
			kust = append(kust, it)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		items := kust
		if strings.Contains(r.URL.Path, "helmreleases") {
			items = helm
		} else if !strings.Contains(r.URL.Path, "kustomizations") {
			http.NotFound(w, r)
			return
		}
		payload, _ := json.Marshal(map[string]any{"items": items})
		_, _ = w.Write(payload)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A healthy (Ready=True) Flux transition inside the window must be surfaced
// with neutral wording - "reconciled at revision ..." - never as a deploy,
// change or trigger. A new repo SHA does not prove the workload changed.
func TestFluxActivityHealthyReconcileIsNeutral(t *testing.T) {
	rev := "main@0982756e1a2b3c4d5e6f"
	srv := fluxServer(t,
		fluxItem(t, "llm", "kustomization-llm", "kustomizations", rev, time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), "True"),
	)
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	got, inspected := k.fluxActivity(context.Background(), "llm", time.Now().Add(-time.Hour))
	if !inspected {
		t.Fatalf("a successful read must report inspected")
	}
	if len(got) != 1 {
		t.Fatalf("expected one healthy-reconcile line, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "reconciled at revision") {
		t.Errorf("healthy reconcile should be neutrally worded, got %q", got[0])
	}
	for _, word := range []string{"deploy", "change", "trigger"} {
		if strings.Contains(strings.ToLower(got[0]), word) {
			t.Errorf("healthy reconcile must not claim a %q, got %q", word, got[0])
		}
	}
}

// A healthy reconcile that happened outside the window must not be surfaced
// at all, even when the alert names a namespace.
func TestFluxActivityHealthyReconcileOutsideWindowIsDropped(t *testing.T) {
	rev := "main@0982756e1a2b3c4d5e6f"
	old := time.Now().Add(-10 * time.Hour).UTC().Format(time.RFC3339)
	srv := fluxServer(t, fluxItem(t, "llm", "kustomization-llm", "kustomizations", rev, old, "True"))
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	got, inspected := k.fluxActivity(context.Background(), "llm", time.Now().Add(-time.Hour))
	if !inspected {
		t.Fatalf("a successful read must report inspected")
	}
	if len(got) != 0 {
		t.Fatalf("a healthy reconcile outside the window must not surface, got %v", got)
	}
}

// A NotReady Flux resource is strong primary evidence: the reason and the
// revision must be kept verbatim, and the failure must survive even in the
// cluster-wide (ambient) scope.
func TestFluxActivityNotReadyIsFailureSignal(t *testing.T) {
	rev := "main@0982756e1a2b3c4d5e6f"
	now := time.Now().UTC().Format(time.RFC3339)
	srv := fluxServer(t, fluxItem(t, "llm", "kustomization-llm", "kustomizations", rev, now, "False"))
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	got, inspected := k.fluxActivity(context.Background(), "llm", time.Now().Add(-time.Hour))
	if !inspected {
		t.Fatalf("a successful read must report inspected")
	}
	if len(got) != 1 {
		t.Fatalf("expected one NotReady line, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "NOT READY: Succeeded") {
		t.Errorf("NotReady must keep its reason, got %q", got[0])
	}
	if !strings.Contains(got[0], "rev="+shortRev(rev)) {
		t.Errorf("NotReady must keep its revision, got %q", got[0])
	}

	// NotReady must also survive in the cluster-wide (ambient) scope: a
	// healthy sync is noise there, a failure is not.
	srv2 := fluxServer(t,
		fluxItem(t, "llm", "kustomization-llm", "kustomizations", rev, now, "False"),
		fluxItem(t, "llm", "kustomization-healthy", "kustomizations", "main@11112222333344445555", now, "True"),
	)
	k2 := &kube{base: srv2.URL, token: "tok", hc: srv2.Client()}
	ambient, inspected := k2.fluxActivity(context.Background(), "", time.Now().Add(-time.Hour))
	if !inspected {
		t.Fatalf("a successful cluster-wide read must report inspected")
	}
	if len(ambient) != 1 {
		t.Fatalf("cluster-wide scope must keep only the NotReady line, got %v", ambient)
	}
	if !strings.Contains(ambient[0], "NOT READY") {
		t.Errorf("cluster-wide scope must keep the failure, got %q", ambient[0])
	}
}

// Issue #300: a forbidden, canceled, malformed or oversized Flux list read
// returned an empty findings slice identical to a quiet window's, and the
// renderer asserted "no Flux reconciles or failures in the window" from it.
// Read success is now a separate fact, so a failed read cannot masquerade as
// a ruled-out cause — and a 404 from a cluster without Flux installed counts
// as a failed read, not a quiet one.
func TestFluxActivityCarriesReadSuccess(t *testing.T) {
	const emptyList = `{"items":[]}`
	notReadyLLMWeb := func(w http.ResponseWriter) {
		io.WriteString(w, `{"items":[{"metadata":{"name":"web","namespace":"llm"},"status":{"lastAppliedRevision":"main@0982756e1a2b3c4d5e6f","conditions":[{"type":"Ready","status":"False","reason":"ReconciliationFailed","lastTransitionTime":"`+time.Now().UTC().Format(time.RFC3339)+`"}]}}]}`)
	}
	tests := []struct {
		name          string
		writeHelm     func(http.ResponseWriter)
		writeKust     func(http.ResponseWriter)
		cancelCtx     bool
		wantInspected bool
		wantFinding   string // non-empty: a finding the partially-read lists must still carry
	}{
		{
			name:          "both lists read empty is a quiet, inspected window",
			writeHelm:     func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			writeKust:     func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			wantInspected: true,
		},
		{
			name:          "window with transitions is inspected and carries the finding",
			writeHelm:     notReadyLLMWeb,
			writeKust:     func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			wantInspected: true,
			wantFinding:   "llm/web NOT READY: ReconciliationFailed",
		},
		{
			name:      "forbidden helmrelease list is not inspected",
			writeHelm: func(w http.ResponseWriter) { http.Error(w, "nope", http.StatusForbidden) },
			writeKust: func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
		},
		{
			name:      "forbidden kustomization list is not inspected",
			writeHelm: func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			writeKust: func(w http.ResponseWriter) { http.Error(w, "nope", http.StatusForbidden) },
		},
		{
			name:      "404 on both lists (no Flux installed) is not inspected",
			writeHelm: func(w http.ResponseWriter) { http.NotFound(w, nil) },
			writeKust: func(w http.ResponseWriter) { http.NotFound(w, nil) },
		},
		{
			name:      "malformed body is not inspected",
			writeHelm: func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			writeKust: func(w http.ResponseWriter) { io.WriteString(w, `{"items":`) },
		},
		{
			// One byte past kubeBodyCap is enough: readCappedBody fails the
			// read without buffering the rest of the body.
			name:      "oversized body is not inspected",
			writeHelm: func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			writeKust: func(w http.ResponseWriter) { w.Write(make([]byte, kubeBodyCap+1)) },
		},
		{
			name:      "canceled read is not inspected",
			writeHelm: func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			writeKust: func(w http.ResponseWriter) { io.WriteString(w, emptyList) },
			cancelCtx: true,
		},
		{
			// The list that did read keeps its findings — the failure
			// suppresses the quiet-window negative, never the evidence.
			name:        "partial read is not inspected but keeps its findings",
			writeHelm:   func(w http.ResponseWriter) { http.Error(w, "nope", http.StatusForbidden) },
			writeKust:   notReadyLLMWeb,
			wantFinding: "llm/web NOT READY: ReconciliationFailed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.Contains(r.URL.Path, "helmreleases"):
					tt.writeHelm(w)
				case strings.Contains(r.URL.Path, "kustomizations"):
					tt.writeKust(w)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
			ctx := context.Background()
			if tt.cancelCtx {
				// Cancelled before the call: the apiserver never answers,
				// which is the timed-out read this regression is about.
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, inspected := k.fluxActivity(ctx, "llm", time.Now().Add(-time.Hour))
			if inspected != tt.wantInspected {
				t.Errorf("inspected = %v, want %v (findings: %v)", inspected, tt.wantInspected, got)
			}
			if tt.wantFinding != "" {
				if len(got) == 0 || !strings.Contains(strings.Join(got, "; "), tt.wantFinding) {
					t.Errorf("want finding %q in %v", tt.wantFinding, got)
				}
			}
		})
	}
}

// The Enrich wiring must carry the flag through both scope paths — the
// namespace-scoped read and the cluster-wide fallback — so the renderer can
// tell a quiet window from a read that never succeeded (#300). A nil client
// never reads at all and must stay uninspected.
func TestEnrichFluxCarriesReadSuccess(t *testing.T) {
	const emptyList = `{"items":[]}`
	newServer := func(helmCode, kustCode int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			code, body := http.StatusOK, emptyList
			switch {
			case strings.Contains(r.URL.Path, "helmreleases"):
				code = helmCode
			case strings.Contains(r.URL.Path, "kustomizations"):
				code = kustCode
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			if code == http.StatusOK {
				_, _ = io.WriteString(w, body)
			}
		}))
	}
	namespaced := Group{Key: "single/A", Alerts: []Alert{
		{Labels: map[string]string{"alertname": "A", "namespace": "llm"}},
	}}
	clusterWide := Group{Key: "single/A", Alerts: []Alert{
		{Labels: map[string]string{"alertname": "A"}},
	}}

	t.Run("successful quiet namespace read is inspected", func(t *testing.T) {
		srv := newServer(http.StatusOK, http.StatusOK)
		defer srv.Close()
		k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
		g := namespaced
		g.Namespaces = []string{"llm"}
		e := k.Enrich(context.Background(), g, time.Minute, &Config{}, nil)
		if !e.FluxInspected {
			t.Errorf("FluxInspected = false, want true after a successful read")
		}
		if len(e.FluxActivity) != 0 {
			t.Errorf("FluxActivity = %v, want none in a quiet window", e.FluxActivity)
		}
	})
	t.Run("failed namespace read is not inspected", func(t *testing.T) {
		srv := newServer(http.StatusForbidden, http.StatusOK)
		defer srv.Close()
		k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
		g := namespaced
		g.Namespaces = []string{"llm"}
		e := k.Enrich(context.Background(), g, time.Minute, &Config{}, nil)
		if e.FluxInspected {
			t.Errorf("FluxInspected = true, want false after a failed list read")
		}
	})
	t.Run("successful cluster-wide read is inspected", func(t *testing.T) {
		srv := newServer(http.StatusOK, http.StatusOK)
		defer srv.Close()
		k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
		e := k.Enrich(context.Background(), clusterWide, time.Minute, &Config{}, nil)
		if !e.FluxInspected {
			t.Errorf("FluxInspected = false, want true after a successful cluster-wide read")
		}
	})
	t.Run("404 cluster-wide read (no Flux installed) is not inspected", func(t *testing.T) {
		srv := newServer(http.StatusNotFound, http.StatusNotFound)
		defer srv.Close()
		k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
		e := k.Enrich(context.Background(), clusterWide, time.Minute, &Config{}, nil)
		if e.FluxInspected {
			t.Errorf("FluxInspected = true, want false when both lists 404")
		}
	})
	t.Run("nil client is not inspected", func(t *testing.T) {
		var k *kube
		e := k.Enrich(context.Background(), clusterWide, time.Minute, &Config{}, nil)
		if e.FluxInspected || len(e.FluxActivity) != 0 {
			t.Errorf("nil client must not claim Flux state: inspected=%v activity=%v", e.FluxInspected, e.FluxActivity)
		}
	})
}

// TestFluxActivityNamespaceHostile pins the guard on the namespace the Flux
// lists are scoped to: the namespace is interpolated into the request path,
// so a value that is not one path segment must be refused before any request
// is built. The refusal must leave the read uninspected rather than empty,
// because an empty result is read as a quiet window and a quiet window that
// was never established is a false negative (issue #300).
func TestFluxActivityNamespaceHostile(t *testing.T) {
	tests := []struct {
		name          string
		namespace     string
		wantInspected bool
	}{
		// The raw form: a separator would address a different namespace
		// than the one the alert names.
		{name: "raw traversal is refused", namespace: "ns/../../other"},
		// The form the production caller passes: enrich.go escapes the
		// namespace with url.PathEscape before calling, so a hostile
		// value arrives percent-encoded.
		{name: "escaped traversal is refused", namespace: url.PathEscape("ns/../../other")},
		{name: "double dot is refused", namespace: "ns..other"},
		{name: "plain namespace is read", namespace: "llm", wantInspected: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits atomic.Int32
			var wrongScope atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if !strings.Contains(r.URL.Path, "/namespaces/llm/") {
					wrongScope.Store(true)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"items":[]}`)
			}))
			defer srv.Close()
			k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
			got, inspected := k.fluxActivity(context.Background(), tt.namespace, time.Now().Add(-time.Hour))
			if inspected != tt.wantInspected {
				t.Errorf("inspected = %v, want %v", inspected, tt.wantInspected)
			}
			if len(got) != 0 {
				t.Errorf("expected no Flux lines, got %v", got)
			}
			if !tt.wantInspected {
				if hits.Load() != 0 {
					t.Errorf("a refused namespace must not be requested, got %d hits", hits.Load())
				}
				return
			}
			// A plain namespace is still read, and read in the namespace
			// it names - the guard must not narrow the legitimate scope.
			if hits.Load() == 0 {
				t.Fatalf("a plain namespace must still be requested")
			}
			if wrongScope.Load() {
				t.Errorf("the Flux lists were read outside the requested namespace")
			}
		})
	}
}

// TestEnrichFluxNamespaceHostile walks the whole enrichment path with a
// group whose namespace carries a separator. The Flux lists must never be
// requested, the digest must report the Flux state as unavailable instead of
// as a quiet window, and the rest of the enrichment must still run: a
// refused namespace must cost the digest its Flux evidence, not its digest.
func TestEnrichFluxNamespaceHostile(t *testing.T) {
	const hostile = "ns/../../other"
	var fluxHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "helmreleases"), strings.Contains(r.URL.Path, "kustomizations"):
			fluxHits.Add(1)
			// The path is not echoed: a hit would carry the refused
			// namespace into the test output.
			t.Errorf("unexpected Flux API hit; a refused namespace must not be requested")
			http.NotFound(w, r)
		case strings.Contains(r.URL.Path, "/pods"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		case strings.Contains(r.URL.Path, "/events"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		case strings.HasSuffix(r.URL.Path, "/nodes"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		default:
			t.Errorf("unexpected API hit")
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	g := Group{
		Key:        "single/A",
		Namespaces: []string{hostile},
		Alerts:     []Alert{{Labels: map[string]string{"alertname": "A", "namespace": hostile}}},
	}
	e := k.Enrich(context.Background(), g, time.Minute, &Config{}, nil)
	if fluxHits.Load() != 0 {
		t.Errorf("a refused namespace must not reach the Flux list endpoint, got %d hits", fluxHits.Load())
	}
	if e.FluxInspected {
		t.Errorf("FluxInspected = true, want false: the Flux lists were never read")
	}
	if len(e.FluxActivity) != 0 {
		t.Errorf("FluxActivity = %v, want none", e.FluxActivity)
	}
	// The rest of the enrichment still ran: the digest is produced with
	// the evidence that could be read, and only the Flux section is
	// marked unavailable.
	if !e.NodesInspected {
		t.Errorf("the node read must still succeed, got %+v", e)
	}
	if e.Scope == "" {
		t.Errorf("expected the enrichment to carry a scope, got %+v", e)
	}
}

// A healthy reconcile at a new revision must not be labelled a "change": the
// Enrichment field carrying these findings must not use change-encoding names
// in its rendered form either.
func TestEnrichmentFluxActivityNotChanges(t *testing.T) {
	rev := "main@0982756e1a2b3c4d5e6f"
	srv := fluxServer(t, fluxItem(t, "llm", "kustomization-llm", "kustomizations", rev, time.Now().UTC().Format(time.RFC3339), "True"))
	k := &kube{base: srv.URL, token: "tok", hc: srv.Client()}
	g := Group{
		Key:        "single/A",
		Namespaces: []string{"llm"},
		Alerts:     []Alert{{Labels: map[string]string{"alertname": "A", "namespace": "llm"}}},
	}
	en := k.Enrich(context.Background(), g, time.Hour, &Config{}, nil)
	if len(en.FluxActivity) == 0 {
		t.Fatalf("expected a FluxActivity entry, got %+v", en)
	}
	if !en.FluxInspected {
		t.Errorf("a successful Flux read must report inspected")
	}
	joined := strings.ToLower(strings.Join(en.FluxActivity, " "))
	for _, word := range []string{"deploy", "change", "trigger"} {
		if strings.Contains(joined, word) {
			t.Errorf("FluxActivity must not claim a %q, got %q", word, joined)
		}
	}
}

// TestResolveCommitRelevanceFluxAndGitHub is the end-to-end test for issue
// #135: a pod with the Flux kustomize annotations, a Kustomization with a
// github.com GitRepository, and a GitHub commit whose files DO touch the
// workload path must produce a CommitRelevance with State == "touches".
// The test wires up three servers — the kube API, the github.com API —
// and asserts the renderer surfaces the matching files (inside the
// untrusted fence) and the commit message.
func TestResolveCommitRelevanceFluxAndGitHub(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	var kubeHits, ghHits atomic.Int32
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kubeHits.Add(1)
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/payments"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"name":"payments","kind":"GitRepository"}},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/payments"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/owner/repo"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghHits.Add(1)
		// Path: /repos/owner/repo/commits/<sha>
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[4] != validSHA {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"sha":"`+validSHA+`","commit":{"message":"bump image tag"},"files":[{"filename":"apps/payments/kustomization.yaml"},{"filename":"apps/payments/deployment.yaml"}]}`)
	}))
	defer ghSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL}
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(got) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(got))
	}
	rel := got[0]
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if rel.WorkloadPath != "apps/payments" {
		t.Errorf("workload path = %q, want %q", rel.WorkloadPath, "apps/payments")
	}
	if rel.Revision != "refs/heads/main@sha1:"+validSHA {
		t.Errorf("revision = %q", rel.Revision)
	}
	if len(rel.MatchingPaths) != 2 {
		t.Errorf("matching paths = %v, want 2 entries", rel.MatchingPaths)
	}
	if rel.CommitMessage != "bump image tag" {
		t.Errorf("commit message = %q, want %q", rel.CommitMessage, "bump image tag")
	}
	if kubeHits.Load() == 0 || ghHits.Load() == 0 {
		t.Errorf("expected both kube and github hits, got kube=%d github=%d", kubeHits.Load(), ghHits.Load())
	}

	// And the renderer must fence the matching files (they are quoted from
	// a third-party commit) while leaving the State line outside the fence.
	en := Enrichment{CommitRelevance: got}
	evidence := renderEvidence(Report{Enrichment: en})
	if !strings.Contains(evidence, "Recent reconciled commit (GitHub):") {
		t.Errorf("evidence missing header:\n%s", evidence)
	}
	if !strings.Contains(evidence, "- touches workload:") {
		t.Errorf("evidence missing state line:\n%s", evidence)
	}
	// The workload path is quoted from the Kustomization's spec, so it sits
	// inside the fence with the matching files, not beside the state line.
	if !messageInsideFence(evidence, "apps/payments") {
		t.Errorf("expected the workload path inside the untrusted fence:\n%s", evidence)
	}
	if strings.Contains(stripFences(evidence), "apps/payments") {
		t.Errorf("the workload path must not render outside the untrusted fence:\n%s", evidence)
	}
	if strings.Count(evidence, untrustedBegin) < 2 {
		// one for alerts, one for the quoted path and matching files
		t.Errorf("expected matching files inside untrusted fence:\n%s", evidence)
	}
}

// TestResolveCommitRelevanceFluxSourceRefNamespace covers the relevance
// half of #296: the Kustomization names a source in another namespace, and
// that source points at a different repository than the same-named local
// one. The commit must be looked up in, and classified against, the
// repository the Kustomization actually uses.
func TestResolveCommitRelevanceFluxSourceRefNamespace(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	var localHits atomic.Int32
	var ghRepo atomic.Value
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/demo"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"name":"config","kind":"GitRepository","namespace":"sources"}},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
		case strings.HasSuffix(r.URL.Path, "/namespaces/sources/gitrepositories/config"):
			// The declared source lives in another namespace and points at
			// another repository than the local same-named source.
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/other/intended"}}`)
		case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/gitrepositories/config"):
			localHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/owner/repo"}}`)
		default:
			t.Errorf("unexpected API hit for %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Path: /repos/<owner>/<name>/commits/<sha>
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[1] != "other" || parts[2] != "intended" || parts[4] != validSHA {
			http.NotFound(w, r)
			return
		}
		ghRepo.Store(parts[1] + "/" + parts[2])
		_, _ = io.WriteString(w, `{"sha":"`+validSHA+`","commit":{"message":"bump demo image"},"files":[{"filename":"apps/demo/kustomization.yaml"}]}`)
	}))
	defer ghSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL}
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "demo",
			"kustomize.toolkit.fluxcd.io/namespace": "workloads",
		},
	}}
	got := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(got) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(got))
	}
	rel := got[0]
	if rel.RepoURL != "https://github.com/other/intended" {
		t.Fatalf("repo URL = %q, want the source in the declared namespace", rel.RepoURL)
	}
	gotRepo, _ := ghRepo.Load().(string)
	if gotRepo != "other/intended" {
		t.Fatalf("commit lookup went to repo %q, want %q", gotRepo, "other/intended")
	}
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/demo/kustomization.yaml" {
		t.Fatalf("matching paths = %v, want [apps/demo/kustomization.yaml]", rel.MatchingPaths)
	}
	if localHits.Load() != 0 {
		t.Fatalf("the same-named local source must not be read, got %d hits", localHits.Load())
	}
}

// TestResolveCommitRelevanceFluxSourceRefNamespaceMissingSource covers the
// degraded relevance path: the source the Kustomization declares is missing
// or forbidden in the namespace it names. The lookup must degrade to
// "unknown" with a one-line reason, must not fall back to the same-named
// source in the Kustomization's own namespace, and must not classify the
// commit against a repository it never resolved.
func TestResolveCommitRelevanceFluxSourceRefNamespaceMissingSource(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var localHits, ghHits atomic.Int32
			kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.Contains(r.URL.Path, "/kustomizations/demo"):
					_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"name":"config","kind":"GitRepository","namespace":"sources"}},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
				case strings.HasSuffix(r.URL.Path, "/namespaces/sources/gitrepositories/config"):
					// The declared source cannot be read.
					w.WriteHeader(status)
				case strings.HasSuffix(r.URL.Path, "/namespaces/workloads/gitrepositories/config"):
					localHits.Add(1)
					_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/wrong"}}`)
				default:
					t.Errorf("unexpected API hit for %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer kubeSrv.Close()
			ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ghHits.Add(1)
				_, _ = io.WriteString(w, `{"sha":"`+validSHA+`","commit":{"message":"bump demo image"},"files":[{"filename":"apps/demo/kustomization.yaml"}]}`)
			}))
			defer ghSrv.Close()

			k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL}
			gh := &gitHubClient{token: "t", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
			pods := []podRef{{
				Name:      "p",
				Namespace: "ns-a",
				Annotations: map[string]string{
					"kustomize.toolkit.fluxcd.io/name":      "demo",
					"kustomize.toolkit.fluxcd.io/namespace": "workloads",
				},
			}}
			got := k.resolveCommitRelevance(context.Background(), gh, pods)
			if len(got) != 1 {
				t.Fatalf("expected 1 CommitRelevance, got %d", len(got))
			}
			rel := got[0]
			if rel.State != commitRelevanceUnknown {
				t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceUnknown, rel.Reason)
			}
			if !strings.Contains(rel.Reason, "not readable") {
				t.Fatalf("reason must name the unreadable source: %q", rel.Reason)
			}
			if strings.Contains(rel.Reason, "\n") {
				t.Fatalf("reason must be one line: %q", rel.Reason)
			}
			if localHits.Load() != 0 {
				t.Fatalf("must not fall back to the same-named local source, got %d hits", localHits.Load())
			}
			if ghHits.Load() != 0 {
				t.Fatalf("no commit may be classified without a resolved repository, got %d github hits", ghHits.Load())
			}
		})
	}
}

// TestResolveCommitRelevanceDoesNotTouch covers the motivating case for
// #135 end-to-end: the commit the Kustomization is reconciled at only
// touches an unrelated workload, so the digest must say so explicitly
// rather than hinting at a deploy.
func TestResolveCommitRelevanceDoesNotTouch(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/payments"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"name":"payments","kind":"GitRepository"}},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/payments"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/owner/repo"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[4] != validSHA {
			http.NotFound(w, r)
			return
		}
		// A commit that touches an unrelated path.
		_, _ = io.WriteString(w, `{"sha":"`+validSHA+`","commit":{"message":"bump orders image"},"files":[{"filename":"apps/orders/kustomization.yaml"}]}`)
	}))
	defer ghSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL}
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(got) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(got))
	}
	rel := got[0]
	if rel.State != commitRelevanceDoesNotTouch {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceDoesNotTouch, rel.Reason)
	}
	if len(rel.MatchingPaths) != 0 {
		t.Errorf("expected no matching paths, got %v", rel.MatchingPaths)
	}
	if rel.CommitMessage != "bump orders image" {
		t.Errorf("commit message = %q, want %q", rel.CommitMessage, "bump orders image")
	}

	// The renderer must say "does NOT touch" — never phrase it as a
	// likely trigger.
	en := Enrichment{CommitRelevance: got}
	evidence := renderEvidence(Report{Enrichment: en})
	if !strings.Contains(evidence, "does NOT touch workload") {
		t.Errorf("evidence should explicitly say 'does NOT touch', got:\n%s", evidence)
	}
	joined := strings.ToLower(evidence)
	for _, w := range []string{"trigger", "deploy", "rolled out"} {
		if strings.Contains(joined, w) {
			t.Errorf("evidence must not call a non-touching commit a %q, got:\n%s", w, evidence)
		}
	}
}

// TestResolveCommitRelevanceComponentRelativeToPath is the integration
// regression for the Flux Kustomization components contract: spec.components
// are relative to the Kustomization's spec.path, not to the repo root. A
// component "../shared" under path "apps/payments/prod" resolves to
// "apps/payments/shared", and a commit touching that resolved path must be
// classified as "touches" the workload.
func TestResolveCommitRelevanceComponentRelativeToPath(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/payments"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments/prod","sourceRef":{"name":"payments","kind":"GitRepository"},"components":["../shared"]},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/payments"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/owner/repo"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[4] != validSHA {
			http.NotFound(w, r)
			return
		}
		// The commit touches only the shared component's directory, which
		// is a sibling of the workload path: resolved it is
		// apps/payments/shared, not "shared" and not
		// apps/payments/prod/shared.
		_, _ = io.WriteString(w, `{"sha":"`+validSHA+`","commit":{"message":"tune shared config"},"files":[{"filename":"apps/payments/shared/tuning.yaml"}]}`)
	}))
	defer ghSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL}
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(got) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(got))
	}
	rel := got[0]
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.ComponentPaths) != 1 || rel.ComponentPaths[0] != "apps/payments/shared" {
		t.Fatalf("component paths = %v, want [apps/payments/shared]", rel.ComponentPaths)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/shared/tuning.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/shared/tuning.yaml]", rel.MatchingPaths)
	}
}

// TestResolveCommitRelevanceNonGitHubRepo: a workload whose GitRepository
// is hosted outside GitHub must degrade to State == "unknown" so the
// digest never claims a non-GitHub lookup produced a result.
func TestResolveCommitRelevanceNonGitHubRepo(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/payments"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"name":"payments","kind":"GitRepository"}},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/payments"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://gitlab.example.com/owner/repo"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL}
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns-a",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "payments",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	got := k.resolveCommitRelevance(context.Background(), gh, pods)
	if len(got) != 1 {
		t.Fatalf("expected 1 CommitRelevance, got %d", len(got))
	}
	if got[0].State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q (reason=%q)", got[0].State, commitRelevanceUnknown, got[0].Reason)
	}
	if !strings.Contains(strings.ToLower(got[0].Reason), "github") {
		t.Errorf("unknown reason should mention the host check, got %q", got[0].Reason)
	}
}

// TestEnrichWiringGitHubEndToEnd exercises the full Enrich path: pass
// a gitHubClient in, get a CommitRelevance out, with the kube API and
// the GitHub API both stubbed.
func TestEnrichWiringGitHubEndToEnd(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/kustomizations/payments"):
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/payments","sourceRef":{"name":"payments","kind":"GitRepository"}},"status":{"lastAppliedRevision":"refs/heads/main@sha1:`+validSHA+`"}}`)
		case strings.Contains(r.URL.Path, "/gitrepositories/payments"):
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/owner/repo"}}`)
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"p","namespace":"ns-a","annotations":{"kustomize.toolkit.fluxcd.io/name":"payments","kustomize.toolkit.fluxcd.io/namespace":"flux-system"}},"spec":{"nodeName":"n1"},"status":{"phase":"Failed","containerStatuses":[{"name":"c","ready":false,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[4] != validSHA {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"sha":"`+validSHA+`","commit":{"message":"bump image"},"files":[{"filename":"apps/payments/kustomization.yaml"}]}`)
	}))
	defer ghSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL, cluster: "default"}
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	g := Group{
		Key:        "KubePodCrashLooping",
		Cluster:    "default",
		Namespaces: []string{"ns-a"},
		Alerts: []Alert{{
			Labels:   map[string]string{"alertname": "KubePodCrashLooping", "namespace": "ns-a", "pod": "p"},
			StartsAt: time.Now().Add(-time.Minute),
		}},
	}
	en := k.Enrich(context.Background(), g, time.Hour, &Config{}, gh)
	if len(en.CommitRelevance) != 1 {
		t.Fatalf("expected 1 CommitRelevance from Enrich, got %d (enrichment=%+v)", len(en.CommitRelevance), en)
	}
	if en.CommitRelevance[0].State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q", en.CommitRelevance[0].State, commitRelevanceTouches)
	}
}

// TestEnrichNoGitHubClientLeavesRelevanceEmpty verifies that the common
// case (GITHUB_REPO/GITHUB_TOKEN unset) leaves CommitRelevance empty so
// the renderer does not pretend a check happened.
func TestEnrichNoGitHubClientLeavesRelevanceEmpty(t *testing.T) {
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Pod listing returns a pod with Flux annotations.
		if strings.HasSuffix(r.URL.Path, "/pods") {
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"p","namespace":"ns-a","annotations":{"kustomize.toolkit.fluxcd.io/name":"payments","kustomize.toolkit.fluxcd.io/namespace":"flux-system"}},"spec":{"nodeName":"n1"},"status":{"phase":"Failed","containerStatuses":[{"name":"c","ready":false,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer kubeSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL, cluster: "default"}
	g := Group{
		Key:        "KubePodCrashLooping",
		Cluster:    "default",
		Namespaces: []string{"ns-a"},
		Alerts: []Alert{{
			Labels:   map[string]string{"alertname": "KubePodCrashLooping", "namespace": "ns-a", "pod": "p"},
			StartsAt: time.Now().Add(-time.Minute),
		}},
	}
	en := k.Enrich(context.Background(), g, time.Hour, &Config{}, nil)
	if len(en.CommitRelevance) != 0 {
		t.Fatalf("expected CommitRelevance to be empty without gh, got %d entries: %+v", len(en.CommitRelevance), en.CommitRelevance)
	}
}

// TestRenderEvidenceRepoPathRefusal pins the digest shape for a refused
// Argo instance (issue #312): the RepoPaths section renders with one
// explicit marker line naming the refused field, with or without resolved
// paths present, and the refused value never appears. Silence for a
// refused reference is the bug; no-annotation and missing-Application
// pods render no section at all (pinned by TestResolveRepoPathsEmpty and
// TestResolveRepoPathsArgoMissingApplicationNoMarker).
func TestRenderEvidenceRepoPathRefusal(t *testing.T) {
	// Only a refusal: the section must still render. "no GitOps path at
	// all" is exactly what must stop reading like "declares none".
	en := Enrichment{RepoPathRefusals: []string{argoInstanceRefusal}}
	evidence := renderEvidence(Report{Enrichment: en})
	if !strings.Contains(evidence, "RepoPaths:\n- "+argoInstanceRefusal+"\n") {
		t.Errorf("refusal-only evidence missing the marker line:\n%s", evidence)
	}
	if strings.Count(evidence, "RepoPaths:") != 1 {
		t.Errorf("expected exactly one RepoPaths section:\n%s", evidence)
	}
	// The marker is this service's own fixed text, so it renders outside the
	// fence: fencing it would tell the model to distrust our own finding
	// (issue #320).
	if messageInsideFence(evidence, argoInstanceRefusal) {
		t.Errorf("the refusal marker must stay outside the untrusted fence:\n%s", evidence)
	}

	// Refusal alongside a resolved (fallback) path: both render, the path
	// first, and the marker still does not carry the refused value.
	en = Enrichment{
		RepoPaths:        []string{"https://github.com/example/fallback/deploy/staging"},
		RepoPathRefusals: []string{argoInstanceRefusal},
	}
	evidence = renderEvidence(Report{Enrichment: en})
	i := strings.Index(evidence, "https://github.com/example/fallback/deploy/staging")
	j := strings.Index(evidence, argoInstanceRefusal)
	if i < 0 || j < 0 || i > j {
		t.Errorf("expected the path then the marker under RepoPaths:\n%s", evidence)
	}
	// The path is quoted from the GitOps resource's own spec, so it renders
	// inside the untrusted fence; the marker stays outside it.
	if !messageInsideFence(evidence, "https://github.com/example/fallback/deploy/staging") {
		t.Errorf("the GitOps path must render inside the untrusted fence:\n%s", evidence)
	}
	if messageInsideFence(evidence, argoInstanceRefusal) {
		t.Errorf("the refusal marker must stay outside the untrusted fence:\n%s", evidence)
	}
	if !strings.Contains(stripFences(evidence), argoInstanceRefusal) {
		t.Errorf("the refusal marker must still render outside the fence:\n%s", evidence)
	}

	// Nothing resolved and nothing refused: no section, unchanged.
	evidence = renderEvidence(Report{Enrichment: Enrichment{}})
	if strings.Contains(evidence, "RepoPaths:") {
		t.Errorf("empty enrichment must render no RepoPaths section:\n%s", evidence)
	}
}

// TestEnrichReportsRefusedArgoInstance wires the marker through the full
// enrichment path: a listed pod whose argocd.argoproj.io/instance is
// refused must land in Enrichment.RepoPathRefusals without any Application
// request, so the digest states the refusal instead of showing no GitOps
// path at all (issue #312).
func TestEnrichReportsRefusedArgoInstance(t *testing.T) {
	var appHits atomic.Int32
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/applications/") {
			appHits.Add(1)
			t.Errorf("a refused instance must not be requested: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/pods") {
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"p","namespace":"ns-a","annotations":{"argocd.argoproj.io/instance":"web/../../other"}},"spec":{"nodeName":"n1"},"status":{"phase":"Failed","containerStatuses":[{"name":"c","ready":false,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer kubeSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL, cluster: "default"}
	g := Group{
		Key:        "KubePodCrashLooping",
		Cluster:    "default",
		Namespaces: []string{"ns-a"},
		Alerts: []Alert{{
			Labels:   map[string]string{"alertname": "KubePodCrashLooping", "namespace": "ns-a", "pod": "p"},
			StartsAt: time.Now().Add(-time.Minute),
		}},
	}
	en := k.Enrich(context.Background(), g, time.Hour, &Config{}, nil)
	if len(en.RepoPathRefusals) != 1 || en.RepoPathRefusals[0] != argoInstanceRefusal {
		t.Fatalf("expected the refusal to reach the enrichment, got %#v", en.RepoPathRefusals)
	}
	for _, m := range en.RepoPathRefusals {
		if strings.Contains(m, "web") {
			t.Errorf("the marker must not repeat the refused value, got %q", m)
		}
	}
	if appHits.Load() != 0 {
		t.Fatalf("a refused instance must not be requested, got %d hits", appHits.Load())
	}
}

// TestEvidenceArgoRefusalKeepsRefusedValueFenced pins the boundary the
// marker design relies on end to end (Enrich → renderEvidence). The claim
// "the refused value never appears" is deliberately two-sided, because
// identityTags whitelists argocd.argoproj.io/instance: the very pod whose
// reference was refused echoes the raw annotation into its Ownership chain
// as workload-authored text. The service's own text (the marker, headings,
// logs) must never carry the refused value; author text carrying it may
// appear only inside the untrusted fence. A job-owned pod exercises both
// sides in one digest so a fence regression is caught at render level, not
// only at lookup.
func TestEvidenceArgoRefusalKeepsRefusedValueFenced(t *testing.T) {
	// No whitespace runs and no dash runs, so untrusted() leaves the value
	// verbatim and containment checks compare against the raw annotation.
	const refused = "sneaky/../../elsewhere"
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/applications/"):
			t.Errorf("a refused instance must not be requested: %s", r.URL.Path)
			http.NotFound(w, r)
		case strings.Contains(r.URL.Path, "/jobs/"):
			_, _ = io.WriteString(w, `{"metadata":{"name":"backup","namespace":"ns-a","uid":"u1"}}`)
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"p","namespace":"ns-a","annotations":{"argocd.argoproj.io/instance":"`+refused+`"},"ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":"backup","uid":"u1"}]},"spec":{"nodeName":"n1"},"status":{"phase":"Failed"}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL, cluster: "default"}
	g := Group{
		Key:        "KubeJobFailed",
		Cluster:    "default",
		Namespaces: []string{"ns-a"},
		Alerts: []Alert{{
			Labels:   map[string]string{"alertname": "KubeJobFailed", "namespace": "ns-a", "job_name": "backup"},
			StartsAt: time.Now().Add(-time.Minute),
		}},
	}
	en := k.Enrich(context.Background(), g, time.Hour, &Config{}, nil)
	evidence := renderEvidence(Report{Group: g, Enrichment: en})

	// Both channels must have run, or the fence assertions below would
	// pass vacuously: the marker for the refusal, and the identityTags
	// echo that makes a blanket "never appears" claim false.
	if len(en.RepoPathRefusals) != 1 || en.RepoPathRefusals[0] != argoInstanceRefusal {
		t.Fatalf("expected one fixed refusal marker, got %#v", en.RepoPathRefusals)
	}
	if !strings.Contains(strings.Join(en.Ownership, "\n"), refused) {
		t.Fatalf("expected identityTags to echo the annotation into Ownership, got %#v", en.Ownership)
	}

	// The marker is the service's own finding: it renders outside the
	// fence and names the field, not the value.
	if !strings.Contains(evidence, "RepoPaths:\n- "+argoInstanceRefusal) {
		t.Fatalf("refusal marker missing from RepoPaths:\n%s", evidence)
	}
	at := strings.Index(evidence, argoInstanceRefusal)
	if strings.LastIndex(evidence[:at], untrustedBegin) > strings.LastIndex(evidence[:at], untrustedEnd) {
		t.Errorf("the refusal marker was rendered inside an untrusted fence:\n%s", evidence)
	}
	// The refused value must appear nowhere outside the fence...
	if stripped := stripFences(evidence); strings.Contains(stripped, refused) {
		t.Errorf("the refused value escaped the untrusted fence:\nstripped=%q\nfull=\n%s", stripped, evidence)
	}
	// ...and must actually be fenced, not merely dropped: it is the
	// annotation echo in the Ownership chain, author text like every
	// other identityTags value.
	if !messageInsideFence(evidence, refused) {
		t.Errorf("expected the annotation echo inside the untrusted fence:\n%s", evidence)
	}
	if strings.Count(evidence, untrustedBegin) != strings.Count(evidence, untrustedEnd) {
		t.Fatalf("unbalanced fences:\n%s", evidence)
	}
}

// TestEnrichReportsRefusedFluxSourceRef wires the Flux marker through the
// full Enrich → renderEvidence path (issue #318): a listed pod whose
// Kustomization declares a refused sourceRef namespace must put the fixed
// marker in Enrichment.RepoPathRefusals and render it under RepoPaths
// outside the untrusted fence, without the source ever being requested and
// without the refused value reaching any text this service assembles.
func TestEnrichReportsRefusedFluxSourceRef(t *testing.T) {
	const hostile = "sources/../workloads"
	var sourceHits atomic.Int32
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/gitrepositories/"):
			sourceHits.Add(1)
			t.Errorf("a refused sourceRef value must not be requested: %s", r.URL.Path)
			http.NotFound(w, r)
		case strings.Contains(r.URL.Path, "/kustomizations/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/demo","sourceRef":{"kind":"GitRepository","name":"config","namespace":"`+hostile+`"}}}`)
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"p","namespace":"ns-a","annotations":{"kustomize.toolkit.fluxcd.io/name":"demo","kustomize.toolkit.fluxcd.io/namespace":"workloads"}},"spec":{"nodeName":"n1"},"status":{"phase":"Failed","containerStatuses":[{"name":"c","ready":false,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()

	k := &kube{hc: kubeSrv.Client(), base: kubeSrv.URL, cluster: "default"}
	g := Group{
		Key:        "KubePodCrashLooping",
		Cluster:    "default",
		Namespaces: []string{"ns-a"},
		Alerts: []Alert{{
			Labels:   map[string]string{"alertname": "KubePodCrashLooping", "namespace": "ns-a", "pod": "p"},
			StartsAt: time.Now().Add(-time.Minute),
		}},
	}
	en := k.Enrich(context.Background(), g, time.Hour, &Config{}, nil)
	if len(en.RepoPathRefusals) != 1 || en.RepoPathRefusals[0] != fluxSourceNamespaceRefusal {
		t.Fatalf("expected the Flux refusal to reach the enrichment, got %#v", en.RepoPathRefusals)
	}
	if sourceHits.Load() != 0 {
		t.Fatalf("a refused sourceRef value must not be requested, got %d hits", sourceHits.Load())
	}

	evidence := renderEvidence(Report{Group: g, Enrichment: en})
	if !strings.Contains(evidence, "RepoPaths:\n- "+fluxSourceNamespaceRefusal) {
		t.Fatalf("refusal marker missing from RepoPaths:\n%s", evidence)
	}
	at := strings.Index(evidence, fluxSourceNamespaceRefusal)
	if strings.LastIndex(evidence[:at], untrustedBegin) > strings.LastIndex(evidence[:at], untrustedEnd) {
		t.Errorf("the refusal marker was rendered inside an untrusted fence:\n%s", evidence)
	}
	// The service's own assembled text — the marker, headings, scope —
	// never carries the refused value. Author text that quotes it may
	// appear only inside the fence (the topology record does), so
	// stripping the fences must leave no trace of it.
	if stripped := stripFences(evidence); strings.Contains(stripped, hostile) {
		t.Errorf("the refused value escaped the untrusted fence:\nstripped=%q\nfull=\n%s", stripped, evidence)
	}
	if !messageInsideFence(evidence, hostile) {
		t.Errorf("expected the topology echo of the refused namespace inside the untrusted fence:\n%s", evidence)
	}
}

// A rollout spreads one app's pods over several groups, and each group's
// GitOps walks — repo paths, Kustomization topology, commit relevance — read
// the Kustomization they resolved to plus its source object: N groups cost
// 2N GETs per flush for two objects. The flush memo reads each object once
// per flush, failures included, and every group still sees the evidence and
// the degradation it saw before memoization (issue #395).
func TestFlushReadsShareFluxObjectsAcrossGroups(t *testing.T) {
	var webKuzHits, srcHits, ghostKuzHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/web":
			webKuzHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/web","sourceRef":{"kind":"GitRepository","name":"config","namespace":"sources"}},"status":{"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567"}}`)
		case "/apis/source.toolkit.fluxcd.io/v1/namespaces/sources/gitrepositories/config":
			srcHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://github.com/example/web-src"}}`)
		case "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/ghost":
			ghostKuzHits.Add(1)
			http.NotFound(w, r)
		case "/api/v1/namespaces/apps/pods":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"web-0","namespace":"apps","annotations":{"kustomize.toolkit.fluxcd.io/name":"web","kustomize.toolkit.fluxcd.io/namespace":"flux-system"}},"spec":{"nodeName":"worker-1"},"status":{"phase":"Running"}}]}`)
		case "/api/v1/namespaces/batch/pods":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"web-1","namespace":"batch","annotations":{"kustomize.toolkit.fluxcd.io/name":"web","kustomize.toolkit.fluxcd.io/namespace":"flux-system"}},"spec":{"nodeName":"worker-1"},"status":{"phase":"Running"}}]}`)
		case "/api/v1/namespaces/jobs/pods":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"g-0","namespace":"jobs","annotations":{"kustomize.toolkit.fluxcd.io/name":"ghost","kustomize.toolkit.fluxcd.io/namespace":"flux-system"}},"spec":{"nodeName":"worker-1"},"status":{"phase":"Running"}}]}`)
		case "/api/v1/namespaces/cron/pods":
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"g-1","namespace":"cron","annotations":{"kustomize.toolkit.fluxcd.io/name":"ghost","kustomize.toolkit.fluxcd.io/namespace":"flux-system"}},"spec":{"nodeName":"worker-1"},"status":{"phase":"Running"}}]}`)
		default:
			_, _ = io.WriteString(w, `{"items":[]}`)
		}
	}))
	defer srv.Close()
	k := (&kube{hc: srv.Client(), base: srv.URL}).withFlush()
	gh := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}

	group := func(ns, pod string) Group {
		return Group{
			Namespaces: []string{ns},
			Alerts: []Alert{{Fingerprint: "fp-" + ns, Labels: map[string]string{
				"alertname": "KubePodNotReady", "namespace": ns, "pod": pod,
			}}},
		}
	}

	eA := k.Enrich(context.Background(), group("apps", "web-0"), time.Hour, &Config{}, gh)
	eB := k.Enrich(context.Background(), group("batch", "web-1"), time.Hour, &Config{}, gh)
	eC := k.Enrich(context.Background(), group("jobs", "g-0"), time.Hour, &Config{}, gh)
	eD := k.Enrich(context.Background(), group("cron", "g-1"), time.Hour, &Config{}, gh)

	if got := webKuzHits.Load(); got != 1 {
		t.Errorf("shared Kustomization read %d times, want 1 per flush", got)
	}
	if got := srcHits.Load(); got != 1 {
		t.Errorf("shared GitRepository read %d times, want 1 per flush", got)
	}
	if got := ghostKuzHits.Load(); got != 1 {
		t.Errorf("missing Kustomization read %d times, want the failure cached per flush", got)
	}
	for i, e := range []Enrichment{eA, eB} {
		if len(e.RepoPaths) != 1 || e.RepoPaths[0] != "https://github.com/example/web-src/apps/web" {
			t.Errorf("group %d RepoPaths = %#v, want the shared repo path", i, e.RepoPaths)
		}
		if len(e.KustomizationTopology) != 1 {
			t.Errorf("group %d lost the topology record through the memo: %#v", i, e.KustomizationTopology)
		}
		if len(e.CommitRelevance) != 1 {
			t.Errorf("group %d lost commit relevance through the memo: %#v", i, e.CommitRelevance)
		}
	}
	// A cached failure keeps the absence: no path, no record, and the
	// relevance still states at its own site why the Kustomization failed.
	for i, e := range []Enrichment{eC, eD} {
		if len(e.RepoPaths) != 0 || len(e.KustomizationTopology) != 0 {
			t.Errorf("group %d: a missing Kustomization must stay absent, got paths %#v topology %#v", i, e.RepoPaths, e.KustomizationTopology)
		}
		if len(e.CommitRelevance) != 1 || !strings.HasPrefix(e.CommitRelevance[0].Reason, "Flux Kustomization not found:") {
			t.Errorf("group %d: cached failure lost its reason: %#v", i, e.CommitRelevance)
		}
	}
}

// The flush memo must key source reads on the plural segment the path is
// built from: spellings of one kind whose plurals are equal ("Bucket",
// "bucket", "BUCKET") are one object and cost one GET, while spellings
// pluralLower sends to different segments ("GitRepository",
// "gitrepository") keep separate lookups in both directions.
func TestFlushMemoKeysSourceReadsByPathSegment(t *testing.T) {
	var bucketHits, gitHits, otherHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/source.toolkit.fluxcd.io/v1/namespaces/sources/buckets/charts":
			bucketHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://charts.example.com/oci"}}`)
		case "/apis/source.toolkit.fluxcd.io/v1/namespaces/sources/gitrepositories/config":
			gitHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://git.example.com/repo"}}`)
		default:
			otherHits.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := (&kube{hc: srv.Client(), base: srv.URL}).withFlush()
	ctx := context.Background()

	for _, kind := range []string{"Bucket", "bucket", "BUCKET"} {
		url, err := k.fluxSourceURL(ctx, "sources", "", kind, "charts")
		if err != nil || url != "https://charts.example.com/oci" {
			t.Errorf("kind %q: url %q, err %v", kind, url, err)
		}
	}
	if got := bucketHits.Load(); got != 1 {
		t.Errorf("bucket kind spellings sent %d requests, want 1", got)
	}

	if url, err := k.fluxSourceURL(ctx, "sources", "", "GitRepository", "config"); err != nil || url != "https://git.example.com/repo" {
		t.Errorf("GitRepository: url %q, err %v", url, err)
	}
	if _, err := k.fluxSourceURL(ctx, "sources", "", "gitrepository", "config"); err == nil {
		t.Errorf("gitrepository must keep its own lookup, not inherit GitRepository's result")
	}
	if url, err := k.fluxSourceURL(ctx, "sources", "", "GitRepository", "config"); err != nil || url != "https://git.example.com/repo" {
		t.Errorf("repeated GitRepository through the failed lowercase memo entry: url %q, err %v", url, err)
	}
	if got := gitHits.Load(); got != 1 {
		t.Errorf("GitRepository read %d times, want 1", got)
	}
	if got := otherHits.Load(); got != 1 {
		t.Errorf("gitrepository sent %d requests, want its own failure cached", got)
	}
}

// The memo hands every caller in the flush the outcome of one read, so each
// caller must receive its own copy of the spec's slices: writing through one
// caller's result may not rewrite the memo the next group reads
// (issue #395).
func TestFlushKustomizationMemoHandsFreshSlices(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"spec":{"path":"apps/web","components":["apps/base","apps/web/overlay"],"dependsOn":[{"name":"base","namespace":"flux-system"}]},"status":{"lastAppliedRevision":"main@sha1:0123456789abcdef0123456789abcdef01234567"}}`)
	}))
	defer srv.Close()
	k := (&kube{hc: srv.Client(), base: srv.URL}).withFlush()
	ctx := context.Background()

	first, _, err := k.fluxKustomization(ctx, "flux-system", "web")
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	first.Components[0] = "tampered"
	first.DependsOn[0].Name = "tampered"

	second, _, err := k.fluxKustomization(ctx, "flux-system", "web")
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if got := second.Components; len(got) != 2 || got[0] != "apps/base" || got[1] != "apps/web/overlay" {
		t.Errorf("components through the memo = %v, want the read values", got)
	}
	if got := second.DependsOn; len(got) != 1 || got[0].Name != "base" || got[0].Namespace != "flux-system" {
		t.Errorf("dependsOn through the memo = %v, want the read values", got)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("Kustomization read %d times, want 1 per flush", got)
	}
}

// A failed read is cached as a bare failure. A decode error can leave the
// decoded object half-filled, and callers pair the error with the zero
// values the fresh read returns, so a cache hit must not hand out residue
// that only the failed attempt ever saw (issue #395).
func TestFlushMemoCachesFailedReadsAsBareFailures(t *testing.T) {
	var kuzHits, srcHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/web":
			kuzHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"path":"apps/web","components":["apps/base"]},"status":{"lastAppliedRevision":123}}`)
		case "/apis/source.toolkit.fluxcd.io/v1/namespaces/sources/gitrepositories/config":
			srcHits.Add(1)
			_, _ = io.WriteString(w, `{"spec":{"url":"https://git.example.com/repo","url":[]}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := (&kube{hc: srv.Client(), base: srv.URL}).withFlush()
	ctx := context.Background()

	spec, revision, err := k.fluxKustomization(ctx, "flux-system", "web")
	if err == nil {
		t.Fatalf("Kustomization with a failing status field returned no error")
	}
	if spec.Path != "" || len(spec.Components) != 0 || revision != "" {
		t.Errorf("fresh failed read leaked decoded values: path %q components %v revision %q", spec.Path, spec.Components, revision)
	}
	spec, revision, err = k.fluxKustomization(ctx, "flux-system", "web")
	if err == nil {
		t.Fatalf("cached failed Kustomization read returned no error")
	}
	if spec.Path != "" || len(spec.Components) != 0 || revision != "" {
		t.Errorf("cached failed read handed out decoded residue: path %q components %v revision %q", spec.Path, spec.Components, revision)
	}
	if got := kuzHits.Load(); got != 1 {
		t.Errorf("Kustomization read %d times, want the failure cached per flush", got)
	}

	url, err := k.fluxSourceURL(ctx, "sources", "", "GitRepository", "config")
	if err == nil {
		t.Fatalf("source with a failing url field returned no error")
	}
	if url != "" {
		t.Errorf("fresh failed source read leaked a decoded url %q", url)
	}
	url, err = k.fluxSourceURL(ctx, "sources", "", "GitRepository", "config")
	if err == nil {
		t.Fatalf("cached failed source read returned no error")
	}
	if url != "" {
		t.Errorf("cached failed source read handed out a decoded residue url %q", url)
	}
	if got := srcHits.Load(); got != 1 {
		t.Errorf("source read %d times, want the failure cached per flush", got)
	}
}

// Memoization must not move the segment checks behind the cache: a refused
// Kustomization name or source address sends no request, ever, and repeats
// of the refused lookup keep returning the same sentinel to their own call
// sites (issue #395 must not weaken issues #308, #318, #327).
func TestFlushReadsNeverSendRefusedFluxLookups(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	k := (&kube{hc: srv.Client(), base: srv.URL}).withFlush()
	ctx := context.Background()

	if _, _, err := k.fluxKustomization(ctx, "flux-system", "bad..kuz"); !errors.Is(err, errKustomizationNameRefused) {
		t.Errorf("refused kustomization name: err = %v, want errKustomizationNameRefused", err)
	}
	if _, _, err := k.fluxKustomization(ctx, "flux-system", "bad..kuz"); !errors.Is(err, errKustomizationNameRefused) {
		t.Errorf("repeat refused kustomization name: err = %v, want errKustomizationNameRefused", err)
	}
	if _, err := k.fluxSourceURL(ctx, "bad..ns", "", "GitRepository", "config"); !errors.Is(err, errFluxSourceNamespaceRefused) {
		t.Errorf("refused source namespace: err = %v, want errFluxSourceNamespaceRefused", err)
	}
	if _, err := k.fluxSourceURL(ctx, "bad..ns", "", "GitRepository", "config"); !errors.Is(err, errFluxSourceNamespaceRefused) {
		t.Errorf("repeat refused source namespace: err = %v, want errFluxSourceNamespaceRefused", err)
	}
	pods := []podRef{{
		Name:      "p",
		Namespace: "ns",
		Annotations: map[string]string{
			"kustomize.toolkit.fluxcd.io/name":      "bad..kuz",
			"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
		},
	}}
	if paths, refusals := k.resolveRepoPaths(ctx, pods, &Config{}); len(paths) != 0 || len(refusals) != 0 {
		t.Errorf("refused owner: paths %#v refusals %#v, want none of either", paths, refusals)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("refused lookups sent %d requests, want 0", got)
	}
}
