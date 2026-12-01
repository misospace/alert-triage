package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sampleAlerts(severity string) []Alert {
	return []Alert{{
		Labels:   map[string]string{"alertname": "KubeJobFailed", "severity": severity, "namespace": "ns-app"},
		StartsAt: time.Now().Add(-3 * time.Minute),
	}}
}

func TestNewGitHubUnset(t *testing.T) {
	cfg := &Config{}
	if got := newGitHub(cfg); got != nil {
		t.Fatalf("newGitHub with no env should return nil, got %#v", got)
	}
	cfg.GitHubRepo = "owner/repo"
	if got := newGitHub(cfg); got != nil {
		t.Fatalf("newGitHub with token unset should return nil, got %#v", got)
	}
	cfg.GitHubToken = "tok"
	got := newGitHub(cfg)
	if got == nil {
		t.Fatalf("newGitHub with both fields set should return a client")
	}
	if got.repo != "owner/repo" || got.token != "tok" {
		t.Fatalf("client misconfigured: %#v", got)
	}
}

func TestShouldCommentInterval(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name        string
		iss         *ghIssue
		lastComment time.Time
		labels      []ghLabel
		sev         string
		want        bool
	}{
		{
			name: "fresh open no recent comment",
			iss:  &ghIssue{CreatedAt: now.Add(-5 * time.Minute), UpdatedAt: now.Add(-5 * time.Minute)},
			want: true,
		},
		{
			name:        "comment 1 minute ago is suppressed",
			iss:         &ghIssue{CreatedAt: now.Add(-1 * time.Hour), UpdatedAt: now.Add(-1 * time.Minute), Comments: 1},
			lastComment: now.Add(-1 * time.Minute),
			want:        false,
		},
		{
			name:        "comment 13h ago passes",
			iss:         &ghIssue{CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-13 * time.Hour), Comments: 2},
			lastComment: now.Add(-13 * time.Hour),
			want:        true,
		},
		{
			name:   "unchanged severity within interval is suppressed",
			iss:    &ghIssue{CreatedAt: now.Add(-1 * time.Hour), UpdatedAt: now.Add(-1 * time.Minute), Comments: 1},
			labels: []ghLabel{{Name: "alert-triage"}, {Name: "warning"}},
			sev:    "warning",
			want:   false,
		},
		{
			name:   "unchanged severity after interval passes",
			iss:    &ghIssue{CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-13 * time.Hour), Comments: 2},
			labels: []ghLabel{{Name: "alert-triage"}, {Name: "warning"}},
			sev:    "warning",
			want:   true,
		},
		{
			name:   "escalated severity within interval passes",
			iss:    &ghIssue{CreatedAt: now.Add(-1 * time.Hour), UpdatedAt: now.Add(-1 * time.Minute), Comments: 1},
			labels: []ghLabel{{Name: "alert-triage"}, {Name: "warning"}},
			sev:    "critical",
			want:   true,
		},
		{
			name:   "escalated severity after interval passes",
			iss:    &ghIssue{CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-13 * time.Hour), Comments: 2},
			labels: []ghLabel{{Name: "alert-triage"}, {Name: "warning"}},
			sev:    "critical",
			want:   true,
		},
		{
			// Issue #382: updated_at moves on any touch (a label edit, a
			// title fix), so a recent touch must not suppress a re-fire
			// whose last comment is already past the interval.
			name:        "label touch does not reset the interval gate",
			iss:         &ghIssue{CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-1 * time.Minute), Comments: 2},
			lastComment: now.Add(-13 * time.Hour),
			labels:      []ghLabel{{Name: "alert-triage"}, {Name: "warning"}},
			sev:         "warning",
			want:        true,
		},
		{
			name:        "recent comment suppresses despite stale updated_at",
			iss:         &ghIssue{CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-24 * time.Hour), Comments: 2},
			lastComment: now.Add(-1 * time.Minute),
			labels:      []ghLabel{{Name: "alert-triage"}, {Name: "warning"}},
			sev:         "warning",
			want:        false,
		},
		{
			name: "failed lookup falls back to updated_at",
			iss:  &ghIssue{CreatedAt: now.Add(-2 * 24 * time.Hour), UpdatedAt: now.Add(-1 * time.Minute), Comments: 2},
			want: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.iss.Labels = c.labels
			r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts(c.sev)}}
			if got := shouldComment(c.iss, c.lastComment, r, 12*time.Hour); got != c.want {
				t.Fatalf("want %v got %v", c.want, got)
			}
		})
	}
}

func TestSeverityLabel(t *testing.T) {
	cases := map[string]string{
		"critical": "critical",
		"Warning":  "warning",
		"info":     "info",
		"":         "",
		"  ":       "",
		"strange":  "strange",
	}
	for in, want := range cases {
		if got := severityLabel(in); got != want {
			t.Fatalf("severityLabel(%q) = %q want %q", in, got, want)
		}
	}
}

func TestSignatureMarker(t *testing.T) {
	sig := "KubeJobFailed|abc"
	marker := fmt.Sprintf(signatureMarker, sig)
	if !strings.HasPrefix(marker, "<!-- alert-triage:") {
		t.Fatalf("marker %q missing prefix", marker)
	}
	if !strings.HasSuffix(marker, " -->") {
		t.Fatalf("marker %q missing suffix", marker)
	}
	if !strings.Contains(marker, `"sig":"`+sig+`"`) {
		t.Fatalf("marker %q missing sig payload", marker)
	}
}

// splitFirstLine returns the first line (without trailing newline) and the rest.
func splitFirstLine(s string) (string, string) {
	s = strings.TrimPrefix(s, "\n")
	idx := strings.IndexByte(s, '\n')
	if idx < 0 {
		return s, ""
	}
	return s[:idx], s[idx+1:]
}

// stubGitHub is an httptest server that simulates GitHub's REST API enough for
// the tests below: it pages through issues, accepts issue creation, and accepts
// issue comments.
type stubGitHub struct {
	server *httptest.Server
	calls  atomic.Int32
}

func (s *stubGitHub) issuesHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/issues", func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			page := r.URL.Query().Get("page")
			switch page {
			case "", "1":
				rel := fmt.Sprintf(`<%s%s?page=2>; rel="next"`, s.server.URL, r.URL.Path)
				w.Header().Set("Link", rel)
				_, _ = w.Write([]byte(`[{"number":1,"title":"first","body":"one"}]`))
			case "2":
				rel := fmt.Sprintf(`<%s%s?page=3>; rel="next"`, s.server.URL, r.URL.Path)
				w.Header().Set("Link", rel)
				_, _ = w.Write([]byte(`[{"number":2,"title":"second","body":"two"}]`))
			case "3":
				_, _ = w.Write([]byte(`[]`))
			default:
				_, _ = w.Write([]byte(`[]`))
			}
			return
		}
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":42,"title":"new","body":"new body","html_url":"https://example.com/42"}`))
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/repos/owner/repo/issues/42/comments", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":7}`))
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	return mux
}

func newStubGitHub(t *testing.T) *stubGitHub {
	t.Helper()
	stub := &stubGitHub{}
	stub.server = httptest.NewServer(stub.issuesHandler())
	t.Cleanup(stub.server.Close)
	return stub
}

func TestSetHeaders(t *testing.T) {
	cfg := &Config{GitHubRepo: "owner/repo", GitHubToken: "secret-token"}
	g := newGitHub(cfg)
	if g == nil {
		t.Fatalf("client should be non-nil")
	}
	req, err := http.NewRequest(http.MethodGet, "http://example.invalid", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	g.setHeaders(req)
	if got := req.Header.Get("Authorization"); got != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.Header.Get("Accept"); got != "application/vnd.github+json" {
		t.Fatalf("Accept = %q", got)
	}
	if got := req.Header.Get("User-Agent"); got == "" {
		t.Fatalf("User-Agent should be set")
	}
}

func TestParseNextPage(t *testing.T) {
	cases := []struct {
		name      string
		link      string
		wantPage  int
		wantHasOK bool
	}{
		{"empty header", "", 0, false},
		{"no rel=next", `<https://api.example.invalid/repos/owner/repo/issues?page=2>; rel="last"`, 0, false},
		{"malformed", `garbage data without brackets`, 0, false},
		{"usable page", `<https://api.example.invalid/p?page=3>; rel="next"`, 3, true},
		{"first match wins", `<https://api.example.invalid/p?page=2>; rel="prev", <https://api.example.invalid/p?page=4>; rel="next"`, 4, true},
		{"query stripped", `<https://api.example.invalid/pulls>; rel="next"`, 0, true},
		{"page not a number", `<https://api.example.invalid/p?page=abc>; rel="next"`, 0, true},
		{"page zero", `<https://api.example.invalid/p?page=0>; rel="next"`, 0, true},
		{"unparseable url", `<https://api.example.invalid/p?page=%zz>; rel="next"`, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			page, hasOK := parseNextPage(c.link)
			if page != c.wantPage || hasOK != c.wantHasOK {
				t.Fatalf("parseNextPage(%q) = (%d, %t), want (%d, %t)", c.link, page, hasOK, c.wantPage, c.wantHasOK)
			}
		})
	}
}

func TestRenderIssueBodyMarkerFirstLine(t *testing.T) {
	cfg := &Config{GrafanaURL: "https://grafana.example.com"}
	r := Report{Cfg: cfg, Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}}
	sig := r.Group.Signature()
	body := renderIssueBody(r, sig)
	first, rest := splitFirstLine(body)
	if !strings.HasPrefix(first, "<!-- alert-triage:") {
		t.Fatalf("first line should be the signature marker, got %q", first)
	}
	if strings.Contains(rest, first) {
		t.Fatalf("marker should appear only on the first line, but appears more than once")
	}
	if !strings.Contains(body, "KubeJobFailed") {
		t.Fatalf("body missing group key")
	}
}

func TestRenderIssueBodyLowConfidence(t *testing.T) {
	cfg := &Config{}
	r := Report{
		Cfg:    cfg,
		Group:  Group{Key: "LowConf", Alerts: sampleAlerts("info")},
		Triage: Triage{FixLocation: "git", Confidence: "low"},
	}
	body := renderIssueBody(r, r.Group.Signature())
	if !strings.Contains(body, "LowConf") {
		t.Fatalf("body missing group key")
	}
	if !strings.Contains(body, "low confidence") {
		t.Fatalf("body missing low-confidence marker")
	}
}

func TestRenderIssueBodyGrafanaLinkPresent(t *testing.T) {
	cfg := &Config{GrafanaURL: "https://grafana.example.com", GrafanaLogsDS: "loki"}
	r := Report{Cfg: cfg, Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}}
	body := renderIssueBody(r, r.Group.Signature())
	if !strings.Contains(body, "grafana.example.com") {
		t.Fatalf("body should include grafana host: %s", body)
	}
}

func TestRenderIssueBodyGrafanaLinkAbsent(t *testing.T) {
	cfg := &Config{}
	r := Report{Cfg: cfg, Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}}
	body := renderIssueBody(r, r.Group.Signature())
	if strings.Contains(body, "grafana.example.com") || strings.Contains(body, "Grafana") {
		t.Fatalf("body should not mention Grafana when GrafanaURL unset: %s", body)
	}
}

func TestRenderIssueBodyPayloadDetails(t *testing.T) {
	cfg := &Config{}
	r := Report{
		Cfg:   cfg,
		Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")},
	}
	body := renderIssueBody(r, r.Group.Signature())
	if !strings.Contains(body, "<details>") {
		t.Fatalf("body should contain details block when payload present, got:\n%s", body)
	}
}

// TestRenderIssueBodyRedactsPayloadCredentials is the #269 regression: the raw
// payload is the one place alert metadata reaches the durable issue verbatim,
// so every credential shape the log redactor knows must not survive into it.
func TestRenderIssueBodyRedactsPayloadCredentials(t *testing.T) {
	r := Report{
		Cfg: &Config{},
		Group: Group{Key: "AuditExample", Alerts: []Alert{{
			Status: "firing",
			Labels: map[string]string{
				"alertname": "AuditExample",
				"severity":  "critical",
				"password":  "synthetic-label-password",
				"namespace": "backup-db password=synthetic-ns-secret",
			},
			Annotations: map[string]string{
				"description":  "connection failed with password=synthetic-description-secret",
				"headers":      "Authorization: Bearer 0f1e2d3c4b5a6978",
				"backend_json": `{"token": "synthetic-quoted-token"}`,
			},
		}}},
	}
	body := renderIssueBody(r, r.Group.Signature())
	for _, secret := range []string{
		"synthetic-label-password",
		"synthetic-ns-secret",
		"synthetic-description-secret",
		"0f1e2d3c4b5a6978",
		"synthetic-quoted-token",
	} {
		if strings.Contains(body, secret) {
			t.Errorf("secret %q leaked into issue body:\n%s", secret, body)
		}
	}

	// The payload section must stay valid JSON and keep the non-sensitive
	// metadata operators triage from.
	fence := "```json\n"
	i := strings.Index(body, fence)
	if i < 0 {
		t.Fatalf("body missing payload fence:\n%s", body)
	}
	rest := body[i+len(fence):]
	j := strings.Index(rest, "\n```")
	if j < 0 {
		t.Fatalf("payload fence unterminated:\n%s", body)
	}
	var pv struct {
		Group  string  `json:"group"`
		Alerts []Alert `json:"alerts"`
	}
	if err := json.Unmarshal([]byte(rest[:j]), &pv); err != nil {
		t.Fatalf("payload section is not valid JSON: %v\n%s", err, rest[:j])
	}
	if len(pv.Alerts) != 1 {
		t.Fatalf("payload lost alerts: %+v", pv.Alerts)
	}
	got := pv.Alerts[0]
	if got.Labels["alertname"] != "AuditExample" || got.Labels["severity"] != "critical" {
		t.Errorf("non-sensitive labels not preserved: %v", got.Labels)
	}
	if !strings.Contains(got.Annotations["description"], "[REDACTED]") {
		t.Errorf("description should carry the redaction marker, got %q", got.Annotations["description"])
	}
}

// TestSanitizedAlertsDoesNotMutateOriginals guards the copy contract: the
// same maps feed correlation, history, the prompt and the chat digest, and a
// redaction leaking back into them would delete evidence from paths that
// never had the GitHub leak risk.
func TestSanitizedAlertsDoesNotMutateOriginals(t *testing.T) {
	in := []Alert{
		{
			Labels:      map[string]string{"alertname": "M", "password": "synthetic-label-secret"},
			Annotations: map[string]string{"description": "password=synthetic-desc-secret"},
		},
		{Labels: map[string]string{"alertname": "NilAnnos"}},
	}
	out := sanitizedAlerts(in)

	if in[0].Labels["password"] != "synthetic-label-secret" {
		t.Errorf("original labels mutated: %v", in[0].Labels)
	}
	if in[0].Annotations["description"] != "password=synthetic-desc-secret" {
		t.Errorf("original annotations mutated: %v", in[0].Annotations)
	}
	if out[0].Labels["password"] != "[REDACTED]" {
		t.Errorf("credential-keyed label not redacted: %v", out[0].Labels)
	}
	if out[0].Annotations["description"] != "[REDACTED]" {
		t.Errorf("credential-shaped annotation value not redacted: %q", out[0].Annotations["description"])
	}
	if out[1].Annotations != nil {
		t.Errorf("nil annotation map should stay nil, got %v", out[1].Annotations)
	}
}

// TestIssueTitleRedactsCredentialAlertName (#278): the issue title is built
// from Group.Title(), outside the body path #269 sanitized, so a credential
// carried in an alertname label rode into the title of a durable, public
// record. The severity suffix and the benign name must survive.
func TestIssueTitleRedactsCredentialAlertName(t *testing.T) {
	r := Report{Group: Group{Alerts: []Alert{{
		Status: "firing",
		Labels: map[string]string{"alertname": "AuditExample password=synthetic-title-secret", "severity": "warning"},
	}}}}
	got := issueTitle(r)
	if strings.Contains(got, "synthetic-title-secret") {
		t.Errorf("credential leaked into issue title: %q", got)
	}
	if want := "[default] AuditExample [REDACTED] (warning)"; got != want {
		t.Errorf("want %q, got %q", want, got)
	}
}

// TestIssueBodyRedactsGroupIdentity (#278 review): the durable payload block
// embeds Group.Key while every alert field goes through sanitizedAlerts.
// Driven through the real Correlate constructor so the payload block, the
// evidence header and the Alerts table are all checked in one body.
func TestIssueBodyRedactsGroupIdentity(t *testing.T) {
	gs := Correlate([]Alert{
		alert("ZetaAlpha", "payments bearer=synthetic-body-bearer", "warning", 0),
		alert("ZetaBeta", "payments bearer=synthetic-body-bearer", "warning", 0),
	}, nil, DefaultSignatures(), time.Minute)
	if len(gs) != 1 {
		t.Fatalf("expected one namespace group, got %d", len(gs))
	}
	body := renderIssueBody(Report{Group: gs[0]}, "sig-x")
	if strings.Contains(body, "synthetic-body-bearer") {
		t.Errorf("credential leaked into issue body:\n%s", body)
	}
	if !strings.Contains(body, "payments [REDACTED]") {
		t.Errorf("body should carry the redaction marker:\n%s", body)
	}
}

func TestIsCredentialKey(t *testing.T) {
	secret := []string{"password", "Password", "db_password", "api-key", "API_KEY", "apiKey", "access_token", "secret", "client_secret", "credential", "authorization", "bearer", "private_key", "AWS_SECRET_ACCESS_KEY"}
	for _, k := range secret {
		if !isCredentialKey(k) {
			t.Errorf("isCredentialKey(%q) = false, want true", k)
		}
	}
	// Ordinary Alertmanager label names must survive: redacting these would
	// gut the payload's triage value.
	normal := []string{"alertname", "severity", "namespace", "pod", "instance", "job", "cluster", "node", "monitor_key_hash", "owner"}
	for _, k := range normal {
		if isCredentialKey(k) {
			t.Errorf("isCredentialKey(%q) = true, want false", k)
		}
	}
}

func TestRenderCommentBody(t *testing.T) {
	r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}, PriorSeen: 3}
	body := renderCommentBody(r)
	if !strings.Contains(body, "3") {
		t.Fatalf("comment should reference prior count: %s", body)
	}
	if !strings.Contains(body, "warning") {
		t.Fatalf("comment should mention severity: %s", body)
	}
}

func TestDeliverGitHubCreatePath(t *testing.T) {
	stub := newStubGitHub(t)
	cfg := &Config{
		GitHubRepo:  "owner/repo",
		GitHubToken: "tok",
	}
	g := newGitHub(cfg)
	if g == nil {
		t.Fatalf("client should be non-nil")
	}
	g.apiURL = stub.server.URL
	r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}, Triage: Triage{FixLocation: "git"}}
	action, err := deliverGitHub(context.Background(), g, cfg, r)
	if err != nil {
		t.Fatalf("deliverGitHub: %v", err)
	}
	if action.Outcome == "" {
		t.Fatalf("expected non-empty outcome")
	}
	if stub.calls.Load() == 0 {
		t.Fatalf("expected at least one HTTP call to stub")
	}
}

func TestDeliverGitHubCommentPath(t *testing.T) {
	stub := newStubGitHub(t)
	cfg := &Config{
		GitHubRepo:  "owner/repo",
		GitHubToken: "tok",
	}
	g := newGitHub(cfg)
	g.apiURL = stub.server.URL
	r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}, Triage: Triage{FixLocation: "git"}}
	if _, err := deliverGitHub(context.Background(), g, cfg, r); err != nil {
		t.Fatalf("deliverGitHub: %v", err)
	}
}

func TestDeliverGitHubSuppressedByInterval(t *testing.T) {
	cfg := &Config{
		GitHubRepo:           "owner/repo",
		GitHubToken:          "tok",
		IssueCommentInterval: 24 * time.Hour,
	}
	now := time.Now()
	r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}, Triage: Triage{FixLocation: "git"}}
	open := &ghIssue{Number: 7, UpdatedAt: now, Comments: 1, Labels: []ghLabel{{Name: "warning"}}}
	if got := shouldComment(open, now, r, cfg.IssueCommentInterval); got {
		t.Fatalf("interval gate should suppress a 1m-old comment")
	}
}

func TestDeliverGitHubNonActionable(t *testing.T) {
	stub := newStubGitHub(t)
	cfg := &Config{
		GitHubRepo:  "owner/repo",
		GitHubToken: "tok",
	}
	g := newGitHub(cfg)
	g.apiURL = stub.server.URL
	r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("info")}, Triage: Triage{FixLocation: "none"}}
	action, err := deliverGitHub(context.Background(), g, cfg, r)
	if err != nil {
		t.Fatalf("non-actionable should not error: %v", err)
	}
	if action.Outcome != "none" {
		t.Fatalf("expected outcome=none, got %q", action.Outcome)
	}
}

func TestDeliverGitHubNilClient(t *testing.T) {
	cfg := &Config{}
	r := Report{Group: Group{Key: "X"}, Triage: Triage{FixLocation: "git"}}
	action, err := deliverGitHub(context.Background(), nil, cfg, r)
	if err != nil {
		t.Fatalf("nil client should be a no-op, got %v", err)
	}
	if action.Outcome != "none" {
		t.Fatalf("expected outcome=none for nil client, got %q", action.Outcome)
	}
}

// --- Severity label sync (issue #171) ---

func TestIsSeverityLabel(t *testing.T) {
	cases := map[string]bool{
		"critical":      true,
		"Warning":       true,
		"info":          true,
		"alert-triage":  false,
		"team-payments": false,
		"":              false,
		"strange":       false,
	}
	for in, want := range cases {
		if got := isSeverityLabel(in); got != want {
			t.Errorf("isSeverityLabel(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestHasLabel(t *testing.T) {
	labels := []ghLabel{{Name: "alert-triage"}, {Name: "warning"}}
	if !hasLabel(labels, "warning") {
		t.Errorf("hasLabel should find warning in %v", labels)
	}
	if hasLabel(labels, "critical") {
		t.Errorf("hasLabel should not find critical in %v", labels)
	}
	if hasLabel(nil, "warning") {
		t.Errorf("hasLabel(nil, ...) should be false")
	}
}

// TestSetSeverityLabel verifies the wire shape: a PUT to the labels endpoint
// whose body drops every stale severity label, keeps the non-severity labels,
// and appends the new severity exactly once.
func TestSetSeverityLabel(t *testing.T) {
	var (
		putMethod string
		putPath   string
		putBody   []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			putMethod = r.Method
			putPath = r.URL.Path
			putBody, _ = io.ReadAll(r.Body)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(srv.Close)
	g := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{Timeout: 5 * time.Second}, apiURL: srv.URL}
	err := g.setSeverityLabel(context.Background(), 7, []ghLabel{
		{Name: "alert-triage"},
		{Name: "team-payments"},
		{Name: "warning"},
	}, "critical")
	if err != nil {
		t.Fatalf("setSeverityLabel: %v", err)
	}
	if putMethod != http.MethodPut {
		t.Fatalf("method = %q, want PUT", putMethod)
	}
	if putPath != "/repos/owner/repo/issues/7/labels" {
		t.Fatalf("path = %q, want /repos/owner/repo/issues/7/labels", putPath)
	}
	var payload struct {
		Labels []string `json:"labels"`
	}
	if err := json.Unmarshal(putBody, &payload); err != nil {
		t.Fatalf("decode PUT body: %v", err)
	}
	want := []string{"alert-triage", "team-payments", "critical"}
	if len(payload.Labels) != len(want) {
		t.Fatalf("labels = %v, want %v", payload.Labels, want)
	}
	for i, l := range payload.Labels {
		if l != want[i] {
			t.Fatalf("labels = %v, want %v", payload.Labels, want)
		}
	}
	count := 0
	for _, l := range payload.Labels {
		if l == "critical" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("want appears %d times, want exactly once (labels=%v)", count, payload.Labels)
	}
	for _, stale := range []string{"warning"} {
		for _, l := range payload.Labels {
			if l == stale {
				t.Fatalf("stale severity label %q was not dropped (labels=%v)", stale, payload.Labels)
			}
		}
	}
}

// statefulGitHub is a stateful httptest server: unlike the stateless
// stubGitHub it remembers the labels on issue 7 across calls (a PUT /labels
// replaces them) and counts comments, so one client can drive the full
// create -> escalate -> repeat sequence of deliverGitHub (issue #171). The
// mutex guards shared state because httptest handlers run on other
// goroutines and the test reads the state between calls.
type statefulGitHub struct {
	server      *httptest.Server
	mu          sync.Mutex
	marker      string    // signature marker the served issue body carries
	labels      []string  // current labels on issue 7, mutated by PUT
	comments    int       // comments served/recorded for issue 7
	putCalls    int       // PUT /labels calls seen
	updatedAt   time.Time // updated_at served on the issue row
	lastComment time.Time // created_at of the newest comment served
	commentGets int       // GET /comments calls seen (the #382 interval lookup)
}

func newStatefulGitHub(t *testing.T) *statefulGitHub {
	t.Helper()
	s := &statefulGitHub{
		comments:    1, // >=1 so the "never commented" branch stays out of the way
		updatedAt:   time.Now(),
		lastComment: time.Now(),
	}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/issues":
			s.mu.Lock()
			marker, labels := s.marker, append([]string(nil), s.labels...)
			comments, updatedAt := s.comments, s.updatedAt
			s.mu.Unlock()
			labs := make([]map[string]string, 0, len(labels))
			for _, l := range labels {
				labs = append(labs, map[string]string{"name": l})
			}
			issue := map[string]any{
				"number":     7,
				"title":      "re-fire",
				"state":      "open",
				"html_url":   "http://example.invalid/7",
				"body":       marker + "\n\nbody",
				"labels":     labs,
				"created_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
				"updated_at": updatedAt.UTC().Format(time.RFC3339),
				"comments":   comments,
			}
			buf, _ := json.Marshal([]map[string]any{issue})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(buf)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/issues/7/comments":
			s.mu.Lock()
			s.commentGets++
			last := s.lastComment.UTC().Format(time.RFC3339)
			s.mu.Unlock()
			buf, _ := json.Marshal([]map[string]any{{"id": 9, "created_at": last}})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(buf)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/owner/repo/issues/7/comments":
			s.mu.Lock()
			s.comments++
			s.lastComment = time.Now()
			s.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":1}`))
		case r.Method == http.MethodPut && r.URL.Path == "/repos/owner/repo/issues/7/labels":
			var payload struct {
				Labels []string `json:"labels"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.labels = payload.Labels
			s.putCalls++
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

// TestDeliverGitHubSeverityLabelSync is the acceptance sequence from issue
// #171: an issue carrying a stale severity label escalates, and the repeat
// at the new severity must be suppressed by the interval gate. Before the
// fix the stored label was never updated, so every repeat re-tripped the
// severity-change gate and commented regardless of ISSUE_COMMENT_INTERVAL.
func TestDeliverGitHubSeverityLabelSync(t *testing.T) {
	stub := newStatefulGitHub(t)
	cfg := &Config{
		GitHubRepo:           "owner/repo",
		GitHubToken:          "tok",
		IssueCommentInterval: 12 * time.Hour,
	}
	g := newGitHub(cfg)
	if g == nil {
		t.Fatalf("client should be non-nil")
	}
	g.apiURL = stub.server.URL

	mk := func(sev string) Report {
		return Report{
			Group:  Group{Key: "KubeJobFailed", Alerts: sampleAlerts(sev)},
			Triage: Triage{FixLocation: "git"},
		}
	}
	// The stub must advertise the marker the client will search for; the
	// signature is derived from the alerts, so it is computed per report
	// and injected before each call.
	setMarker := func(r Report) {
		stub.mu.Lock()
		stub.marker = fmt.Sprintf(signatureMarker, r.Group.Signature())
		stub.mu.Unlock()
	}
	setLabels := func(labels []string) {
		stub.mu.Lock()
		stub.labels = labels
		stub.mu.Unlock()
	}

	// 1. The stored severity already matches: the severity gate is quiet and
	// the recent last comment suppresses the interval gate -> no comment, no PUT.
	setLabels([]string{"alert-triage", "warning"})
	r1 := mk("warning")
	setMarker(r1)
	action, err := deliverGitHub(context.Background(), g, cfg, r1)
	if err != nil {
		t.Fatalf("deliver 1: %v", err)
	}
	if action.Outcome != "none" {
		t.Fatalf("step 1 outcome = %q, want none", action.Outcome)
	}
	stub.mu.Lock()
	putCalls, comments, gets := stub.putCalls, stub.comments, stub.commentGets
	stub.mu.Unlock()
	if putCalls != 0 {
		t.Fatalf("step 1: expected no PUT /labels, got %d", putCalls)
	}
	if comments != 1 {
		t.Fatalf("step 1: expected no new comment, got %d total", comments)
	}

	// 2. Escalate to critical: the severity gate fires, a comment is posted,
	// and the label is synchronised to critical with the non-severity label
	// preserved.
	setLabels([]string{"alert-triage", "warning"})
	r2 := mk("critical")
	setMarker(r2)
	action, err = deliverGitHub(context.Background(), g, cfg, r2)
	if err != nil {
		t.Fatalf("deliver 2: %v", err)
	}
	if action.Outcome != "commented" {
		t.Fatalf("step 2 outcome = %q, want commented", action.Outcome)
	}
	stub.mu.Lock()
	putCalls, labelsNow, comments, getsNow := stub.putCalls, stub.labels, stub.comments, stub.commentGets
	stub.mu.Unlock()
	if putCalls != 1 {
		t.Fatalf("step 2: expected one PUT /labels, got %d", putCalls)
	}
	if comments != 2 {
		t.Fatalf("step 2: expected one new comment, got %d total", comments)
	}
	if getsNow != gets {
		t.Fatalf("step 2: severity gate forced the comment but an interval lookup was still issued (%d -> %d)", gets, getsNow)
	}
	if len(labelsNow) != 2 || labelsNow[0] != "alert-triage" || labelsNow[1] != "critical" {
		t.Fatalf("step 2: labels after sync = %v, want [alert-triage critical]", labelsNow)
	}

	// 3. Repeat at critical: the label now carries the current severity, so
	// only the (unexpired) interval gate applies -> no comment. Without the
	// label sync from step 2 this step would comment again (issue #171).
	r3 := mk("critical")
	setMarker(r3)
	action, err = deliverGitHub(context.Background(), g, cfg, r3)
	if err != nil {
		t.Fatalf("deliver 3: %v", err)
	}
	if action.Outcome != "none" {
		t.Fatalf("step 3 outcome = %q, want none (severity gate re-fired)", action.Outcome)
	}
	stub.mu.Lock()
	putCalls, comments = stub.putCalls, stub.comments
	stub.mu.Unlock()
	if putCalls != 1 {
		t.Fatalf("step 3: expected no further PUT /labels, got %d total", putCalls)
	}
	if comments != 2 {
		t.Fatalf("step 3: expected no new comment, got %d total", comments)
	}
}

// TestDeliverGitHubLabelTouchDoesNotSuppressReFire is the issue #382
// acceptance: a label edit touched the issue a minute ago (fresh updated_at),
// the last comment is past the flap interval, and the severity is unchanged.
// The old gate read updated_at and would stay suppressed by any touch, on
// every re-fire forever.
func TestDeliverGitHubLabelTouchDoesNotSuppressReFire(t *testing.T) {
	stub := newStatefulGitHub(t)
	cfg := &Config{
		GitHubRepo:           "owner/repo",
		GitHubToken:          "tok",
		IssueCommentInterval: 12 * time.Hour,
	}
	g := newGitHub(cfg)
	g.apiURL = stub.server.URL

	r := Report{
		Group:  Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")},
		Triage: Triage{FixLocation: "git"},
	}
	stub.mu.Lock()
	stub.marker = fmt.Sprintf(signatureMarker, r.Group.Signature())
	stub.labels = []string{"alert-triage", "warning"}
	stub.updatedAt = time.Now()
	stub.lastComment = time.Now().Add(-13 * time.Hour)
	stub.mu.Unlock()

	action, err := deliverGitHub(context.Background(), g, cfg, r)
	if err != nil {
		t.Fatalf("deliverGitHub: %v", err)
	}
	if action.Outcome != "commented" {
		t.Fatalf("outcome = %q, want commented (a label touch must not suppress a due re-fire)", action.Outcome)
	}
	stub.mu.Lock()
	gets, comments := stub.commentGets, stub.comments
	stub.mu.Unlock()
	if gets == 0 {
		t.Fatal("the interval gate never consulted the comments list")
	}
	if comments != 2 {
		t.Fatalf("comments = %d, want 2 (one new re-fire comment)", comments)
	}
}

// TestDeliverGitHubSeverityChangeSkipsCommentLookup pins the #399 review
// fix: when the severity gate already forces the comment, the interval
// lookup must not be issued at all.
func TestDeliverGitHubSeverityChangeSkipsCommentLookup(t *testing.T) {
	stub := newStatefulGitHub(t)
	cfg := &Config{
		GitHubRepo:           "owner/repo",
		GitHubToken:          "tok",
		IssueCommentInterval: 12 * time.Hour,
	}
	g := newGitHub(cfg)
	g.apiURL = stub.server.URL

	r := Report{
		Group:  Group{Key: "KubeJobFailed", Alerts: sampleAlerts("critical")},
		Triage: Triage{FixLocation: "git"},
	}
	stub.mu.Lock()
	stub.marker = fmt.Sprintf(signatureMarker, r.Group.Signature())
	stub.labels = []string{"alert-triage", "warning"}
	stub.mu.Unlock()

	action, err := deliverGitHub(context.Background(), g, cfg, r)
	if err != nil {
		t.Fatalf("deliverGitHub: %v", err)
	}
	if action.Outcome != "commented" {
		t.Fatalf("outcome = %q, want commented (severity gate)", action.Outcome)
	}
	stub.mu.Lock()
	gets, comments, putCalls := stub.commentGets, stub.comments, stub.putCalls
	stub.mu.Unlock()
	if gets != 0 {
		t.Fatalf("comment lookups = %d, want 0 when the severity gate forces the comment", gets)
	}
	if comments != 2 {
		t.Fatalf("comments = %d, want 2 (one escalation comment)", comments)
	}
	if putCalls != 1 {
		t.Fatalf("put calls = %d, want 1 (severity label synced)", putCalls)
	}
}

// TestDeliverGitHubLastCommentLookupFailureFallsBack pins the degradation: a
// comments read that errors must not block the delivery path into an error
// return nor open the gate; the gate falls back to updated_at, the pre-#382
// floor, so a flaky read suppresses like it used to rather than commenting on
// every touch.
func TestDeliverGitHubLastCommentLookupFailureFallsBack(t *testing.T) {
	stub := newStatefulGitHub(t)
	cfg := &Config{
		GitHubRepo:           "owner/repo",
		GitHubToken:          "tok",
		IssueCommentInterval: 12 * time.Hour,
	}
	g := newGitHub(cfg)
	g.apiURL = stub.server.URL

	r := Report{
		Group:  Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")},
		Triage: Triage{FixLocation: "git"},
	}
	stub.mu.Lock()
	stub.marker = fmt.Sprintf(signatureMarker, r.Group.Signature())
	stub.labels = []string{"alert-triage", "warning"}
	// Fresh updated_at: only the updated_at fallback can suppress this re-fire.
	// A successful comments read (13h-old comment) or an "unknown means post"
	// shortcut would both comment, so the outcome pins the fallback.
	stub.updatedAt = time.Now()
	stub.lastComment = time.Now().Add(-13 * time.Hour)
	stub.mu.Unlock()

	failOnce := true
	base := stub.server.Config.Handler
	stub.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if failOnce && req.Method == http.MethodGet && req.URL.Path == "/repos/owner/repo/issues/7/comments" {
			failOnce = false
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"message":"bad gateway"}`))
			return
		}
		base.ServeHTTP(w, req)
	})

	action, err := deliverGitHub(context.Background(), g, cfg, r)
	if err != nil {
		t.Fatalf("deliverGitHub must survive a failed comments read: %v", err)
	}
	if action.Outcome != "none" {
		t.Fatalf("outcome = %q, want none via updated_at fallback", action.Outcome)
	}
}

func TestLastCommentAt(t *testing.T) {
	newest := time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339)
	older := time.Now().Add(-9 * time.Hour).UTC().Format(time.RFC3339)

	t.Run("single page returns the last row", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/owner/repo/issues/7/comments" {
				t.Errorf("unexpected path %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":1,"created_at":"` + older + `"},{"id":2,"created_at":"` + newest + `"}]`))
		}))
		defer srv.Close()
		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		got, err := g.lastCommentAt(context.Background(), 7)
		if err != nil {
			t.Fatalf("lastCommentAt: %v", err)
		}
		if got.UTC().Format(time.RFC3339) != newest {
			t.Fatalf("got %v, want %v", got, newest)
		}
	})

	t.Run("jumps to the last page via rel=last", func(t *testing.T) {
		var mu sync.Mutex
		var pages []string
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			pages = append(pages, r.URL.Query().Get("page"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("page") == "3" {
				_, _ = w.Write([]byte(`[{"id":3,"created_at":"` + newest + `"}]`))
				return
			}
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=3>; rel="last"`, srv.URL, r.URL.Path))
			_, _ = w.Write([]byte(`[{"id":1,"created_at":"` + older + `"}]`))
		}))
		defer srv.Close()
		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		got, err := g.lastCommentAt(context.Background(), 7)
		if err != nil {
			t.Fatalf("lastCommentAt: %v", err)
		}
		if got.UTC().Format(time.RFC3339) != newest {
			t.Fatalf("got %v, want %v", got, newest)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(pages) != 2 || pages[1] != "3" {
			t.Fatalf("pages requested = %v, want first page then page 3", pages)
		}
	})

	t.Run("empty list is zero time without error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		}))
		defer srv.Close()
		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		got, err := g.lastCommentAt(context.Background(), 7)
		if err != nil {
			t.Fatalf("lastCommentAt: %v", err)
		}
		if !got.IsZero() {
			t.Fatalf("got %v, want zero time", got)
		}
	})

	t.Run("API failure returns an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"boom"}`))
		}))
		defer srv.Close()
		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		if _, err := g.lastCommentAt(context.Background(), 7); err == nil {
			t.Fatal("want error on 500")
		}
	})
}

func TestFindOpenIssueStub(t *testing.T) {
	stub := newStubGitHub(t)
	cfg := &Config{GitHubRepo: "owner/repo", GitHubToken: "tok"}
	g := newGitHub(cfg)
	g.apiURL = stub.server.URL
	_, err := g.findOpenIssue(context.Background(), "sig-x")
	if err != nil {
		t.Fatalf("findOpenIssue: %v", err)
	}
}

func TestFindOpenIssueStopsOnNonAdvancingPagination(t *testing.T) {
	// A pinned, backwards, or query-stripped rel="next" would spin the scan
	// until the caller's context expires: the 20-page bound only catches
	// increasing page numbers. The scan must stop on the first such header
	// and fail closed to "no existing issue", not loop.
	tests := []struct {
		name    string
		next    func(page int) string
		wantReq int32
	}{
		{
			name:    "pinned at page 1",
			next:    func(int) string { return `<https://api.example.invalid/issues?page=1>; rel="next"` },
			wantReq: 1,
		},
		{
			name: "page 2 advertises page 1",
			next: func(page int) string {
				if page == 1 {
					return `<https://api.example.invalid/issues?page=2>; rel="next"`
				}
				return `<https://api.example.invalid/issues?page=1>; rel="next"`
			},
			wantReq: 2,
		},
		{
			name:    "query stripped",
			next:    func(int) string { return `<https://api.example.invalid/issues>; rel="next"` },
			wantReq: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gets atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := gets.Add(1)
				w.Header().Set("Link", tt.next(int(n)))
				_ = json.NewEncoder(w).Encode([]map[string]any{{"number": 1, "title": "row", "body": "no marker"}})
			}))
			defer srv.Close()
			g := &gitHubClient{token: "t", repo: "o/r", hc: http.DefaultClient, apiURL: srv.URL}
			// Bounded so a regression that spins fails the test instead of
			// hanging it until the package timeout.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, err := g.findOpenIssue(ctx, "sig-x")
			if err != nil || got != nil {
				t.Fatalf("want (nil, nil) from a stopped scan, got (%v, %v)", got, err)
			}
			if gets.Load() != tt.wantReq {
				t.Fatalf("expected %d requests, got %d", tt.wantReq, gets.Load())
			}
		})
	}
}

// ghMarkerRow renders one /issues row carrying the incident signature marker.
// When isPR is set the row also carries GitHub's pull_request discriminator,
// exactly as a generated PR appears on the repository issues endpoint.
func ghMarkerRow(number int, marker string, isPR bool) map[string]any {
	row := map[string]any{
		"number":   number,
		"title":    "row",
		"state":    "open",
		"html_url": fmt.Sprintf("http://example.invalid/%d", number),
		"body":     marker + "\n\nbody",
		"labels":   []map[string]string{{"name": "alert-triage"}},
	}
	if isPR {
		row["pull_request"] = map[string]string{"url": fmt.Sprintf("http://example.invalid/api/pulls/%d", number)}
	}
	return row
}

// TestFindOpenIssueSkipsPullRequestRows is the issue #272 regression: the
// repository /issues endpoint returns pull requests alongside issues, and a
// generated PR body carries the same signature marker an incident issue
// would (pull.go aliases prMarker to signatureMarker). A labelled PR must
// never be returned as the open incident; the lookup must skip it and still
// find the genuine issue behind it, including across a page boundary.
func TestFindOpenIssueSkipsPullRequestRows(t *testing.T) {
	sig := "KubeJobFailed|abc"
	marker := fmt.Sprintf(signatureMarker, sig)

	t.Run("PR precedes the real issue on one page", func(t *testing.T) {
		rows, _ := json.Marshal([]map[string]any{
			ghMarkerRow(123, marker, true),
			ghMarkerRow(124, marker, false),
		})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(rows)
		}))
		defer srv.Close()

		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		got, err := g.findOpenIssue(context.Background(), sig)
		if err != nil {
			t.Fatalf("findOpenIssue: %v", err)
		}
		if got == nil || got.Number != 124 {
			t.Fatalf("got %+v, want the genuine issue 124, not the PR", got)
		}
	})

	t.Run("PR-only page one, real issue after pagination", func(t *testing.T) {
		prPage, _ := json.Marshal([]map[string]any{ghMarkerRow(123, marker, true)})
		issuePage, _ := json.Marshal([]map[string]any{ghMarkerRow(124, marker, false)})
		var page2Seen atomic.Bool
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Query().Get("page") {
			case "2":
				page2Seen.Store(true)
				_, _ = w.Write(issuePage)
			default:
				rel := fmt.Sprintf(`<%s%s?page=2>; rel="next"`, srv.URL, r.URL.Path)
				w.Header().Set("Link", rel)
				_, _ = w.Write(prPage)
			}
		}))
		defer srv.Close()

		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		got, err := g.findOpenIssue(context.Background(), sig)
		if err != nil {
			t.Fatalf("findOpenIssue: %v", err)
		}
		if got == nil || got.Number != 124 {
			t.Fatalf("got %+v, want issue 124 from page 2", got)
		}
		if !page2Seen.Load() {
			t.Fatal("lookup stopped before paging past the PR-only page")
		}
	})
	t.Run("explicit null discriminator still reads as an issue", func(t *testing.T) {
		// api.github.com omits the key rather than sending null; this pins the
		// chosen degradation if a proxy or GHES shim ever emits null: the row
		// stays a candidate instead of silently vanishing and duplicating the
		// incident.
		row, _ := json.Marshal([]map[string]any{ghMarkerRow(130, marker, false)})
		rows := append(row[:len(row)-2], []byte(`,"pull_request":null}]`)...)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(rows)
		}))
		defer srv.Close()

		g := &gitHubClient{token: "t", repo: "owner/repo", hc: http.DefaultClient, apiURL: srv.URL}
		got, err := g.findOpenIssue(context.Background(), sig)
		if err != nil {
			t.Fatalf("findOpenIssue: %v", err)
		}
		if got == nil || got.Number != 130 {
			t.Fatalf("got %+v, want issue 130 kept as a candidate", got)
		}
	})
}

// TestDeliverGitHubPullRequestOnlyRaisesNewIssue is the other half of the
// issue #272 acceptance: when the only marker-carrying, alert-triage-labelled
// object is a PR, no existing incident may be reported, so the normal
// creation path runs and the tracked-issue link points at the new issue.
func TestDeliverGitHubPullRequestOnlyRaisesNewIssue(t *testing.T) {
	r := Report{
		Group:  Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")},
		Triage: Triage{FixLocation: "git"},
	}
	marker := fmt.Sprintf(signatureMarker, r.Group.Signature())
	prPage, _ := json.Marshal([]map[string]any{ghMarkerRow(123, marker, true)})

	var posts atomic.Int32
	var touchesPR atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Comments and label syncs address objects by number under
		// /issues/{n}/; nothing may ever be written to the PR row.
		if strings.HasPrefix(r.URL.Path, "/repos/owner/repo/issues/123/") {
			touchesPR.Add(1)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/issues":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(prPage)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/owner/repo/issues":
			posts.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":55,"title":"new","body":"new","html_url":"http://example.invalid/55"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	defer srv.Close()

	cfg := &Config{GitHubRepo: "owner/repo", GitHubToken: "tok"}
	g := newGitHub(cfg)
	g.apiURL = srv.URL

	if existing, err := g.findOpenIssue(context.Background(), r.Group.Signature()); err != nil || existing != nil {
		t.Fatalf("findOpenIssue = %+v, %v; want no match for a PR-only list", existing, err)
	}
	action, err := deliverGitHub(context.Background(), g, cfg, r)
	if err != nil {
		t.Fatalf("deliverGitHub: %v", err)
	}
	if action.Outcome != "created" {
		t.Fatalf("outcome = %q, want created (a PR must not suppress issue creation)", action.Outcome)
	}
	if action.URL != "http://example.invalid/55" {
		t.Fatalf("tracked-issue URL = %q, want the newly created issue", action.URL)
	}
	if posts.Load() != 1 {
		t.Fatalf("POST /issues calls = %d, want 1", posts.Load())
	}
	if touchesPR.Load() != 0 {
		t.Fatal("wrote to the PR object; re-fire comments and label syncs must never target it")
	}
}

func TestCreateIssueBodyShape(t *testing.T) {
	var captured []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/owner/repo/issues" && r.Method == http.MethodPost {
			captured, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":1,"title":"x","body":"y","html_url":"http://e/x"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(srv.Close)
	cfg := &Config{GitHubRepo: "owner/repo", GitHubToken: "tok"}
	g := newGitHub(cfg)
	g.apiURL = srv.URL
	if _, _, err := g.createIssue(context.Background(), "title-x", "body-y", nil); err != nil {
		t.Fatalf("createIssue: %v", err)
	}
	if len(captured) == 0 {
		t.Fatalf("createIssue did not POST")
	}
	var payload map[string]any
	if err := json.Unmarshal(captured, &payload); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if payload["title"] != "title-x" || payload["body"] != "body-y" {
		t.Fatalf("payload mismatch: %#v", payload)
	}
}

// A stalled GitHub API must not hold the delivery loop for the full 30s
// budget: cancelling the caller's context — as a SIGTERM drain does — must
// abort the in-flight request promptly. The GitHub client Deliver builds is
// fixed to api.github.com, so this drives the arm directly against a blocked
// server with the same 100ms-cancel / <200ms shape as the Discord arm's
// TestDeliverContextCancelledInFlight (issue #145).
func TestDeliverGitHubContextCancelledInFlight(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hold the connection open without responding so the request is
		// in flight; releasing it lets the handler finish and srv.Close()
		// does not wait on the connection.
		<-release
	}))
	defer srv.Close()
	defer close(release)

	cfg := &Config{GitHubRepo: "owner/repo", GitHubToken: "tok"}
	g := newGitHub(cfg)
	g.apiURL = srv.URL
	r := Report{Group: Group{Key: "KubeJobFailed", Alerts: sampleAlerts("warning")}, Triage: Triage{FixLocation: "git"}}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := deliverGitHub(ctx, g, cfg, r)
	elapsed := time.Since(start)

	if elapsed > 200*time.Millisecond {
		t.Fatalf("deliverGitHub took %v after context cancellation, want < 200ms", elapsed)
	}
	if err == nil {
		t.Fatal("expected error on context cancellation")
	}
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected context cancellation error, got %v", err)
	}
}

// --- Commit-relevance helpers (issue #135) ---

func TestParseGitHubRepoURL(t *testing.T) {
	cases := []struct {
		raw   string
		owner string
		repo  string
		ok    bool
	}{
		{"https://github.com/owner/name", "owner", "name", true},
		{"https://github.com/owner/name.git", "owner", "name", true},
		{"http://github.com/owner/name", "owner", "name", true},
		{"git@github.com:owner/name.git", "owner", "name", true},
		{"ssh://git@github.com/owner/name.git", "owner", "name", true},
		{"https://github.com/owner/name/", "owner", "name", true},
		{"https://gitlab.com/owner/name", "", "", false},
		{"https://example.com/owner/name", "", "", false},
		{"git@gitlab.com:owner/name.git", "", "", false},
		{"https://github.com/only", "", "", false},
		{"", "", "", false},
		{"  ", "", "", false},
		{"https://github.com//repo", "", "", false},
	}
	for _, c := range cases {
		owner, name, ok := parseGitHubRepoURL(c.raw)
		if owner != c.owner || name != c.repo || ok != c.ok {
			t.Errorf("parseGitHubRepoURL(%q) = (%q,%q,%v), want (%q,%q,%v)",
				c.raw, owner, name, ok, c.owner, c.repo, c.ok)
		}
	}
}

func TestParseFluxRevisionSHA(t *testing.T) {
	const validSHA = "0123456789abcdef0123456789abcdef01234567"
	const upperSHA = "0123456789ABCDEF0123456789ABCDEF01234567"
	cases := []struct {
		rev  string
		want string
		ok   bool
	}{
		{"refs/heads/main@sha1:" + validSHA, validSHA, true},
		{"refs/heads/main@sha1:" + upperSHA, validSHA, true},
		{"refs/tags/v1.0.0@sha1:" + validSHA, validSHA, true},
		{"main@sha1:" + validSHA, validSHA, true},
		{"sha1:" + validSHA, validSHA, true},
		{validSHA, validSHA, true},
		{"refs/heads/main", "", false},
		{"main", "", false},
		{"refs/heads/main@sha1:tooshort", "", false},
		{"refs/heads/main@sha1:" + validSHA + "extra", "", false},
		{"refs/heads/main@sha256:" + strings.Repeat("a", 64), "", false}, // sha256 not yet Flux-stamped
		// SHA-1 hash with the wrong algorithm label is also rejected: the
		// parser must match what Flux actually stamps, not silently accept
		// whatever algorithm string the object happens to carry.
		{"refs/heads/main@sha99:" + validSHA, "", false},
		{"", "", false},
		{"refs/heads/main@sha1:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "", false},
	}
	for _, c := range cases {
		got, ok := parseFluxRevisionSHA(c.rev)
		if got != c.want || ok != c.ok {
			t.Errorf("parseFluxRevisionSHA(%q) = (%q,%v), want (%q,%v)", c.rev, got, ok, c.want, c.ok)
		}
	}
}

func TestPathIntersects(t *testing.T) {
	cases := []struct {
		name           string
		workload       string
		components     []string
		changed        []string
		wantContains   []string
		wantNotContain string
	}{
		{
			name:         "touches workload path",
			workload:     "apps/payments",
			changed:      []string{"apps/payments/kustomization.yaml", "apps/payments/deployment.yaml"},
			wantContains: []string{"apps/payments/kustomization.yaml", "apps/payments/deployment.yaml"},
		},
		{
			name:           "unrelated path does not touch",
			workload:       "apps/payments",
			changed:        []string{"apps/orders/kustomization.yaml", "README.md"},
			wantNotContain: "apps/orders/kustomization.yaml",
		},
		{
			name:         "component path match",
			workload:     "apps/payments",
			components:   []string{"components/backup"},
			changed:      []string{"components/backup/kustomization.yaml"},
			wantContains: []string{"components/backup/kustomization.yaml"},
		},
		{
			name:           "prefix that is not a segment boundary does not match",
			workload:       "app",
			changed:        []string{"application/x.yaml"},
			wantNotContain: "application/x.yaml",
		},
		{
			name:           "no workload path is a no-op",
			changed:        []string{"anything.yaml"},
			wantNotContain: "anything.yaml",
		},
		{
			name:           "traversal in workload path drops .. segments so they cannot escape",
			workload:       "../../etc",
			changed:        []string{"secrets/x.yaml"},
			wantNotContain: "secrets/x.yaml",
		},
		{
			name:         "leading slash in changed file is stripped",
			workload:     "apps/payments",
			changed:      []string{"/apps/payments/deployment.yaml"},
			wantContains: []string{"/apps/payments/deployment.yaml"},
		},
		{
			name:         "component resolved against the workload path (../shared)",
			workload:     "apps/payments/prod",
			components:   []string{"apps/payments/shared"},
			changed:      []string{"apps/payments/shared/x.yaml"},
			wantContains: []string{"apps/payments/shared/x.yaml"},
		},
		{
			name:           "component that stays inside the workload path matches a nested file",
			workload:       "apps/payments",
			components:     []string{"deploy/prod"},
			changed:        []string{"apps/payments/deploy/prod/x.yaml"},
			wantContains:   []string{"apps/payments/deploy/prod/x.yaml"},
			wantNotContain: "apps/payments/deploy/staging/x.yaml",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := pathIntersects(c.workload, c.components, c.changed)
			for _, want := range c.wantContains {
				found := false
				for _, g := range got {
					if g == want {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected match for %q, got %v", want, got)
				}
			}
			if c.wantNotContain != "" {
				for _, g := range got {
					if g == c.wantNotContain {
						t.Errorf("unexpected match for %q, got %v", c.wantNotContain, got)
					}
				}
			}
		})
	}
}

// fakeCommitServer is an httptest server shaped like GitHub's
// GET /repos/{owner}/{repo}/commits/{sha}. It serves one canned payload per
// configured SHA so the tests can drive multiple commits through a single
// client without re-wiring the mux.
type fakeCommitServer struct {
	srv      *httptest.Server
	calls    atomic.Int32
	payloads map[string]commitPayload
	status   map[string]int
	// pageOverrides keys a specific page of a paginated commit. The key is
	// "<owner>/<repo>/<sha>/<page>" (or "<sha>/<page>" for the default
	// single-repo key) and, when present, takes precedence over the base
	// payload so a test can serve page 1 with one file set and page 2 with
	// another.
	pageOverrides map[string]commitPayload
}

type commitPayload struct {
	files   []map[string]string
	message string
	// links, when non-empty, is set as the response Link header so the
	// test can drive pagination (requestCommitDetail follows rel="next").
	links string
}

func newFakeCommitServer(t *testing.T) *fakeCommitServer {
	f := &fakeCommitServer{
		payloads:      map[string]commitPayload{},
		status:        map[string]int{},
		pageOverrides: map[string]commitPayload{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		// Path is /repos/owner/repo/commits/<sha>
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[0] != "repos" || parts[3] != "commits" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return
		}
		sha := parts[4]
		// Key the payload on repo + sha so one server can stand in for
		// multiple repositories (the cross-repo lookup test) while the
		// default single-repo tests keep using plain SHA keys.
		repoKey := parts[1] + "/" + parts[2] + "/" + sha
		key := sha
		if _, ok := f.payloads[repoKey]; ok {
			key = repoKey
		}
		// A page override (driven by the page query param) wins over the
		// base payload so a paginated test can serve distinct file sets per
		// page.
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		if s, ok := f.status[sha]; ok {
			w.WriteHeader(s)
			_, _ = w.Write([]byte(`{"message":"forced status"}`))
			return
		}
		var (
			p  commitPayload
			ok bool
		)
		if ov, o := f.pageOverrides[key+"/"+page]; o {
			p, ok = ov, true
		} else {
			p, ok = f.payloads[key]
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"unknown sha"}`))
			return
		}
		files := make([]map[string]string, 0, len(p.files))
		for _, fl := range p.files {
			f := map[string]string{"filename": fl["filename"]}
			if s := fl["status"]; s != "" {
				f["status"] = s
			}
			if pf := fl["previous_filename"]; pf != "" {
				f["previous_filename"] = pf
			}
			files = append(files, f)
		}
		resp := map[string]any{
			"sha":    sha,
			"commit": map[string]any{"message": p.message},
			"files":  files,
		}
		w.Header().Set("Content-Type", "application/json")
		if p.links != "" {
			w.Header().Set("Link", p.links)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCommitServer) client() *gitHubClient {
	return &gitHubClient{
		token:  "t",
		repo:   "owner/repo",
		hc:     &http.Client{Timeout: 5 * time.Second},
		apiURL: f.srv.URL,
	}
}

// TestClassifyCommitTouches drives classifyCommit end-to-end against the
// fake commit server: a commit whose changed files include the workload
// path produces State == "touches" with the matching file listed.
func TestClassifyCommitTouches(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "apps/payments/kustomization.yaml"},
			{"filename": "README.md"},
		},
		message: "bump image tag",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/kustomization.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/kustomization.yaml]", rel.MatchingPaths)
	}
	if rel.CommitMessage != "bump image tag" {
		t.Fatalf("commit message = %q", rel.CommitMessage)
	}
}

// TestClassifyCommitDoesNotTouch covers the motivating case: a commit that
// only touches an unrelated workload is explicitly rendered as not touching
// the affected one.
func TestClassifyCommitDoesNotTouch(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "apps/orders/kustomization.yaml"},
		},
		message: "bump image tag for orders",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceDoesNotTouch {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceDoesNotTouch, rel.Reason)
	}
	if len(rel.MatchingPaths) != 0 {
		t.Fatalf("expected no matching paths, got %v", rel.MatchingPaths)
	}
	if rel.CommitMessage != "bump image tag for orders" {
		t.Fatalf("commit message = %q", rel.CommitMessage)
	}
}

// TestClassifyCommitComponentPathMatch exercises the issue #134 dependency:
// the workload path is "apps/payments" but the commit only touches one of
// the declared component paths, so the result must still be "touches". The
// component is declared relative to spec.path per Flux's contract, so
// "components/backup" resolves to "apps/payments/components/backup".
func TestClassifyCommitComponentPathMatch(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "apps/payments/components/backup/job.yaml"},
		},
		message: "tune backup retention",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", []string{"components/backup"})
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.ComponentPaths) != 1 || rel.ComponentPaths[0] != "apps/payments/components/backup" {
		t.Fatalf("component paths = %v, want [apps/payments/components/backup]", rel.ComponentPaths)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/components/backup/job.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/components/backup/job.yaml]", rel.MatchingPaths)
	}
}

// TestClassifyCommitRenameOutOfWorkload: a file renamed out of the workload still touches it (issue #185).
func TestClassifyCommitRenameOutOfWorkload(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "archive/payments/deployment.yaml", "status": "renamed", "previous_filename": "apps/payments/deployment.yaml"},
		},
		message: "archive the payments manifest",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/deployment.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/deployment.yaml]", rel.MatchingPaths)
	}
}

// TestClassifyCommitRenameOutOfComponent: a file renamed out of a declared component still touches the workload (issue #185).
func TestClassifyCommitRenameOutOfComponent(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "archive/backup-job.yaml", "status": "renamed", "previous_filename": "apps/payments/components/backup/job.yaml"},
		},
		message: "relocate the backup job",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", []string{"components/backup"})
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/components/backup/job.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/components/backup/job.yaml]", rel.MatchingPaths)
	}
}

// TestClassifyCommitRenameIntoWorkload: a file renamed into the workload touches it (issue #185).
func TestClassifyCommitRenameIntoWorkload(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "apps/payments/deployment.yaml", "status": "renamed", "previous_filename": "legacy/deployment.yaml"},
		},
		message: "adopt the legacy deployment",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/deployment.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/deployment.yaml]", rel.MatchingPaths)
	}
}

// TestClassifyCommitRenameBetweenUnrelated: a rename between two unrelated dirs does not touch the workload (issue #185).
func TestClassifyCommitRenameBetweenUnrelated(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "docs/a.md", "status": "renamed", "previous_filename": "notes/b.md"},
		},
		message: "tidy the docs",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceDoesNotTouch {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceDoesNotTouch, rel.Reason)
	}
	if len(rel.MatchingPaths) != 0 {
		t.Fatalf("expected no matching paths, got %v", rel.MatchingPaths)
	}
}

// TestClassifyCommitPreviousFilenameOnlyForRenamed pins the exclusion half of
// the rule (issue #185): previous_filename joins the changed set only for
// status "renamed", so a stray old path on another status cannot fabricate a
// touch.
func TestClassifyCommitPreviousFilenameOnlyForRenamed(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "archive/x.yaml", "status": "modified", "previous_filename": "apps/payments/deployment.yaml"},
		},
		message: "edit an archived file",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceDoesNotTouch {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceDoesNotTouch, rel.Reason)
	}
	if len(rel.MatchingPaths) != 0 {
		t.Fatalf("expected no matching paths, got %v", rel.MatchingPaths)
	}
}

// TestClassifyCommitUnsupportedHost verifies a non-github.com repo URL
// degrades to "unknown" without making an HTTP call.
func TestClassifyCommitUnsupportedHost(t *testing.T) {
	g := &gitHubClient{token: "t", repo: "owner/repo", hc: &http.Client{}, apiURL: "http://unused.invalid"}
	rel := classifyCommit(context.Background(), g, "https://gitlab.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceUnknown, rel.Reason)
	}
	if rel.Reason == "" {
		t.Fatalf("unknown state must carry a reason")
	}
}

// TestClassifyCommitMalformedRevision exercises a revision that does not
// carry a SHA: the lookup degrades to "unknown" without making an HTTP call.
func TestClassifyCommitMalformedRevision(t *testing.T) {
	srv := newFakeCommitServer(t)
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main", "apps/payments", nil)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceUnknown, rel.Reason)
	}
	if srv.calls.Load() != 0 {
		t.Fatalf("expected no API calls for malformed revision, got %d", srv.calls.Load())
	}
}

// TestClassifyCommitCrossRepo is the regression test for the re-grooming
// finding: the workload's GitRepository points at a DIFFERENT GitHub repo
// than the configured GITHUB_REPO the client was built against. The commit
// must be fetched from the parsed source repo (reusing the client's token)
// and classified normally — not degraded to "unknown" because it is not
// the issue-tracking repo. The fake server keys the payload on the
// source repo, so a client that still queries the configured repo gets a
// 404 and the test fails.
func TestClassifyCommitCrossRepo(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	srv := newFakeCommitServer(t)
	// The commit lives in other-owner/other-repo, not in the configured
	// owner/repo the client was built against.
	srv.payloads["other-owner/other-repo/"+sha] = commitPayload{
		files: []map[string]string{
			{"filename": "apps/payments/deployment.yaml"},
		},
		message: "bump image",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/other-owner/other-repo",
		"refs/heads/main@sha1:"+sha,
		"apps/payments", nil)
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/deployment.yaml" {
		t.Fatalf("matching paths = %v, want [apps/payments/deployment.yaml]", rel.MatchingPaths)
	}
	if srv.calls.Load() == 0 {
		t.Fatalf("expected at least one API call against the source repo")
	}
}

// TestClassifyCommitPaginatedFiles is the pagination regression: GitHub's
// commit endpoint is paginated (300 files/page) and a workload match can
// sit on a later page. Page 1 must be unrelated; the workload file lives
// on page 2. Following the Link rel="next" header is what turns this from
// a false "does not touch" into a correct "touches".
func TestClassifyCommitPaginatedFiles(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	srv := newFakeCommitServer(t)
	nextURL := srv.srv.URL + "/repos/owner/repo/commits/" + sha + "?per_page=300&page=2"
	srv.payloads[sha] = commitPayload{
		// Page 1: only an unrelated file, and a Link header pointing at
		// page 2. If the client reads a single page, the workload match is
		// never seen and the state would wrongly be "does not touch".
		files: []map[string]string{
			{"filename": "unrelated/one.yaml"},
		},
		message: "mass rename",
		links:   `<` + nextURL + `>; rel="next", <` + nextURL + `>; rel="last"`,
	}
	// Page 2: the workload file, and no next link so pagination stops.
	srv.pageOverrides[sha+"/2"] = commitPayload{
		files:   []map[string]string{{"filename": "apps/payments/kustomization.yaml"}},
		message: "mass rename",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+sha,
		"apps/payments", nil)
	if rel.State != commitRelevanceTouches {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceTouches, rel.Reason)
	}
	if len(rel.MatchingPaths) != 1 || rel.MatchingPaths[0] != "apps/payments/kustomization.yaml" {
		t.Fatalf("matching paths = %v, want the page-2 workload file", rel.MatchingPaths)
	}
	if srv.calls.Load() < 2 {
		t.Fatalf("expected the client to follow pagination (>=2 API calls), got %d", srv.calls.Load())
	}
}

// TestClassifyCommitAPIFailure covers the GitHub API failure mode: a 500
// or 404 response degrades to "unknown" without panicking. The error is
// surfaced in the Reason so an operator inspecting the digest can see we
// tried.
func TestClassifyCommitAPIFailure(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.status["0123456789abcdef0123456789abcdef01234567"] = http.StatusInternalServerError
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceUnknown, rel.Reason)
	}
	if rel.Reason == "" {
		t.Fatalf("unknown state must carry a reason")
	}
	if srv.calls.Load() == 0 {
		t.Fatalf("expected at least one API call before degrading")
	}
}

// TestClassifyCommitPrivateRepo exercises the private-repo / 404 path: a
// 404 from the API must not be confused with a clean "does not touch".
func TestClassifyCommitPrivateRepo(t *testing.T) {
	srv := newFakeCommitServer(t)
	// 404 with no payload registered; the fake server already returns 404
	// for unknown SHAs.
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceUnknown, rel.Reason)
	}
	if rel.Reason == "" {
		t.Fatalf("unknown state must carry a reason")
	}
}

// TestClassifyCommitComponentRelativeDoesNotTouch is the inverse regression
// for the spec.path contract: with workload "apps/payments" and component
// "deploy/prod" (which resolves to "apps/payments/deploy/prod"), a commit
// that only touches "deploy/prod" at the repo root must NOT be classified
// as touching the workload. The old code, which treated traversal-free
// components as repo-root paths, would have matched the un-resolved path
// and produced a confident false "touches".
func TestClassifyCommitComponentRelativeDoesNotTouch(t *testing.T) {
	srv := newFakeCommitServer(t)
	srv.payloads["0123456789abcdef0123456789abcdef01234567"] = commitPayload{
		files: []map[string]string{
			{"filename": "deploy/prod/app.yaml"},
		},
		message: "touch only the repo-root path",
	}
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", []string{"deploy/prod"})
	if rel.State != commitRelevanceDoesNotTouch {
		t.Fatalf("state = %q, want %q (reason=%q)", rel.State, commitRelevanceDoesNotTouch, rel.Reason)
	}
	if len(rel.MatchingPaths) != 0 {
		t.Fatalf("expected no matching paths, got %v", rel.MatchingPaths)
	}
}

// TestClassifyCommitNoGitHubClient verifies that classifyCommit is a clean
// no-op when GITHUB_REPO / GITHUB_TOKEN are unset: no panic, no error,
// just a degraded result.
func TestClassifyCommitNoGitHubClient(t *testing.T) {
	rel := classifyCommit(context.Background(), nil, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"apps/payments", nil)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q", rel.State, commitRelevanceUnknown)
	}
	if rel.Reason == "" {
		t.Fatalf("unknown state must carry a reason")
	}
}

// TestClassifyCommitNoWorkloadPath verifies a missing workload path
// degrades to "unknown" (we never know what to compare against).
func TestClassifyCommitNoWorkloadPath(t *testing.T) {
	srv := newFakeCommitServer(t)
	g := srv.client()
	rel := classifyCommit(context.Background(), g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:0123456789abcdef0123456789abcdef01234567",
		"", nil)
	if rel.State != commitRelevanceUnknown {
		t.Fatalf("state = %q, want %q", rel.State, commitRelevanceUnknown)
	}
	if srv.calls.Load() != 0 {
		t.Fatalf("expected no API calls when workload path is empty, got %d", srv.calls.Load())
	}
}

// TestClassifyCommitSharedRevision is the regression for issue #375: a
// rollout reconciles several workloads at one commit, and each group used
// to re-fetch the same commit detail. The flush shares one client, so the
// shared revision must cost exactly one commit-detail GET while every
// group still classifies against its own workload path.
func TestClassifyCommitSharedRevision(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	srv := newFakeCommitServer(t)
	srv.payloads[sha] = commitPayload{
		files:   []map[string]string{{"filename": "apps/payments/deployment.yaml"}},
		message: "roll payments forward",
	}
	g := srv.client()
	ctx := context.Background()
	relPay := classifyCommit(ctx, g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+sha, "apps/payments", nil)
	if relPay.State != commitRelevanceTouches || relPay.CommitMessage != "roll payments forward" {
		t.Fatalf("payments classification = %+v", relPay)
	}
	relOrders := classifyCommit(ctx, g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+sha, "apps/orders", nil)
	if relOrders.State != commitRelevanceDoesNotTouch || len(relOrders.MatchingPaths) != 0 {
		t.Fatalf("orders classification = %+v", relOrders)
	}
	if relOrders.CommitMessage != "roll payments forward" {
		t.Fatalf("second group lost the memoized message: %q", relOrders.CommitMessage)
	}
	if got := srv.calls.Load(); got != 1 {
		t.Fatalf("shared revision cost %d commit GETs, want 1", got)
	}
}

// TestClassifyCommitDistinctCommitsFetchSeparately pins the other half of
// the memo contract: a different sha, or the same sha in a different repo,
// is a different key and must still be fetched.
func TestClassifyCommitDistinctCommitsFetchSeparately(t *testing.T) {
	const shaA = "0123456789abcdef0123456789abcdef01234567"
	const shaB = "89abcdef0123456789abcdef0123456789abcdef"
	srv := newFakeCommitServer(t)
	srv.payloads[shaA] = commitPayload{
		files:   []map[string]string{{"filename": "apps/payments/a.yaml"}},
		message: "A",
	}
	srv.payloads[shaB] = commitPayload{
		files:   []map[string]string{{"filename": "apps/orders/b.yaml"}},
		message: "B",
	}
	srv.payloads["other/thing/"+shaA] = commitPayload{
		files:   []map[string]string{{"filename": "apps/payments/c.yaml"}},
		message: "A elsewhere",
	}
	g := srv.client()
	ctx := context.Background()
	relA := classifyCommit(ctx, g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+shaA, "apps/payments", nil)
	relB := classifyCommit(ctx, g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+shaB, "apps/orders", nil)
	relX := classifyCommit(ctx, g, "https://github.com/other/thing",
		"refs/heads/main@sha1:"+shaA, "apps/payments", nil)
	if relA.State != commitRelevanceTouches || relB.State != commitRelevanceTouches || relX.State != commitRelevanceTouches {
		t.Fatalf("states: A=%q B=%q X=%q (reasons %q %q %q)",
			relA.State, relB.State, relX.State, relA.Reason, relB.Reason, relX.Reason)
	}
	if relA.CommitMessage != "A" || relB.CommitMessage != "B" || relX.CommitMessage != "A elsewhere" {
		t.Fatalf("messages leaked across keys: %q %q %q", relA.CommitMessage, relB.CommitMessage, relX.CommitMessage)
	}
	if got := srv.calls.Load(); got != 3 {
		t.Fatalf("distinct commits cost %d commit GETs, want 3", got)
	}
}

// TestClassifyCommitFailureMemoized pins that a failed commit read is
// memoized the way flushReads memoizes a refused pod list (#374): a sha
// the API refuses is refused once per flush, and every later group sharing
// it degrades to the same "unknown" reason without re-billing the limit.
func TestClassifyCommitFailureMemoized(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	srv := newFakeCommitServer(t)
	srv.status[sha] = http.StatusInternalServerError
	g := srv.client()
	ctx := context.Background()
	first := classifyCommit(ctx, g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+sha, "apps/payments", nil)
	second := classifyCommit(ctx, g, "https://github.com/owner/repo",
		"refs/heads/main@sha1:"+sha, "apps/orders", nil)
	if first.State != commitRelevanceUnknown || second.State != commitRelevanceUnknown {
		t.Fatalf("states: %q %q, want both unknown", first.State, second.State)
	}
	if first.Reason == "" || second.Reason != first.Reason {
		t.Fatalf("reasons must be set and identical: %q %q", first.Reason, second.Reason)
	}
	if got := srv.calls.Load(); got != 1 {
		t.Fatalf("failed sha cost %d commit GETs, want 1", got)
	}
}

// TestFetchCommitDetailConcurrentCallersShareOneRead pins the "at most one
// read" claim under concurrency: with the first read held open in the
// handler, callers arriving for the same key must wait on it rather than
// each issuing their own GET, and every one of them must observe the
// finished record, not a half-filled one.
func TestFetchCommitDetailConcurrentCallersShareOneRead(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	const callers = 8

	var calls atomic.Int32
	hold, releaseHold := context.WithCancel(context.Background())
	firstRead := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case firstRead <- struct{}{}:
		default:
		}
		// Keep the read in flight until the test has gathered every
		// caller, so a missing in-flight record cannot hide behind a
		// fast response.
		<-hold.Done()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sha":    sha,
			"commit": map[string]any{"message": "roll payments forward\nbody"},
			"files":  []map[string]string{{"filename": "apps/payments/deployment.yaml"}},
		})
	}))
	t.Cleanup(releaseHold)

	g := &gitHubClient{
		token:  "t",
		repo:   "owner/repo",
		hc:     &http.Client{Timeout: 5 * time.Second},
		apiURL: srv.URL,
	}

	var ready, done sync.WaitGroup
	files := make([][]string, callers)
	messages := make([]string, callers)
	errs := make([]error, callers)
	ready.Add(callers)
	done.Add(callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			defer done.Done()
			ready.Done()
			files[i], messages[i], errs[i] = g.fetchCommitDetail(context.Background(), "owner/repo", sha)
		}(i)
	}
	ready.Wait()
	<-firstRead
	// The waiters have no signal of their own; give them time to reach the
	// memo while the first read is still open. Without in-flight sharing
	// they each issue a GET here and the count below catches it.
	time.Sleep(100 * time.Millisecond)
	releaseHold()
	done.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent callers cost %d commit GETs, want 1", got)
	}
	for i := 0; i < callers; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d got error %v", i, errs[i])
		}
		if len(files[i]) != 1 || files[i][0] != "apps/payments/deployment.yaml" {
			t.Fatalf("caller %d got files %v", i, files[i])
		}
		if messages[i] != "roll payments forward" {
			t.Fatalf("caller %d got message %q", i, messages[i])
		}
	}
}

// TestFetchCommitDetailWaiterHonorsContextCancel pins that sharing one read
// does not chain a caller's deadline to the leader's: a waiter whose own
// context is canceled returns while the in-flight read is still open.
func TestFetchCommitDetailWaiterHonorsContextCancel(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"

	var calls atomic.Int32
	hold, releaseHold := context.WithCancel(context.Background())
	firstRead := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case firstRead <- struct{}{}:
		default:
		}
		<-hold.Done()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sha":    sha,
			"commit": map[string]any{"message": "still rolling"},
		})
	}))
	t.Cleanup(releaseHold)
	g := &gitHubClient{
		token:  "t",
		repo:   "owner/repo",
		hc:     &http.Client{Timeout: 5 * time.Second},
		apiURL: srv.URL,
	}

	leader := make(chan struct{})
	go func() {
		defer close(leader)
		_, _, _ = g.fetchCommitDetail(context.Background(), "owner/repo", sha)
	}()
	<-firstRead

	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	waiter := make(chan error, 1)
	go func() {
		_, _, err := g.fetchCommitDetail(waiterCtx, "owner/repo", sha)
		waiter <- err
	}()
	cancelWaiter()

	select {
	case err := <-waiter:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled waiter got %v, want context canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled waiter stayed blocked on another caller's request")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("waiter issued its own read: %d commit GETs, want 1", got)
	}
	releaseHold()
	<-leader
}

// TestCleanRepoPathTraversal drops leading "../" segments so a forged
// Kustomization spec cannot smuggle a path escape through the workload field.
func TestCleanRepoPathTraversal(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"apps/payments", "apps/payments"},
		{"/apps/payments", "apps/payments"},
		{"apps/payments/", "apps/payments"},
		{"../etc/secrets", "etc/secrets"},
		{"./apps/./payments", "apps/payments"},
		{"", ""},
		// A null byte is not a path segment marker: it survives inside the
		// segment it is embedded in and the ".." is dropped as usual. The
		// result simply never matches a real changed file, and no traversal
		// is possible; this documents that behaviour.
		{"../\x00apps/payments", "\x00apps/payments"},
	}
	for _, c := range cases {
		if got := cleanRepoPath(c.in); got != c.want {
			t.Errorf("cleanRepoPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestResolveWorkloadPaths is the unit test for the component-path
// resolution the review required: each declared component is relative to the
// Kustomization's spec.path (the workload path), not to the repo root. A
// component like "../shared" under workload "apps/payments/prod" must
// resolve to "apps/payments/shared", and a component that escapes the repo
// root after resolution must be rejected (ok == false) so it cannot match
// changed files outside the workload's Git surface.
func TestResolveWorkloadPaths(t *testing.T) {
	cases := []struct {
		name       string
		workload   string
		components []string
		want       []string
		ok         bool
	}{
		{
			name:       "no components",
			workload:   "apps/payments/prod",
			components: nil,
			want:       []string{},
			ok:         true,
		},
		{
			name:       "sibling component via ../",
			workload:   "apps/payments/prod",
			components: []string{"../shared"},
			want:       []string{"apps/payments/shared"},
			ok:         true,
		},
		{
			name:       "multi-level ../ component",
			workload:   "apps/payments/prod",
			components: []string{"../../shared"},
			want:       []string{"apps/shared"},
			ok:         true,
		},
		{
			name:       "component at the workload path itself",
			workload:   "apps/payments",
			components: []string{".."},
			want:       []string{"apps"},
			ok:         true,
		},
		{
			name: "nested relative component",
			// Flux documents spec.components as local, relative paths:
			// every component resolves against spec.path, even without "..".
			// "deploy/prod" under workload "apps/payments" is
			// "apps/payments/deploy/prod", NOT "deploy/prod".
			workload:   "apps/payments",
			components: []string{"deploy/prod"},
			want:       []string{"apps/payments/deploy/prod"},
			ok:         true,
		},
		{
			name:       "nested relative component with . segment",
			workload:   "apps/payments",
			components: []string{".//deploy//prod"},
			want:       []string{"apps/payments/deploy/prod"},
			ok:         true,
		},
		{
			name: "null byte in a plain component cannot traverse",
			// The null byte rides along inside the segment it is embedded in
			// and is inert: the component resolves against the workload path
			// like any other and the result simply never matches a real
			// changed file.
			workload:   "apps/payments",
			components: []string{"\x00deploy/prod"},
			want:       []string{"apps/payments/\x00deploy/prod"},
			ok:         true,
		},
		{
			name: "null byte in workload path is inert after join",
			// TrimSpace in cleanRepoPath strips the null byte from the
			// workload base; resolution then proceeds normally and nothing
			// can traverse.
			workload:   "apps/payments/\x00prod",
			components: []string{"../shared"},
			want:       []string{"apps/payments/shared"},
			ok:         true,
		},
		{
			name:     "escaping component is rejected",
			workload: "apps/payments/prod",
			// Four ".." from a three-level-deep workload pops above the repo
			// root; three would land exactly on it ("secrets"), which is a
			// legitimate in-repo path, not an escape.
			components: []string{"../../../../secrets"},
			want:       nil,
			ok:         false,
		},
		{
			name:       "empty workload is rejected",
			workload:   "",
			components: []string{".."},
			want:       nil,
			ok:         false,
		},
		{
			name: "null byte in component does not traverse",
			// The ".." segment is a real traversal (it is exactly ".."); the
			// null byte sits in the FOLLOWING segment, so it rides along
			// verbatim when the component is resolved against the workload
			// path. The embedded null byte can neither pop an extra level nor
			// hide a segment, so it stays inert and the result cannot match a
			// real changed file.
			workload:   "apps/payments/prod",
			components: []string{"../\x00shared"},
			want:       []string{"apps/payments/\x00shared"},
			ok:         true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := resolveWorkloadPaths(c.workload, c.components)
			if ok != c.ok {
				t.Fatalf("resolveWorkloadPaths(%q, %v) ok = %v, want %v", c.workload, c.components, ok, c.ok)
			}
			if !ok {
				return
			}
			if len(got) != len(c.want) {
				t.Fatalf("resolveWorkloadPaths(%q, %v) = %v, want %v", c.workload, c.components, got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("resolveWorkloadPaths(%q, %v)[%d] = %q, want %q", c.workload, c.components, i, got[i], c.want[i])
				}
			}
		})
	}
}

// TestListIssuesCapsOverSizeResponse guards against the unbounded-body
// regression tracked in #210: a paginated issue list must fail rather than
// buffer a body larger than ghListBodyCap.
func TestListIssuesCapsOverSizeResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := strings.Repeat("a", 64<<10)
		for i := 0; i < 96; i++ { // 6 MiB total, well over the 4 MiB cap
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	g := &gitHubClient{token: "t", repo: "o/r", hc: http.DefaultClient, apiURL: srv.URL}
	_, _, _, err := g.listIssues(context.Background(), 1, 50, "open")
	if err == nil {
		t.Fatal("expected error for over-cap response, got nil")
	}
	if !strings.Contains(err.Error(), "exceeded") {
		t.Errorf("error = %q, want substring %q", err.Error(), "exceeded")
	}
}

// TestCreateIssueCapsOverSizeResponse guards against the unbounded-body
// regression tracked in #210: an issue create reply is known-small, so a body
// over ghSmallBodyCap must fail rather than buffer.
func TestCreateIssueCapsOverSizeResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, strings.Repeat("a", ghSmallBodyCap+1))
	}))
	defer srv.Close()

	g := &gitHubClient{token: "t", repo: "o/r", hc: http.DefaultClient, apiURL: srv.URL}
	_, _, err := g.createIssue(context.Background(), "title-x", "body-y", nil)
	if err == nil {
		t.Fatal("expected error for over-cap response, got nil")
	}
	if !strings.Contains(err.Error(), "exceeded") {
		t.Errorf("error = %q, want substring %q", err.Error(), "exceeded")
	}
}
