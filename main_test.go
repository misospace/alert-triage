package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnvDuration(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{"valid go duration", "30s", 30 * time.Second},
		{"integer seconds", "60", 60 * time.Second},
		{"invalid value", "abc", 15 * time.Minute},
		{"zero", "0", 0},
		{"negative", "-10s", -10 * time.Second},
		{"integer seconds largest in range", "9223372036", 9223372036 * time.Second},
		{"integer seconds smallest in range", "-9223372036", -9223372036 * time.Second},
		{"integer seconds overflow positive", "9223372037", 15 * time.Minute},
		{"integer seconds overflow negative", "-9223372037", 15 * time.Minute},
		{"integer seconds wraps positive", "-18446744073", 15 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			os.Setenv("TEST_DURATION", tt.value)
			defer os.Unsetenv("TEST_DURATION")
			got := envDuration("TEST_DURATION", 15*time.Minute)
			if got != tt.want {
				t.Errorf("envDuration(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}

	// Missing env falls back to default.
	os.Unsetenv("TEST_DURATION")
	got := envDuration("TEST_DURATION", 15*time.Minute)
	if got != 15*time.Minute {
		t.Errorf("envDuration missing key = %v, want 15m", got)
	}
}

func TestBufferAddTake(t *testing.T) {
	b := &buffer{}
	b.firstAt = time.Now().Add(-1 * time.Second)
	b.add([]Alert{{Fingerprint: "a"}, {Fingerprint: "b"}})

	got := b.take(time.Now(), 0, 10*time.Second)
	if len(got) != 2 {
		t.Errorf("expected 2 alerts, got %d", len(got))
	}
}

func TestBufferEmpty(t *testing.T) {
	b := &buffer{}
	got := b.take(time.Now(), 100*time.Millisecond, 10*time.Second)
	if len(got) != 0 {
		t.Errorf("expected 0 alerts from empty buffer, got %d", len(got))
	}
}

func TestBufferMaxWindow(t *testing.T) {
	b := &buffer{}
	now := time.Now()
	b.add([]Alert{{Fingerprint: "old"}})
	b.firstAt = now.Add(-3 * time.Second)
	b.add([]Alert{{Fingerprint: "new"}})

	got := b.take(now, 10*time.Second, 2*time.Second)
	if len(got) != 2 {
		t.Errorf("expected 2 alerts (max window exceeded), got %d", len(got))
	}
}

func TestBufferFlushDelay(t *testing.T) {
	b := &buffer{}
	now := time.Now()
	b.add([]Alert{{Fingerprint: "delayed"}})
	b.firstAt = now.Add(-500 * time.Millisecond)

	// Not yet past flush delay.
	got := b.take(now, 1*time.Second, 10*time.Second)
	if len(got) != 0 {
		t.Errorf("expected 0 alerts before flush delay, got %d", len(got))
	}

	// Past flush delay.
	got = b.take(now.Add(600*time.Millisecond), 1*time.Second, 10*time.Second)
	if len(got) != 1 || got[0].Fingerprint != "delayed" {
		t.Errorf("expected 'delayed' after flush delay, got %v", got)
	}
}

func TestBufferMultipleItems(t *testing.T) {
	b := &buffer{}
	b.firstAt = time.Now().Add(-1 * time.Second)
	for _, fp := range []string{"a", "b", "c", "d", "e"} {
		b.add([]Alert{{Fingerprint: fp}})
	}

	got := b.take(time.Now(), 0, 10*time.Second)
	if len(got) != 5 {
		t.Errorf("expected 5 alerts, got %d", len(got))
	}
}

// Alertmanager re-sends a firing group on every membership change, so the same
// fingerprint arrives repeatedly inside one window. Each copy used to be
// buffered, duplicating the alert in the digest and inflating group counts.
func TestBufferDedupesRepeatDeliveries(t *testing.T) {
	b := &buffer{}
	first := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)

	b.add([]Alert{{Fingerprint: "dup", StartsAt: first}, {Fingerprint: "other", StartsAt: first}})
	b.add([]Alert{{Fingerprint: "dup", StartsAt: first.Add(10 * time.Minute)}})
	b.firstAt = time.Now().Add(-time.Second)

	got := b.take(time.Now(), 0, 10*time.Second)
	if len(got) != 2 {
		t.Fatalf("expected 2 alerts after dedup, got %d", len(got))
	}
	if !got[0].StartsAt.Equal(first) {
		t.Errorf("StartsAt = %v, want the first occurrence %v", got[0].StartsAt, first)
	}
}

// A window that has been taken starts clean, or an alert that fires again an
// hour later would be dropped as a duplicate of the one already reported.
func TestBufferDedupeResetsAfterTake(t *testing.T) {
	b := &buffer{}
	b.add([]Alert{{Fingerprint: "a"}})
	b.firstAt = time.Now().Add(-time.Second)
	if got := b.take(time.Now(), 0, 10*time.Second); len(got) != 1 {
		t.Fatalf("expected 1 alert in the first window, got %d", len(got))
	}

	b.add([]Alert{{Fingerprint: "a"}})
	b.firstAt = time.Now().Add(-time.Second)
	if got := b.take(time.Now(), 0, 10*time.Second); len(got) != 1 {
		t.Errorf("expected the alert again in a later window, got %d", len(got))
	}
}

// Replayed and hand-built payloads often carry no fingerprint. Falling back to
// the labels keeps unrelated alerts apart while still collapsing real copies.
func TestBufferDedupesWithoutFingerprints(t *testing.T) {
	mk := func(name string) Alert {
		return Alert{Labels: map[string]string{"alertname": name, "namespace": "llm"}}
	}
	b := &buffer{}
	b.add([]Alert{mk("A"), mk("B"), mk("A")})
	b.firstAt = time.Now().Add(-time.Second)

	got := b.take(time.Now(), 0, 10*time.Second)
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct alerts, got %d", len(got))
	}
}

// A sender who knows a fingerprint-less alert's labels can compute its
// labels-hash. The fingerprint branch must live in its own key space, so a
// mimic is buffered alongside the target instead of the target being dropped
// as a duplicate — while an exact copy of the mimic still collapses (issue #297).
func TestBufferKeepsFingerprintMimickingLabelsHash(t *testing.T) {
	target := Alert{Labels: map[string]string{"alertname": "Beta", "namespace": "llm"}}
	mimic := Alert{
		Labels:      map[string]string{"alertname": "Alpha", "namespace": "llm"},
		Fingerprint: target.identity(),
	}
	b := &buffer{}
	b.add([]Alert{mimic, target, {Labels: map[string]string{"alertname": "Alpha again", "namespace": "llm"}, Fingerprint: mimic.Fingerprint}})
	b.firstAt = time.Now().Add(-time.Second)

	got := b.take(time.Now(), 0, 10*time.Second)
	if len(got) != 2 {
		t.Fatalf("expected mimic and target both kept, got %d: %+v", len(got), got)
	}
}

func TestBufferNotYetDue(t *testing.T) {
	b := &buffer{}
	now := time.Now()
	b.firstAt = now
	b.add([]Alert{{Fingerprint: "fresh"}})

	got := b.take(now.Add(500*time.Millisecond), 1*time.Second, 10*time.Second)
	if len(got) != 0 {
		t.Errorf("expected 0 alerts before flush delay, got %d", len(got))
	}
}

// Every accepted group costs a model call and a message in the operator
// channel, so an unauthenticated /webhook is both a spend and a spoofing vector.
func TestWebhookTokenEnforcement(t *testing.T) {
	body := `{"alerts":[{"status":"firing","fingerprint":"a","labels":{"alertname":"A"}}]}`
	tests := []struct {
		name    string
		token   string
		header  string
		value   string
		want    int
		buffers bool
	}{
		{"no token configured accepts", "", "", "", http.StatusAccepted, true},
		{"missing header rejected", "s3cret", "", "", http.StatusUnauthorized, false},
		{"wrong bearer rejected", "s3cret", "Authorization", "Bearer wrong", http.StatusUnauthorized, false},
		{"wrong header token rejected", "s3cret", "X-Webhook-Token", "wrong", http.StatusUnauthorized, false},
		{"bearer accepted", "s3cret", "Authorization", "Bearer s3cret", http.StatusAccepted, true},
		{"header token accepted", "s3cret", "X-Webhook-Token", "s3cret", http.StatusAccepted, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := &buffer{}
			req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
			if tt.header != "" {
				req.Header.Set(tt.header, tt.value)
			}
			w := httptest.NewRecorder()
			webhookHandler(&Config{WebhookToken: tt.token}, buf)(w, req)

			if w.Code != tt.want {
				t.Errorf("status = %d, want %d", w.Code, tt.want)
			}
			buffered := len(buf.take(time.Now(), 0, 0))
			if tt.buffers && buffered != 1 {
				t.Errorf("expected the alert to be buffered, got %d", buffered)
			}
			if !tt.buffers && buffered != 0 {
				t.Errorf("rejected request must not buffer anything, got %d", buffered)
			}
		})
	}
}

// Triage is opt-in by label so a flood of uninteresting upstream alerts does
// not cost a model call. The filter is gated behind TriageLabel so a fresh
// deployment with no labelled rules keeps triaging everything — flipping it
// on with nothing labelled would otherwise drop 100% of alerts silently.
func TestWebhookTriageLabelOptIn(t *testing.T) {
	mkPayload := func(alerts ...Alert) string {
		body, _ := json.Marshal(Payload{Alerts: alerts})
		return string(body)
	}
	mkReq := func(t *testing.T, body, label string) *http.Request {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
		req.Header.Set("X-Webhook-Token", "secret")
		return req
	}

	cases := []struct {
		name     string
		label    string
		alerts   []Alert
		wantBuf  int
		wantDrop int64
	}{
		{
			name:    "empty label disables the filter",
			label:   "",
			alerts:  []Alert{{Fingerprint: "a"}, {Fingerprint: "b"}},
			wantBuf: 2,
		},
		{
			name:     "label absent on alert is dropped",
			label:    "triage",
			alerts:   []Alert{{Fingerprint: "a", Labels: map[string]string{"severity": "critical"}}},
			wantDrop: 1,
		},
		{
			name:     "label value false is dropped",
			label:    "triage",
			alerts:   []Alert{{Fingerprint: "a", Labels: map[string]string{"triage": "false"}}},
			wantDrop: 1,
		},
		{
			name:    "label value true is buffered",
			label:   "triage",
			alerts:  []Alert{{Fingerprint: "a", Labels: map[string]string{"triage": "true"}}},
			wantBuf: 1,
		},
		{
			name:  "custom label name is honoured",
			label: "ship-to-triage",
			alerts: []Alert{
				{Fingerprint: "a", Labels: map[string]string{"ship-to-triage": "true"}},
			},
			wantBuf: 1,
		},
		{
			name:  "mixed batch counts drops and buffers true only",
			label: "triage",
			alerts: []Alert{
				{Fingerprint: "yes", Labels: map[string]string{"triage": "true"}},
				{Fingerprint: "no"},
				{Fingerprint: "off", Labels: map[string]string{"triage": "false"}},
				{Fingerprint: "yes2", Labels: map[string]string{"triage": "True"}}, // case sensitive on purpose
			},
			wantBuf:  1,
			wantDrop: 3,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var cfg Config
			cfg.WebhookToken = "secret"
			cfg.TriageLabel = tt.label
			buf := &buffer{}
			w := httptest.NewRecorder()
			webhookHandler(&cfg, buf)(w, mkReq(t, mkPayload(tt.alerts...), tt.label))
			if w.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusAccepted)
			}
			if got := len(buf.take(time.Now(), 0, 0)); got != tt.wantBuf {
				t.Errorf("buffered = %d, want %d", got, tt.wantBuf)
			}
			if got := cfg.DroppedByLabel.Load(); got != tt.wantDrop {
				t.Errorf("DroppedByLabel = %d, want %d", got, tt.wantDrop)
			}
		})
	}
}

// Resolved alerts never carry the opt-in label, so once the filter is on the
// webhook must continue to drop them silently rather than double-count them
// against the DroppedByLabel total.
func TestWebhookResolvedSkipsLabelCounter(t *testing.T) {
	var cfg Config
	cfg.WebhookToken = "secret"
	cfg.TriageLabel = "triage"
	body, _ := json.Marshal(Payload{Alerts: []Alert{
		{Status: "resolved", Fingerprint: "old"},
	}})
	req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(string(body)))
	req.Header.Set("X-Webhook-Token", "secret")
	buf := &buffer{}
	webhookHandler(&cfg, buf)(httptest.NewRecorder(), req)
	if got := cfg.DroppedByLabel.Load(); got != 0 {
		t.Errorf("DroppedByLabel = %d for resolved-only batch, want 0", got)
	}
}

// The read endpoints (/recent, /metrics) must be gated by the same token as
// /webhook: 401 without it, 200 with it, and fail-open when no token is
// configured so a fresh deployment does not break.
func TestRequireAuth(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	tests := []struct {
		name   string
		token  string
		bearer string
		header string
		want   int
	}{
		{name: "no token configured fails open", token: "", want: http.StatusOK},
		{name: "missing token rejected", token: "secret", want: http.StatusUnauthorized},
		{name: "wrong token rejected", token: "secret", bearer: "wrong", want: http.StatusUnauthorized},
		{name: "bearer token accepted", token: "secret", bearer: "secret", want: http.StatusOK},
		{name: "X-Webhook-Token header accepted", token: "secret", header: "secret", want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/recent", nil)
			if tt.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tt.bearer)
			}
			if tt.header != "" {
				req.Header.Set("X-Webhook-Token", tt.header)
			}
			rec := httptest.NewRecorder()
			requireAuth(tt.token, "recent", inner)(rec, req)
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

// Concurrent deliveries must each contribute to the cumulative counter
// without losing updates. atomic.Int64 is what keeps this safe.
func TestWebhookDroppedCounterConcurrent(t *testing.T) {
	var cfg Config
	cfg.WebhookToken = "secret"
	cfg.TriageLabel = "triage"
	handler := webhookHandler(&cfg, &buffer{})

	const deliveries = 32
	const perDelivery = 4
	body, _ := json.Marshal(Payload{Alerts: []Alert{
		{Fingerprint: "dropped", Labels: map[string]string{"triage": "false"}},
		{Fingerprint: "dropped2"},
		{Fingerprint: "kept", Labels: map[string]string{"triage": "true"}},
		{Status: "resolved"},
	}})

	var wg sync.WaitGroup
	for i := 0; i < deliveries; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(string(body)))
			req.Header.Set("X-Webhook-Token", "secret")
			handler(httptest.NewRecorder(), req)
		}()
	}
	wg.Wait()

	// Two of the four alerts lack triage=true; resolved already dropped.
	if want := int64(deliveries * 2); cfg.DroppedByLabel.Load() != want {
		t.Errorf("DroppedByLabel = %d, want %d", cfg.DroppedByLabel.Load(), want)
	}
}

// A flood must not grow memory without limit. The newest are refused rather
// than evicting the alerts that opened the window, which are the ones that
// explain a cascade.
func TestBufferCapRefusesNewest(t *testing.T) {
	b := &buffer{max: 3}
	alerts := []Alert{
		{Fingerprint: "first"}, {Fingerprint: "second"}, {Fingerprint: "third"},
		{Fingerprint: "fourth"}, {Fingerprint: "fifth"},
	}
	if accepted, rejected := b.add(alerts); accepted != 3 || rejected != 2 {
		t.Errorf("accepted = %d, rejected = %d, want 3 and 2", accepted, rejected)
	}
	b.firstAt = time.Now().Add(-time.Second)
	got := b.take(time.Now(), 0, 10*time.Second)
	if len(got) != 3 {
		t.Fatalf("buffered %d alerts, want the cap of 3", len(got))
	}
	if got[0].Fingerprint != "first" {
		t.Errorf("kept %q first, want the alert that opened the window", got[0].Fingerprint)
	}
}

func TestBufferNoCapWhenUnset(t *testing.T) {
	b := &buffer{}
	if _, rejected := b.add([]Alert{{Fingerprint: "a"}, {Fingerprint: "b"}}); rejected != 0 {
		t.Errorf("rejected = %d, want 0 when no cap is configured", rejected)
	}
}

// The alerts-received counter must track what actually entered the window, not
// the payload the gate handed over: Alertmanager re-sends a firing group on
// every membership change and a full window refuses the newest, so counting the
// pre-admission batch inflates the dashboard with copies and refusals (issue #432).
func TestWebhookCountsOnlyBufferedAlerts(t *testing.T) {
	payload := func(t *testing.T, alerts ...Alert) string {
		t.Helper()
		body, err := json.Marshal(Payload{Alerts: alerts})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(body)
	}
	post := func(t *testing.T, cfg *Config, buf *buffer, body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
		req.Header.Set("X-Webhook-Token", "secret")
		w := httptest.NewRecorder()
		webhookHandler(cfg, buf)(w, req)
		if w.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want %d", w.Code, http.StatusAccepted)
		}
	}

	cases := []struct {
		name        string
		max         int
		triageLabel string
		seed        []Alert // already in the window before the request
		batch       []Alert
		wantDelta   int64
		wantSize    int
	}{
		{
			name:      "duplicate and refused alerts count once",
			max:       1,
			batch:     []Alert{{Fingerprint: "a"}, {Fingerprint: "a"}, {Fingerprint: "b"}},
			wantDelta: 1,
			wantSize:  1,
		},
		{
			name:      "batch of duplicates only does not move the counter",
			max:       0,
			seed:      []Alert{{Fingerprint: "a"}},
			batch:     []Alert{{Fingerprint: "a"}, {Fingerprint: "a"}},
			wantDelta: 0,
			wantSize:  1,
		},
		{
			name:      "batch refused by a full window does not move the counter",
			max:       1,
			seed:      []Alert{{Fingerprint: "a"}},
			batch:     []Alert{{Fingerprint: "b"}, {Fingerprint: "c"}},
			wantDelta: 0,
			wantSize:  1,
		},
		{
			name:        "resolved and label-filtered alerts are not counted",
			max:         0,
			triageLabel: "triage",
			batch:       []Alert{{Status: "resolved", Fingerprint: "r", Labels: map[string]string{"triage": "true"}}, {Fingerprint: "u", Labels: map[string]string{"triage": "false"}}},
			wantDelta:   0,
			wantSize:    0,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{WebhookToken: "secret", MaxAlerts: tt.max, TriageLabel: tt.triageLabel}
			buf := &buffer{max: tt.max}
			buf.add(tt.seed)
			before := metrics.alertsReceived.Load()

			post(t, &cfg, buf, payload(t, tt.batch...))

			if got := metrics.alertsReceived.Load() - before; got != tt.wantDelta {
				t.Errorf("counter delta = %d, want %d", got, tt.wantDelta)
			}
			if got := len(buf.take(time.Now(), 0, 0)); got != tt.wantSize {
				t.Errorf("buffered = %d, want %d", got, tt.wantSize)
			}
		})
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	for _, e := range []string{"DISCORD_WEBHOOK_URL", "RETENTION", "FLUSH_DELAY", "MAX_WINDOW", "TRIAGE_LABEL"} {
		os.Unsetenv(e)
	}
	cfg := loadConfig()
	if cfg.Retention != 7*24*time.Hour {
		t.Errorf("default retention = %v, want 168h", cfg.Retention)
	}
	if cfg.FlushDelay != 3*time.Minute {
		t.Errorf("default flush delay = %v, want 3m", cfg.FlushDelay)
	}
	if cfg.MaxWindow != 10*time.Minute {
		t.Errorf("default max window = %v, want 10m", cfg.MaxWindow)
	}
	// TRIAGE_LABEL must default to empty so a fresh image triages every
	// alert; flipping the gate on with no labelled rules would drop them
	// all silently.
	if cfg.TriageLabel != "" {
		t.Errorf("default TriageLabel = %q, want \"\"", cfg.TriageLabel)
	}
}

func TestLoadConfigCustom(t *testing.T) {
	os.Setenv("DISCORD_WEBHOOK_URL", "https://example.com/hook")
	os.Setenv("RETENTION", "48h")
	os.Setenv("TRIAGE_LABEL", "triage")
	defer func() {
		os.Unsetenv("DISCORD_WEBHOOK_URL")
		os.Unsetenv("RETENTION")
		os.Unsetenv("TRIAGE_LABEL")
	}()

	cfg := loadConfig()
	if cfg.DiscordURL != "https://example.com/hook" {
		t.Errorf("webhook = %q, want https://example.com/hook", cfg.DiscordURL)
	}
	if cfg.Retention != 48*time.Hour {
		t.Errorf("retention = %v, want 48h", cfg.Retention)
	}
	if cfg.TriageLabel != "triage" {
		t.Errorf("TriageLabel = %q, want triage", cfg.TriageLabel)
	}
}

func TestLoadConfigPositiveOnly(t *testing.T) {
	cases := []struct {
		key   string
		value string
		check func(t *testing.T, cfg *Config)
	}{
		{"MAX_ALERTS", "-1", func(t *testing.T, cfg *Config) {
			if cfg.MaxAlerts != 500 {
				t.Errorf("MaxAlerts = %d, want 500", cfg.MaxAlerts)
			}
		}},
		{"MAX_ALERTS", "0", func(t *testing.T, cfg *Config) {
			if cfg.MaxAlerts != 500 {
				t.Errorf("MaxAlerts = %d, want 500", cfg.MaxAlerts)
			}
		}},
		{"MAX_ALERTS", "250", func(t *testing.T, cfg *Config) {
			if cfg.MaxAlerts != 250 {
				t.Errorf("MaxAlerts = %d, want 250", cfg.MaxAlerts)
			}
		}},
		{"FLUSH_DELAY", "-1m", func(t *testing.T, cfg *Config) {
			if cfg.FlushDelay != 3*time.Minute {
				t.Errorf("FlushDelay = %v, want 3m", cfg.FlushDelay)
			}
		}},
		{"FLUSH_DELAY", "0", func(t *testing.T, cfg *Config) {
			if cfg.FlushDelay != 3*time.Minute {
				t.Errorf("FlushDelay = %v, want 3m", cfg.FlushDelay)
			}
		}},
		{"FLUSH_DELAY", "90s", func(t *testing.T, cfg *Config) {
			if cfg.FlushDelay != 90*time.Second {
				t.Errorf("FlushDelay = %v, want 90s", cfg.FlushDelay)
			}
		}},
		{"MAX_WINDOW", "-5m", func(t *testing.T, cfg *Config) {
			if cfg.MaxWindow != 10*time.Minute {
				t.Errorf("MaxWindow = %v, want 10m", cfg.MaxWindow)
			}
		}},
		{"MAX_WINDOW", "-60", func(t *testing.T, cfg *Config) {
			if cfg.MaxWindow != 10*time.Minute {
				t.Errorf("MaxWindow = %v, want 10m", cfg.MaxWindow)
			}
		}},
		{"MAX_WINDOW", "0", func(t *testing.T, cfg *Config) {
			if cfg.MaxWindow != 10*time.Minute {
				t.Errorf("MaxWindow = %v, want 10m", cfg.MaxWindow)
			}
		}},
		{"MAX_WINDOW", "20m", func(t *testing.T, cfg *Config) {
			if cfg.MaxWindow != 20*time.Minute {
				t.Errorf("MaxWindow = %v, want 20m", cfg.MaxWindow)
			}
		}},
		{"MAX_GROUPS", "-1", func(t *testing.T, cfg *Config) {
			if cfg.MaxGroups != 12 {
				t.Errorf("MaxGroups = %d, want 12", cfg.MaxGroups)
			}
		}},
		{"MAX_GROUPS", "0", func(t *testing.T, cfg *Config) {
			if cfg.MaxGroups != 12 {
				t.Errorf("MaxGroups = %d, want 12", cfg.MaxGroups)
			}
		}},
		{"MAX_GROUPS", "20", func(t *testing.T, cfg *Config) {
			if cfg.MaxGroups != 20 {
				t.Errorf("MaxGroups = %d, want 20", cfg.MaxGroups)
			}
		}},
		{"CORRELATE_SLACK", "-10m", func(t *testing.T, cfg *Config) {
			if cfg.CorrelateSlack != 5*time.Minute {
				t.Errorf("CorrelateSlack = %v, want 5m", cfg.CorrelateSlack)
			}
		}},
		{"CORRELATE_SLACK", "0", func(t *testing.T, cfg *Config) {
			if cfg.CorrelateSlack != 5*time.Minute {
				t.Errorf("CorrelateSlack = %v, want 5m", cfg.CorrelateSlack)
			}
		}},
		{"CORRELATE_SLACK", "10m", func(t *testing.T, cfg *Config) {
			if cfg.CorrelateSlack != 10*time.Minute {
				t.Errorf("CorrelateSlack = %v, want 10m", cfg.CorrelateSlack)
			}
		}},
		{"EVIDENCE_WINDOW", "-30m", func(t *testing.T, cfg *Config) {
			if cfg.EvidenceWindow != 30*time.Minute {
				t.Errorf("EvidenceWindow = %v, want 30m", cfg.EvidenceWindow)
			}
		}},
		{"EVIDENCE_WINDOW", "0", func(t *testing.T, cfg *Config) {
			if cfg.EvidenceWindow != 30*time.Minute {
				t.Errorf("EvidenceWindow = %v, want 30m", cfg.EvidenceWindow)
			}
		}},
		{"EVIDENCE_WINDOW", "45m", func(t *testing.T, cfg *Config) {
			if cfg.EvidenceWindow != 45*time.Minute {
				t.Errorf("EvidenceWindow = %v, want 45m", cfg.EvidenceWindow)
			}
		}},
		{"RETENTION", "-24h", func(t *testing.T, cfg *Config) {
			if cfg.Retention != 168*time.Hour {
				t.Errorf("Retention = %v, want 168h", cfg.Retention)
			}
		}},
		{"RETENTION", "0", func(t *testing.T, cfg *Config) {
			if cfg.Retention != 168*time.Hour {
				t.Errorf("Retention = %v, want 168h", cfg.Retention)
			}
		}},
		{"RETENTION", "48h", func(t *testing.T, cfg *Config) {
			if cfg.Retention != 48*time.Hour {
				t.Errorf("Retention = %v, want 48h", cfg.Retention)
			}
		}},
		{"RETENTION", "-18446744073", func(t *testing.T, cfg *Config) {
			if cfg.Retention != 168*time.Hour {
				t.Errorf("Retention = %v, want 168h", cfg.Retention)
			}
		}},
		{"RETENTION", "9223372037", func(t *testing.T, cfg *Config) {
			if cfg.Retention != 168*time.Hour {
				t.Errorf("Retention = %v, want 168h", cfg.Retention)
			}
		}},
		{"NARRATE_TIMEOUT", "-60s", func(t *testing.T, cfg *Config) {
			if cfg.NarrateTimeout != 120*time.Second {
				t.Errorf("NarrateTimeout = %v, want 120s", cfg.NarrateTimeout)
			}
		}},
		{"NARRATE_TIMEOUT", "0", func(t *testing.T, cfg *Config) {
			if cfg.NarrateTimeout != 120*time.Second {
				t.Errorf("NarrateTimeout = %v, want 120s", cfg.NarrateTimeout)
			}
		}},
		{"NARRATE_TIMEOUT", "90s", func(t *testing.T, cfg *Config) {
			if cfg.NarrateTimeout != 90*time.Second {
				t.Errorf("NarrateTimeout = %v, want 90s", cfg.NarrateTimeout)
			}
		}},
	}
	for _, tt := range cases {
		t.Run(tt.key+"="+tt.value, func(t *testing.T) {
			os.Setenv(tt.key, tt.value)
			defer os.Unsetenv(tt.key)
			cfg := loadConfig()
			tt.check(t, &cfg)
		})
	}
}

// TestShutdownDrainFlushesBuffer verifies that the graceful-shutdown drain
// logic flushes buffered alerts instead of silently dropping them.  This is
// the regression test for issue #11: on SIGTERM the process must drain the
// in-memory buffer through process() before exiting.
func TestShutdownDrainFlushesBuffer(t *testing.T) {
	var cfg Config
	cfg.WebhookToken = "secret"

	buf := &buffer{}
	now := time.Now()
	buf.firstAt = now.Add(-time.Second)
	buf.add([]Alert{
		{Fingerprint: "a", Labels: map[string]string{"alertname": "TestAlert1"}},
		{Fingerprint: "b", Labels: map[string]string{"alertname": "TestAlert2"}},
	})

	// Create a real History so process() doesn't panic on nil deref.
	hist, err := NewHistory(t.TempDir()+"/history.json", 1*time.Hour)
	if err != nil {
		t.Fatalf("NewHistory: %v", err)
	}

	var seen recent

	// Simulate the drain loop from main.go's shutdown handler.
	drained := 0
	for {
		buf.mu.Lock()
		if len(buf.alerts) == 0 {
			buf.mu.Unlock()
			break
		}
		alerts := buf.alerts
		buf.alerts = nil
		buf.seen = nil
		buf.mu.Unlock()
		process(context.Background(), &cfg, alerts, nil, hist, &seen, nil)
		drained += len(alerts)
	}

	if drained != 2 {
		t.Errorf("drained %d alerts, want 2", drained)
	}
}

// Metric queries are namespace-scoped at best: the fixed context metrics
// filter only on namespace and an alert-rule expression is replayed exactly
// as written, so a busy namespace returns one line per container per query.
// The enrichment budget in metrics.go splits its per-group bounds per source
// and counts what it drops; the writer-side capMetricSeries in report.go is
// the outer backstop, so a flood can only ever render a bounded head plus
// counted summaries, never an unbounded list (issues #341, #344).
func TestProcessCapsMetricSeriesLines(t *testing.T) {
	const flood = 40
	// The per-source tail path is only exercised while a source returns more
	// series than maxMetricSeriesPerSource; a fixture below that share would
	// let the expectations adapt symbolically and go vacuously green.
	if flood <= maxMetricSeriesPerSource {
		t.Fatalf("flood fixture %d must exceed the per-source share %d", flood, maxMetricSeriesPerSource)
	}
	results := make([]queryResult, flood)
	for i := range results {
		results[i] = queryResult{
			Metric: map[string]string{"namespace": "busy", "pod": fmt.Sprintf("app-%d", i), "container": "main"},
			Values: [][]interface{}{{float64(1000), "1"}},
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/rules" {
			json.NewEncoder(w).Encode(rulesResponse{
				Status: "success",
				Data: rulesData{Groups: []ruleGroup{{Rules: []ruleEntry{
					{Name: "HighMemory", Type: "alert", Query: `container_memory_working_set_bytes{namespace="busy"}`},
				}}}},
			})
			return
		}
		json.NewEncoder(w).Encode(queryRangeResponse{
			Status: "success",
			Data:   queryRangeData{ResultType: "matrix", Result: results},
		})
	}))
	defer srv.Close()

	// blockLines returns the "- " lines inside the fenced METRICS block whose
	// header contains marker, or nil when no such block rendered.
	blockLines := func(evidence, marker string) []string {
		i := strings.Index(evidence, marker)
		if i < 0 {
			return nil
		}
		end := strings.Index(evidence[i:], untrustedEnd)
		if end < 0 {
			return nil
		}
		var lines []string
		for _, l := range strings.Split(evidence[i:i+end], "\n") {
			if strings.HasPrefix(l, "- ") {
				lines = append(lines, l)
			}
		}
		return lines
	}

	cases := []struct {
		name   string
		labels map[string]string
		// wantSubjectSeries/wantContextSeries pin the composed render: the
		// number of series lines the enrichment budget keeps, followed by the
		// exact counted summary lines in *Tails. 0 series means the block
		// must not render. The total must stay within the writer-side cap.
		wantSubjectSeries int
		subjectTails      []string
		wantContextSeries int
		contextTails      []string
	}{
		{
			// No pod label: the rule expression (1 query) and the three fixed
			// context metrics all land in context, 4 sources × 40 series each.
			// Round-robin gives each source its per-source share, and each
			// flooded source keeps one counted tail line in source order.
			name:              "namespace-wide flood caps context",
			labels:            map[string]string{"alertname": "HighMemory", "namespace": "busy"},
			wantSubjectSeries: 0,
			wantContextSeries: 4 * maxMetricSeriesPerSource,
			contextTails: []string{
				fmt.Sprintf("- ...and %d more series for HighMemory", flood-maxMetricSeriesPerSource),
				fmt.Sprintf("- ...and %d more series for container_restarts", flood-maxMetricSeriesPerSource),
				fmt.Sprintf("- ...and %d more series for memory_working_set", flood-maxMetricSeriesPerSource),
				fmt.Sprintf("- ...and %d more series for cpu_throttle_ratio", flood-maxMetricSeriesPerSource),
			},
		},
		{
			// Pod label present: the three fixed context metrics are
			// subject-bounded and land in subject (3 × flood); the rule
			// expression result stays context (1 × flood). The subject list
			// cap binds before the per-source share does: it reserves one
			// slot for its trailing count and keeps the rest round-robin.
			name:              "pod-scoped flood caps both tiers",
			labels:            map[string]string{"alertname": "HighMemory", "namespace": "busy", "pod": "app-0"},
			wantSubjectSeries: maxSubjectMetricSeries - 1,
			subjectTails: []string{
				fmt.Sprintf("- ...and %d more series", 3*flood-(maxSubjectMetricSeries-1)),
			},
			wantContextSeries: maxMetricSeriesPerSource,
			contextTails: []string{
				fmt.Sprintf("- ...and %d more series for HighMemory", flood-maxMetricSeriesPerSource),
			},
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			hist, err := NewHistory(t.TempDir()+"/history.json", time.Hour)
			if err != nil {
				t.Fatalf("NewHistory: %v", err)
			}
			var cfg Config
			seen := recent{max: 20}
			prom := &Prometheus{url: srv.URL, hc: http.DefaultClient}
			process(context.Background(), &cfg, []Alert{{Fingerprint: "flood", Labels: tt.labels}}, nil, hist, &seen, prom)

			recs := seen.snapshot()
			if len(recs) != 1 {
				t.Fatalf("digests recorded = %d, want 1", len(recs))
			}
			ev := recs[0].Evidence

			check := func(marker string, want int, tails []string, limit int) {
				lines := blockLines(ev, marker)
				if want == 0 {
					if lines != nil {
						t.Errorf("metrics block %q rendered %d lines, want none:\n%s", marker, len(lines), strings.Join(lines, "\n"))
					}
					return
				}
				if len(lines) > limit {
					t.Errorf("metrics block %q rendered %d lines, over the writer-side cap %d:\n%s", marker, len(lines), limit, strings.Join(lines, "\n"))
				}
				if len(lines) != want+len(tails) {
					t.Fatalf("metrics block %q rendered %d lines, want %d series plus %d counted summaries:\n%s", marker, len(lines), want, len(tails), strings.Join(lines, "\n"))
				}
				for i, wantTail := range tails {
					if got := lines[want+i]; got != wantTail {
						t.Errorf("summary line %d = %q, want %q", i, got, wantTail)
					}
				}
			}
			check("METRICS (queried from metrics backend for the resolved subject", tt.wantSubjectSeries, tt.subjectTails, maxSubjectMetricSeries)
			check("METRICS (queried from metrics backend for the namespace", tt.wantContextSeries, tt.contextTails, maxContextMetricSeries)
		})
	}
}

// TestProcessReadsEachNamespaceOncePerFlush drives a whole flush whose two
// groups share one namespace — namespace grouping only fuses alerts whose
// windows overlap, so two windows keep two groups — and pins the apiserver
// cost: node attribution and both enrichments read the namespace's pod list,
// and both read the node list, but the flush must issue each read once, not
// once per group (issue #374).
func TestProcessReadsEachNamespaceOncePerFlush(t *testing.T) {
	var podHits, nodeHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces/ns-a/pods":
			atomic.AddInt32(&podHits, 1)
			_, _ = io.WriteString(w, `{"items":[`+
				`{"metadata":{"name":"p1","namespace":"ns-a"},"spec":{"nodeName":"worker-1"}},`+
				`{"metadata":{"name":"p2","namespace":"ns-a"},"spec":{"nodeName":"worker-2"}}]}`)
		case "/api/v1/nodes":
			atomic.AddInt32(&nodeHits, 1)
			_, _ = io.WriteString(w, `{"items":[]}`)
		default:
			_, _ = io.WriteString(w, `{"items":[]}`)
		}
	}))
	defer srv.Close()

	hist, err := NewHistory(t.TempDir()+"/history.json", time.Hour)
	if err != nil {
		t.Fatalf("NewHistory: %v", err)
	}
	var cfg Config
	seen := recent{max: 20}
	now := time.Now()
	alerts := []Alert{
		{Status: "firing", Fingerprint: "fp-old", StartsAt: now.Add(-2 * time.Hour), EndsAt: now.Add(-time.Hour),
			Labels: map[string]string{"alertname": "Alpha", "namespace": "ns-a", "pod": "p1"}},
		{Status: "firing", Fingerprint: "fp-new", StartsAt: now.Add(-10 * time.Minute),
			Labels: map[string]string{"alertname": "Beta", "namespace": "ns-a", "pod": "p2"}},
	}
	process(context.Background(), &cfg, alerts, &kube{hc: srv.Client(), base: srv.URL}, hist, &seen, nil)

	recs := seen.snapshot()
	if len(recs) != 2 {
		t.Fatalf("digests recorded = %d, want 2 groups sharing the namespace", len(recs))
	}
	if got := atomic.LoadInt32(&podHits); got != 1 {
		t.Errorf("namespace pod list read %d times, want 1 per flush", got)
	}
	if got := atomic.LoadInt32(&nodeHits); got != 1 {
		t.Errorf("node list read %d times, want 1 per flush", got)
	}
}

// prArmTriage is the model verdict the PR-arm tests use: fix_location=git
// with confidence=high makes a group both actionable and eligible for the
// PR write arm.
const prArmTriage = `{"narrative":"The web deployment cannot start.","fix_location":"git","what_to_change":"apps/web/deploy.yaml","confidence":"high"}`

// prArmModelServer answers every model call with prArmTriage, so the groups
// under test reach the PR arm instead of being skipped as ineligible.
func prArmModelServer(t *testing.T) *httptest.Server {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"choices": []any{map[string]any{"message": map[string]string{"content": prArmTriage}}},
	})
	if err != nil {
		t.Fatalf("marshal model reply: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// prArmConfig wires a Config to the local sinks the PR-arm tests drive.
func prArmConfig(discordURL, modelURL string) *Config {
	return &Config{
		DiscordURL:     discordURL,
		GitHubRepo:     "owner/repo",
		GitHubToken:    "tok",
		GitHubPR:       &PRConfig{OptIn: true, Allowlist: []string{"apps/web"}, DailyCap: 5},
		LiteLLMURL:     modelURL,
		LiteLLMKey:     "test-key",
		Model:          "m",
		APIFormat:      "openai",
		NarrateTimeout: 5 * time.Second,
	}
}

// digestSink records the digests a fake Discord endpoint received, in order.
type digestSink struct {
	mu       sync.Mutex
	titles   []string
	severity []string
}

func (s *digestSink) add(title, severity string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.titles = append(s.titles, title)
	s.severity = append(s.severity, severity)
}

func (s *digestSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.severity)
}

func (s *digestSink) snapshot() (titles, severities []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.titles...), append([]string(nil), s.severity...)
}

// footerSeverity pulls the severity out of a digest footer
// ("key · severity · seen"), ignoring a cluster prefix.
func footerSeverity(footer string) string {
	for _, part := range strings.Split(footer, "·") {
		switch strings.TrimSpace(part) {
		case "critical", "warning", "info":
			return strings.TrimSpace(part)
		}
	}
	return ""
}

// TestProcessPRArmDoesNotDelayDigests is the regression test for issue #418:
// the opt-in PR write arm must never sit on the digest critical path. The
// forge's PR endpoint stalls here, and the assertion is the state of the
// digest channel at the moment the PR request arrived — both digests must
// already be out, critical first. A PR write inline in Deliver would arrive
// after the first digest only.
func TestProcessPRArmDoesNotDelayDigests(t *testing.T) {
	modelSrv := prArmModelServer(t)

	digests := &digestSink{}
	discordSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Embeds []discordEmbed `json:"embeds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		title, severity := "", ""
		if len(body.Embeds) > 0 {
			title = body.Embeds[0].Title
			severity = footerSeverity(body.Embeds[0].Footer.Text)
		}
		digests.add(title, severity)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(discordSrv.Close)

	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	pullSeen := make(chan struct{}, 1)
	var (
		mu             sync.Mutex
		pullHits       int
		digestAtPull   int
		titleAtPull    []string
		severityAtPull []string
	)
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/pulls") {
			mu.Lock()
			pullHits++
			if pullHits == 1 {
				digestAtPull = digests.count()
				titleAtPull, severityAtPull = digests.snapshot()
			}
			mu.Unlock()
			select {
			case pullSeen <- struct{}{}:
			default:
			}
			<-release
			http.Error(w, "stalled", http.StatusInternalServerError)
			return
		}
		// Every other path fails fast, so the issue mirror inside Deliver
		// errors out and its error is swallowed there.
		http.Error(w, "forge refused", http.StatusInternalServerError)
	}))
	t.Cleanup(ghSrv.Close)
	// Cleanups run LIFO, so the stalled handler is released before the
	// server it is parked on is closed.
	t.Cleanup(unblock)

	orig := newGitHubClient
	t.Cleanup(func() { newGitHubClient = orig })
	newGitHubClient = func(*Config) *gitHubClient {
		return &gitHubClient{token: "tok", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	}

	cfg := prArmConfig(discordSrv.URL, modelSrv.URL)
	hist, err := NewHistory(t.TempDir()+"/history.json", time.Hour)
	if err != nil {
		t.Fatalf("NewHistory: %v", err)
	}
	now := time.Now()
	alerts := []Alert{
		{Status: "firing", Fingerprint: "fp-critical", StartsAt: now.Add(-5 * time.Minute),
			Labels: map[string]string{"alertname": "WebDown", "namespace": "apps", "severity": "critical"}},
		{Status: "firing", Fingerprint: "fp-warning", StartsAt: now.Add(-5 * time.Minute),
			Labels: map[string]string{"alertname": "DiskFilling", "namespace": "db", "severity": "warning"}},
	}

	pending := process(context.Background(), cfg, alerts, nil, hist, &recent{}, nil)
	if len(pending) != 2 {
		t.Fatalf("delivered reports = %d, want 2", len(pending))
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		deliverPulls(context.Background(), cfg, pending)
	}()

	select {
	case <-pullSeen:
	case <-time.After(10 * time.Second):
		t.Fatalf("the PR arm never reached the forge")
	}

	mu.Lock()
	gotCount, gotTitles, gotSeverity := digestAtPull, titleAtPull, severityAtPull
	mu.Unlock()
	if gotCount != 2 {
		t.Fatalf("digests posted when the PR request arrived = %d, want 2: the PR arm delayed a digest", gotCount)
	}
	if len(gotSeverity) != 2 || gotSeverity[0] != "critical" || gotSeverity[1] != "warning" {
		t.Fatalf("digest severities = %v, want [critical warning]", gotSeverity)
	}
	if len(gotTitles) != 2 || !strings.Contains(gotTitles[0], "WebDown") || !strings.Contains(gotTitles[1], "DiskFilling") {
		t.Fatalf("digest titles = %v, want the critical alert first", gotTitles)
	}

	unblock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the PR arm did not return after the stall was released")
	}
}

// TestPRArmSkipsGroupWhoseDigestFailed pins the eligibility rule: only a
// group whose digest was delivered may reach the PR arm, so a digest the
// operator never received cannot produce a pull request.
func TestPRArmSkipsGroupWhoseDigestFailed(t *testing.T) {
	modelSrv := prArmModelServer(t)

	discordSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "channel refused", http.StatusInternalServerError)
	}))
	t.Cleanup(discordSrv.Close)

	var mu sync.Mutex
	pullHits := 0
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/pulls") {
			mu.Lock()
			pullHits++
			mu.Unlock()
		}
		http.Error(w, "forge refused", http.StatusInternalServerError)
	}))
	t.Cleanup(ghSrv.Close)

	orig := newGitHubClient
	t.Cleanup(func() { newGitHubClient = orig })
	newGitHubClient = func(*Config) *gitHubClient {
		return &gitHubClient{token: "tok", repo: "owner/repo", hc: ghSrv.Client(), apiURL: ghSrv.URL}
	}

	cfg := prArmConfig(discordSrv.URL, modelSrv.URL)
	hist, err := NewHistory(t.TempDir()+"/history.json", time.Hour)
	if err != nil {
		t.Fatalf("NewHistory: %v", err)
	}
	alerts := []Alert{{Status: "firing", Fingerprint: "fp-failed", StartsAt: time.Now().Add(-time.Minute),
		Labels: map[string]string{"alertname": "WebDown", "namespace": "apps", "severity": "critical"}}}

	pending := process(context.Background(), cfg, alerts, nil, hist, &recent{}, nil)
	if len(pending) != 0 {
		t.Fatalf("reports handed to the PR arm = %d, want 0 when the digest failed", len(pending))
	}
	deliverPulls(context.Background(), cfg, pending)

	mu.Lock()
	hits := pullHits
	mu.Unlock()
	if hits != 0 {
		t.Fatalf("the PR arm made %d pull request(s) for a group whose digest failed", hits)
	}
}

// prArmEligibleReport builds a Report the PR write arm will act on without
// running the whole pipeline: fix_location=git with confidence=high clears
// prEligible, and the path sits under prArmConfig's allowlist, so deliverPull
// reaches the forge's open-PR scan. sig only needs to be distinct per caller.
func prArmEligibleReport(cfg *Config, sig string) Report {
	return Report{
		Cfg: cfg,
		Group: Group{
			Key:     sig,
			Cluster: "default",
			Alerts: []Alert{{Status: "firing", Fingerprint: "fp-" + sig,
				Labels: map[string]string{"alertname": "WebDown", "namespace": "apps", "severity": "critical"}}},
		},
		Triage: Triage{
			Narrative:    "The web deployment cannot start.",
			FixLocation:  "git",
			WhatToChange: "apps/web/deploy.yaml",
			Confidence:   "high",
		},
	}
}

// prArmForge is a fake forge for the PR write arm. Its first /pulls request
// signals firstSeen, optionally records how many digests were already out into
// seen, then stalls on a gate — mirroring a wedged forge; later PR writes are
// served at once. It tracks the peak number of /pulls requests in flight so a
// test can prove the arm never writes to the forge concurrently. digests and
// seen may be nil when a test only cares about serialization.
type prArmForge struct {
	srv       *httptest.Server
	digests   *digestSink
	seen      chan int
	gate      chan struct{}
	firstSeen chan struct{}
	once      sync.Once
	mu        sync.Mutex
	hits      int
	inFlight  int
	maxFlight int
}

func newPRArmForge(t *testing.T, digests *digestSink, seen chan int) *prArmForge {
	t.Helper()
	f := &prArmForge{
		digests:   digests,
		seen:      seen,
		gate:      make(chan struct{}),
		firstSeen: make(chan struct{}, 1),
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/pulls") {
			http.Error(w, "forge refused", http.StatusInternalServerError)
			return
		}
		f.mu.Lock()
		f.hits++
		f.inFlight++
		if f.inFlight > f.maxFlight {
			f.maxFlight = f.inFlight
		}
		first := f.hits == 1
		f.mu.Unlock()
		if first {
			if f.digests != nil && f.seen != nil {
				f.seen <- f.digests.count()
			}
			select {
			case f.firstSeen <- struct{}{}:
			default:
			}
			<-f.gate
		}
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
		http.Error(w, "forge refused", http.StatusInternalServerError)
	}))
	t.Cleanup(f.srv.Close)
	t.Cleanup(f.unblock)
	return f
}

func (f *prArmForge) unblock() { f.once.Do(func() { close(f.gate) }) }

func (f *prArmForge) peak() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxFlight
}

func (f *prArmForge) pullHits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

// stubPRArmForge points newGitHubClient at a fake forge for the duration of
// the test.
func stubPRArmForge(t *testing.T, srv *httptest.Server) {
	t.Helper()
	orig := newGitHubClient
	t.Cleanup(func() { newGitHubClient = orig })
	newGitHubClient = func(*Config) *gitHubClient {
		return &gitHubClient{token: "tok", repo: "owner/repo", hc: srv.Client(), apiURL: srv.URL}
	}
}

// prArmDigestServer is a fake Discord that records each digest's title and
// severity in arrival order.
func prArmDigestServer(t *testing.T) (*httptest.Server, *digestSink) {
	t.Helper()
	sink := &digestSink{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Embeds []discordEmbed `json:"embeds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		title, severity := "", ""
		if len(body.Embeds) > 0 {
			title = body.Embeds[0].Title
			severity = footerSeverity(body.Embeds[0].Footer.Text)
		}
		sink.add(title, severity)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, sink
}

// TestPRArmSlotSerializesConcurrentWriters pins prArmSlot's mutual exclusion:
// two deliverPulls callers overlapping in time must never have two PR writes
// in flight at the forge at once. The first writer stalls on the forge while
// holding the slot; the second waits for the slot; only when the stall lifts
// does the second reach the forge, alone.
func TestPRArmSlotSerializesConcurrentWriters(t *testing.T) {
	forge := newPRArmForge(t, nil, nil)
	stubPRArmForge(t, forge.srv)

	cfg := prArmConfig("", "")
	r1 := prArmEligibleReport(cfg, "sig-one")
	r2 := prArmEligibleReport(cfg, "sig-two")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		deliverPulls(context.Background(), cfg, []Report{r1})
	}()
	// r1 now holds the slot and is parked on the forge gate.
	select {
	case <-forge.firstSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("the first PR writer never reached the forge")
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		deliverPulls(context.Background(), cfg, []Report{r2})
	}()
	// Give r2 a chance to reach the slot. With the slot it blocks here; the
	// forge would otherwise see it overlap r1.
	time.Sleep(100 * time.Millisecond)
	if got := forge.pullHits(); got != 1 {
		t.Fatalf("PR requests at the forge while r1 holds the slot = %d, want 1: r2 wrote without the slot", got)
	}

	forge.unblock()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent PR writers did not finish")
	}
	if got := forge.peak(); got != 1 {
		t.Fatalf("peak concurrent PR writes at the forge = %d, want 1", got)
	}
}

// TestPRArmGivesUpOnBusySlot pins both give-up paths of the bounded slot wait
// added for the review: a caller whose wait outlives prArmWaitBudget, and one
// whose context is spent (the SIGTERM drain), must log that its reports got no
// PR and must never reach the forge. Without the bound a stalled forge would
// pile up waiting goroutines; without the log the drained groups would lose
// their PRs silently.
func TestPRArmGivesUpOnBusySlot(t *testing.T) {
	// Hold the slot so deliverPulls can only give up.
	select {
	case <-prArmSlot:
	case <-time.After(5 * time.Second):
		t.Fatal("prArmSlot was not available at the start of the test")
	}
	t.Cleanup(func() {
		select {
		case prArmSlot <- struct{}{}:
		default:
		}
	})

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	prevBudget := prArmWaitBudget
	prArmWaitBudget = 20 * time.Millisecond
	t.Cleanup(func() { prArmWaitBudget = prevBudget })

	var forgeHits int64
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&forgeHits, 1)
		http.Error(w, "forge refused", http.StatusInternalServerError)
	}))
	t.Cleanup(ghSrv.Close)
	stubPRArmForge(t, ghSrv)

	cfg := prArmConfig("", "")
	report := prArmEligibleReport(cfg, "sig-give-up")

	giveUp := func(name string, ctx context.Context) {
		t.Run(name, func(t *testing.T) {
			logBuf.Reset()
			done := make(chan struct{})
			go func() {
				defer close(done)
				deliverPulls(ctx, cfg, []Report{report})
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("deliverPulls did not give up on the busy slot")
			}
			if !strings.Contains(logBuf.String(), "got no PR") {
				t.Fatalf("expected a give-up log, got %q", logBuf.String())
			}
			if got := atomic.LoadInt64(&forgeHits); got != 0 {
				t.Fatalf("deliverPulls reached the forge %d time(s) despite the busy slot", got)
			}
		})
	}

	giveUp("wait budget", context.Background())

	spentCtx, cancel := context.WithCancel(context.Background())
	cancel()
	giveUp("context done", spentCtx)
}

// TestDrainBufferPRArmRunsAfterDigests drives the drain path's production call
// site: drainBuffer aggregates the batches' delivered reports and runs the PR
// arm once, after every digest is out. The forge stalls on the first PR write
// and records the digest channel when it arrives, so both digests must already
// be delivered — the arm cannot sit between a group and its digest.
func TestDrainBufferPRArmRunsAfterDigests(t *testing.T) {
	discordSrv, digests := prArmDigestServer(t)
	modelSrv := prArmModelServer(t)

	digestAtPull := make(chan int, 1)
	forge := newPRArmForge(t, digests, digestAtPull)
	stubPRArmForge(t, forge.srv)

	cfg := prArmConfig(discordSrv.URL, modelSrv.URL)
	hist, err := NewHistory(t.TempDir()+"/history.json", time.Hour)
	if err != nil {
		t.Fatalf("NewHistory: %v", err)
	}
	now := time.Now()
	buf := &buffer{max: 100}
	buf.add([]Alert{
		{Status: "firing", Fingerprint: "fp-critical", StartsAt: now.Add(-5 * time.Minute),
			Labels: map[string]string{"alertname": "WebDown", "namespace": "apps", "severity": "critical"}},
		{Status: "firing", Fingerprint: "fp-warning", StartsAt: now.Add(-5 * time.Minute),
			Labels: map[string]string{"alertname": "DiskFilling", "namespace": "db", "severity": "warning"}},
	})

	drainedCh := make(chan int, 1)
	go func() {
		drainedCh <- drainBuffer(context.Background(), cfg, buf, nil, hist, &recent{max: 20}, nil)
	}()

	select {
	case got := <-digestAtPull:
		if got != 2 {
			t.Fatalf("digests posted when the PR request arrived = %d, want 2: drainBuffer's PR arm delayed a digest", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the PR arm never reached the forge via drainBuffer")
	}

	forge.unblock()
	select {
	case drained := <-drainedCh:
		if drained != 2 {
			t.Fatalf("drainBuffer drained %d alerts, want 2", drained)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("drainBuffer did not return after the stall was released")
	}
}

// TestRunFlushLoopPRArmRunsAfterDigests drives the flush loop's production
// call site: runFlushLoop hands each batch's delivered reports to a background
// deliverPulls. The forge stalls on the first PR write and records the digest
// channel when it arrives, so both digests must already be out — the arm runs
// off the digest path, not inline in it.
func TestRunFlushLoopPRArmRunsAfterDigests(t *testing.T) {
	discordSrv, digests := prArmDigestServer(t)
	modelSrv := prArmModelServer(t)

	digestAtPull := make(chan int, 1)
	forge := newPRArmForge(t, digests, digestAtPull)
	stubPRArmForge(t, forge.srv)

	cfg := prArmConfig(discordSrv.URL, modelSrv.URL)
	cfg.FlushDelay = 20 * time.Millisecond
	cfg.MaxWindow = time.Second
	hist, err := NewHistory(t.TempDir()+"/history.json", time.Hour)
	if err != nil {
		t.Fatalf("NewHistory: %v", err)
	}
	now := time.Now()
	buf := &buffer{max: 100}
	buf.add([]Alert{
		{Status: "firing", Fingerprint: "fp-critical", StartsAt: now.Add(-5 * time.Minute),
			Labels: map[string]string{"alertname": "WebDown", "namespace": "apps", "severity": "critical"}},
		{Status: "firing", Fingerprint: "fp-warning", StartsAt: now.Add(-5 * time.Minute),
			Labels: map[string]string{"alertname": "DiskFilling", "namespace": "db", "severity": "warning"}},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := &recent{max: 20}
	done := make(chan struct{})
	go func() {
		runFlushLoop(ctx, cfg, buf, nil, hist, seen, nil)
		close(done)
	}()

	select {
	case got := <-digestAtPull:
		if got != 2 {
			t.Fatalf("digests posted when the PR request arrived = %d, want 2: runFlushLoop's PR arm delayed a digest", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the PR arm never reached the forge via runFlushLoop")
	}

	// Cancel the loop; the background deliverPulls is bounded by this context
	// and releases prArmSlot. Wait for the slot so its token cannot leak into
	// the next test.
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runFlushLoop did not exit after cancel")
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-prArmSlot:
			prArmSlot <- struct{}{}
			return
		case <-deadline:
			t.Fatal("the background PR arm never released prArmSlot")
		}
	}
}
