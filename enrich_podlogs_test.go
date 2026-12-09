package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestFetchPodLogs_empty(t *testing.T) {
	k := &kube{}
	got, _ := k.fetchPodLogs(context.Background(), nil, DefaultPodLogConcurrency)
	if got != nil {
		t.Errorf("expected nil for empty pods, got %v", got)
	}
	got, _ = k.fetchPodLogs(context.Background(), []podLogSpec{}, DefaultPodLogConcurrency)
	if got != nil {
		t.Errorf("expected nil for empty slice, got %v", got)
	}
}

// TestNormalizePodLogConcurrency pins the three branches of the normaliser:
// unset or non-positive falls back to the default, a positive value passes
// through unchanged, and anything over the 8-pod cap is clamped. The cap is
// the file-level invariant that a misconfiguration can never open more
// concurrent log reads than a group can name (issue #146), so it must hold
// at the function boundary and not just inside Enrich's path.
func TestNormalizePodLogConcurrency(t *testing.T) {
	tests := []struct {
		name string
		in   int
		want int
	}{
		{"negative falls back to default", -3, DefaultPodLogConcurrency},
		{"zero falls back to default", 0, DefaultPodLogConcurrency},
		{"positive one passes through", 1, 1},
		{"positive default passes through", DefaultPodLogConcurrency, DefaultPodLogConcurrency},
		{"positive seven passes through", 7, 7},
		{"eight is the upper bound, passes through", 8, 8},
		{"nine clamps to eight", 9, 8},
		{"large value clamps to eight", 1000, 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizePodLogConcurrency(tt.in); got != tt.want {
				t.Errorf("normalizePodLogConcurrency(%d) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

func TestFetchPodLogs_badKey(t *testing.T) {
	// podLogSpec has no string key to be malformed: only the namespace/name
	// pair can fail. A nil Name still produces a key, so test the empty-spec
	// path here too.
	k := &kube{}
	got, _ := k.fetchPodLogs(context.Background(), []podLogSpec{{Namespace: "ns"}}, DefaultPodLogConcurrency)
	if len(got) != 0 {
		t.Errorf("expected empty map for empty Name, got %v", got)
	}
}

func TestFetchPodLogs_noServer(t *testing.T) {
	k := &kube{base: "http://127.0.0.1:1"}
	got, _ := k.fetchPodLogs(context.Background(), []podLogSpec{{Namespace: "ns", Name: "pod"}}, DefaultPodLogConcurrency)
	if len(got) != 0 {
		t.Errorf("expected empty map when server unreachable, got %v", got)
	}
}

func TestFetchPodLogs_success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/log") {
			http.Error(w, "not found", 404)
			return
		}
		q := r.URL.Query()
		if q.Get("previous") != "true" {
			http.Error(w, "expected previous=true", 400)
			return
		}
		w.Write([]byte("line1\nline2\nline3\n"))
	}))
	defer srv.Close()

	k := &kube{base: srv.URL + "/", token: "tok", hc: http.DefaultClient}
	got, prov := k.fetchPodLogs(context.Background(), []podLogSpec{{Namespace: "ns", Name: "pod", Previous: true}}, DefaultPodLogConcurrency)
	if len(got) != 1 {
		t.Fatalf("expected 1 log, got %d", len(got))
	}
	if !strings.Contains(got["ns/pod"], "line1") {
		t.Errorf("log missing expected content: %q", got["ns/pod"])
	}
	if p := prov["ns/pod"]; p.Stream != "previous" {
		t.Errorf("provenance stream = %q, want previous", p.Stream)
	}
}

func TestFetchPodLogs_stripsSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("api_key=supersecret\nok line\n"))
	}))
	defer srv.Close()

	k := &kube{base: srv.URL + "/", token: "tok", hc: http.DefaultClient}
	got, _ := k.fetchPodLogs(context.Background(), []podLogSpec{{Namespace: "ns", Name: "pod"}}, DefaultPodLogConcurrency)
	if len(got) != 1 {
		t.Fatalf("expected 1 log, got %d", len(got))
	}
	if strings.Contains(got["ns/pod"], "supersecret") {
		t.Errorf("secret not stripped: %q", got["ns/pod"])
	}
}

func TestFetchPodLogs_capped(t *testing.T) {
	big := strings.Repeat("x\n", 100)
	var gotURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.RawQuery
		w.Write([]byte(big))
	}))
	defer srv.Close()

	k := &kube{base: srv.URL + "/", token: "tok", hc: http.DefaultClient}
	got, _ := k.fetchPodLogs(context.Background(), []podLogSpec{{Namespace: "ns", Name: "pod"}}, DefaultPodLogConcurrency)
	if len(got) != 1 {
		t.Fatalf("expected 1 log, got %d", len(got))
	}
	if !strings.Contains(gotURL, "tailLines=20") {
		t.Errorf("expected tailLines=20 in request, got: %s", gotURL)
	}
}

// Regression for #146: fetchPodLogs used to walk the capped pods strictly in
// series, so one stalled read on pod 1 held the whole flush behind 8 × the
// per-pod timeout. With the bounded per-pod semaphore the remaining reads
// overlap the stall, so the function returns in ≈ 1 round-trip + the per-pod
// timeout floor — well under 8 ×. The timing gap is what the regression
// asserts (bounded ≈ 3 batches vs serial 3 + 7); the in-flight count asserts
// the bound is in force as an upper limit.
//
// The threshold is a generous ceiling on the bounded path so a slow CI host
// under load does not flake the test. The shape — never 8 × the per-pod
// timeout — is what the regression is meant to lock in.
func TestFetchPodLogsStalledPodDoesNotSerialise(t *testing.T) {
	const (
		cost = 200 * time.Millisecond // each healthy per-pod read's cost
		// Bounded dispatch: the stall (cost * 3 = the http.Client
		// timeout) overlaps with the other reads, so the total is ≈
		// one timeout + three batches of cost ≈ 4 × cost in practice.
		// Serial dispatch: the stall (one per-pod timeout) plus every
		// read behind it ≈ (3 + 7) × cost. The threshold sits at
		// 8 × cost, comfortably above the bounded shape and well
		// below the serial one.
		threshold = 8 * cost
	)

	var inFlight, maxInFlight atomic.Int32
	stall := make(chan struct{})

	// Track the peak number of concurrently in-flight log reads, including
	// the stalled one.
	updateMax := func() {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/log") {
			http.NotFound(w, r)
			return
		}
		defer inFlight.Add(-1)
		updateMax()
		if strings.Contains(r.URL.Path, "/pods/p1/log") {
			// The stalled read: blocks until the test closes the channel
			// on the way out.
			<-stall
			return
		}
		// A healthy read costs one round-trip, so the serial walk pays it
		// per pod.
		time.Sleep(cost)
		w.Write([]byte("ok\n"))
	}))
	defer srv.Close()

	k := &kube{base: srv.URL, token: "tok", hc: &http.Client{Timeout: cost * 3}}
	pods := []podLogSpec{
		{Namespace: "ns", Name: "p1"},
		{Namespace: "ns", Name: "p2"},
		{Namespace: "ns", Name: "p3"},
		{Namespace: "ns", Name: "p4"},
		{Namespace: "ns", Name: "p5"},
		{Namespace: "ns", Name: "p6"},
		{Namespace: "ns", Name: "p7"},
		{Namespace: "ns", Name: "p8"},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer close(stall) // wake the stalled handler before the server tears down

	start := time.Now()
	done := make(chan map[string]string, 1)
	go func() {
		got, _ := k.fetchPodLogs(ctx, pods, DefaultPodLogConcurrency)
		done <- got
	}()

	select {
	case got := <-done:
		elapsed := time.Since(start)
		if elapsed > threshold {
			t.Fatalf("fetchPodLogs took %v, past the bounded threshold %v; the stalled pod serialised the remaining reads",
				elapsed, threshold)
		}
		// The stalled pod is absent; every other pod is present.
		if len(got) != 7 {
			t.Fatalf("expected logs for 7 healthy pods, got %d: %v", len(got), got)
		}
		if _, ok := got["ns/p1"]; ok {
			t.Errorf("stalled pod p1 must not appear in the results")
		}
	case <-time.After(threshold + 3*cost):
		t.Fatal("fetchPodLogs did not return within the bounded threshold; the stalled pod serialised the remaining reads")
	}

	// The bound must be in force: never more than 4 reads in flight at once.
	if max := maxInFlight.Load(); max > DefaultPodLogConcurrency {
		t.Errorf("more than %d reads in flight (observed %d); the per-pod bound is not in force",
			DefaultPodLogConcurrency, max)
	}
}

// TestFetchPodLogsContextCancelled verifies that fetchPodLogs also honours
// context cancellation.
func TestFetchPodLogsContextCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	k := &kube{
		base: srv.URL,
		hc:   &http.Client{Timeout: 15 * time.Second},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan map[string]string, 1)
	go func() {
		got, _ := k.fetchPodLogs(ctx, []podLogSpec{{Namespace: "ns", Name: "pod"}}, DefaultPodLogConcurrency)
		done <- got
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case got := <-done:
		if len(got) != 0 {
			t.Errorf("expected empty map after cancellation, got %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fetchPodLogs did not return promptly after context cancellation")
	}
}

// Regression for #146: fetchPodLogs used to derive its per-pod concurrency
// from a field on the shared *kube that Enrich rewrote on every call
// (k.logConcurrency = normalizePodLogConcurrency(cfg.PodLogConcurrency)).
// Under the SIGTERM shutdown path runFlushLoop's canceled process and
// drainBuffer's new process both reach Enrich on the same *kube; the
// goroutines spawned by an in-flight fetchPodLogs read k.logConcurrency
// while the other caller's goroutine writes it, racing. Concurrency is
// now passed in by value so *kube carries no writeable per-call state:
// driving fetchPodLogs from many goroutines on a single *kube must
// never produce a -race report, regardless of what concurrency value
// each caller passes.
func TestFetchPodLogsConcurrentCallersDoNotRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/log") {
			http.NotFound(w, r)
			return
		}
		// Hold the read open long enough that every caller has launched
		// its goroutines and is reading the same *kube simultaneously;
		// any write to kube state from a caller would race with the
		// reads other callers' goroutines are doing here.
		time.Sleep(50 * time.Millisecond)
		w.Write([]byte("ok\n"))
	}))
	defer srv.Close()

	k := &kube{base: srv.URL, token: "tok", hc: http.DefaultClient}

	// Many concurrent callers, each with a different per-call
	// concurrency. The buggy code stored the value on *kube, so all
	// callers would race on the same field; the fix passes it on the
	// stack so there is nothing on *kube to race on.
	const callers = 8
	pods := []podLogSpec{
		{Namespace: "ns", Name: "p1"},
		{Namespace: "ns", Name: "p2"},
		{Namespace: "ns", Name: "p3"},
		{Namespace: "ns", Name: "p4"},
		{Namespace: "ns", Name: "p5"},
		{Namespace: "ns", Name: "p6"},
		{Namespace: "ns", Name: "p7"},
		{Namespace: "ns", Name: "p8"},
	}
	done := make(chan struct{}, callers)
	for i := 0; i < callers; i++ {
		concurrency := i%DefaultPodLogConcurrency + 1
		go func(c int) {
			defer func() { done <- struct{}{} }()
			got, _ := k.fetchPodLogs(context.Background(), pods, c)
			if len(got) != len(pods) {
				t.Errorf("caller concurrency=%d: expected %d logs, got %d", c, len(pods), len(got))
			}
		}(concurrency)
	}
	deadline := time.After(5 * time.Second)
	for i := 0; i < callers; i++ {
		select {
		case <-done:
		case <-deadline:
			t.Fatalf("fetchPodLogs did not return from caller %d within deadline", i)
		}
	}
}

// Issue #384: the byte cap used to cut with no marker, so a log truncated
// mid-line reached the model as if it were the whole tail. The marker leads the
// body because the cap drops the oldest bytes, not the newest.
func TestCapLogBody(t *testing.T) {
	const marker = logTruncationMarker

	t.Run("under cap unchanged no marker", func(t *testing.T) {
		in := []byte("line one\nline two\n")
		got := capLogBody(in, false, true)
		if got != "line one\nline two" {
			t.Errorf("capLogBody = %q, want trimmed input", got)
		}
	})

	t.Run("exactly at cap no marker", func(t *testing.T) {
		in := []byte(strings.Repeat("x", podLogByteCap))
		got := capLogBody(in, false, true)
		if strings.Contains(got, marker) {
			t.Errorf("a body that lost no bytes must not carry the marker: %q", got[len(got)-40:])
		}
	})

	t.Run("over cap keeps the newest line", func(t *testing.T) {
		body := ""
		for i := 0; len(body) < 3*podLogByteCap; i++ {
			body += fmt.Sprintf("log line %d payload\n", i)
		}
		got := capLogBody([]byte(body), true, false)
		if !strings.HasPrefix(got, marker) {
			t.Errorf("truncated body lacks the leading marker: %q", got[:60])
		}
		if len(got) > podLogByteCap {
			t.Errorf("marker pushed the body past the cap: %d bytes", len(got))
		}
		if strings.Contains(got, "log line 0 payload") {
			t.Errorf("cap kept the oldest line instead of the newest: %q", got[:40])
		}
		trimmed := strings.TrimSuffix(body, "\n")
		last := trimmed[strings.LastIndexByte(trimmed, '\n')+1:]
		if !strings.HasSuffix(got, last) {
			t.Errorf("newest line %q is not the last thing the model reads: %q", last, got[len(got)-40:])
		}
	})

	t.Run("cut drops a partial leading line", func(t *testing.T) {
		window := podLogByteCap - len(marker)
		// The newest `window` bytes begin mid-line: 20 bytes of a long line with
		// no newline, then full lines ending in the newest line. That 20-byte
		// partial must be dropped so the kept tail starts on a full line.
		partial := strings.Repeat("z", 20)
		tail := "newest event happened\n"
		gap := window - len(partial) - 1 - len(tail)
		body := "DROP" + partial + "\n" + strings.Repeat("k", gap-1) + "\n" + tail
		got := capLogBody([]byte(body), true, false)
		kept := strings.TrimPrefix(got, marker)
		if strings.Contains(kept, "z") {
			t.Errorf("the partial leading line survived the cut: %q", kept[:40])
		}
		if !strings.HasSuffix(kept, "newest event happened") {
			t.Errorf("kept tail lost the newest line: %q", kept[len(kept)-40:])
		}
		if !utf8.ValidString(got) {
			t.Errorf("cut is not valid UTF-8")
		}
	})

	t.Run("single oversized line keeps the budget", func(t *testing.T) {
		// Cutting at the last newline when there is only one would collapse
		// the evidence to nothing, so the rune-boundary fallback must hold.
		got := capLogBody([]byte(strings.Repeat("ø", 4*podLogByteCap)), true, false)
		if !strings.HasPrefix(got, marker) {
			t.Errorf("oversized single line lacks the marker")
		}
		if len(got) < podLogByteCap/2 {
			t.Errorf("cut collapsed the body to %d bytes", len(got))
		}
		if !utf8.ValidString(got) {
			t.Errorf("cut split a multi-byte rune")
		}
	})

	t.Run("mid-rune cut stays valid UTF-8", func(t *testing.T) {
		window := podLogByteCap - len(marker)
		in := []byte(strings.Repeat("a", window-1) + strings.Repeat("é", 100))
		got := capLogBody(in, true, false)
		if !utf8.ValidString(got) {
			t.Errorf("truncated body is not valid UTF-8")
		}
		if strings.ContainsRune(got, utf8.RuneError) {
			t.Errorf("truncated body carries a replacement rune")
		}
	})

	t.Run("secrets in the newest bytes are stripped", func(t *testing.T) {
		in := []byte(strings.Repeat("x", 3*podLogByteCap) + "\napi_key=supersecret\n")
		got := capLogBody(in, true, false)
		if strings.Contains(got, "supersecret") {
			t.Errorf("secret in the kept tail survived redaction: %q", got[len(got)-60:])
		}
	})

	t.Run("redaction growth stays inside the cap", func(t *testing.T) {
		// Quoted-JSON secrets keep their key, so [REDACTED] lengthens
		// every match; cutting before redaction could push past the cap.
		line := "\"password\":\"a\"\n"
		body := strings.Repeat(line, 3*podLogByteCap/len(line)+1)
		got := capLogBody([]byte(body), true, false)
		if len(got) > podLogByteCap {
			t.Errorf("redaction pushed the truncated body to %d bytes, cap %d", len(got), podLogByteCap)
		}
		if !strings.HasPrefix(got, marker) {
			t.Errorf("truncated body lacks the marker: %q", got[:60])
		}
		if strings.Contains(got, `"password":"a"`) {
			t.Errorf("secret value survived redaction: %q", got[:60])
		}
	})
}

// Issue #401: the byte cap kept the front of the tail, so a crash loop's fatal
// last line — the reason the pod died — was the first thing dropped. The cap
// must keep the newest bytes, and the fatal line must be the last thing the
// model reads (the truncation marker now leads the body).
func TestCapLogBodyKeepsNewestBytes(t *testing.T) {
	body := "OLDEST LINE the head of the tail\n" +
		strings.Repeat("routine chatter line\n", 2000) +
		"fatal: container OOMKilled, exit code 137\n"
	got := capLogBody([]byte(body), true, false)
	if !strings.HasPrefix(got, logTruncationMarker) {
		t.Fatalf("truncated body lacks the leading marker: %q", got[:40])
	}
	if len(got) > podLogByteCap {
		t.Errorf("kept body exceeds cap: %d bytes", len(got))
	}
	if !strings.HasSuffix(got, "fatal: container OOMKilled, exit code 137") {
		t.Errorf("cap dropped the fatal last line: tail=%q", got[len(got)-60:])
	}
	if strings.Contains(got, "OLDEST LINE") {
		t.Errorf("cap kept the oldest bytes instead of the newest: head=%q", got[:60])
	}
}

// readCapped reports whether the kept window opens on a line boundary, so
// capLogBody can tell a partial first line from a whole one before redaction.
func TestReadCappedWholeFront(t *testing.T) {
	t.Run("short body is whole and untruncated", func(t *testing.T) {
		data, more, whole, err := readCapped(strings.NewReader("a\nb\n"), 100)
		if err != nil {
			t.Fatalf("readCapped: %v", err)
		}
		if more || !whole || string(data) != "a\nb\n" {
			t.Errorf("got more=%v whole=%v data=%q", more, whole, data)
		}
	})
	t.Run("window front on a line boundary", func(t *testing.T) {
		body := strings.Repeat("a", 200) + "\n" + strings.Repeat("b", 100)
		data, more, whole, err := readCapped(strings.NewReader(body), 100)
		if err != nil {
			t.Fatalf("readCapped: %v", err)
		}
		if !more || !whole {
			t.Fatalf("more=%v whole=%v, want true/true", more, whole)
		}
		if string(data) != strings.Repeat("b", 100) {
			t.Errorf("window = %q, want the newest 100 bytes", data)
		}
	})
	t.Run("window front mid-line", func(t *testing.T) {
		_, more, whole, err := readCapped(strings.NewReader(strings.Repeat("b", 101)), 100)
		if err != nil {
			t.Fatalf("readCapped: %v", err)
		}
		if !more || whole {
			t.Errorf("more=%v whole=%v, want true/false", more, whole)
		}
	})
}

// When the window's front edge lands exactly on a line boundary the first line
// is whole: it must be kept (its evidence survives) and redaction must still
// see it complete. Dropping it unconditionally, as the first fix did, loses a
// whole line for no security reason.
func TestCapLogBodyWholeFrontKeepsFirstLine(t *testing.T) {
	first := "token=FrontFakeValue9" + strings.Repeat("k", 200) + " kept evidence\n"
	window := first + strings.Repeat("b", podLogByteCap-len(first))
	if len(window) != podLogByteCap {
		t.Fatalf("fixture window = %d bytes, want %d", len(window), podLogByteCap)
	}
	body := strings.Repeat("a", 200) + "\n" + window
	data, more, whole, err := readCapped(strings.NewReader(body), podLogByteCap)
	if err != nil {
		t.Fatalf("readCapped: %v", err)
	}
	if !more {
		t.Fatalf("fixture did not exercise the window")
	}
	if !whole {
		t.Fatalf("fixture: front edge not on a line boundary")
	}
	got := capLogBody(data, more, whole)
	if !strings.HasPrefix(got, logTruncationMarker) {
		t.Errorf("truncated body lacks the leading marker: %q", got[:40])
	}
	if strings.Contains(got, "FrontFakeValue9") {
		t.Errorf("secret on the whole first line leaked unredacted: %q", got[:60])
	}
	if !strings.Contains(got, "kept evidence") {
		t.Errorf("complete first line dropped though the front edge was a boundary: %q", got[:60])
	}
	if len(got) > podLogByteCap {
		t.Errorf("kept body exceeds cap: %d bytes", len(got))
	}
	if !utf8.ValidString(got) {
		t.Errorf("kept body is not valid UTF-8")
	}
}

// The window slide cuts before redaction, so a credential straddling the
// window's front edge arrives with its keyword already dropped and no longer
// matchable. The kept tail must never carry such a plaintext value.
func TestCapLogBodyStraddlingSecretAtWindowEdge(t *testing.T) {
	// "password=" split four bytes in: the keyword lost, the value kept.
	// The bytes behind the cut must fill the window exactly, so the front
	// edge lands mid-keyword rather than safely inside the padding.
	straddle := func(t *testing.T, suffix string) string {
		t.Helper()
		markerTail := "StraddleFakeValue9"
		value := strings.Repeat("f", podLogByteCap-len("word=")-len(markerTail)-len(suffix)) + markerTail
		body := strings.Repeat("m", 100) + "pass" + "word=" + value + suffix
		if off := len(body) - podLogByteCap - 104; off != 0 {
			t.Fatalf("front edge landed %d bytes off the keyword, fixture broken", off)
		}
		return body
	}

	chain := func(t *testing.T, body string) string {
		t.Helper()
		data, more, whole, err := readCapped(strings.NewReader(body), podLogByteCap)
		if err != nil {
			t.Fatalf("readCapped: %v", err)
		}
		if !more {
			t.Fatalf("body of %d bytes did not exercise the window", len(body))
		}
		return capLogBody(data, more, whole)
	}

	t.Run("straddle before a full line keeps the line not the secret", func(t *testing.T) {
		got := chain(t, straddle(t, "\nnewest line\n"))
		if strings.Contains(got, "StraddleFakeValue9") {
			t.Errorf("credential straddling the window edge leaked unredacted: %q", got[:80])
		}
		if !strings.Contains(got, "newest line") {
			t.Errorf("whole newest line dropped with the partial: %q", got)
		}
	})

	t.Run("secret wholly inside the window is redacted", func(t *testing.T) {
		body := strings.Repeat("routine log line\n", 4*podLogByteCap/17) + "token=TailFakeValue7\n"
		got := chain(t, body)
		if strings.Contains(got, "TailFakeValue7") {
			t.Errorf("secret inside the window survived redaction: %q", got[len(got)-60:])
		}
	})
}

// The cap is a ceiling even when the read dropped no bytes: redaction grows
// matches, so an under-cap body can still exceed podLogByteCap after stripping.
func TestCapLogBodyRedactionGrowthWithoutReaderTruncation(t *testing.T) {
	body := strings.Repeat("\"password\":\"a\"\n", podLogByteCap/15)
	if len(body) > podLogByteCap {
		t.Fatalf("fixture must start under the cap: %d bytes", len(body))
	}
	got := capLogBody([]byte(body), false, true)
	if len(got) > podLogByteCap {
		t.Errorf("redaction growth pushed the body to %d bytes, cap %d", len(got), podLogByteCap)
	}
	if !strings.HasPrefix(got, logTruncationMarker) {
		t.Errorf("a body truncated by redaction growth lacks the leading marker: %q", got[:40])
	}
	if strings.Contains(got, "\"password\":\"a\"") {
		t.Errorf("secret value survived redaction: %q", got[:60])
	}
}

func TestFetchPodLogs_truncatedMarker(t *testing.T) {
	body := ""
	for i := 0; len(body) < 2*podLogByteCap; i++ {
		body += fmt.Sprintf("container log %d\n", i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()

	k := &kube{base: srv.URL + "/", token: "tok", hc: http.DefaultClient}
	got, _ := k.fetchPodLogs(context.Background(), []podLogSpec{{Namespace: "ns", Name: "pod"}}, DefaultPodLogConcurrency)
	if len(got) != 1 {
		t.Fatalf("expected 1 log, got %d", len(got))
	}
	log := got["ns/pod"]
	if !strings.HasPrefix(log, logTruncationMarker) {
		t.Errorf("over-cap log lacks the leading truncation marker: %q", log[:60])
	}
	trimmed := strings.TrimSuffix(body, "\n")
	last := trimmed[strings.LastIndexByte(trimmed, '\n')+1:]
	if !strings.HasSuffix(log, last) {
		t.Errorf("newest line %q is not the last thing kept: %q", last, log[len(log)-60:])
	}
	if strings.Contains(log, "container log 0\n") {
		t.Errorf("oldest line survived the cap instead of the newest: %q", log[:60])
	}
	if !utf8.ValidString(log) {
		t.Errorf("truncated pod log is not valid UTF-8")
	}
}
