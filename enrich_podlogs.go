package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// podLogTail is the maximum number of lines to fetch per unhealthy pod.
const podLogTail = 20

// podLogByteCap bounds the log body kept per pod. A single line can exceed it,
// so exceeding the cap is a truncation the reader must be told about, not a
// silent fact (issue #384). When the cap bites, the newest bytes are kept: the
// reason a pod died is the last line, not the first (issue #401).
const podLogByteCap = 4096

// logTruncationMarker leads a body cut by podLogByteCap, inside the cap. The
// cap drops the oldest bytes, so the marker sits at the front to say earlier
// lines were dropped, not that the newest line — the reason the pod died — is
// incomplete. The fenced log block is quoted data, and a bare cut mid-sentence
// reads to the model as the whole story.
const logTruncationMarker = "... (log truncated)\n"

// DefaultPodLogConcurrency caps how many per-pod log GETs run at once inside
// a single fetchPodLogs call. The reads run in parallel so one stalled
// apiserver cannot serialise the remaining reads of a flush (issue #146);
// the cap keeps the blast radius bounded to what the API server should
// absorb during one Enrich. Exported so main.go can derive its envInt
// default from the same constant — bumping one without the other would
// drift silently.
const DefaultPodLogConcurrency = 4

// normalizePodLogConcurrency normalises the configured value: unset or
// non-positive falls back to the default, and it is clamped to the 8-pod cap
// so a misconfiguration can never open more concurrent log reads than a group
// can name.
func normalizePodLogConcurrency(n int) int {
	if n <= 0 {
		n = DefaultPodLogConcurrency
	}
	if n > 8 {
		n = 8
	}
	return n
}

// podLogSpec is one log fetch: the pod, the container whose log is wanted,
// and which stream. A container is named explicitly rather than left to the
// apiserver's default-container choice, so a multi-container pod is always
// logged through the container that actually failed.
type podLogSpec struct {
	Namespace string
	Name      string
	Container string
	Previous  bool
}

// podLogProvenance tells renderEvidence and Discord delivery which container
// produced the log and which stream it came from. Without this a one-shot
// Job's current log would be mislabelled "previous container tail" — the
// motivating bug of issue #128's review.
type podLogProvenance struct {
	Container string
	Stream    string // "current" or "previous"
}

// readCapped reads the whole body but keeps only its last n bytes, reporting
// whether the body was longer than n and whether the kept window starts on a
// line boundary. The bytes worth keeping when a cap bites are the newest ones —
// a crash loop's fatal line is the tail's last line — so the window slides
// rather than pinning to the front the way io.LimitReader does (issue #401).
// The buffer stays bounded to the window; the read itself cannot stop early,
// because the tail is not known until EOF. Body volume is bounded by the
// apiserver's tailLines and the shared client timeout, and a read that outlives
// it drops that one pod's log.
//
// wholeFront is true when the byte just before the window is a newline, so the
// window opens at a line start and its first line is whole. capLogBody needs
// this: it can tell a partial first line from a whole one only by that dropped
// byte, and redaction must see whole lines (issue #401 security review).
func readCapped(r io.Reader, n int) (data []byte, truncated bool, wholeFront bool, err error) {
	const chunk = 1 << 12
	buf := make([]byte, 0, n+chunk)
	tmp := make([]byte, chunk)
	more := false
	front := true
	for {
		rd, readErr := r.Read(tmp)
		if rd > 0 {
			buf = append(buf, tmp[:rd]...)
			if len(buf) > n {
				// The byte dropped off the front is the window's new
				// predecessor, so only the last slide decides wholeFront.
				front = buf[len(buf)-n-1] == '\n'
				copy(buf, buf[len(buf)-n:])
				buf = buf[:n]
				more = true
			}
		}
		if readErr == io.EOF {
			return buf, more, front, nil
		}
		if readErr != nil {
			return nil, false, false, readErr
		}
	}
}

// capLogBody redacts b and keeps the newest bytes inside podLogByteCap, with
// the truncation marker at the front inside the cap whenever any byte was
// dropped. The window's partial leading line is dropped before redaction, but
// only when the front edge cut mid-line (wholeFront false); a whole first line
// stays so redaction sees it complete and its evidence is kept. The ceiling is
// enforced after redaction, and the final cut prefers a line break costing at
// most half the budget and otherwise a UTF-8 rune boundary, so the result
// always decodes.
func capLogBody(b []byte, more bool, wholeFront bool) string {
	// A secret straddling the window's front edge has its keyword in bytes the
	// reader dropped, so redaction can no longer match it. Drop the partial
	// leading line first, so redaction only ever sees whole lines. Skip the
	// drop when wholeFront reports the edge on a line boundary: the first line
	// is complete, redaction can match it, and dropping it would lose a whole
	// line's evidence for nothing. Residual: a single line longer than the
	// window has no newline to cut on, so its kept tail sits behind a keyword
	// no redactor will ever see.
	if more && !wholeFront {
		if nl := bytes.IndexByte(b, '\n'); nl >= 0 {
			b = b[nl+1:]
		}
	}
	s := stripSecrets(string(b))
	// Redaction growth is a truncation the reader never reported, so the cap
	// is enforced again after it and the body gains the marker.
	budget := podLogByteCap
	if more {
		budget -= len(logTruncationMarker)
	}
	if len(s) > budget {
		budget = podLogByteCap - len(logTruncationMarker)
		start := len(s) - budget
		if nl := strings.IndexByte(s[start:], '\n'); nl >= 0 && nl <= budget/2 {
			start += nl + 1
		}
		s = string(trimLeadingRune([]byte(s[start:])))
		more = true
	}
	body := strings.TrimSpace(s)
	if more {
		body = logTruncationMarker + body
	}
	return body
}

// trimLeadingRune drops leading UTF-8 continuation bytes so a cap landing
// mid-rune at the front of a kept tail does not emit invalid UTF-8.
func trimLeadingRune(b []byte) []byte {
	for len(b) > 0 && b[0]&0xC0 == 0x80 {
		b = b[1:]
	}
	return b
}

// fetchPodLogs retrieves the tail of each pod's failure-evidence log. It
// returns a map keyed by "namespace/name" and a parallel provenance map
// describing the container and stream ("current"/"previous") each came
// from. The container and stream that hold the failure evidence are
// carried per-entry, so a multi-container pod is answered by the
// container that failed rather than the apiserver's default, and the
// renderer does not falsely label a current log as "previous container
// tail". A failure to fetch one pod's log is non-fatal: the rest of the
// evidence, and the digest, still ship.
//
// The per-pod GETs run under a bounded semaphore rather than strictly in
// series: one stalled apiserver on pod 1 must not serialise the remaining
// reads of a flush and hold the flush loop — and any SIGTERM drain —
// behind the worst pod times up-to-8. Bounded parallelism keeps the
// API-server-pressure trade-off the serial per-group Enrich ordering makes;
// it is a within-group cap, not a reason to fetch one log at a time
// (issue #146).
//
// The semaphore caps the number of reads in flight; one goroutine per pod
// is still spawned, and any excess sit parked inside the semaphore's
// acquire until an in-flight read releases. Acquiring the slot inside the
// goroutine (rather than on the dispatcher's stack) means a goroutine that
// never reaches its release cannot deadlock the dispatcher — the worst
// case is that goroutine leaks until ctx fires, and the others proceed
// once the cap frees up. The cap is clamped here, not just in Enrich:
// direct callers (tests, future paths) must not be able to opt out of the
// 8-pod upper bound the file-level invariant promises.
//
// concurrency is taken by value so the caller can normalise the configured
// cap once and pass it in — keeping *kube immutable across concurrent
// Enrich calls. The SIGTERM drain path runs while a canceled runFlushLoop
// process may still be unwinding; both paths share the same *kube and the
// goroutines spawned here read concurrency, so any writeable field would
// race with itself.
func (k *kube) fetchPodLogs(ctx context.Context, specs []podLogSpec, concurrency int) (map[string]string, map[string]podLogProvenance) {
	if len(specs) == 0 || k.hc == nil {
		return nil, nil
	}

	concurrency = normalizePodLogConcurrency(concurrency)

	logs := make(map[string]string)
	prov := make(map[string]podLogProvenance)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for _, spec := range specs {
		key := spec.Namespace + "/" + spec.Name
		stream := "current"
		if spec.Previous {
			stream = "previous"
		}
		query := url.Values{}
		query.Set("tailLines", strconv.Itoa(podLogTail))
		if spec.Container != "" {
			query.Set("container", spec.Container)
		}
		if spec.Previous {
			query.Set("previous", "true")
		}
		path := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?%s", spec.Namespace, spec.Name, query.Encode())

		wg.Add(1)
		go func(key, path string) {
			defer wg.Done()
			// Acquire inside the goroutine: a leaked slot here can't
			// stall the dispatcher, and the wait error path returns
			// without writing to logs so the bounded count still holds.
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			req, err := http.NewRequestWithContext(ctx, "GET", k.base+path, nil)
			if err != nil {
				return
			}
			req.Header.Set("Authorization", "Bearer "+k.bearerToken())
			resp, err := k.hc.Do(req)
			if err != nil {
				logf("enrich: pod logs (%s): %v", key, err)
				return
			}
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				return
			}
			data, more, wholeFront, err := readCapped(resp.Body, podLogByteCap)
			resp.Body.Close()
			if err != nil {
				return
			}
			// Write to the shared map under the lock: only the dispatch is
			// concurrent; the cap, secret stripping, and truncation marker are
			// per body.
			mu.Lock()
			logs[key] = capLogBody(data, more, wholeFront)
			mu.Unlock()
		}(key, path)
		// Provenance is derived from the spec, so it is recorded before
		// the read returns. If the read fails the entry is simply absent
		// from logs and the renderer never sees it.
		prov[key] = podLogProvenance{Container: spec.Container, Stream: stream}
	}
	wg.Wait()
	return logs, prov
}
