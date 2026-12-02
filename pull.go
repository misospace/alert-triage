package main

// pull.go opens pull requests for validated fix proposals (issue #36). It is
// the write arm of the proposal pipeline: propose.go computes the diff, this
// file decides whether and how to land it on GitHub. Nothing mutates upstream
// state unless every gate passes silently, because this is the point where
// being wrong stops being a suggestion.
//
// Design notes / invariants:
//
//   - Strictly opt-in.  GITHUB_PR_OPT_IN must be "true" on top of
//     GITHUB_TOKEN and GITHUB_REPO. A token that exists for issue mirroring
//     must not silently turn this on.
//   - fix_location=git AND confidence=high only — strictly tighter than the
//     proposal gate (proposalEligible also admits "partial").
//   - The group's alerts must name a memory-pressure fault (OOMKilled /
//     ContainerOOMKilled alert, or a terminated-reason label of OOMKilled);
//     Propose enforces the same gate before it touches any file content.
//   - A non-empty Propose diff that applies cleanly is a hard prerequisite for
//     any write. The committed content is the patched full file, derived by
//     applying the validated diff to the authoritative repo content, never a
//     slice of model text.
//   - One deterministic branch per group signature. A re-fire finds the open
//     PR carrying the marker and comments on it instead of opening a second.
//   - Branches always fork off the default branch HEAD; the default branch
//     itself is never written.
//   - New PRs are capped per calendar day; the counter is seeded once per
//     process-day from this arm's PRs created that day, so a restart does not
//     reset the budget. The trip is logged.
//   - Any API failure (revoked token, timeout, 4xx/5xx) is logged and degrades
//     to "proposal only". It never blocks the digest.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PRs and issues share the same signature marker so a recurrence has one
// durable identity regardless of which GitHub surface it first reaches.
const prMarker = signatureMarker

// prMarkerPrefix ends before the signature, identifying PRs authored by this arm.
const prMarkerPrefix = `<!-- alert-triage:{"sig":"`

// defaultPRDailyCap is the per-day budget for NEW PRs when
// GITHUB_PR_DAILY_CAP is unset or malformed. Deliberately small: a PR is a
// proposed code change, not a log line, so the arm stays quiet unless a human
// has raised the cap to match the incident volume.
const defaultPRDailyCap = 5

// prSeedScanBudget bounds one seed scan's share of the caller's context. The
// scan pages up to 20 API responses before the write it precedes, and both
// run on the caller's single PR-write budget; without a bound of its own a
// scan that hangs (a stalled proxy, a wedged connection) pins reconciliation
// until the caller's deadline and leaves the write no context to run in. A
// scan that outlives the budget fails like any other scan failure and
// degrades to the process-local count. Var only so tests can shrink it.
var prSeedScanBudget = 15 * time.Second

// prOpenScanBudget bounds findOpenPR's share of the caller's PR-write context:
// the recurrence scan pages up to 20 responses before the writes it gates, so
// it gets the same bound the seed scan has. Var only so tests can shrink it.
var prOpenScanBudget = 15 * time.Second

// prPatchFetchBudget bounds preparePatch's share of the caller's PR-write
// context: its metadata and Contents reads run before the daily-cap seed and
// the write. Var only so tests can shrink it.
var prPatchFetchBudget = 15 * time.Second

// runPRStep runs one read step of the PR-write arm on a budget of its own
// inside ctx, labelling the failure only when that step outlived its budget
// while ctx lives on: a plain API failure or the caller's own deadline is a
// different diagnosis, and mislabelling either sends an operator after the
// wrong bound. Per-step budgets alone do not protect the write that follows:
// several slow steps can still sum past the caller's deadline. So a step gets
// at most half of what ctx has left, and after any step the caller's context
// is at least half what it was — the last read always leaves the write a live
// context. The cap is always shorter than ctx's own deadline, so a wedged step
// runs out on its (possibly capped) budget while ctx is still live and stays
// labelled with that effective budget; only a ctx.Err() already set — the
// caller expired or was cancelled — is reported as-is.
func runPRStep[T any](ctx context.Context, budget time.Duration, step string, fn func(context.Context) (T, error)) (T, error) {
	if dl, ok := ctx.Deadline(); ok {
		if room := time.Until(dl); budget*2 > room {
			budget = room / 2
		}
	}
	stepCtx, cancel := context.WithTimeout(ctx, budget)
	v, err := fn(stepCtx)
	stepErr := stepCtx.Err()
	cancel()
	if err != nil && ctx.Err() == nil && stepErr != nil {
		return v, fmt.Errorf("%s outlived its %s budget: %w", step, budget, err)
	}
	return v, err
}

// PRConfig is the opt-in plus gates for the PR write arm. It is nil unless
// every hard prerequisite is configured so the rest of the program can treat
// "off" as "no behaviour change". day/opened model the cap window and are
// reconciled from GitHub (see reconcileAllowance).
type PRConfig struct {
	OptIn     bool
	Allowlist []string
	DailyCap  int
	PublicURL string // optional public base URL; digest link is only emitted when set

	mu            sync.Mutex
	day           string        // calendar day ("2006-01-02") for the current cap window
	opened        int           // PRs created within that window
	reconciledDay string        // day already seeded from GitHub
	seedCappedDay string        // day whose seed scan tripped the list response cap; re-scanning it is doomed
	seeding       chan struct{} // non-nil while one seed scan is in flight; closed when it ends
}

// loadPRConfig reads the PR env vars. It returns nil when opt-in is off or a
// load-bearing prerequisite is missing, so callers short-circuit without a
// per-field check.
func loadPRConfig() *PRConfig {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("GITHUB_PR_OPT_IN")), "true") {
		return nil
	}
	if strings.TrimSpace(os.Getenv("GITHUB_TOKEN")) == "" ||
		strings.TrimSpace(os.Getenv("GITHUB_REPO")) == "" {
		logf("github-pr: opt-in set but GITHUB_TOKEN/GITHUB_REPO missing; proposals only")
		return nil
	}
	allow := splitCSV(os.Getenv("GITHUB_PR_PATH_ALLOWLIST"))
	if len(allow) == 0 {
		logf("github-pr: opt-in set but GITHUB_PR_PATH_ALLOWLIST empty; proposals only")
		return nil
	}
	// A '.' wildcard would authorise every repository path — the exact failure
	// the allowlist exists to prevent. Refuse to enable the write arm rather
	// than silently making the whole repo writable.
	if allowlistIsWildcard(allow) {
		logf("github-pr: GITHUB_PR_PATH_ALLOWLIST uses a '.' wildcard; refusing to make every repo path writable; proposals only")
		return nil
	}
	cap := defaultPRDailyCap
	if v := strings.TrimSpace(os.Getenv("GITHUB_PR_DAILY_CAP")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			logf("github-pr: malformed GITHUB_PR_DAILY_CAP %q; using default %d", v, defaultPRDailyCap)
		} else {
			cap = n
		}
	}
	return &PRConfig{
		OptIn:     true,
		Allowlist: allow,
		DailyCap:  cap,
		PublicURL: strings.TrimRight(strings.TrimSpace(os.Getenv("GITHUB_PR_PUBLIC_URL")), "/"),
	}
}

// digestLink returns the public link to the recent digests, or "" when no
// public base URL is configured. Nothing is invented here: an unset URL means
// the PR body carries no link rather than a fabricated one.
func (c *PRConfig) digestLink() string {
	if c == nil || c.PublicURL == "" {
		return ""
	}
	return c.PublicURL + "/recent"
}

// splitCSV is a tolerant comma splitter that ignores blanks.
func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// utcDayStart truncates t to the start of its UTC calendar day: the instant
// the current cap window began.
func utcDayStart(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// errSeedDayCapped reports the rest of a process-day whose seed scan tripped
// the PR list response cap: the oversized page re-arrives on every retry, so
// the trip is remembered and later groups degrade without scanning (issue
// #388). The error keeps flowing to the caller's log so the degrade stays
// visible.
var errSeedDayCapped = errors.New("github pr count: day scan known to exceed the PR list body cap; using process-local count")

// errSeedDaySuperseded reports a seed whose calendar day the cap window has
// already rolled past: folding it would rewind the window and discard the
// reservations taken there, so the count is dropped and nothing is reconciled
// (issue #387). Callers degrade to the process-local count like any failed
// seed, and the live day is seeded by its own callers.
var errSeedDaySuperseded = errors.New("github pr count: seed day superseded by a newer cap window; using process-local count")

// reconcileAllowance seeds the process-local counter from GitHub so the cap
// survives a restart. A restart resets `opened` to zero while PRs opened
// earlier that day remain on the forge, which would turn the effective cap
// into DailyCap x restarts. The count is folded with max() rather than
// assigned: a reservation taken by a concurrent caller between the API read
// and this fold is not on GitHub yet, and max() preserves it, while a fresh
// process (opened == 0) adopts the GitHub count. The price of max() is that
// with callers concurrent to the fold the day can overshoot the cap by at
// most the number of in-flight reservations; the flush loop delivers one
// digest at a time, but shutdown's drainBuffer can overlap its last
// in-flight delivery, so a concurrent reservation is possible, not just
// theoretical.
// The fold only ever moves the window forward. If a concurrent reservation
// rolls the window to a newer day while a scan for the old day is in flight,
// folding that stale count would rewind the window, discard the newer day's
// reservations, and leave the caller's matching refund a no-op — the day
// under-counts and can exceed the cap (issue #387). The stale seed is instead
// dropped as errSeedDaySuperseded and its day left unmarked, so the live day
// is seeded by its own callers. A caller whose reading is already older than
// the window degrades the same way without paying for a doomed scan.
// A seed succeeds at most once per process per calendar day: a successful
// seed records reconciledDay and suppresses further calls, while a failed
// seed records nothing and is retried by each subsequent attempt — so a day
// whose seed keeps failing pays at most one paginated scan (bounded at 20
// pages) per eligible group, and degrades to the process-local count. The
// exception is the response-cap trip: the oversized page re-arrives on every
// retry, so the first trip records seedCappedDay and every later group that
// day degrades to the process-local count without scanning (issue #388).
// Either way the degrade is toward the process-local count, the same
// under-count a fresh restart pays, so the cap stays fail-open.
// Concurrent callers coalesce: the first arrival for an unseeded day runs
// the scan while the rest wait on it, so at most one scan is in flight; a
// waiter adopts a successful seed, and a failed one is retried by a single
// new scan at a time. Waiting honours ctx, so a cancelled caller degrades
// like any other reconciliation failure. The scan runs on a budget of its
// own (prSeedScanBudget) inside ctx: it shares the caller's PR-write budget
// with the write this reconciliation gates, so a scan that hangs must fail
// the seed — which degrades to the process-local count — rather than pin
// reconciliation until the caller's deadline and starve that write.
// Multi-replica deployments still multiply the cap; there is no
// cross-process lock, and this only repairs the single-process case the
// counter models. An error is returned to the caller, which degrades to the
// process-local count rather than blocking the write.
func (c *PRConfig) reconcileAllowance(ctx context.Context, gh *gitHubClient, now time.Time) error {
	day := now.UTC().Format("2006-01-02")
	for {
		c.mu.Lock()
		if c.reconciledDay == day {
			c.mu.Unlock()
			return nil
		}
		if c.seedCappedDay == day {
			c.mu.Unlock()
			return errSeedDayCapped
		}
		if c.day > day {
			c.mu.Unlock()
			return errSeedDaySuperseded
		}
		if inFlight := c.seeding; inFlight != nil {
			// A seed scan is already running — possibly for the previous
			// day, since only one scan runs process-wide: wait for it
			// rather than issuing a second scan, then loop to adopt its
			// outcome. Success short-circuits on the reconciledDay check
			// against this caller's own day; failure is retried by
			// exactly one new scan at a time.
			c.mu.Unlock()
			select {
			case <-inFlight:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		}
		inFlight := make(chan struct{})
		c.seeding = inFlight
		c.mu.Unlock()
		// The marker lifecycle lives in this defer so the scan's exit —
		// even a panic inside it — always closes the channel: a leader
		// that vanishes without closing would hang every later caller
		// instead of letting the next one retry the seed.
		defer func() {
			c.mu.Lock()
			close(inFlight)
			c.seeding = nil
			c.mu.Unlock()
		}()

		n, err := runPRStep(ctx, prSeedScanBudget, "seed scan", func(c context.Context) (int, error) {
			return gh.countMarkerPRsCreatedSince(c, utcDayStart(now))
		})

		c.mu.Lock()
		switch {
		case err != nil:
			if errors.Is(err, errBodyTooLarge) {
				c.seedCappedDay = day
				logf("github-pr: seed scan hit the PR list body cap for %s; later groups today degrade to the process-local count without scanning", day)
			}
		case c.day > day:
			// A reservation rolled the window past the scanned day mid-flight;
			// the live day must not be marked reconciled by another day's seed.
			err = errSeedDaySuperseded
		default:
			if c.day != day {
				c.day = day
				c.opened = 0
			}
			if n > c.opened {
				c.opened = n
			}
			c.reconciledDay = day
		}
		c.mu.Unlock()
		return err
	}
}

// reserveAllowance takes one slot from the per-day budget for a NEW PR,
// rolling the window forward when the calendar day changes. It returns false
// when the cap is already spent. The slot is *reserved*, not yet spent: the
// caller must call refundAllowance if the write it reserved for ultimately
// fails, so a branch/file/PR creation error does not burn the day's budget.
// Updates to existing PRs never call this. The window only rolls forward: a
// reading older than the live window — taken before another caller crossed
// UTC midnight — charges that window instead of rewinding it, because the
// write this slot pays for lands there too, and rewinding would discard the
// reservations already taken on the newer day (issue #387). Such a charge
// cannot be handed back: the matching refundAllowance names the older day and
// no-ops, so a write that fails after it leaks one slot of under-spend. Safe
// for concurrent callers: at most DailyCap slots can be reserved at once, and
// every reservation that ends in a successful open is exactly one real PR.
// The counter is seeded from GitHub by reconcileAllowance; this exactness
// holds after that seed within a process-day.
func (c *PRConfig) reserveAllowance(now time.Time) bool {
	day := now.UTC().Format("2006-01-02")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.day < day {
		c.day = day
		c.opened = 0
	}
	if c.DailyCap > 0 && c.opened >= c.DailyCap {
		return false
	}
	c.opened++
	return true
}

// refundAllowance gives a reserved slot back after the write it was reserved
// for failed. It uses the same `now` the reservation took: if the window has
// since rolled to a new calendar day (reset by another call's reservation)
// there is nothing to hand back, so it is left alone. A reservation taken on
// a stale reading charged the live window but refunds the same way; the
// leaked count errs toward under-spending, never past the cap.
func (c *PRConfig) refundAllowance(now time.Time) {
	day := now.UTC().Format("2006-01-02")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.day != day {
		return
	}
	if c.opened > 0 {
		c.opened--
	}
}

// PRAction is the outcome of the PR arm, rendered into nothing by the digest
// itself (the digest carries on regardless). The fields exist so a future
// surface can link to the PR.
type PRAction struct {
	Outcome string // off | skipped | capped | created | updated
	URL     string
	Branch  string
}

// deliverPull is the single entry point for the PR write arm. It is a no-op
// when prcfg is nil, so the call site is unconditional. Any error here is an
// API failure and must be surfaced to the caller only for logging — the digest
// path must never depend on it.
func deliverPull(ctx context.Context, gh *gitHubClient, prcfg *PRConfig, r Report) (PRAction, error) {
	if prcfg == nil || !prcfg.OptIn {
		return PRAction{Outcome: "off"}, nil
	}
	if gh == nil {
		return PRAction{Outcome: "off"}, nil
	}
	if !prEligible(r.Triage) {
		return PRAction{Outcome: "skipped"}, nil
	}

	relPath := extractPath(r.Triage.WhatToChange)
	if relPath == "" {
		logf("github-pr: no path in what_to_change for %s", r.Group.Signature())
		return PRAction{Outcome: "skipped"}, nil
	}
	if !pathAllowed(relPath, prcfg.Allowlist) {
		logf("github-pr: %s not under allowlist", relPath)
		return PRAction{Outcome: "skipped"}, nil
	}

	sig := r.Group.Signature()
	if sig == "" {
		return PRAction{Outcome: "skipped"}, nil
	}

	// Recurrence wins: an existing open PR carrying the marker is updated, and
	// updating never consumes the daily budget for new PRs.
	existing, err := runPRStep(ctx, prOpenScanBudget, "open PR scan", func(c context.Context) (*ghPR, error) {
		return gh.findOpenPR(c, sig)
	})
	if err != nil {
		return PRAction{}, err
	}
	if existing != nil {
		if err := gh.updatePR(ctx, existing, r, prcfg.digestLink()); err != nil {
			return PRAction{}, err
		}
		logf("github-pr: updated PR #%d for %s", existing.Number, sig)
		return PRAction{Outcome: "updated", URL: existing.HTMLURL, Branch: existing.Head.Ref}, nil
	}

	// Prepare the commit against the authoritative default-branch content:
	// fetch, run the validated Propose diff, and apply it to the full file.
	patch, err := runPRStep(ctx, prPatchFetchBudget, "patch fetch", func(c context.Context) (*filePatch, error) {
		return preparePatch(c, gh, relPath, r)
	})
	if err != nil {
		if err == errNoPatch || err == errPatchStale {
			logf("github-pr: %v for %s", err, relPath)
			return PRAction{Outcome: "skipped"}, nil
		}
		return PRAction{}, err
	}

	// One clock reading for reconcile, reserve and the matching refund, so
	// all three agree on which calendar window the slot belongs to.
	now := timeNow()
	if err := prcfg.reconcileAllowance(ctx, gh, now); err != nil {
		logf("github-pr: daily-cap reconciliation unavailable; using process-local count: %v", err)
	}
	if !prcfg.reserveAllowance(now) {
		logf("github-pr: daily cap %d reached; proposal stays open for %s", prcfg.DailyCap, sig)
		return PRAction{Outcome: "capped"}, nil
	}

	if err := gh.openPR(ctx, patch, r, prcfg.digestLink()); err != nil {
		// The write failed, so it must not count against the day's budget:
		// hand the reservation back and degrade to proposal-only.
		prcfg.refundAllowance(now)
		return PRAction{}, err
	}
	logf("github-pr: opened PR for %s on %s", sig, patch.branch)
	return PRAction{Outcome: "created", Branch: patch.branch}, nil
}

// prEligible is the gating predicate for the PR write arm: fix_location=git
// AND confidence=high. Stricter than proposalEligible, which also admits
// "partial" locations for showing a diff without writing anything.
func prEligible(t Triage) bool {
	return strings.EqualFold(strings.TrimSpace(t.FixLocation), "git") &&
		strings.EqualFold(strings.TrimSpace(t.Confidence), "high")
}

// extractPath pulls the first repo-relative path token out of what_to_change.
// The model is told to name a file; we accept the token that looks most like a
// path and reject anything that could escape the repository root (traversal
// or an absolute path) or carry a NUL byte. Returns "" when nothing qualifies.
func extractPath(s string) string {
	for _, f := range strings.Fields(s) {
		f = strings.Trim(f, "`\"'")
		if !strings.Contains(f, "/") {
			continue
		}
		// A NUL byte survives both Fields (it is not whitespace) and
		// path.Clean; reject it here so it never reaches the allowlist or the
		// API, where its percent-encoding is left to the URL machinery.
		if strings.Contains(f, "\x00") {
			continue
		}
		// The "//" form is a protocol-relative URL, rejected for clarity:
		// after Clean it would also trip the absolute-path check below.
		if strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://") ||
			strings.HasPrefix(f, "//") {
			continue
		}
		clean := path.Clean(f)
		if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
			continue
		}
		if strings.HasPrefix(clean, "/") {
			continue
		}
		return clean
	}
	return ""
}

// pathAllowed decides whether a repository-relative path is under at least one
// allowed root. Both sides are cleaned and the prefix test carries a trailing
// slash so "deploy/foo" never slips past an allowlist entry that names a
// different root like "deploy-other/". A wildcard ('.'), an escape, or an
// absolute root, or a NUL-bearing path never authorises a write: that would
// make the whole repo (or outside of it) writable, which is exactly what the
// allowlist is for.
func pathAllowed(p string, allow []string) bool {
	p = path.Clean(p)
	// path.Clean preserves a NUL byte, so it is checked here rather than
	// trusted to the downstream API to reject.
	if strings.Contains(p, "\x00") ||
		p == "." || strings.HasPrefix(p, "../") || p == ".." || strings.HasPrefix(p, "/") {
		return false
	}
	for _, a := range allow {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		a = path.Clean(a)
		if strings.Contains(a, "\x00") || a == "." || a == ".." || strings.HasPrefix(a, "/") {
			continue
		}
		if a == p {
			return true
		}
		if strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

// allowlistIsWildcard reports whether the allowlist contains a '.' (or any
// entry that cleans to it), which would authorise every repository path.
// Config load uses this to fail closed instead of turning the whole repo
// writable.
func allowlistIsWildcard(allow []string) bool {
	for _, a := range allow {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if path.Clean(a) == "." {
			return true
		}
	}
	return false
}

// branchSlug turns a signature hash into a branch-safe name. Signatures are
// already hex, but sanitising keeps ref-format rules (no ':', no leading '-',
// bounded length) even if a caller passes something else.
func branchSlug(sig string) string {
	keep := func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9':
			return r
		}
		return '-'
	}
	out := strings.Map(keep, sig)
	out = strings.Trim(out, "-")
	if out == "" {
		out = "alert"
	}
	if len(out) > 60 {
		out = out[:60]
	}
	return strings.TrimRight(out, "-")
}

// filePatch is the validated material for one new PR: the deterministic
// branch, the authoritative default-branch content/commit/blob SHAs for
// preconditions and recovery comparison, the patched full content to commit,
// and the diff for the PR body. original is kept so a retry can tell, by
// comparing a pre-existing branch's file against it, whether the branch is
// still untouched (adopt and commit) or already carries our patch (skip).
type filePatch struct {
	branch        string
	relPath       string
	diff          string
	original      string
	patched       string
	blobSHA       string
	headSHA       string
	defaultBranch string
}

// preparePatch fetches the authoritative file from the default branch, runs
// the validated Propose diff, and applies it to the full content. The group's
// alerts are passed through to the alert-type gate inside Propose, so a
// non-memory-pressure alert is refused before any file content is touched.
// errNoPatch means Propose declined (change class not validated);
// errPatchStale means the diff would not apply to the current content
// (e.g. the file drifted). Neither is an API failure. The caller bounds this
// step on prPatchFetchBudget inside the shared PR-write context.
func preparePatch(ctx context.Context, gh *gitHubClient, relPath string, r Report) (*filePatch, error) {
	defaultBranch, defaultHeadSHA, err := gh.defaultBranch(ctx)
	if err != nil {
		return nil, err
	}
	// Fetch the authoritative file by the exact default HEAD SHA, not the
	// moving branch name, so the blob-SHA precondition and the commit the
	// branch is cut from are guaranteed to be the same snapshot. Fetching by
	// name could read a blob that is not actually at the SHA we branch from if
	// the default branch moves between the two calls.
	current, blobSHA, err := gh.getFile(ctx, defaultHeadSHA, relPath)
	if err != nil {
		return nil, err
	}
	diff := Propose(r.Group.Alerts, r.Triage, relPath, current)
	if diff == "" {
		return nil, errNoPatch
	}
	patched, ok := applyDiff(current, diff)
	if !ok {
		return nil, errPatchStale
	}
	return &filePatch{
		branch:        "alert-triage/" + branchSlug(r.Group.Signature()),
		relPath:       relPath,
		diff:          diff,
		original:      current,
		patched:       patched,
		blobSHA:       blobSHA,
		headSHA:       defaultHeadSHA,
		defaultBranch: defaultBranch,
	}, nil
}

var (
	errNoPatch      = fmt.Errorf("github-pr: Propose produced no patch")
	errPatchStale   = fmt.Errorf("github-pr: validated diff did not apply to current content")
	errBranchExists = fmt.Errorf("github-pr: branch already exists")
)

// --- GitHub PR API ---

type ghPR struct {
	Number    int       `json:"number"`
	State     string    `json:"state"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	HTMLURL   string    `json:"html_url"`
	CreatedAt time.Time `json:"created_at"`
	Head      struct {
		Ref string `json:"ref"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// findOpenPR lists open PRs and returns the one whose body carries the
// signature marker, paginating via the Link header. A recurrence must still be
// found past page 1: stopping at the first page is what would let a re-fire
// open a duplicate once the repo outgrows 100 open PRs. The caller bounds
// this scan on prOpenScanBudget inside the shared PR-write context.
func (g *gitHubClient) findOpenPR(ctx context.Context, sig string) (*ghPR, error) {
	marker := fmt.Sprintf(prMarker, sig)
	page := 1
	for {
		prs, next, hasNext, err := g.listPRs(ctx, page, 100)
		if err != nil {
			return nil, err
		}
		for i := range prs {
			if strings.Contains(prs[i].Body, marker) {
				return &prs[i], nil
			}
		}
		if !hasNext {
			return nil, nil
		}
		// A non-advancing rel="next" (pinned, backwards, or page-less) would
		// spin the scan until the delivery deadline; fail closed to "no
		// existing PR" — a duplicate proposal beats a spun flush — visibly.
		if next <= page {
			logf("github-pr: open-PR scan stopped at page %d: rel=next did not advance (%d)", page, next)
			return nil, nil
		}
		page = next
		if page > 20 { // safety: 2000 open PRs is enough
			return nil, nil
		}
	}
}

// listPRsByCreatedDesc returns one page of PRs across every state, newest
// first. state=all matters: a PR created today and already merged or closed
// still spent the day's budget, so the cap count must see it.
func (g *gitHubClient) listPRsByCreatedDesc(ctx context.Context, page, perPage int) ([]ghPR, int, bool, error) {
	u, _ := url.Parse(g.apiURL + "/repos/" + g.repo + "/pulls")
	q := u.Query()
	q.Set("state", "all")
	q.Set("sort", "created")
	q.Set("direction", "desc")
	q.Set("per_page", fmt.Sprintf("%d", perPage))
	q.Set("page", fmt.Sprintf("%d", page))
	u.RawQuery = q.Encode()
	var raw []ghPR
	next, hasNext, err := g.listPage(ctx, u.String(), "github pr list by created", nil, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	return raw, next, hasNext, nil
}

// countMarkerPRsCreatedSince counts PRs authored by this arm (body carries
// prMarkerPrefix) created at or after since. The early stop trusts the API's
// sort=created&direction=desc: the first PR older than since proves every PR
// after it is older too. PRs without a parseable created_at are skipped
// without ending the scan. The scan is bounded at 20 pages like findOpenPR,
// but where that scan under-counting merely misses a dedup, a truncated count
// here would silently reset the cap — so running out of bound with pages left
// is an error, and the caller degrades to the process-local count. A Link
// header that does not advance (the page just fetched, or a lower one,
// advertised as rel="next") would pin the scan on one page until the caller's
// context expires, because the page bound only catches increasing numbers —
// so it fails loud like the truncation, as does a rel="next" with no usable
// page number, which must never read as end of pages here.
func (g *gitHubClient) countMarkerPRsCreatedSince(ctx context.Context, since time.Time) (int, error) {
	count := 0
	page := 1
	for {
		prs, next, hasNext, err := g.listPRsByCreatedDesc(ctx, page, 100)
		if err != nil {
			return 0, err
		}
		for _, pr := range prs {
			if pr.CreatedAt.IsZero() {
				continue
			}
			if pr.CreatedAt.Before(since) {
				return count, nil
			}
			if strings.Contains(pr.Body, prMarkerPrefix) {
				count++
			}
		}
		if !hasNext {
			return count, nil
		}
		if next == 0 {
			return 0, fmt.Errorf(`github pr count: page %d advertises rel="next" with no usable page number`, page)
		}
		if next <= page {
			return 0, fmt.Errorf("github pr count: page %d advertises next %d; pagination did not advance", page, next)
		}
		page = next
		if page > 20 {
			return 0, fmt.Errorf("github pr count: day scan hit the 20-page bound with more pages left")
		}
	}
}

// listPRs returns one page of open PRs plus the rel="next" page number and its
// presence flag, mirroring the issue lister so both dedup scans paginate
// identically.
func (g *gitHubClient) listPRs(ctx context.Context, page, perPage int) ([]ghPR, int, bool, error) {
	u, _ := url.Parse(g.apiURL + "/repos/" + g.repo + "/pulls")
	q := u.Query()
	q.Set("state", "open")
	q.Set("per_page", fmt.Sprintf("%d", perPage))
	q.Set("page", fmt.Sprintf("%d", page))
	u.RawQuery = q.Encode()
	var raw []ghPR
	next, hasNext, err := g.listPage(ctx, u.String(), "github pr list", nil, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	return raw, next, hasNext, nil
}

// openPR lands the patched full file on the deterministic branch and opens the
// PR. It is idempotent across partial writes: if a previous run created the
// branch but failed before the PR shipped, a retry adopts the existing branch
// instead of stalling on a 422 or cutting a second branch, preserving the "one
// PR per signature" invariant. The default branch itself is never written.
func (g *gitHubClient) openPR(ctx context.Context, patch *filePatch, r Report, digestURL string) error {
	// Ensure the deterministic branch exists. A 422 means it already exists (an
	// orphan from a failed write, or already created): confirm the ref and adopt
	// it. Any other failure is a real API error and aborts.
	if err := g.createBranch(ctx, patch.branch, patch.headSHA); err != nil {
		if err != errBranchExists {
			return err
		}
		if err := g.confirmBranch(ctx, patch.branch); err != nil {
			return err
		}
	}
	if err := g.adoptBranch(ctx, patch); err != nil {
		return err
	}
	return g.createPR(ctx, patch.branch, patch.defaultBranch, prTitle(r), prBody(r, patch, digestURL))
}

// adoptBranch reconciles the deterministic branch to the validated patched
// content, failing closed on anything ambiguous. It fetches the branch's
// current file and only acts when the content is exactly one of the two known
// states:
//
//   - unchanged from the authoritative original — commit the validated patched
//     content using the branch's current blob SHA as the precondition;
//   - already exactly the validated patched content — the write from an earlier
//     run already landed; skip the file PUT and let the caller open the PR.
//
// If the branch carries anything else — someone edited it, a stale earlier run
// wrote different content, or the default moved — we refuse to overwrite and
// return an error. An orphan branch is only ever adopted into the state our
// signature, diff and allowlist already proved correct, never clobbered.
func (g *gitHubClient) adoptBranch(ctx context.Context, patch *filePatch) error {
	branchContent, branchBlobSHA, err := g.getFile(ctx, patch.branch, patch.relPath)
	if err != nil {
		return err
	}
	switch {
	case branchContent == patch.original:
		// The branch is an untouched fork of the default: commit the patched
		// content against the branch's own current blob SHA so the PUT never
		// has a stale precondition.
		return g.putFile(ctx, patch.branch, patch.relPath, patch.patched, branchBlobSHA)
	case branchContent == patch.patched:
		// Already exact: an earlier run's PUT landed but the PR never opened.
		// Skip the re-PUT and let the caller open the PR.
		return nil
	default:
		return fmt.Errorf("github-pr: branch %s carries unexpected content for %s; refusing to overwrite", patch.branch, patch.relPath)
	}
}

// confirmBranch verifies that a deterministic branch ref actually exists after
// a 422 create, so we adopt a branch we can prove is there rather than trusting
// the status code alone.
func (g *gitHubClient) confirmBranch(ctx context.Context, branch string) error {
	u := g.apiURL + "/repos/" + g.repo + "/git/ref/heads/" + url.PathEscape(branch)
	resp, err := g.doRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("github branch %s not found after 422 create: %s", branch, string(body))
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("github confirm branch %s: %s: %s", branch, resp.Status, string(body))
	}
	return nil
}

// defaultBranch returns the repository's default branch name and the commit
// SHA of its HEAD, used as the base for new PR branches.
func (g *gitHubClient) defaultBranch(ctx context.Context) (name, headSHA string, err error) {
	u := g.apiURL + "/repos/" + g.repo
	resp, err := g.doRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", "", githubStatusError("github repo", resp)
	}
	var out struct {
		DefaultBranch string `json:"default_branch"`
	}
	body, err := readCappedBody(resp.Body, ghSmallBodyCap)
	if err != nil {
		return "", "", fmt.Errorf("github repo: %w", err)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", err
	}
	if out.DefaultBranch == "" {
		return "", "", fmt.Errorf("github repo: empty default_branch")
	}

	u2 := g.apiURL + "/repos/" + g.repo + "/git/ref/heads/" + url.PathEscape(out.DefaultBranch)
	resp2, err := g.doRequest(ctx, http.MethodGet, u2, nil)
	if err != nil {
		return "", "", err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode >= 300 {
		return "", "", githubStatusError("github default ref", resp2)
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	body2, err := readCappedBody(resp2.Body, ghSmallBodyCap)
	if err != nil {
		return "", "", fmt.Errorf("github default ref: %w", err)
	}
	if err := json.Unmarshal(body2, &ref); err != nil {
		return "", "", err
	}
	if ref.Object.SHA == "" {
		return "", "", fmt.Errorf("github default ref: empty object sha")
	}
	return out.DefaultBranch, ref.Object.SHA, nil
}

// ghFileBodyCap bounds how much of a Contents API response (the full file
// whose patch we are about to adopt) we'll buffer before failing the read. It
// aliases metricsBodyCap (4 MiB) so the bulk read paths share one ceiling that
// cannot drift; the allowlisted files are far smaller, and a larger body is a
// misbehaving endpoint, not a real reply.
const ghFileBodyCap = metricsBodyCap

// getFile returns the decoded contents and the blob SHA of a file on a branch.
// The blob SHA is the precondition for the subsequent Contents PUT. It
// requires the Contents API to report type "file": a symlink's content is the
// target *path*, not the target's file, and a PUT at that path does not land
// where the allowlist says — so symlinks, submodules and anything else fail
// closed at the read, before any write.
func (g *gitHubClient) getFile(ctx context.Context, branch, file string) (content, sha string, err error) {
	u := g.apiURL + "/repos/" + g.repo + "/contents/" + url.PathEscape(file) + "?ref=" + url.QueryEscape(branch)
	resp, err := g.doRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", "", fmt.Errorf("github get file: %s not found on %s", file, branch)
	}
	if resp.StatusCode >= 300 {
		return "", "", githubStatusError("github get file", resp)
	}
	var out struct {
		Type     string `json:"type"`
		Content  string `json:"content"`
		SHA      string `json:"sha"`
		Encoding string `json:"encoding"`
	}
	body, err := readCappedBody(resp.Body, ghFileBodyCap)
	if err != nil {
		return "", "", fmt.Errorf("github get file: %w", err)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", "", err
	}
	if out.Type != "file" {
		return "", "", fmt.Errorf("github get file: %s on %s is not a regular file (type %q)", file, branch, out.Type)
	}
	if out.Encoding != "base64" {
		return "", "", fmt.Errorf("github get file: unexpected encoding %q", out.Encoding)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(out.Content, "\n", ""))
	if err != nil {
		return "", "", err
	}
	return string(raw), out.SHA, nil
}

func (g *gitHubClient) createBranch(ctx context.Context, branch, fromSHA string) error {
	u := g.apiURL + "/repos/" + g.repo + "/git/refs"
	payload := map[string]string{
		"ref": "refs/heads/" + branch,
		"sha": fromSHA,
	}
	resp, err := g.doRequest(ctx, http.MethodPost, u, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 422 is GitHub's "already exists" for a ref create; it is not a failure
	// but a signal the deterministic branch is already there (e.g. orphaned by
	// a failed run) and should be adopted rather than re-created.
	if resp.StatusCode == http.StatusUnprocessableEntity {
		return errBranchExists
	}
	if resp.StatusCode >= 300 {
		return githubStatusError("github create branch", resp)
	}
	return nil
}

// putFile commits the patched full content to a branch using the blob SHA of
// the file as a precondition: if the file changed underneath us (the branch no
// longer carries that blob), the PUT fails atomically rather than corrupting
// the tree. This is the guard against committing to stale content.
func (g *gitHubClient) putFile(ctx context.Context, branch, file, content, sha string) error {
	u := g.apiURL + "/repos/" + g.repo + "/contents/" + url.PathEscape(file)
	payload := map[string]string{
		"message": "alert-triage: proposed fix for " + file,
		"content": base64.StdEncoding.EncodeToString([]byte(content)),
		"branch":  branch,
		"sha":     sha,
	}
	resp, err := g.doRequest(ctx, http.MethodPut, u, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return githubStatusError("github put file", resp)
	}
	return nil
}

func (g *gitHubClient) createPR(ctx context.Context, head, base, title, body string) error {
	payload := map[string]string{
		"title": title,
		"body":  body,
		"head":  head,
		"base":  base,
	}
	u := g.apiURL + "/repos/" + g.repo + "/pulls"
	resp, err := g.doRequest(ctx, http.MethodPost, u, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return githubStatusError("github create pr", resp)
	}
	return nil
}

// updatePR comments on an existing PR for a re-fire. Updating never opens a
// second PR and never consumes the daily budget.
func (g *gitHubClient) updatePR(ctx context.Context, pr *ghPR, r Report, digestURL string) error {
	body := fmt.Sprintf("Re-fire for signature `%s`.\n\n%s", r.Group.Signature(), prUpdateBody(r, digestURL))
	u := fmt.Sprintf("%s/repos/%s/issues/%d/comments", g.apiURL, g.repo, pr.Number)
	payload := map[string]string{"body": body}
	resp, err := g.doRequest(ctx, http.MethodPost, u, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return githubStatusError("github pr comment", resp)
	}
	return nil
}

func prTitle(r Report) string {
	sev := r.Group.Severity()
	if sev == "" {
		sev = "alert"
	}
	return fmt.Sprintf("alert-triage: %s (%s)", r.Group.Title(), sev)
}

// prBody builds the PR description. It always carries the narrative, the
// proposed diff, and the evidence the model was given; the digest link is only
// added when a public URL is configured.
func prBody(r Report, patch *filePatch, digestURL string) string {
	var b strings.Builder
	sig := r.Group.Signature()
	fmt.Fprintf(&b, prMarker+"\n\n", sig)

	if r.Narrative != "" {
		b.WriteString(r.Narrative)
		b.WriteString("\n\n")
	}
	if w := r.Triage.WhatToChange; w != "" {
		fmt.Fprintf(&b, "**What to change**\n\n%s\n\n", w)
	}

	b.WriteString("**Proposed diff**\n\n```diff\n")
	b.WriteString(strings.TrimRight(patch.diff, "\n"))
	b.WriteString("\n```\n\n")

	// renderEvidence always renders at least the identity block, so the
	// evidence section is unconditional; the old empty-skip guard guarded
	// nothing.
	fmt.Fprintf(&b, "<details><summary>Evidence</summary>\n\n%s\n\n</details>\n\n", renderEvidence(r))

	fmt.Fprintf(&b, "**Branch:** `%s`\n", patch.branch)
	if digestURL != "" {
		fmt.Fprintf(&b, "**Digest:** %s\n", digestURL)
	}

	b.WriteString("\nGenerated by alert-triage from a high-confidence `fix_location=git` proposal whose diff passed the validated change classes; the path is under the configured allowlist. Review before merge.\n")
	return b.String()
}

func prUpdateBody(r Report, digestURL string) string {
	var b strings.Builder
	b.WriteString("Re-fire details:\n\n")
	if r.PriorSeen > 0 {
		fmt.Fprintf(&b, "- Seen %d time(s) recently\n", r.PriorSeen)
	}
	fmt.Fprintf(&b, "- Severity: `%s`\n", r.Group.Severity())
	if digestURL != "" {
		fmt.Fprintf(&b, "- Digest: %s\n", digestURL)
	}
	return strings.TrimRight(b.String(), "\n")
}

// applyDiff applies a Propose unified diff to the authoritative file content.
//
// Propose emits a full-region replacement: a single hunk whose old lines are
// all prefixed '-' and whose new lines are all prefixed '+', with no context
// lines. Applying it deletes oldCount lines at oldStart and inserts the new
// lines there. To keep this from blindly trusting diff text, the removal lines
// are verified byte-for-byte against the current content — if the file has
// drifted and the old lines no longer match, the patch is rejected as stale.
func applyDiff(original, diff string) (string, bool) {
	orig := splitLines(original)
	lines := strings.Split(strings.TrimRight(diff, "\n"), "\n")
	if len(lines) < 4 {
		return "", false
	}
	if !strings.HasPrefix(lines[0], "--- a/") || !strings.HasPrefix(lines[1], "+++ b/") {
		return "", false
	}
	var oldStart, oldCount, newCount int
	if n, err := fmt.Sscanf(lines[2], "@@ -%d,%d +%d,%d @@", &oldStart, &oldCount, new(int), &newCount); err != nil || n != 4 {
		return "", false
	}
	if oldStart < 1 || oldCount < 0 || newCount < 0 {
		return "", false
	}
	body := lines[3:]
	if len(body) < oldCount+newCount {
		return "", false
	}
	if oldStart-1+oldCount > len(orig) {
		return "", false
	}

	removed := make([]string, 0, oldCount)
	for _, l := range body[:oldCount] {
		if !strings.HasPrefix(l, "-") {
			return "", false
		}
		removed = append(removed, strings.TrimPrefix(l, "-"))
	}
	added := make([]string, 0, newCount)
	for _, l := range body[oldCount : oldCount+newCount] {
		if !strings.HasPrefix(l, "+") {
			return "", false
		}
		added = append(added, strings.TrimPrefix(l, "+"))
	}
	if len(body) != oldCount+newCount {
		return "", false
	}

	// Stale-patch guard: the removal lines must match the authoritative
	// content at the claimed offset. A diff generated against different
	// content fails closed instead of corrupting the file.
	for i, want := range removed {
		if orig[oldStart-1+i] != want {
			return "", false
		}
	}

	out := make([]string, 0, len(orig)-oldCount+newCount)
	out = append(out, orig[:oldStart-1]...)
	out = append(out, added...)
	out = append(out, orig[oldStart-1+oldCount:]...)
	// The hunk body lives in splitLines' trimmed line space and never
	// mentions trailing newlines, so they must be carried over from the
	// original byte-for-byte. Re-appending a single break used to normalise
	// a manifest ending in blank lines, dropping an otherwise valid proposal
	// at the buildMemoryPatch guard (#281). Lone-CR line breaks stay refused:
	// splitLines still cannot represent them, and the position walk is not
	// line-ending-aware.
	return strings.Join(out, "\n") + strings.Repeat("\n", len(original)-len(strings.TrimRight(original, "\n"))), true
}

// timeNow is the clock for the daily cap; stubbable in tests.
var timeNow = func() time.Time { return time.Now() } //nolint:gochecknoglobals
