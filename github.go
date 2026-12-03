package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// GitHub delivery: when GITHUB_REPO and GITHUB_TOKEN are set, actionable
// incidents are mirrored to a GitHub issue keyed on the group signature so
// repeated firings update one durable record instead of producing a new chat
// message each time. Unset env means today's chat-only behaviour.
//
// The dedup key is an HTML comment in the body: <!-- alert-triage:{"sig":"..."} -->.
// On re-fire we list open issues, fetch the body of the one carrying the marker,
// and either comment (with flap control) or create the issue. Flap control uses
// the issue's most recent comment timestamp so a re-fire a week later gets a
// comment, but one four minutes later is suppressed.
//
// Issue #14 / Scope: this is the durable record an operator needed. Chat
// delivery stays so a fresh firing still pings the room; the chat line points
// at the issue when one exists.

const signatureMarker = `<!-- alert-triage:{"sig":"%s"} -->`

type gitHubClient struct {
	token  string
	repo   string // "owner/name"
	hc     *http.Client
	apiURL string // defaults to https://api.github.com
	// commits memoizes commit details per "ownerRepo@sha" for this
	// client's lifetime: enrichment builds one client per flush, so a
	// rollout that classifies N groups at one revision costs one GET,
	// not N (issue #375). Successes are content-addressed by sha;
	// failures are cached so one refused sha degrades once per flush,
	// the flushReads rule from #374. mu guards it because nothing in
	// the type's contract keeps callers sequential, and the in-flight
	// record it publishes keeps concurrent callers of one key sharing
	// a single GET.
	commits map[string]*commitFetch
	mu      sync.Mutex
}

func newGitHub(cfg *Config) *gitHubClient {
	if cfg.GitHubToken == "" || cfg.GitHubRepo == "" {
		return nil
	}
	return &gitHubClient{
		token:  cfg.GitHubToken,
		repo:   cfg.GitHubRepo,
		hc:     &http.Client{Timeout: 30 * time.Second},
		apiURL: "https://api.github.com",
	}
}

type ghIssue struct {
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	State     string    `json:"state"`
	HTMLURL   string    `json:"html_url"`
	Body      string    `json:"body"`
	Labels    []ghLabel `json:"labels"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Comments  int       `json:"comments"`
	// PullRequest is GitHub's discriminator on the repository /issues
	// endpoint: it sets the object on pull-request rows and omits the key on
	// genuine issues. listIssues drops rows where it is non-nil. A literal
	// "pull_request": null (unobserved on api.github.com) decodes to nil and
	// reads as a genuine issue; degrading that way toward a visible marker
	// match beats silently dropping a real issue and duplicating the
	// incident.
	PullRequest *ghPullRef `json:"pull_request"`
}

// body gives the shared marker scan one way to read the row text it matches
// on: ghIssue and ghPR carry the same body field under the same JSON key.
func (i ghIssue) body() string { return i.Body }

// ghPullRef reads just enough of a pull-request row's pull_request object;
// the pointer's presence is the whole judgement, so the fields exist only to
// give it a decodable shape.
type ghPullRef struct {
	URL string `json:"url"`
}

type ghLabel struct {
	Name string `json:"name"`
}

type ghComment struct {
	CreatedAt time.Time `json:"created_at"`
}

// issueAction tells main.go what happened: "created", "commented" or "none"
// (no env, not actionable, or no change worth posting). The URL is set when an
// issue now exists so chat can link to it.
type issueAction struct {
	Outcome string // created | commented | none
	URL     string
}

// deliverGitHub routes the incident to GitHub. It is a no-op when the env is
// unset or the triage verdict is non-actionable; chat-only groups never touch
// the API. Returns (action, err): action.Outcome=="none" with err==nil is the
// expected path for the majority of groups.
func deliverGitHub(ctx context.Context, gh *gitHubClient, cfg *Config, r Report) (issueAction, error) {
	if gh == nil {
		return issueAction{Outcome: "none"}, nil
	}
	if !r.Triage.Actionable() {
		return issueAction{Outcome: "none"}, nil
	}
	sig := r.Group.Signature()
	if sig == "" {
		return issueAction{Outcome: "none"}, nil
	}

	existing, err := gh.findOpenIssue(ctx, sig)
	if err != nil {
		return issueAction{}, err
	}

	body := renderIssueBody(r, sig)

	if existing == nil {
		title := issueTitle(r)
		num, url, err := gh.createIssue(ctx, title, body, labelsFor(r))
		if err != nil {
			return issueAction{}, err
		}
		logf("github: created issue #%d for %s", num, sig)
		return issueAction{Outcome: "created", URL: url}, nil
	}

	// Already open. Comment only when the state changed or enough time has
	// passed since the last comment; otherwise we are exactly the flapping
	// alert the issue warned about. The interval gate measures against the
	// last real comment, not the issue's updated_at, which any label edit or
	// title fix moves (issue #382). A failed lookup degrades to updated_at —
	// the pre-#382 floor — so a flaky read suppresses like it used to rather
	// than commenting on every touch. The lookup feeds only the interval
	// gate, so it is skipped when the severity gate already forces a comment.
	lastComment := time.Time{}
	if existing.Comments > 0 && !severityMoved(existing, r) {
		var err error
		lastComment, err = gh.lastCommentAt(ctx, existing.Number)
		if err != nil {
			logf("github: could not read last comment on #%d: %v; interval gate falls back to updated_at", existing.Number, err)
		}
	}
	if shouldComment(existing, lastComment, r, cfg.IssueCommentInterval) {
		body := renderCommentBody(r)
		if err := gh.comment(ctx, existing.Number, body); err != nil {
			return issueAction{}, err
		}
		logf("github: commented on #%d for %s", existing.Number, sig)
		// Synchronize the stored severity so a repeated fire at THIS severity
		// obeys the interval gate instead of re-tripping the severity-change
		// gate forever (issue #171). Best-effort: the comment is already
		// delivered, so a failed label update degrades to the old behaviour
		// (this severity may re-comment once) and is only logged.
		if want := severityLabel(r.Group.Severity()); want != "" && !hasLabel(existing.Labels, want) {
			if err := gh.setSeverityLabel(ctx, existing.Number, existing.Labels, want); err != nil {
				logf("github: commented on #%d but could not sync severity label %q: %v", existing.Number, want, err)
			}
		}
		return issueAction{Outcome: "commented", URL: existing.HTMLURL}, nil
	}
	return issueAction{Outcome: "none", URL: existing.HTMLURL}, nil
}

// shouldComment gates re-fire comments. Two reasons to post: the severity
// moved (so the issue reflects the current state) or the last comment is older
// than the flap interval. PriorSeen contributes a "fired N times recently"
// line which is what makes the comment worthwhile. The severity gate is not
// permanently true: deliverGitHub re-stamps the issue's severity label after
// a successful comment, so a repeat at the same severity falls through to
// the interval gate (issue #171).
//
// lastComment is the timestamp of the issue's newest comment, which only moves
// when a comment was actually posted. A zero lastComment means the lookup was
// unavailable and the gate falls back to updated_at, the old (over-eager to
// suppress) behaviour (issue #382).
func shouldComment(existing *ghIssue, lastComment time.Time, r Report, interval time.Duration) bool {
	if interval <= 0 {
		interval = 12 * time.Hour
	}
	// Severity change always warrants a note.
	if severityMoved(existing, r) {
		return true
	}
	// If we've never commented on this issue yet, the first re-fire is
	// always worth a note — the initial body captured the first firing, but
	// operators want to see "still happening" written down somewhere.
	if existing.Comments == 0 {
		return true
	}
	at := existing.UpdatedAt
	if !lastComment.IsZero() {
		at = lastComment
	}
	return time.Since(at) >= interval
}

// severityMoved reports whether the stored severity label no longer matches
// the current firing, the one change that forces a comment regardless of the
// interval. Only judge a change when the issue actually carries labels:
// labelsFor stamps one severity label on creation, so a missing
// current-severity label means the severity moved. hasLabel is the same scan
// deliverGitHub runs before the label sync, so both sites judge the label set
// identically.
func severityMoved(existing *ghIssue, r Report) bool {
	want := severityLabel(r.Group.Severity())
	return want != "" && len(existing.Labels) > 0 && !hasLabel(existing.Labels, want)
}

func issueTitle(r Report) string {
	// "KubePodNotReady (warning)" — short, sorts in the issue list, and the
	// signature marker inside the body still does the dedup work.
	sev := r.Group.Severity()
	if sev == "" {
		sev = "alert"
	}
	return fmt.Sprintf("%s (%s)", r.Group.Title(), sev)
}

func labelsFor(r Report) []string {
	out := []string{"alert-triage"}
	if s := severityLabel(r.Group.Severity()); s != "" {
		out = append(out, s)
	}
	return out
}

// severityLabel normalises a severity for use as a label value. Every value
// passes through unchanged apart from case and surrounding space: whether a
// name is one of the severity labels this service manages is
// isSeverityLabel's judgement, not this one's.
func severityLabel(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// isSeverityLabel reports whether name is one of the severity labels this
// service manages (the set labelsFor can stamp). Non-severity labels — the
// alert-triage marker and anything an operator adds — are never severity
// labels and must survive a severity sync.
func isSeverityLabel(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "critical", "warning", "info":
		return true
	}
	return false
}

// hasLabel reports whether the label set already carries name.
func hasLabel(labels []ghLabel, name string) bool {
	for _, l := range labels {
		if l.Name == name {
			return true
		}
	}
	return false
}

// renderIssueBody is the full GitHub-flavoured Markdown body. Chat delivery
// loses evidence when it's verbose; a folded <details> block solves that.
// The signature marker is required for dedup and must be the first line so a
// quick text search picks it up before any quoting.
func renderIssueBody(r Report, sig string) string {
	var b strings.Builder
	fmt.Fprintf(&b, signatureMarker+"\n\n", sig)

	if r.Narrative != "" {
		b.WriteString(r.Narrative)
		b.WriteString("\n\n")
	}

	if loc := r.Triage.FixLocation; loc != "" && loc != "unknown" {
		fmt.Fprintf(&b, "**Fix belongs in:** `%s`", loc)
		if r.Triage.Confidence == "low" {
			b.WriteString(" _(low confidence)_")
		}
		b.WriteString("\n\n")
	}
	if w := r.Triage.WhatToChange; w != "" {
		fmt.Fprintf(&b, "**What to change**\n\n%s\n\n", w)
	}

	// Grafana Explore links: same construction as the Discord embed, so the
	// issue body and the chat digest agree on where the evidence lives. Links
	// are emitted only when GRAFANA_URL and the relevant datasource UID are
	// set; otherwise the body reads exactly as it did before.
	if metricsLink, logsLink := grafanaLinks(r.Cfg, firstExpression(r.Group.Alerts), firstNamespace(r.Group.Alerts), groupWindow(r.Group)); metricsLink != "" || logsLink != "" {
		b.WriteString("**Grafana**\n\n")
		if metricsLink != "" {
			fmt.Fprintf(&b, "• [Metrics explore](%s)\n", metricsLink)
		}
		if logsLink != "" {
			fmt.Fprintf(&b, "• [Logs explore](%s)\n", logsLink)
		}
		b.WriteString("\n")
	}

	b.WriteString("**Alerts**\n\n")
	b.WriteString("| Severity | Alert | Namespace | Since |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, a := range r.Group.Alerts {
		// The three cells read fixed label values, which bypass the payload's
		// sanitized copies; the same keyword engine keeps a credential-shaped
		// value in one of them out of the durable body (#269 review).
		ns := stripSecrets(a.namespace())
		if ns == "" {
			ns = "—"
		}
		since := "—"
		if !a.StartsAt.IsZero() {
			since = a.StartsAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s |\n", stripSecrets(a.severity()), stripSecrets(a.name()), ns, since)
	}
	b.WriteString("\n")

	// renderEvidence always renders at least the identity block, so the
	// evidence section is unconditional; the old empty-skip guard guarded
	// nothing.
	fmt.Fprintf(&b, "<details><summary>Evidence</summary>\n\n%s\n\n</details>\n\n", renderEvidence(r))

	payloadJSON := renderPayload(r)
	if payloadJSON != "" {
		fmt.Fprintf(&b, "<details><summary>Raw Alertmanager payload</summary>\n\n```json\n%s\n```\n\n</details>\n",
			clamp(payloadJSON, 60000))
	}

	return b.String()
}

// renderCommentBody is the briefer form used on re-fire. It records the new
// firing count and any severity shift; full body rebuild is unnecessary and
// noisy.
func renderCommentBody(r Report) string {
	var b strings.Builder
	b.WriteString("**Re-fire**\n\n")
	if r.PriorSeen > 0 {
		fmt.Fprintf(&b, "Seen %d time(s) recently.\n\n", r.PriorSeen)
	}
	if r.Narrative != "" {
		b.WriteString(clamp(r.Narrative, 1500))
		b.WriteString("\n\n")
	}
	fmt.Fprintf(&b, "Severity: `%s`\n", r.Group.Severity())
	return b.String()
}

func renderPayload(r Report) string {
	type payloadView struct {
		Group  string  `json:"group"`
		Status string  `json:"status"`
		Alerts []Alert `json:"alerts"`
	}
	pv := payloadView{
		Group:  r.Group.Key,
		Status: "firing",
		Alerts: sanitizedAlerts(r.Group.Alerts),
	}
	b, err := json.MarshalIndent(pv, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

// sanitizedAlerts copies alerts with credential-bearing label and annotation
// values redacted (issue #269). The issue is a durable record, so unlike the
// chat digest it keeps everything the payload carries; without this pass a
// description containing password=..., a Bearer header, or a JSON-quoted
// token is copied into the issue verbatim even though pod and backend logs
// are redacted.
//
// The originals must survive untouched: correlation, history, the model
// prompt and the Discord digest all read the same maps, and redacting them
// in place would delete evidence from paths where the leak was never the
// risk. So every map is rebuilt rather than modified.
func sanitizedAlerts(alerts []Alert) []Alert {
	if alerts == nil {
		// Preserve the serialized shape: a nil slice marshals as null, and an
		// empty-but-non-nil one as []. Rebuilding only what exists keeps the
		// payload byte-identical apart from redaction.
		return nil
	}
	out := make([]Alert, len(alerts))
	copy(out, alerts)
	for i := range out {
		// Fingerprint and Status are as sender-controlled as any label, and
		// this payload block is a durable verbatim echo. A real Alertmanager
		// fingerprint is a hex hash, but the webhook token fails open, so a
		// poster can put anything in either field; both pass the same gate as
		// the maps (#278 review).
		out[i].Fingerprint = stripSecrets(out[i].Fingerprint)
		out[i].Status = stripSecrets(out[i].Status)
		if out[i].Labels != nil {
			out[i].Labels = sanitizedMetadata(out[i].Labels)
		}
		if out[i].Annotations != nil {
			out[i].Annotations = sanitizedMetadata(out[i].Annotations)
		}
	}
	return out
}

// sanitizedMetadata copies m with every value passed through safeMetadataValue,
// the same redaction the evidence renderers apply. Sanitizing per value rather
// than the marshalled JSON keeps the payload valid: the keyword patterns end
// in \S+, which on serialized JSON would swallow the closing quote of a
// string and corrupt the document.
func sanitizedMetadata(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = safeMetadataValue(k, v)
	}
	return out
}

// findOpenIssue lists open issues labelled alert-triage and returns the one
// whose body contains the signature marker. Pagination stops at the first
// match; the API caps results at 100 per page which is fine for the
// steady-state of an alert-triage queue.
func (g *gitHubClient) findOpenIssue(ctx context.Context, sig string) (*ghIssue, error) {
	return scanMarkerRow(ctx, "github: open-issue", func(page int) ([]ghIssue, int, bool, error) {
		return g.listIssues(ctx, page, 100, "open")
	}, fmt.Sprintf(signatureMarker, sig))
}

// ghListBodyCap bounds how much of a paginated GitHub list response (issues,
// PRs) we'll buffer before failing the read. It aliases metricsBodyCap
// (4 MiB): the list endpoints are not known-small — findOpenIssue pages at
// 100 issues whose bodies each carry a full digest — so they take the shared
// bulk ceiling rather than a tighter guess.
const ghListBodyCap = metricsBodyCap

// ghSmallBodyCap bounds single-object GitHub replies (an issue create
// response, the repo record, a ref): the payload is known to be small, so the
// ceiling sits far below the bulk caps and anything larger is a misbehaving
// endpoint, not a real reply.
const ghSmallBodyCap = 64 << 10

// scanMarkerRow walks a paginated GitHub list and returns the first row whose
// body carries marker, or (nil, nil) when no row on any page does. The issue
// and PR dedup scans (findOpenIssue, findOpenPR) are the same walk — the same
// stop rules, marker match and page bound, differing only in the lister each
// drives, the marker it seeks and the label its journal line carries — so the
// walk lives here once and a change to it cannot fall out of step between the
// two arms. label prefixes the non-advancing rel="next" line so each scan
// keeps the exact journal wording it produced before, the way listPage keeps
// each lister's error label.
//
// Every stop reads as "no match": no rel="next" at all; a rel="next" that
// does not advance (pinned, backwards, or page-less — the scan would
// otherwise spin until the caller's context expires); and 20 pages, which is
// 2000 rows at the per_page=100 both callers pass.
func scanMarkerRow[T interface{ body() string }](ctx context.Context, label string, list func(page int) ([]T, int, bool, error), marker string) (*T, error) {
	page := 1
	for {
		rows, next, hasNext, err := list(page)
		if err != nil {
			return nil, err
		}
		for i := range rows {
			if strings.Contains(rows[i].body(), marker) {
				return &rows[i], nil
			}
		}
		if !hasNext {
			return nil, nil
		}
		// A non-advancing rel="next" (pinned, backwards, or page-less) would
		// spin the scan until the context expires; stop as if not found.
		if next <= page {
			logf("%s scan stopped at page %d: rel=next did not advance (%d)", label, page, next)
			return nil, nil
		}
		page = next
		if page > 20 {
			return nil, nil
		}
	}
}

// listPage fetches one page of a paginated GitHub list endpoint, decodes the
// reply into out, and returns the Link header's rel="next" page number with
// the presence flag parseNextPage derives: a rel="next" without a usable page
// number reads as (0, true), never as end of pages. The issue and PR listers
// share this read: each one differs only in the query it builds and how it
// walks the rows, so the request, the body cap and the pagination parse live
// here once.
//
// label prefixes both the status error and the wrapped read error, so every
// caller keeps the message it produced before. notFound, when non-nil, is
// the error returned for a 404 in place of the status error: the /issues
// endpoint's 404 means this token cannot see the repository at all, which is
// worth saying in its own words.
func (g *gitHubClient) listPage(ctx context.Context, rawURL, label string, notFound error, out any) (int, bool, error) {
	resp, err := g.doRequest(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && notFound != nil {
		return 0, false, notFound
	}
	if resp.StatusCode >= 300 {
		return 0, false, githubStatusError(label, resp)
	}
	body, err := readCappedBody(resp.Body, ghListBodyCap)
	if err != nil {
		return 0, false, fmt.Errorf("%s: %w", label, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return 0, false, err
	}
	if link := resp.Header.Get("Link"); link != "" {
		n, hasNext := parseNextPage(link)
		return n, hasNext, nil
	}
	return 0, false, nil
}

// listIssues returns one page of issues. The custom media type asks for the
// issues' labels inline so we don't have to fan out a second request per row
// just to compute the severity-change check.
func (g *gitHubClient) listIssues(ctx context.Context, page, perPage int, state string) ([]ghIssue, int, bool, error) {
	u, _ := url.Parse(g.apiURL + "/repos/" + g.repo + "/issues")
	q := u.Query()
	q.Set("state", state)
	q.Set("labels", "alert-triage")
	q.Set("per_page", fmt.Sprintf("%d", perPage))
	q.Set("page", fmt.Sprintf("%d", page))
	u.RawQuery = q.Encode()

	var raw []ghIssue
	notFound := fmt.Errorf("github: repo %q not found or token lacks access", g.repo)
	next, hasNext, err := g.listPage(ctx, u.String(), "github list", notFound, &raw)
	if err != nil {
		return nil, 0, false, err
	}
	// The /issues endpoint also returns pull requests; drop them on the
	// pull_request discriminator, never on body content. The marker search
	// cannot reject PRs: pull.go aliases prMarker to signatureMarker so a
	// generated PR body carries the same marker an incident issue would, and
	// a PR that gains the alert-triage label would otherwise be mistaken for
	// the open incident, suppressing the real issue and sending re-fire
	// comments to the PR (issue #272).
	issues := make([]ghIssue, 0, len(raw))
	for _, i := range raw {
		if i.PullRequest != nil {
			continue
		}
		issues = append(issues, i)
	}
	return issues, next, hasNext, nil
}

// parseNextPage extracts the next page number from a GitHub Link header by
// reading the URL parseLinkNext returns, so the issue and PR pagination
// scans read the same header the same way. The bool reports whether the
// header advertised any rel="next" at all: (0, false) is end of pages, while
// (0, true) is a rel="next" whose URL carries no usable page number (query
// stripped, unparseable, or page <= 0). Callers must never read (0, true) as
// end of pages; a scan cannot safely continue without a page to continue to.
func parseNextPage(link string) (int, bool) {
	href := parseLinkNext(link)
	if href == "" {
		return 0, false
	}
	u, err := url.Parse(href)
	if err != nil {
		return 0, true
	}
	page := u.Query().Get("page")
	if page == "" {
		return 0, true
	}
	var n int
	if _, err := fmt.Sscanf(page, "%d", &n); err != nil || n <= 0 {
		return 0, true
	}
	return n, true
}

func (g *gitHubClient) createIssue(ctx context.Context, title, body string, labels []string) (int, string, error) {
	payload := map[string]any{
		"title":  title,
		"body":   body,
		"labels": labels,
	}
	resp, err := g.doRequest(ctx, http.MethodPost, g.apiURL+"/repos/"+g.repo+"/issues", payload)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, "", githubStatusError("github create", resp)
	}
	var out ghIssue
	respBody, err := readCappedBody(resp.Body, ghSmallBodyCap)
	if err != nil {
		return 0, "", fmt.Errorf("github create: %w", err)
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return 0, "", err
	}
	return out.Number, out.HTMLURL, nil
}

func (g *gitHubClient) comment(ctx context.Context, number int, body string) error {
	return g.postIssueComment(ctx, number, body, "github comment")
}

// postIssueComment posts one comment on an issue. A PR comment is an issue
// comment on GitHub's API, so the single POST — URL, payload, status
// handling — serves both the incident re-fire note (comment) and the PR
// re-fire note (updatePR); each caller keeps the exact status-error label it
// produced before, the way listPage keeps each lister's label.
func (g *gitHubClient) postIssueComment(ctx context.Context, number int, body, label string) error {
	u := fmt.Sprintf("%s/repos/%s/issues/%d/comments", g.apiURL, g.repo, number)
	resp, err := g.doRequest(ctx, http.MethodPost, u, map[string]string{"body": body})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return githubStatusError(label, resp)
	}
	return nil
}

// lastCommentAt returns the created_at of the newest comment on an issue, the
// flap-control clock for the interval gate (issue #382). GitHub documents this
// endpoint's rows as ordered by ascending ID, the per-issue list accepts no
// sort parameter (only the repository-wide list does), and setHeaders pins the
// API version, so the newest comment is the last row of the last page. The
// page count is knowable only from page 1's Link header, so the rel="last"
// jump is the cheapest bounded read: at most two GETs. A zero time with nil
// error means the issue carries no readable comment timestamp (an empty or
// unexpected list); the caller treats it as unavailable.
func (g *gitHubClient) lastCommentAt(ctx context.Context, number int) (time.Time, error) {
	u := fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100", g.apiURL, g.repo, number)
	comments, last, err := g.fetchCommentPage(ctx, u)
	if err != nil {
		return time.Time{}, err
	}
	if last != "" {
		comments, _, err = g.fetchCommentPage(ctx, last)
		if err != nil {
			return time.Time{}, err
		}
	}
	if len(comments) == 0 {
		return time.Time{}, nil
	}
	return comments[len(comments)-1].CreatedAt, nil
}

// fetchCommentPage fetches one page of an issue's comments and returns the
// rows plus the Link rel="last" URL ("" when there is none).
func (g *gitHubClient) fetchCommentPage(ctx context.Context, rawURL string) ([]ghComment, string, error) {
	resp, err := g.doRequest(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, "", githubStatusError("github comments", resp)
	}
	body, err := readCappedBody(resp.Body, ghListBodyCap)
	if err != nil {
		return nil, "", fmt.Errorf("github comments: %w", err)
	}
	var comments []ghComment
	if err := json.Unmarshal(body, &comments); err != nil {
		return nil, "", err
	}
	return comments, parseLinkRel(resp.Header.Get("Link"), "last"), nil
}

// setSeverityLabel replaces the issue's severity label with want, leaving all
// non-severity labels (alert-triage, operator-added labels) untouched. The
// labels endpoint replaces the whole set, so we resend the non-severity labels
// we want to keep and drop any stale severity label this service manages, then
// append the new severity. want is itself a severity label, so it cannot
// duplicate a kept label.
func (g *gitHubClient) setSeverityLabel(ctx context.Context, number int, existing []ghLabel, want string) error {
	labels := make([]string, 0, len(existing)+1)
	for _, l := range existing {
		if isSeverityLabel(l.Name) {
			continue
		}
		labels = append(labels, l.Name)
	}
	labels = append(labels, want)

	payload := map[string]any{"labels": labels}
	u := fmt.Sprintf("%s/repos/%s/issues/%d/labels", g.apiURL, g.repo, number)
	resp, err := g.doRequest(ctx, http.MethodPut, u, payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return githubStatusError("github labels", resp)
	}
	return nil
}

func (g *gitHubClient) setHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "alert-triage")
}

// doRequest builds and sends one GitHub API request. A non-nil payload is
// JSON-encoded and sent with the matching Content-Type; a nil payload sends no
// body, which is every read path. Status handling stays at the call sites: a
// 404, 403 or 422 means something specific enough that folding it into one
// generic error here would lose it. The response body is left open for the
// caller to read and close.
func (g *gitHubClient) doRequest(ctx context.Context, method, rawURL string, payload any) (*http.Response, error) {
	var body io.Reader
	if payload != nil {
		buf, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	g.setHeaders(req)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return g.hc.Do(req)
}

// githubStatusError formats a non-success GitHub response: the caller's label, the
// HTTP status, and a bounded sample of the body. The sample is capped so a
// verbose proxy error cannot fill memory; a caller that needs a specific
// message for a status checks it before reaching here.
func githubStatusError(prefix string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("%s: %s: %s", prefix, resp.Status, string(body))
}

// Commit relevance for a Flux reconcile. A healthy Flux reconcile is neutral
// (see fluxActivity), but when the source is GitHub we can fetch the commit
// that the revision references and check whether its changed files intersect
// the workload's GitOps path or declared component paths. The evidence is
// deliberately best-effort: a non-GitHub source, a private-repo 404, an
// unparseable revision, or any API failure degrades to Unknown so the digest
// keeps shipping instead of being blocked on an external lookup.
//
// The State values are the three the issue asks for:
//   - "touches"          - the commit changed at least one file under the
//     workload path or one of the declared component
//     paths.
//   - "does_not_touch"   - the commit was fetched successfully and no changed
//     file intersects the workload/component paths.
//   - "unknown"          - any other reason: unsupported host, unparseable
//     revision, API failure, private-repo auth failure,
//     or empty workload path.
const (
	commitRelevanceTouches      = "touches"
	commitRelevanceDoesNotTouch = "does_not_touch"
	commitRelevanceUnknown      = "unknown"
)

// CommitRelevance is the result of classifying a reconciled GitHub commit
// against the workload's Git surface. Fields are populated as far as the
// lookup could get; Reason is always human-readable and is the single thing
// the rendering layer shows when State is "unknown" so the operator can see
// why the check degraded. CommitMessage is the raw commit message body and
// is treated as untrusted external text by the renderer; the page also
// never carries the full message — only a short, flattened summary line.
type CommitRelevance struct {
	State          string   // touches | does_not_touch | unknown
	RepoURL        string   // e.g. https://github.com/owner/repo
	Revision       string   // the full Flux revision string the lookup tried
	SHA            string   // the bare SHA the API was queried with
	WorkloadPath   string   // repository-relative workload path that was checked
	ComponentPaths []string // repository-relative component paths (issue #134)
	MatchingPaths  []string // subset of changed files that matched
	CommitMessage  string   // short, flattened message; treated as untrusted
	Reason         string   // short explanation; shown only when State == "unknown"
}

// parseGitHubRepoURL extracts the owner/name from a GitHub repository URL.
// Accepted forms:
//   - https://github.com/<owner>/<repo>[.git]
//   - http://github.com/<owner>/<repo>[.git]
//   - git@github.com:<owner>/<repo>[.git]
//   - ssh://git@github.com/<owner>/<repo>[.git]
//
// Non-github.com hosts (a self-hosted Enterprise host, a GitLab URL) return
// ("", "", false) so the lookup degrades to "unknown" rather than guessing.
// Trailing ".git", trailing slashes, and the auth segment are stripped before
// the owner/repo pair is extracted. This is a string parser, not a URL parser:
// the GitHub Enterprise case has too many forms to be worth a full parse.
func parseGitHubRepoURL(raw string) (owner, name string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	// Normalise the scp-style ssh form ("git@github.com:owner/repo")
	// to "ssh://git@github.com/owner/repo" so the url.Parse below can
	// extract the host: the standard library treats the scp form as a
	// single opaque path.
	if i := strings.Index(raw, "@"); i >= 0 && !strings.Contains(raw[i:], "://") {
		// Find the first ':' after the '@', which separates the
		// host from the path in scp syntax.
		rest := raw[i+1:]
		if j := strings.Index(rest, ":"); j >= 0 {
			host := rest[:j]
			path := rest[j+1:]
			raw = "ssh://" + raw[:i] + "@" + host + "/" + path
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// Maybe the input was just "github.com/owner/repo"; split on '/'.
		parts := strings.Split(strings.TrimLeft(raw, "/"), "/")
		return matchGitHubHost(parts)
	}
	host := strings.ToLower(u.Host)
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	if host != "github.com" {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	// parts is [owner, repo]; reject anything longer so a stray
	// fragment does not produce a malformed lookup.
	return splitOwnerRepo(parts)
}

// matchGitHubHost turns ["github.com", owner, repo(.git?)] into (owner, repo)
// for the case where the input lacked a scheme and the host ended up in
// the path. Anything other than exactly three path elements is rejected.
func matchGitHubHost(parts []string) (owner, name string, ok bool) {
	if len(parts) == 3 && strings.EqualFold(parts[0], "github.com") {
		return splitOwnerRepo(parts[1:])
	}
	return "", "", false
}

// splitOwnerRepo turns [owner, repo] into (owner, repo-without-.git).
// Rejects empty entries so a stray fragment or double slash cannot
// produce a malformed repo lookup.
func splitOwnerRepo(parts []string) (owner, name string, ok bool) {
	if len(parts) != 2 {
		return "", "", false
	}
	o, r := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if o == "" || r == "" {
		return "", "", false
	}
	return o, strings.TrimSuffix(r, ".git"), true
}

// parseFluxRevisionSHA extracts a usable SHA from a Flux revision string.
// Flux v2 stamps revisions in the form:
//
//	refs/heads/<branch>@sha1:<40-char-hex>
//	refs/tags/<tag>@sha1:<40-char-hex>
//	<branch>@sha1:<40-char-hex>
//	sha1:<40-char-hex>
//	<40-char-hex>
//
// Any revision string that does not carry a 40-character lowercase or
// uppercase hex SHA returns ("", false) so the GitHub lookup degrades to
// "unknown" rather than firing an API request that the server will reject.
// The algorithm prefix is hard-coded to "sha1" because that is what Flux
// stamps today; a future "sha256:" prefix would be a separate change so
// it is rejected rather than silently coerced.
func parseFluxRevisionSHA(rev string) (sha string, ok bool) {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		return "", false
	}
	// Accept either "<algo>:<hex>" (when the part before ":" looks like
	// a Flux ref) or a bare 40-char hex. The two arms are kept separate
	// so a future algorithm prefix is a single-line change rather than
	// a rewrite of this branch.
	if i := strings.Index(rev, ":"); i >= 0 {
		head := rev[:i]
		algo := head
		if j := strings.LastIndex(head, "@"); j >= 0 {
			algo = head[j+1:]
		}
		if algo != "sha1" {
			return "", false
		}
		rev = rev[i+1:]
	}
	if !isHex40(rev) {
		return "", false
	}
	return strings.ToLower(rev), true
}

// isHex40 is true for a 40-character string of [0-9a-fA-F]. SHA-1 is the
// algorithm Flux stamps today; a 64-character SHA-256 revision is not
// currently produced by Flux but the helper is kept strict so the parser
// does not silently accept a truncated value.
func isHex40(s string) bool {
	// The hex scan is enrich_redact.go's isHexRun; the length bound is what
	// keeps this strict to SHA-1.
	return len(s) == 40 && isHexRun(s)
}

// pathIntersects reports whether any changed file lives under one of the
// declared workload paths. The matching paths are returned so the renderer
// can list exactly which files were the trigger; the workload path and any
// declared component paths are all considered equivalent (a component is
// part of the workload's effective Git surface per #134).
//
// All comparisons are done on cleaned, repository-relative paths: leading
// and trailing slashes are stripped, ".." segments are collapsed, and the
// match is a path-prefix check so a workload at "apps/payments" matches a
// changed file at "apps/payments/deployment.yaml". The comparison is also
// anchored at the path boundary, so a workload at "app" does NOT match a
// changed file at "application/x" — the prefix has to land on a segment
// boundary, otherwise unrelated directories fuse.
func pathIntersects(workloadPath string, componentPaths, changedFiles []string) []string {
	var matches []string
	roots := make([]string, 0, 1+len(componentPaths))
	if w := cleanRepoPath(workloadPath); w != "" {
		roots = append(roots, w)
	}
	for _, c := range componentPaths {
		if cp := cleanRepoPath(c); cp != "" && cp != cleanRepoPath(workloadPath) {
			roots = append(roots, cp)
		}
	}
	if len(roots) == 0 {
		return nil
	}
	for _, f := range changedFiles {
		cf := cleanRepoPath(f)
		if cf == "" {
			continue
		}
		for _, root := range roots {
			if cf == root || strings.HasPrefix(cf, root+"/") {
				matches = append(matches, f)
				break
			}
		}
	}
	return matches
}

// resolveWorkloadPaths normalizes the workload path and each declared
// component path to repository-relative form. Flux documents
// spec.components as local, relative paths: every component is relative to
// the Kustomization's spec.path (the workload path), not to the repo root.
// So each component is resolved against the workload path using repo path
// semantics, whether or not it contains "..": a component "deploy/prod"
// under workload "apps/payments" is "apps/payments/deploy/prod", and
// "../shared" under workload "apps/payments/prod" is "apps/payments/shared".
// A component that resolves above the repo root (a malformed spec) is
// reported as not-ok; it would match changed files that are not part of
// this workload's Git surface, so the caller degrades to "unknown".
func resolveWorkloadPaths(workloadPath string, componentPaths []string) ([]string, bool) {
	base := cleanRepoPath(workloadPath)
	if base == "" {
		return nil, false
	}
	resolved := make([]string, 0, len(componentPaths))
	for _, c := range componentPaths {
		rel := joinRepoPaths(base, c)
		if rel == "" {
			// Escapes the repo root: reject the whole lookup.
			return nil, false
		}
		resolved = append(resolved, rel)
	}
	return resolved, true
}

// joinRepoPaths resolves a component path against a base repo-relative
// path, returning "" when the result escapes the repo root. Uses
// repository (Unix) path semantics. The component is split on its raw
// form: ".." segments are the very thing being resolved, so they must
// survive (cleanRepoPath would have dropped them). A component without
// any ".." simply appends its segments to the base, which is exactly
// how Flux's local relative component paths compose.
func joinRepoPaths(base, comp string) string {
	parts := strings.Split(cleanRepoPath(base), "/")
	for _, seg := range strings.Split(strings.TrimLeft(comp, "/"), "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(parts) == 0 {
				// Escapes the repo root.
				return ""
			}
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, seg)
		}
	}
	return strings.Join(parts, "/")
}

// cleanRepoPath trims leading/trailing slashes and collapses redundant
// separators without using filepath.Clean (which is OS-dependent — this is
// always a Unix-style Git path). A leading ".." or "." collapses to "" so
// the caller can drop it; the digest never renders traversal attempts.
func cleanRepoPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimLeft(p, "/")
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	// Replace any run of '/' with a single one, then split on '/' so
	// ".." segments can be removed the same way path.Clean would for a
	// repository-relative path.
	parts := strings.Split(strings.ReplaceAll(p, "\\", "/"), "/")
	out := parts[:0]
	for _, seg := range parts {
		switch seg {
		case "", ".":
			continue
		case "..":
			// Reaching a parent of the repo root is meaningless here;
			// drop the segment so we never emit a path that escapes.
			continue
		default:
			out = append(out, seg)
		}
	}
	return strings.Join(out, "/")
}

// commitFetch is one commit-detail read, in flight or finished: the changed
// file paths across every page, plus the flattened first line of the commit
// message. done closes when the result fields are set, so a caller that finds
// the record early waits and reads them after.
type commitFetch struct {
	done    chan struct{}
	files   []string
	message string
	err     error
}

// fetchCommitDetail returns the changed files and the first line of the
// message of one commit, at most one commit-detail read per
// "ownerRepo@sha" for the client's lifetime (issue #375). The record is
// claimed under mu before the request starts, so callers arriving while it is
// in flight wait on it instead of issuing their own GET. Failures are
// memoized too: every group sharing a refused sha then degrades to the
// same "unknown" reason without re-billing the rate limit. The first caller's
// error is shared, so a first request its context canceled makes every caller
// of that sha degrade — the flush is being torn down regardless.
func (g *gitHubClient) fetchCommitDetail(ctx context.Context, ownerRepo, sha string) ([]string, string, error) {
	if g == nil {
		return nil, "", fmt.Errorf("github: no client")
	}
	if ownerRepo == "" {
		return nil, "", fmt.Errorf("github: empty repo")
	}
	if sha == "" {
		return nil, "", fmt.Errorf("github: empty sha")
	}
	key := ownerRepo + "@" + sha
	g.mu.Lock()
	if g.commits == nil {
		g.commits = make(map[string]*commitFetch)
	}
	rec, existing := g.commits[key]
	if !existing {
		rec = &commitFetch{done: make(chan struct{})}
		g.commits[key] = rec
	}
	g.mu.Unlock()
	if existing {
		// A waiter gives up on its own context: it must not be held for as
		// long as another caller's request is, only for as long as its own.
		select {
		case <-rec.done:
			return rec.files, rec.message, rec.err
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	rec.files, rec.message, rec.err = g.requestCommitDetail(ctx, ownerRepo, sha)
	close(rec.done)
	return rec.files, rec.message, rec.err
}

// requestCommitDetail performs the paginated read behind
// fetchCommitDetail. ownerRepo is the "owner/name" the commit belongs to —
// derived from the workload's GitRepository URL, not necessarily the
// configured GITHUB_REPO the client was built against (the token and HTTP
// client are reused across repos; only the /repos/ path changes).
//
// The commit endpoint is paginated: a large commit (a mass rename) can
// spread its files across multiple pages of up to 300. We follow the Link
// rel="next" header until there is no next page so an incomplete file list
// never turns into a confident "does not touch" — the whole point of the
// lookup (issue #135) is a positive negative, and that only holds when the
// file set is complete. A hard page cap bounds a misbehaving proxy that
// repeats rel="next"; hitting it is an error so the caller degrades to
// "unknown".
//
// A 404 (the most common non-success — private-repo auth failure, a fork
// the token cannot see, a never-existed SHA) is folded into the err return
// so the caller can label the relevance "unknown". Network errors,
// timeouts, and 5xx all bubble up untouched so the caller can decide
// whether to log them. The 1 MiB per-page decode cap (in fetchCommitPage)
// keeps a misbehaving proxy returning a verbose error body from blowing
// memory.
//
// The message comes from the first page: every page carries the same
// commit object, so reading it never costs a request of its own.
func (g *gitHubClient) requestCommitDetail(ctx context.Context, ownerRepo, sha string) ([]string, string, error) {
	// 300 is the documented per-page maximum for this endpoint; per_page is
	// fixed on the first page and carried forward in each rel="next" URL.
	url := g.apiURL + "/repos/" + ownerRepo + "/commits/" + sha + "?per_page=300"
	// 300 files/page * 100 pages = 30k files, far beyond any real commit.
	const maxPages = 100
	var files []string
	var message string
	for i := 0; ; i++ {
		if i >= maxPages {
			return nil, "", fmt.Errorf("github: commit %s file list incomplete (reached %d pages)", sha, maxPages)
		}
		pageFiles, pageMessage, next, err := g.fetchCommitPage(ctx, url)
		if err != nil {
			return nil, "", err
		}
		files = append(files, pageFiles...)
		if i == 0 {
			message = pageMessage
		}
		if next == "" {
			break
		}
		url = next
	}
	return files, message, nil
}

// fetchCommitPage fetches one page of the commit endpoint and returns the
// file names on that page, the page's commit message, and the URL of the
// next page (from the Link rel="next" header) or "" when there is none.
//
// A renamed file contributes BOTH its new (filename) and old
// (previous_filename) path: a move out of the workload still changes the
// workload's Git surface, so dropping the old path would turn that into a
// false "does not touch" (issue #185).
func (g *gitHubClient) fetchCommitPage(ctx context.Context, url string) ([]string, string, string, error) {
	resp, err := g.doRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", "", fmt.Errorf("github: commit not found or token lacks access")
	}
	if resp.StatusCode == http.StatusForbidden {
		// Rate-limited or private-repo permission denied; the message
		// is not actionable for the operator, so collapse to one shape.
		return nil, "", "", fmt.Errorf("github: commit forbidden (rate limit or permissions)")
	}
	if resp.StatusCode >= 300 {
		return nil, "", "", githubStatusError("github commit", resp)
	}
	var payload struct {
		Commit struct {
			Message string `json:"message"`
		} `json:"commit"`
		Files []struct {
			Filename         string `json:"filename"`
			Status           string `json:"status"`
			PreviousFilename string `json:"previous_filename"`
		} `json:"files"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, "", "", fmt.Errorf("github commit decode: %w", err)
	}
	out := make([]string, 0, len(payload.Files))
	for _, f := range payload.Files {
		if f.Filename != "" {
			out = append(out, f.Filename)
		}
		// A rename's source path stays in the changed set (issue #185).
		if f.Status == "renamed" && f.PreviousFilename != "" {
			out = append(out, f.PreviousFilename)
		}
	}
	// Flatten to one line at the source so no newline can smuggle a
	// second line of untrusted commit text into the evidence; the
	// renderer still fences the result.
	message := payload.Commit.Message
	if i := strings.IndexByte(message, '\n'); i >= 0 {
		message = message[:i]
	}
	next := ""
	if link := resp.Header.Get("Link"); link != "" {
		next = parseLinkNext(link)
	}
	return out, strings.TrimSpace(message), next, nil
}

// parseLinkNext extracts the next-page URL from a GitHub Link header
// ("<url>; rel=\"next\", <url>; rel=\"last\"") or "" when the header has no
// rel="next" part. The URL is the part wrapped in <...>; we take the whole
// thing so its per_page/page query params are preserved verbatim.
func parseLinkNext(link string) string {
	return parseLinkRel(link, "next")
}

// parseLinkRel extracts the URL labelled with the given Link rel value
// ("next", "last", ...) or "" when the header carries no such part.
func parseLinkRel(link, rel string) string {
	want := `rel="` + rel + `"`
	for _, part := range strings.Split(link, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, want) {
			continue
		}
		i := strings.IndexByte(part, '<')
		j := strings.LastIndexByte(part, '>')
		if i >= 0 && j > i {
			return part[i+1 : j]
		}
		return part
	}
	return ""
}

// classifyCommit is the convenience entry point the enrichment layer uses.
// It parses the repo URL and revision, fetches the commit's changed files
// and message if both parsed and the workload path is non-empty, and
// classifies the result as touches/does_not_touch/unknown. The fetch is
// memoized per client on (repo, sha), so groups sharing a revision share
// one read (issue #375). Failures at any step degrade to a single
// CommitRelevance with State == "unknown" so the renderer can present a
// neutral note ("could not determine") rather than pretending the lookup
// did not happen.
//
// componentPaths may be nil; they are accepted separately so callers that
// do not yet have #134's KustomizationTopology in their hands can still
// classify against the workload path alone. The shape stays the same once
// #134 lands — only the slice gets populated from there.
func classifyCommit(ctx context.Context, gh *gitHubClient, repoURL, revision, workloadPath string, componentPaths []string) CommitRelevance {
	out := CommitRelevance{
		RepoURL:        repoURL,
		Revision:       revision,
		WorkloadPath:   workloadPath,
		ComponentPaths: append([]string(nil), componentPaths...),
		State:          commitRelevanceUnknown,
	}
	if gh == nil {
		out.Reason = "GitHub client not configured (GITHUB_REPO/GITHUB_TOKEN unset)"
		return out
	}
	if repoURL == "" {
		out.Reason = "no GitOps repository URL resolved for the workload"
		return out
	}
	owner, name, ok := parseGitHubRepoURL(repoURL)
	if !ok {
		out.Reason = "GitOps repository host is not github.com"
		return out
	}
	// The commit is fetched from the repo the workload's GitRepository
	// resolved to — owner/name above — not from the configured GITHUB_REPO
	// the client was built against. The client's token and HTTP transport
	// are reused across repos; only the /repos/ path changes. A workload
	// whose source lives in a different (GitHub) repo than the
	// issue-tracking one is a perfectly valid lookup, and treating it as
	// "unknown" would turn a working cross-repo deployment into a silent
	// negative.
	ownerRepo := owner + "/" + name
	sha, ok := parseFluxRevisionSHA(revision)
	if !ok {
		out.Reason = "Flux revision is not SHA-bearing: " + truncate(revision, 80)
		return out
	}
	if workloadPath == "" {
		out.Reason = "no workload path resolved (resolveRepoPaths returned nothing)"
		return out
	}
	// A Kustomization's declared components are relative to its spec.path,
	// not to the repo root, so they are resolved against the workload path
	// before the path intersection is computed. A component that escapes
	// the repo root after resolution (a malformed spec) is dropped: it
	// would match things that are not part of this workload's Git surface.
	resolved, ok := resolveWorkloadPaths(workloadPath, componentPaths)
	if !ok {
		out.Reason = "workload path is not a valid repo-relative path"
		return out
	}
	out.WorkloadPath = cleanRepoPath(workloadPath)
	out.ComponentPaths = append([]string(nil), resolved...)
	out.SHA = sha
	files, message, err := gh.fetchCommitDetail(ctx, ownerRepo, sha)
	if err != nil {
		out.Reason = truncate(err.Error(), 200)
		return out
	}
	matches := pathIntersects(out.WorkloadPath, out.ComponentPaths, files)
	out.MatchingPaths = matches
	out.State = commitRelevanceDoesNotTouch
	if len(matches) > 0 {
		out.State = commitRelevanceTouches
	}
	out.CommitMessage = message
	return out
}

// clamp lives in enrich.go; the GitHub body builder reuses it.
