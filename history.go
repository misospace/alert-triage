package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

type sighting struct {
	Signature string    `json:"sig"`
	Title     string    `json:"title"`
	At        time.Time `json:"at"`
	// seq is the in-process sequence number Record assigns, used by
	// Compact to tell which in-window records a mid-rewrite rename
	// stranded on the old inode. It is unexported, so the JSONL format
	// is unchanged. Records loaded from disk keep seq 0, which marks
	// them as predating this process; live records are always >= 1.
	seq uint64
}

// History records every group the service has reported, so a digest can say
// whether an incident is novel or routine. It is deliberately a flat JSONL file
// rather than a database: the volume is a handful of records a day, and a file
// on the PVC survives restarts without a schema or a driver.
type History struct {
	mu sync.Mutex
	// fileMu serializes on-disk operations: appendLine's append and
	// Compact's rename. Without it a rename would race a concurrent
	// append and strand the appended record on the old inode. Lock
	// order is always mu -> fileMu, never the reverse; Compact's rename
	// takes only fileMu (no mu).
	fileMu          sync.Mutex
	path            string
	retain          time.Duration
	entries         []sighting
	seq             uint64
	lastAppendedSeq uint64
}

func NewHistory(path string, retain time.Duration) (*History, error) {
	h := &History{path: path, retain: retain}
	if err := h.load(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *History) load() error {
	f, err := os.Open(h.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		// Any other open failure (corruption, permission denied, stale
		// mount) leaves the service still able to start: we begin with an
		// empty history and the on-disk file is left untouched so an
		// operator can inspect or move it aside.
		logf("history: open failed, starting empty: %v", err)
		return nil
	}
	defer f.Close()

	cutoff := time.Now().Add(-h.retain)
	// Stream the file line by line so a single corrupt/out-of-band line is
	// bounded in memory and the rest of the file never all sits in memory
	// at once. Each line is parsed as it is read; the oversized-line
	// handling (skip + log) lives in readHistoryLines.
	readHistoryLines(f, func(line []byte) bool {
		var s sighting
		// A truncated final line (killed mid-write) must not stop startup.
		if err := json.Unmarshal(line, &s); err != nil {
			return true
		}
		if s.At.After(cutoff) {
			h.entries = append(h.entries, s)
		}
		return true
	})
	return nil
}

// oversizedLineCap is the per-line size the loader is willing to retain.
// JSONL lines here are small; anything over this cap is a corrupt or
// out-of-band record that is skipped and logged.
const oversizedLineCap = 1024 * 1024

// oversizedLineSample is how much of an oversized record we keep around so
// the skip log can quote a fragment. The rest of the record is discarded
// through its newline, so a corrupt line is bounded in memory instead of
// fully buffered.
const oversizedLineSample = 512

// readHistoryLines streams a JSONL file line by line, calling parse with
// each line as it is read. parse returns false to stop the read early.
//
// A bufio.Scanner here used to end the whole read at the first line over
// its 1 MiB token cap (bufio.ErrTooLong), silently dropping every record
// after it; the next Compact then persisted the truncated snapshot, turning
// a transient read failure into permanent loss. readHistoryLine has no
// such cap: an oversized line is skipped, logged once with its line number
// and the file offset where the skipped record began, and the read
// continues from the following line. The stream is read into parse one line at a time, so
// the file is never buffered whole, and an oversized record is retained
// only up to oversizedLineSample bytes while the remainder is discarded.
func readHistoryLines(f *os.File, parse func(line []byte) bool) {
	r := bufio.NewReaderSize(f, 64*1024)
	var (
		lineNo int
		// off tracks the absolute file offset of the start of the current
		// line. The loader runs over a freshly opened file, so the read
		// offset equals the file offset.
		off int64
	)
	for {
		line, lineStart, consumed, err := readHistoryLine(r, off)
		off = lineStart + int64(consumed)
		if len(line) > 0 {
			lineNo++
		}
		// Oversize is measured on the bytes read for the record INCLUDING
		// its newline terminator: a record whose terminator-inclusive
		// length exceeds oversizedLineCap is treated as a corrupt/out-of-
		// band record, skipped, and logged once. The check runs before the
		// EOF return on purpose: an unterminated oversized final line
		// (ReadSlice hands back its trailing fragment with io.EOF) must be
		// logged and skipped exactly once and never parsed.
		if int64(consumed) > oversizedLineCap {
			logf("history: skipping oversized line %d at file offset %d (%d bytes over %d cap, %q)",
				lineNo, lineStart, consumed-oversizedLineCap, oversizedLineCap, string(line))
		} else if len(line) > 0 {
			// Parse a real record, including a valid final line that ended
			// the file without a trailing newline (ReadSlice returns that
			// final fragment together with io.EOF). Oversized and blank
			// lines are never parsed.
			if !parse(line) {
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				logf("history: read failed, keeping what was read: %v", err)
			}
			return
		}
	}
}

// readHistoryLine reads one line from r. startOff is the file offset where
// this line begins; it is returned so the caller can report the offset in
// the oversized-line log. consumed is the number of bytes taken from the
// stream for this line (including the terminator, when there is one) so
// the caller can advance its running offset correctly even when the
// oversized line's retained sample is shorter than the record it skipped.
//
// Lines within the cap are returned whole. An oversized line is retained
// only up to oversizedLineSample bytes and the remainder is discarded
// through its newline, so a corrupt/out-of-band record cannot occupy an
// unbounded amount of memory.
//
// The read is built on ReadSlice, which yields buffer-full fragments
// (bufio.ErrBufferFull) without accumulating the record. ReadBytes is not
// usable here: it buffers the entire record before returning when no
// newline is found in the buffer, so a corrupt multi-megabyte line would
// be fully allocated before the cap could bound anything.
//
// The returned error is nil only when the line was newline-terminated.
// io.EOF means the line ended the file (a final line without a trailing
// newline).
func readHistoryLine(r *bufio.Reader, startOff int64) (line []byte, lineStart int64, consumed int, err error) {
	var (
		buf []byte
		// tail is the last oversizedLineSample bytes of the record so
		// far, once it has exceeded the cap. It is kept in its own
		// storage: ReadSlice fragments alias the reader's internal
		// buffer, which the next read reuses, so a retained fragment
		// must be copied out of it.
		tail []byte
		// skipping is true once the record has exceeded the cap.
		skipping bool
	)
	for {
		frag, fragErr := r.ReadSlice('\n')
		consumed += len(frag)
		if skipping {
			// The record is already known to be oversized: drain it to
			// its newline (or EOF), retaining only the tail sample.
			tail = tailKeep(tail, frag, oversizedLineSample)
			if fragErr != bufio.ErrBufferFull {
				return tail, startOff, consumed, fragErr
			}
			continue
		}
		if int64(consumed) > oversizedLineCap {
			// This record is over the cap from here on: keep a bounded
			// tail sample and discard the rest as it streams by.
			skipping = true
			tail = tailKeep(buf, frag, oversizedLineSample)
			buf = nil
			if fragErr != bufio.ErrBufferFull {
				return tail, startOff, consumed, fragErr
			}
			continue
		}
		// Within the cap: accumulate the whole line. append copies the
		// fragment, so no aliasing of the reader's buffer survives.
		buf = append(buf, frag...)
		if fragErr != bufio.ErrBufferFull {
			return buf, startOff, consumed, fragErr
		}
	}
}

// tailKeep returns the last keep bytes of prev+frag (or all of it when it
// is no longer than keep) in fresh storage. The copy matters: ReadSlice
// fragments alias the reader's internal buffer, and that buffer is reused
// on the next fill, so a retained fragment left as a slice of it would
// silently change under us.
func tailKeep(prev, frag []byte, keep int) []byte {
	combined := make([]byte, 0, len(prev)+len(frag))
	combined = append(append(combined, prev...), frag...)
	if len(combined) <= keep {
		return combined
	}
	out := make([]byte, keep)
	copy(out, combined[len(combined)-keep:])
	return out
}

// PriorSeen reports how many times the given signature has been recorded
// within the retention window. Unlike Record it does not mutate state or
// append to the on-disk log, so callers can inspect history before deciding
// whether to record.
func (h *History) PriorSeen(sig string) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	cutoff := time.Now().Add(-h.retain)
	n := 0
	for _, e := range h.entries {
		if !e.At.After(cutoff) {
			continue
		}
		if e.Signature == sig {
			n++
		}
	}
	return n
}

// Record stores a sighting and returns how many times this signature has been
// seen before, within the retention window and excluding the one just added.
func (h *History) Record(sig, title string, at time.Time) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	cutoff := at.Add(-h.retain)
	prior := 0
	kept := h.entries[:0]
	for _, e := range h.entries {
		if e.At.Before(cutoff) {
			continue
		}
		kept = append(kept, e)
		if e.Signature == sig {
			prior++
		}
	}
	h.entries = kept
	// Assign the sequence number under mu, in the same critical section
	// as the in-memory append and the (blocking) file append, so seq
	// order matches on-disk append order. Compact relies on that to
	// recover the records a mid-rewrite rename strands. The increment
	// comes first so live records always have seq >= 1: seq 0 is
	// reserved for records loaded from disk, which must never be matched
	// by Compact's re-append range.
	h.seq++
	s := sighting{Signature: sig, Title: title, At: at, seq: h.seq}
	h.entries = append(h.entries, s)

	h.appendLine(s)
	return prior
}

// appendLine best-effort persists one record. Losing history is not worth
// failing a digest over, so errors are swallowed after being surfaced once.
// The whole open/append/close runs under fileMu so it cannot race Compact's
// rename: an append that slips in before the rename advances lastAppendedSeq
// past s.seq and is re-appended after it, and one that slips in after lands
// in the new file and is left alone.
func (h *History) appendLine(s sighting) {
	if h.path == "" {
		return
	}
	h.fileMu.Lock()
	defer h.fileMu.Unlock()
	// O_RDWR so the tail check can read the last byte. A write-only history
	// file (e.g. mode 0o200) fails that open, so fall back to O_WRONLY and
	// append without the check rather than stop persisting history.
	f, err := os.OpenFile(h.path, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o644)
	checkTail := true
	if err != nil {
		f, err = os.OpenFile(h.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		checkTail = false
		if err != nil {
			logf("history: append failed: %v", err)
			return
		}
		logf("history: history file is not readable, appending without tail check")
	}
	defer f.Close()
	needNewline := false
	if checkTail {
		needNewline, err = tailUnterminated(f)
		if err != nil {
			logf("history: tail check failed, skipping append: %v", err)
			return
		}
	}
	// Terminator and record share one write so a crash between them cannot
	// leave a bare-newline tail.
	var buf bytes.Buffer
	if needNewline {
		buf.WriteByte('\n')
	}
	if err := json.NewEncoder(&buf).Encode(s); err != nil {
		logf("history: encode failed: %v", err)
		return
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		logf("history: append failed: %v", err)
		return
	}
	h.lastAppendedSeq = s.seq
}

// tailUnterminated reports whether a non-empty file's final byte is not a
// newline. An unterminated tail — a complete final record missing its newline,
// or a partial record from a kill mid-write — would fuse the next record onto
// the same JSONL line and drop both on the next load, so appendLine prepends a
// newline before writing. Empty and already-terminated files need no newline.
func tailUnterminated(f *os.File) (bool, error) {
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if st.Size() == 0 {
		return false, nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], st.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// compactRewriteDelay is a hook tests use to slow the temp-file write
// in Compact so they can observe PriorSeen and Record running
// concurrently with the rename. It is nil in production.
var compactRewriteDelay func()

// Compact rewrites the file without expired records. Called periodically
// so the file cannot grow without bound.
//
// The on-disk rewrite and rename run without holding h.mu so concurrent
// PriorSeen and Record callers do not stall on a slow filesystem; only
// the in-memory snapshot and the swap back into h.entries are guarded.
// A Record running mid-Compact appends to h.path (not the .tmp path), so
// the temp file is never half-written from another caller's view. fileMu
// serializes that append against the rename: an append that lands before
// the rename is re-appended to the post-rename file, and one that lands
// after is left alone, so a mid-rewrite record is neither lost nor
// duplicated.
//
// This assumes a single caller: runCompactLoop is the only place Compact
// is invoked, so two concurrent Compacts cannot re-append against each
// other's renames.
func (h *History) Compact() error {
	if h.path == "" {
		return nil
	}

	// Snapshot the in-window entries under the lock and release it. The
	// copy lives in a fresh backing array so a concurrent Record that
	// reuses h.entries' storage cannot trample the snapshot. seqMark is
	// the highest seq in the snapshot (h.seq); a Record running during
	// the rewrite takes a seq above it. lastAppendedSeq is the highest
	// seq persisted to the old inode; read again just before the rename
	// it marks the last record the rename stranded there.
	h.mu.Lock()
	snapshotCutoff := time.Now().Add(-h.retain)
	snapshot := make([]sighting, 0, len(h.entries))
	for _, e := range h.entries {
		if e.At.After(snapshotCutoff) {
			snapshot = append(snapshot, e)
		}
	}
	seqMark := h.seq
	h.mu.Unlock()

	// Write the snapshot to a temp file and rename it into place. No
	// h.mu is held during this window: a slow filesystem here cannot
	// stall the flush loop's PriorSeen/Record calls.
	tmp := h.path + ".tmp"
	if err := writeHistoryFile(tmp, snapshot); err != nil {
		return err
	}
	if compactRewriteDelay != nil {
		compactRewriteDelay()
	}
	// fileMu keeps the rename from racing a concurrent append. Reading
	// lastAppendedSeq under it, before the rename, captures the highest
	// seq persisted to the old inode (watermark); the records in
	// (seqMark, watermark] are the ones the rename stranded and are
	// re-appended to the new file below. A failed rename leaves the
	// live file untouched, so those appends survived and there is
	// nothing to re-append.
	var watermark uint64
	h.fileMu.Lock()
	watermark = h.lastAppendedSeq
	if err := os.Rename(tmp, h.path); err != nil {
		h.fileMu.Unlock()
		return err
	}
	h.fileMu.Unlock()

	// Swap the in-memory state under the lock so PriorSeen and Record
	// see a consistent view. Any entries a concurrent Record added
	// during the rewrite are kept here; the ones whose append landed on
	// the pre-rename inode (pending) are re-appended to the new file so
	// the rename does not lose them. pending is the kept in-window
	// records with seq strictly above seqMark — the rewrite's new
	// records — up to the watermark, the highest seq persisted to the
	// old inode. The lower bound is open (>) so seq-0 records loaded
	// from disk, which are already in the snapshot, can never be
	// re-appended as duplicates. A failed append leaves a gap in the
	// seqs and the gap is simply retried, which is harmless because a
	// failed record was never on disk. The range is exact because
	// appends occur in seq order under mu: at the moment the watermark
	// was read, the post-snapshot records persisted to the old inode are
	// exactly those in (seqMark, watermark] — a pre-rename success at
	// seq X advanced the watermark past X before the read, and a record
	// whose appendLine waited on fileMu across the rename wrote after
	// the read, so its seq is above the watermark and it is excluded.
	h.mu.Lock()
	swapCutoff := time.Now().Add(-h.retain)
	pruned := h.entries[:0]
	var pending []sighting
	for _, e := range h.entries {
		if !e.At.After(swapCutoff) {
			continue
		}
		pruned = append(pruned, e)
		if e.seq > seqMark && e.seq <= watermark {
			pending = append(pending, e)
		}
	}
	h.entries = pruned
	// Re-appending through appendLine bumps lastAppendedSeq; harmless,
	// because the watermark is only read under fileMu immediately before
	// a rename and Compact has a single caller.
	for _, e := range pending {
		h.appendLine(e)
	}
	h.mu.Unlock()
	return nil
}

// writeHistoryFile encodes entries as JSONL into path. The caller is
// responsible for the atomic rename into the final location.
func writeHistoryFile(path string, entries []sighting) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}
