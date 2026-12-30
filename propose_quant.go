package main

// propose_quant.go handles the Kubernetes quantity math used by Propose so the
// arithmetic does not leak into the orchestration file.

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	decimalRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)([KMGTPE]i?)$`)
	plainRe   = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)$`)
)

// quantityUnits lists every suffix decodeQuantity accepts, largest first,
// with its byte multiplier. multiplier looks a suffix up here and
// encodeQuantity walks it in order, so the two directions share one table
// and cannot drift. Binary sizes are powers of two; decimal sizes are
// powers of 1000.
var quantityUnits = []struct {
	suffix string
	size   float64
}{
	{"Ei", 1 << 60},
	{"E", 1000 * 1000 * 1000 * 1000 * 1000 * 1000},
	{"Pi", 1 << 50},
	{"P", 1000 * 1000 * 1000 * 1000 * 1000},
	{"Ti", 1 << 40},
	{"T", 1000 * 1000 * 1000 * 1000},
	{"Gi", 1 << 30},
	{"G", 1000 * 1000 * 1000},
	{"Mi", 1 << 20},
	{"M", 1000 * 1000},
	{"Ki", 1 << 10},
	{"K", 1000},
}

// decodeQuantity parses a Kubernetes resource quantity string into a raw byte
// count. Supported suffixes are the standard binary Ki/Mi/Gi/Ti/Pi/Ei and
// decimal SI K/M/G/T/P/E sets.
func decodeQuantity(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if m := decimalRe.FindStringSubmatch(s); m != nil {
		return parseScaled(m[1], m[2])
	}
	if m := plainRe.FindStringSubmatch(s); m != nil {
		return parseScaled(m[1], "")
	}
	return 0, false
}

// parseScaled parses a mantissa and scales it by its suffix's multiplier;
// an empty suffix scales by 1.
func parseScaled(mantissa, suffix string) (float64, bool) {
	v, err := strconv.ParseFloat(mantissa, 64)
	if err != nil {
		return 0, false
	}
	return scaleBytes(v, multiplier(suffix))
}

// scaleBytes applies a suffix multiplier and rejects a non-finite result: an
// infinite byte count is not a usable memory limit, and a finite mantissa can
// still overflow once the suffix is applied.
func scaleBytes(v, m float64) (float64, bool) {
	product := v * m
	if math.IsInf(product, 0) || math.IsNaN(product) {
		return 0, false
	}
	return product, true
}

// scaleWithinBounds returns the smallest standard memory bump that fits the
// alert and stays below maxMultiplier of the current value. A bump that
// overflows a finite current reaches +Inf and is no proposal at all, so it is
// skipped; when no candidate fits, current is returned unchanged and the
// caller's must-be-larger guard drops the proposal.
func scaleWithinBounds(current, max float64) float64 {
	if current <= 0 || math.IsNaN(current) || math.IsInf(current, 0) {
		return current
	}
	for _, factor := range []float64{2, 4, 8} {
		c := current * factor
		if math.IsNaN(c) || math.IsInf(c, 0) {
			continue
		}
		if c <= current*max {
			return c
		}
	}
	return current
}

func multiplier(unit string) float64 {
	for _, u := range quantityUnits {
		if u.suffix == unit {
			return u.size
		}
	}
	// Anything reaching here falls through with a multiplier of 1. decimalRe
	// must never accept a suffix this switch does not know: an unknown suffix
	// would silently decode a petabyte-scale limit as raw bytes (#204).
	return 1
}

// encodeQuantity formats a byte count back into a Kubernetes memory string.
// A non-finite count has no valid quantity: reporting ok=false keeps callers
// from writing an "+InfEi" literal into a diff, which the API server would
// reject while the diff still reads as a plausible bump.
func encodeQuantity(v float64) (string, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "", false
	}
	// Only binary units: the decimal entries exist for decoding, and a
	// count just under a binary threshold (say 1000 bytes) must stay a
	// plain number rather than become "1K".
	for _, u := range quantityUnits {
		if strings.HasSuffix(u.suffix, "i") && v >= u.size {
			return fmt.Sprintf("%s%s", strconv.FormatFloat(v/u.size, 'f', -1, 64), u.suffix), true
		}
	}
	return strconv.FormatFloat(v, 'f', -1, 64), true
}
