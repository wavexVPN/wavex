//go:build linux

package main

import "time"

// rateLimit is a per-device speed limit in one direction: a token bucket in bytes, refilled at the rate and
// holding a quarter second of traffic (at least 64 KiB, so a single full-size burst always fits). Packets over the
// limit are dropped, which TCP reads as congestion and slows down to fit. Use it under the peer's lock.
type rateLimit struct {
	bytesPerSec, burst, tokens float64
	at                         time.Time
}

func newRateLimit(mbit int) *rateLimit {
	if mbit <= 0 {
		return nil
	}
	bps := float64(mbit) * 125_000
	burst := max(bps/4, 64<<10)
	return &rateLimit{bytesPerSec: bps, burst: burst, tokens: burst}
}

// allow takes n bytes from the bucket; a nil limit allows everything.
func (r *rateLimit) allow(n int, now time.Time) bool {
	if r == nil {
		return true
	}
	if !r.at.IsZero() {
		r.tokens = min(r.burst, r.tokens+now.Sub(r.at).Seconds()*r.bytesPerSec)
	}
	r.at = now
	if r.tokens < float64(n) {
		return false
	}
	r.tokens -= float64(n)
	return true
}
