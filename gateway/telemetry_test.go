//go:build linux

package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestInstallIDIsMadeOnceAndKept(t *testing.T) {
	dir := t.TempDir()
	id := installID(dir)
	if !uuidRE.MatchString(id) {
		t.Fatalf("not a v4 UUID: %q", id)
	}
	if again := installID(dir); again != id {
		t.Fatalf("changed: %q then %q", id, again)
	}
	_ = os.WriteFile(filepath.Join(dir, "install-id"), []byte("garbage"), 0o600)
	if fresh := installID(dir); fresh == id || !uuidRE.MatchString(fresh) {
		t.Fatalf("a broken file must be replaced by a new id, got %q", fresh)
	}
}

func TestTelemetryCanBeSwitchedOff(t *testing.T) {
	t.Setenv("WAVEX_TELEMETRY", "off")
	if telemetryOn(true) {
		t.Fatal("WAVEX_TELEMETRY=off must win")
	}
	t.Setenv("WAVEX_TELEMETRY", "")
	if !telemetryOn(true) || telemetryOn(false) {
		t.Fatal("without the variable the flag decides")
	}
	if !strings.Contains(runArgs(setupInfo{Port: 51900, NoPing: true}), "-telemetry=false") || strings.Contains(runArgs(setupInfo{Port: 51900}), "telemetry") {
		t.Fatal("setup -telemetry off must reach the service's command line, and only then")
	}
}

func TestTelemetrySendsOnlyWhatTheREADMESays(t *testing.T) {
	now := time.Now()
	p := telemetryPayload("4f1c2a9e-0b6d-4c1e-9f3a-2d5e7b8c9a01", Status{Started: now.Add(-5 * time.Hour), Authorized: 12, Connected: 3}, true, now)
	var keys []string
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, ","); got != "arch,connected,container,devices,id,ipv6,os,uptime_h,version" {
		t.Fatalf("fields: %s", got)
	}
	if p["devices"] != 12 || p["connected"] != 3 || p["uptime_h"] != 5 || p["ipv6"] != true {
		t.Fatalf("values: %v", p)
	}
}
