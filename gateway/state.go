//go:build linux

package main

import (
	"log"
	"os"
	"path/filepath"
)

// The newest handshake timestamp of each device is kept on disk (StateDirectory, /var/lib/wavex), so a handshake
// recorded before a restart can't be replayed after it. One 44-byte record per device: key (32) ‖ timestamp (12).
const tsRecord = 32 + 12

func (s *server) loadTimestamps() {
	b, err := os.ReadFile(s.cfg.state)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("state: %v", err)
		}
		return
	}
	m := map[[32]byte][12]byte{}
	for ; len(b) >= tsRecord; b = b[tsRecord:] {
		m[[32]byte(b[:32])] = [12]byte(b[32:tsRecord])
	}
	s.resp.RestoreTimestamps(m)
}

// saveTimestamps writes the timestamps of the devices still allowed; a removed device's entry goes with it.
func (s *server) saveTimestamps() {
	s.mu.Lock()
	allowed := s.allowed
	s.mu.Unlock()
	ts := s.resp.Timestamps()
	b := make([]byte, 0, len(ts)*tsRecord)
	for k, v := range ts {
		if _, ok := allowed[k]; ok {
			b = append(append(b, k[:]...), v[:]...)
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.state), 0o700); err != nil {
		log.Printf("state: %v", err)
		return
	}
	tmp := s.cfg.state + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, s.cfg.state)
	} else {
		log.Printf("state: %v (handshake replay protection won't survive a restart)", err)
	}
}
