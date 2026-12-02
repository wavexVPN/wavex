package core

import (
	"encoding/binary"
	"sync"
	"time"
)

// Handshake messages are 1,186-1,332 bytes, too big for some mobile networks, which drop large UDP datagrams or
// their IP fragments. A device that gets no answer splits its init into fragments of at most FragmentSize bytes and
// asks the node (OptSmallReplies) to split its response the same way. Fragments only carry handshake messages,
// which stay fully authenticated once reassembled: a forged fragment just makes the reassembled message fail mac1.
//
//	fragment   [type=5][1 0 0][message id u32][index u8][count u8] chunk
//
// The message id is the sender index of the message being carried, so a reply's fragments and an init's never mix.
const (
	TypeFragment byte = 5

	// OptSmallReplies (init option, empty): the device wants the response in fragments.
	OptSmallReplies byte = 16

	FragmentSize   = 700 // bytes per fragment, header included: fits the smallest paths in practice
	fragmentHeader = 10
	maxFragments   = 4
	maxReassembled = 2048
)

// Fragment splits a handshake message (init or response) into fragments of at most FragmentSize bytes.
func Fragment(msg []byte) [][]byte {
	chunk := FragmentSize - fragmentHeader
	count := (len(msg) + chunk - 1) / chunk
	if count > maxFragments || len(msg) < 8 {
		return [][]byte{msg}
	}
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		part := msg[i*chunk : min(len(msg), (i+1)*chunk)]
		f := make([]byte, fragmentHeader, fragmentHeader+len(part))
		putHeader(f, TypeFragment, binary.LittleEndian.Uint32(msg[4:8]))
		f[8], f[9] = byte(i), byte(count)
		out = append(out, append(f, part...))
	}
	return out
}

// Reassembler puts fragments back together. It is bounded: at most maxPending messages in flight, each kept for at
// most two seconds, so fragments from many sources can't exhaust a server's memory.
type Reassembler struct {
	mu      sync.Mutex
	pending map[string]*partial
}

type partial struct {
	parts [maxFragments][]byte
	have  int
	count int
	at    time.Time
}

const maxPending = 4096

// Add takes one fragment from src (any key naming the sender, such as its address) and returns the whole message
// once every fragment has arrived.
func (r *Reassembler) Add(src string, frag []byte, now time.Time) ([]byte, bool) {
	if PacketType(frag) != TypeFragment || len(frag) <= fragmentHeader {
		return nil, false
	}
	index, count := int(frag[8]), int(frag[9])
	if count < 2 || count > maxFragments || index >= count {
		return nil, false
	}
	key := src + string(frag[4:8])
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		r.pending = map[string]*partial{}
	}
	p := r.pending[key]
	if p != nil && (now.Sub(p.at) > 2*time.Second || p.count != count) {
		delete(r.pending, key)
		p = nil
	}
	if p == nil {
		if len(r.pending) >= maxPending {
			for k, q := range r.pending { // make room from what has expired, else drop the newcomer
				if now.Sub(q.at) > 2*time.Second {
					delete(r.pending, k)
				}
			}
			if len(r.pending) >= maxPending {
				return nil, false
			}
		}
		p = &partial{count: count, at: now}
		r.pending[key] = p
	}
	if p.parts[index] == nil {
		p.parts[index] = append([]byte(nil), frag[fragmentHeader:]...)
		p.have++
	}
	if p.have < p.count {
		return nil, false
	}
	delete(r.pending, key)
	var msg []byte
	for _, part := range p.parts[:p.count] {
		msg = append(msg, part...)
	}
	if len(msg) > maxReassembled {
		return nil, false
	}
	return msg, true
}
