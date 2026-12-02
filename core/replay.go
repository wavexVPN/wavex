package core

// replayWindow accepts each counter once and tolerates reordering within windowSize packets
// (the RFC 6479 bitmap approach, as in WireGuard and IPsec).
const windowSize = 2048

type replayWindow struct {
	top    uint64 // highest counter seen + 1 (0 = nothing yet)
	bitmap [windowSize / 64]uint64
}

// check reports whether counter is new, and records it if so. Call it only after the packet authenticated,
// so forged packets can't advance the window.
func (w *replayWindow) check(counter uint64) bool {
	if counter+1 > w.top {
		// Slide forward: clear the words between the old top and the new one.
		oldWord, newWord := w.top/64, (counter+1)/64
		if newWord-oldWord >= uint64(len(w.bitmap)) {
			w.bitmap = [windowSize / 64]uint64{}
		} else {
			for i := oldWord + 1; i <= newWord; i++ {
				w.bitmap[i%uint64(len(w.bitmap))] = 0
			}
		}
		w.top = counter + 1
	} else if w.top-counter > windowSize-64 {
		return false // too old
	}
	word, bit := (counter/64)%uint64(len(w.bitmap)), counter%64
	if w.bitmap[word]&(1<<bit) != 0 {
		return false
	}
	w.bitmap[word] |= 1 << bit
	return true
}
