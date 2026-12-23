package archives

import (
	"encoding/binary"
	"errors"
	"io"
)

// This file contains a decoder for LZMA and LZMA2 streams as used by 7z, xz and zip (method 14).
// It is a streaming decoder: the output is produced on demand via io.Reader, the memory usage is
// bounded by the dictionary size which grows only with the decompressed data (a forged
// dictionary size in the header does not lead to a huge allocation).

var errCorruptData = errors.New("corrupt compressed data")

const (
	lzmaNumStates        = 12
	lzmaNumPosBitsMax    = 4
	lzmaMatchMinLen      = 2
	lzmaEndPosModelIndex = 14
	lzmaNumFullDistances = 1 << (lzmaEndPosModelIndex >> 1)
	lzmaNumAlignBits     = 4
	lzmaNumLenToPosState = 4
	lzmaProbInit         = 1 << 10
	lzmaMinDictSize      = 1 << 12
	lzmaEndMarker        = 0xFFFFFFFF
)

type prob uint16

// rangeDecoder decodes the arithmetic coded bits of LZMA. Reading beyond the input does not panic,
// it sets overrun which is checked by the decoder after every symbol.
type rangeDecoder struct {
	data    []byte
	pos     int
	rng     uint32
	code    uint32
	overrun bool
}

func (r *rangeDecoder) init(data []byte) error {
	if len(data) < 5 || data[0] != 0 {
		return errCorruptData
	}
	r.data = data
	r.code = binary.BigEndian.Uint32(data[1:5])
	r.pos = 5
	r.rng = 0xFFFFFFFF
	r.overrun = false
	return nil
}

// fill shifts in the next input byte, it is kept out of bit() so that bit() can be inlined
func (r *rangeDecoder) fill() {
	r.rng <<= 8
	r.code <<= 8
	if r.pos < len(r.data) {
		r.code |= uint32(r.data[r.pos])
		r.pos++
	} else {
		r.overrun = true
	}
}

func (r *rangeDecoder) normalize() {
	if r.rng < 1<<24 {
		r.fill()
	}
}

func (r *rangeDecoder) bit(p *prob) uint32 {
	if r.rng < 1<<24 {
		r.fill()
	}
	v := uint32(*p)
	bound := (r.rng >> 11) * v
	if r.code < bound {
		r.rng = bound
		*p = prob(v + (2048-v)>>5)
		return 0
	}
	r.rng -= bound
	r.code -= bound
	*p = prob(v - v>>5)
	return 1
}

// nextByte returns the next input byte, reading beyond the input sets overrun
func (r *rangeDecoder) nextByte() uint32 {
	if r.pos < len(r.data) {
		b := r.data[r.pos]
		r.pos++
		return uint32(b)
	}
	r.overrun = true
	return 0
}

// The following functions decode multiple bits in a loop. They contain the logic of bit() with
// range and code in local variables, which is considerably faster as bit() can not be inlined.

func (r *rangeDecoder) bitTree(probs []prob, numBits uint) uint32 {
	rng, code := r.rng, r.code
	m := uint32(1)
	for range numBits {
		if rng < 1<<24 {
			rng <<= 8
			code = code<<8 | r.nextByte()
		}
		p := &probs[m]
		v := uint32(*p)
		bound := (rng >> 11) * v
		if code < bound {
			rng = bound
			*p = prob(v + (2048-v)>>5)
			m <<= 1
		} else {
			rng -= bound
			code -= bound
			*p = prob(v - v>>5)
			m = m<<1 | 1
		}
	}
	r.rng, r.code = rng, code
	return m - (1 << numBits)
}

func (r *rangeDecoder) bitTreeReverse(probs []prob, offset int, numBits uint) uint32 {
	rng, code := r.rng, r.code
	m := uint32(1)
	var symbol uint32
	for i := range numBits {
		if rng < 1<<24 {
			rng <<= 8
			code = code<<8 | r.nextByte()
		}
		p := &probs[offset+int(m)]
		v := uint32(*p)
		bound := (rng >> 11) * v
		if code < bound {
			rng = bound
			*p = prob(v + (2048-v)>>5)
			m <<= 1
		} else {
			rng -= bound
			code -= bound
			*p = prob(v - v>>5)
			m = m<<1 | 1
			symbol |= 1 << i
		}
	}
	r.rng, r.code = rng, code
	return symbol
}

// literal decodes a literal byte
func (r *rangeDecoder) literal(probs []prob) byte {
	rng, code := r.rng, r.code
	symbol := uint32(1)
	for symbol < 0x100 {
		if rng < 1<<24 {
			rng <<= 8
			code = code<<8 | r.nextByte()
		}
		p := &probs[symbol]
		v := uint32(*p)
		bound := (rng >> 11) * v
		if code < bound {
			rng = bound
			*p = prob(v + (2048-v)>>5)
			symbol <<= 1
		} else {
			rng -= bound
			code -= bound
			*p = prob(v - v>>5)
			symbol = symbol<<1 | 1
		}
	}
	r.rng, r.code = rng, code
	return byte(symbol)
}

// matchedLiteral decodes a literal after a match, the byte at distance rep0 is used as context
func (r *rangeDecoder) matchedLiteral(probs []prob, matchByte uint32) byte {
	rng, code := r.rng, r.code
	symbol := uint32(1)
	offset := uint32(0x100)
	for symbol < 0x100 {
		matchByte <<= 1
		index := offset + matchByte&offset + symbol
		if rng < 1<<24 {
			rng <<= 8
			code = code<<8 | r.nextByte()
		}
		p := &probs[index]
		v := uint32(*p)
		bound := (rng >> 11) * v
		if code < bound {
			rng = bound
			*p = prob(v + (2048-v)>>5)
			symbol <<= 1
			offset &= ^matchByte
		} else {
			rng -= bound
			code -= bound
			*p = prob(v - v>>5)
			symbol = symbol<<1 | 1
			offset &= matchByte
		}
	}
	r.rng, r.code = rng, code
	return byte(symbol)
}

func (r *rangeDecoder) direct(numBits uint) uint32 {
	var result uint32
	for range numBits {
		r.normalize()
		r.rng >>= 1
		if r.code >= r.rng {
			r.code -= r.rng
			result = result<<1 | 1
		} else {
			result <<= 1
		}
	}
	return result
}

// window is the sliding dictionary. The buffer grows with the decompressed data up to size.
type window struct {
	buf  []byte
	size int
	pos  int
	full bool
}

func newWindow(size uint32) *window {
	return &window{size: int(max(size, lzmaMinDictSize)), buf: make([]byte, 0, min(int(max(size, lzmaMinDictSize)), 64*1024))}
}

func (w *window) reset() {
	w.buf = w.buf[:0]
	w.pos = 0
	w.full = false
}

// filled returns the number of bytes which can be referenced by a match
func (w *window) filled() int {
	if w.full {
		return w.size
	}
	return w.pos
}

func (w *window) put(b byte) {
	if w.full {
		w.buf[w.pos] = b
	} else {
		w.buf = append(w.buf, b)
	}
	w.pos++
	if w.pos == w.size {
		w.pos = 0
		w.full = true
	}
}

// get returns the byte at the given distance (1 = last byte), the distance has to be <= filled()
func (w *window) get(distance int) byte {
	i := w.pos - distance
	if i < 0 {
		i += w.size
	}
	return w.buf[i]
}

type lenDecoder struct {
	choice  prob
	choice2 prob
	low     [1 << lzmaNumPosBitsMax][1 << 3]prob
	mid     [1 << lzmaNumPosBitsMax][1 << 3]prob
	high    [1 << 8]prob
}

func (l *lenDecoder) reset() {
	l.choice = lzmaProbInit
	l.choice2 = lzmaProbInit
	for i := range l.low {
		initProbs(l.low[i][:])
		initProbs(l.mid[i][:])
	}
	initProbs(l.high[:])
}

// decode returns the match length minus lzmaMatchMinLen
func (l *lenDecoder) decode(rc *rangeDecoder, posState uint32) uint32 {
	if rc.bit(&l.choice) == 0 {
		return rc.bitTree(l.low[posState][:], 3)
	}
	if rc.bit(&l.choice2) == 0 {
		return 8 + rc.bitTree(l.mid[posState][:], 3)
	}
	return 16 + rc.bitTree(l.high[:], 8)
}

func initProbs(probs []prob) {
	for i := range probs {
		probs[i] = lzmaProbInit
	}
}

type lzmaDecoder struct {
	rc  rangeDecoder
	win *window

	lc, lp, pb uint
	literal    []prob
	isMatch    [lzmaNumStates << lzmaNumPosBitsMax]prob
	isRep      [lzmaNumStates]prob
	isRepG0    [lzmaNumStates]prob
	isRepG1    [lzmaNumStates]prob
	isRepG2    [lzmaNumStates]prob
	isRep0Long [lzmaNumStates << lzmaNumPosBitsMax]prob
	posSlot    [lzmaNumLenToPosState][1 << 6]prob
	posSpecial [lzmaNumFullDistances - lzmaEndPosModelIndex]prob
	align      [1 << lzmaNumAlignBits]prob
	lenDec     lenDecoder
	repLenDec  lenDecoder

	state                  uint32
	rep0, rep1, rep2, rep3 uint32
	// pos is the number of bytes decoded since the last dictionary reset (only the lowest bits are used)
	pos uint32
	// pendingLen is the number of bytes of the current match which are not yet copied
	pendingLen int
	eos        bool
}

// decodeProperties parses the lc/lp/pb properties byte
func decodeProperties(properties byte) (lc, lp, pb uint, err error) {
	if properties >= 9*5*5 {
		return 0, 0, 0, errCorruptData
	}
	value := uint(properties)
	return value % 9, (value / 9) % 5, value / 45, nil
}

func (d *lzmaDecoder) setProperties(lc, lp, pb uint) {
	d.lc, d.lp, d.pb = lc, lp, pb
	size := 0x300 << (lc + lp)
	if len(d.literal) != size {
		d.literal = make([]prob, size)
	}
}

func (d *lzmaDecoder) resetState() {
	initProbs(d.literal)
	initProbs(d.isMatch[:])
	initProbs(d.isRep[:])
	initProbs(d.isRepG0[:])
	initProbs(d.isRepG1[:])
	initProbs(d.isRepG2[:])
	initProbs(d.isRep0Long[:])
	for i := range d.posSlot {
		initProbs(d.posSlot[i][:])
	}
	initProbs(d.posSpecial[:])
	initProbs(d.align[:])
	d.lenDec.reset()
	d.repLenDec.reset()
	d.state = 0
	d.rep0, d.rep1, d.rep2, d.rep3 = 0, 0, 0, 0
	d.pendingLen = 0
	d.eos = false
}

// decode fills out with decompressed bytes. It returns io.EOF after the end marker was decoded.
func (d *lzmaDecoder) decode(out []byte) (int, error) {
	w := d.win
	rc := &d.rc
	pbMask := uint32(1)<<d.pb - 1
	lpMask := uint32(1)<<d.lp - 1
	n := 0
	for n < len(out) {
		if d.pendingLen > 0 {
			distance := int(d.rep0) + 1
			for d.pendingLen > 0 && n < len(out) {
				b := w.get(distance)
				w.put(b)
				out[n] = b
				n++
				d.pendingLen--
				d.pos++
			}
			continue
		}
		if d.eos {
			return n, io.EOF
		}
		if rc.overrun {
			return n, errCorruptData
		}

		posState := d.pos & pbMask
		if rc.bit(&d.isMatch[d.state<<lzmaNumPosBitsMax|posState]) == 0 {
			var previous byte
			if w.filled() > 0 {
				previous = w.get(1)
			}
			literalState := (d.pos&lpMask)<<d.lc | uint32(previous)>>(8-d.lc)
			probs := d.literal[0x300*literalState : 0x300*literalState+0x300]
			var b byte
			if d.state >= 7 {
				if int(d.rep0) >= w.filled() {
					return n, errCorruptData
				}
				b = rc.matchedLiteral(probs, uint32(w.get(int(d.rep0)+1)))
			} else {
				b = rc.literal(probs)
			}
			w.put(b)
			out[n] = b
			n++
			d.pos++
			switch {
			case d.state < 4:
				d.state = 0
			case d.state < 10:
				d.state -= 3
			default:
				d.state -= 6
			}
			continue
		}

		var length uint32
		if rc.bit(&d.isRep[d.state]) == 0 {
			d.rep3, d.rep2, d.rep1 = d.rep2, d.rep1, d.rep0
			length = d.lenDec.decode(rc, posState)
			if d.state < 7 {
				d.state = 7
			} else {
				d.state = 10
			}
			d.rep0 = d.decodeDistance(length)
			if d.rep0 == lzmaEndMarker {
				d.eos = true
				continue
			}
		} else {
			if rc.bit(&d.isRepG0[d.state]) == 0 {
				if rc.bit(&d.isRep0Long[d.state<<lzmaNumPosBitsMax|posState]) == 0 {
					// short rep: a single byte at distance rep0
					if int(d.rep0) >= w.filled() {
						return n, errCorruptData
					}
					if d.state < 7 {
						d.state = 9
					} else {
						d.state = 11
					}
					b := w.get(int(d.rep0) + 1)
					w.put(b)
					out[n] = b
					n++
					d.pos++
					continue
				}
			} else {
				var distance uint32
				if rc.bit(&d.isRepG1[d.state]) == 0 {
					distance = d.rep1
				} else {
					if rc.bit(&d.isRepG2[d.state]) == 0 {
						distance = d.rep2
					} else {
						distance = d.rep3
						d.rep3 = d.rep2
					}
					d.rep2 = d.rep1
				}
				d.rep1 = d.rep0
				d.rep0 = distance
			}
			length = d.repLenDec.decode(rc, posState)
			if d.state < 7 {
				d.state = 8
			} else {
				d.state = 11
			}
		}
		if int(d.rep0) >= w.filled() {
			return n, errCorruptData
		}
		d.pendingLen = int(length) + lzmaMatchMinLen
	}
	return n, nil
}

func (d *lzmaDecoder) decodeDistance(length uint32) uint32 {
	lenState := min(length, lzmaNumLenToPosState-1)
	posSlot := d.rc.bitTree(d.posSlot[lenState][:], 6)
	if posSlot < 4 {
		return posSlot
	}
	numDirectBits := uint(posSlot>>1) - 1
	distance := (2 | posSlot&1) << numDirectBits
	if posSlot < lzmaEndPosModelIndex {
		return distance + d.rc.bitTreeReverse(d.posSpecial[:], int(distance)-int(posSlot)-1, numDirectBits)
	}
	distance += d.rc.direct(numDirectBits-lzmaNumAlignBits) << lzmaNumAlignBits
	return distance + d.rc.bitTreeReverse(d.align[:], 0, lzmaNumAlignBits)
}

// lzmaReader decodes a raw LZMA stream (7z coder 030101, zip method 14).
type lzmaReader struct {
	decoder   lzmaDecoder
	remaining int64 // -1 if the size is unknown and the stream ends with an end marker
}

// newLzmaReader creates a reader for an LZMA stream with 5 bytes of properties (lc/lp/pb + dictionary size).
func newLzmaReader(properties []byte, data []byte, unpackSize int64) (*lzmaReader, error) {
	if len(properties) < 5 {
		return nil, errCorruptData
	}
	lc, lp, pb, err := decodeProperties(properties[0])
	if err != nil {
		return nil, err
	}
	reader := &lzmaReader{remaining: unpackSize}
	reader.decoder.win = newWindow(binary.LittleEndian.Uint32(properties[1:5]))
	reader.decoder.setProperties(lc, lp, pb)
	reader.decoder.resetState()
	if unpackSize == 0 {
		return reader, nil
	}
	if err := reader.decoder.rc.init(data); err != nil {
		return nil, err
	}
	return reader, nil
}

func (r *lzmaReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if r.remaining > 0 && int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.decoder.decode(p)
	if r.remaining > 0 {
		r.remaining -= int64(n)
	}
	if err == io.EOF && r.remaining > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

// lzma2DictionarySize decodes the dictionary size property of LZMA2
func lzma2DictionarySize(property byte) (uint32, error) {
	if property > 40 {
		return 0, errCorruptData
	}
	if property == 40 {
		return 0xFFFFFFFF, nil
	}
	return (2 | uint32(property)&1) << (property/2 + 11), nil
}

// lzma2Reader decodes an LZMA2 stream (xz, 7z coder 21). LZMA2 consists of chunks which are
// either uncompressed or LZMA compressed with a known compressed and uncompressed size.
type lzma2Reader struct {
	source        io.Reader
	decoder       lzmaDecoder
	chunk         []byte
	remaining     int
	uncompressed  bool
	needDictReset bool
	needProps     bool
	eof           bool
}

func newLzma2Reader(source io.Reader, dictionarySize uint32) *lzma2Reader {
	reader := &lzma2Reader{source: source, needDictReset: true, needProps: true}
	reader.decoder.win = newWindow(dictionarySize)
	return reader
}

func (r *lzma2Reader) Read(p []byte) (int, error) {
	for {
		if r.eof {
			return 0, io.EOF
		}
		if len(p) == 0 {
			return 0, nil
		}
		if r.remaining == 0 {
			if err := r.nextChunk(); err != nil {
				return 0, err
			}
			continue
		}

		limit := min(len(p), r.remaining)
		if r.uncompressed {
			n, err := io.ReadFull(r.source, p[:limit])
			for _, b := range p[:n] {
				r.decoder.win.put(b)
			}
			r.decoder.pos += uint32(n)
			r.remaining -= n
			if err != nil {
				return n, errCorruptData
			}
			return n, nil
		}

		n, err := r.decoder.decode(p[:limit])
		r.remaining -= n
		if err != nil || (r.remaining == 0 && r.decoder.pendingLen > 0) {
			// an end marker is not allowed in LZMA2 and matches must not cross chunks
			return n, errCorruptData
		}
		return n, nil
	}
}

func (r *lzma2Reader) nextChunk() error {
	var header [5]byte
	if _, err := io.ReadFull(r.source, header[:1]); err != nil {
		return errCorruptData
	}
	control := header[0]
	switch {
	case control == 0x00:
		r.eof = true
		return nil

	case control == 0x01 || control == 0x02:
		if control == 0x01 {
			r.resetDictionary()
		} else if r.needDictReset {
			return errCorruptData
		}
		if _, err := io.ReadFull(r.source, header[:2]); err != nil {
			return errCorruptData
		}
		r.remaining = int(binary.BigEndian.Uint16(header[:2])) + 1
		r.uncompressed = true
		return nil

	case control >= 0x80:
		if _, err := io.ReadFull(r.source, header[:4]); err != nil {
			return errCorruptData
		}
		unpackedSize := int(control&0x1F)<<16 + int(binary.BigEndian.Uint16(header[0:2])) + 1
		packedSize := int(binary.BigEndian.Uint16(header[2:4])) + 1

		reset := (control >> 5) & 0x3
		if reset == 3 {
			r.resetDictionary()
		} else if r.needDictReset {
			return errCorruptData
		}
		if reset >= 2 {
			if _, err := io.ReadFull(r.source, header[:1]); err != nil {
				return errCorruptData
			}
			lc, lp, pb, err := decodeProperties(header[0])
			if err != nil || lc+lp > 4 {
				return errCorruptData
			}
			r.decoder.setProperties(lc, lp, pb)
			r.needProps = false
		} else if r.needProps {
			return errCorruptData
		}
		if reset >= 1 {
			r.decoder.resetState()
		}

		if cap(r.chunk) < packedSize {
			r.chunk = make([]byte, packedSize)
		}
		r.chunk = r.chunk[:packedSize]
		if _, err := io.ReadFull(r.source, r.chunk); err != nil {
			return errCorruptData
		}
		if err := r.decoder.rc.init(r.chunk); err != nil {
			return err
		}
		r.remaining = unpackedSize
		r.uncompressed = false
		return nil
	}
	return errCorruptData
}

func (r *lzma2Reader) resetDictionary() {
	r.decoder.win.reset()
	r.decoder.pos = 0
	r.needDictReset = false
}
