package archives

import (
	"encoding/binary"
	"io"
)

// bcjX86Reader reverts the x86 BCJ filter (7z coder 03030103, xz filter 0x04). The filter converts
// relative addresses of CALL/JMP instructions in executables into absolute addresses to improve
// compression. The algorithm is the same as in 7-Zip and xz.
type bcjX86Reader struct {
	source   io.Reader
	buffer   []byte
	start    int // buffer[start:filtered] is ready to be returned
	filtered int // buffer[filtered:end] is not yet filtered
	end      int
	position uint32 // stream position of buffer[0]
	prevMask uint32
	eof      bool
	err      error
}

func newBcjX86Reader(source io.Reader, startOffset uint32) *bcjX86Reader {
	return &bcjX86Reader{source: source, buffer: make([]byte, 64*1024), position: startOffset}
}

func (r *bcjX86Reader) Read(p []byte) (int, error) {
	for {
		if r.start < r.filtered {
			n := copy(p, r.buffer[r.start:r.filtered])
			r.start += n
			return n, nil
		}
		if r.eof {
			if r.filtered < r.end {
				// the last bytes can not contain a complete instruction and are returned as they are
				r.filtered = r.end
				continue
			}
			return 0, r.err
		}

		// move the unfiltered bytes to the front and fill up the buffer
		copy(r.buffer, r.buffer[r.filtered:r.end])
		r.position += uint32(r.filtered)
		r.end -= r.filtered
		r.start, r.filtered = 0, 0
		n, err := r.source.Read(r.buffer[r.end:])
		r.end += n
		if err != nil {
			r.eof = true
			r.err = err
		}
		r.filtered = r.filter(r.buffer[:r.end])
	}
}

var (
	x86MaskToAllowed = [8]bool{true, true, true, false, true, false, false, false}
	x86MaskToBitNum  = [8]uint32{0, 1, 2, 2, 3, 3, 3, 3}
)

func x86TestMSByte(b byte) bool {
	return b == 0x00 || b == 0xFF
}

// filter converts the buffer in place and returns the number of bytes which are final
func (r *bcjX86Reader) filter(buffer []byte) int {
	if len(buffer) <= 4 {
		return 0
	}
	size := len(buffer) - 4
	prevPos := -1
	prevMask := r.prevMask
	i := 0
	for ; i < size; i++ {
		if buffer[i]&0xFE != 0xE8 {
			continue
		}
		prevPos = i - prevPos
		if prevPos > 3 {
			prevMask = 0
		} else {
			prevMask = (prevMask << (prevPos - 1)) & 7
			if prevMask != 0 {
				b := buffer[i+4-int(x86MaskToBitNum[prevMask])]
				if !x86MaskToAllowed[prevMask] || x86TestMSByte(b) {
					prevPos = i
					prevMask = prevMask<<1 | 1
					continue
				}
			}
		}
		prevPos = i

		if x86TestMSByte(buffer[i+4]) {
			source := binary.LittleEndian.Uint32(buffer[i+1:])
			var destination uint32
			for {
				destination = source - (r.position + uint32(i) + 5)
				if prevMask == 0 {
					break
				}
				j := x86MaskToBitNum[prevMask] * 8
				if !x86TestMSByte(byte(destination >> (24 - j))) {
					break
				}
				source = destination ^ (1<<(32-j) - 1)
			}
			destination &= 0x01FFFFFF
			destination |= 0 - (destination & 0x01000000)
			binary.LittleEndian.PutUint32(buffer[i+1:], destination)
			i += 4
		} else {
			prevMask = prevMask<<1 | 1
		}
	}
	prevPos = i - prevPos
	if prevPos > 3 {
		r.prevMask = 0
	} else {
		r.prevMask = prevMask << (prevPos - 1)
	}
	return i
}
