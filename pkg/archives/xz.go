package archives

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
)

// xzReader decodes the xz container format (https://tukaani.org/xz/xz-file-format.txt).
// Supported filters: LZMA2 and x86 BCJ. Checksums of the data are not verified, as the content
// is only scanned. Concatenated streams are supported.
type xzReader struct {
	data      []byte
	pos       int
	checkSize int

	block      io.Reader
	blockStart int
	blockData  *bytes.Reader
	dataStart  int
	done       bool
}

var xzCheckSizes = [16]int{0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64}

const (
	xzStreamHeaderSize = 12
	xzFilterLzma2      = 0x21
	xzFilterX86        = 0x04
)

func newXzReader(data []byte) (*xzReader, error) {
	reader := &xzReader{data: data}
	if err := reader.readStreamHeader(); err != nil {
		return nil, err
	}
	return reader, nil
}

func (r *xzReader) readStreamHeader() error {
	if len(r.data)-r.pos < xzStreamHeaderSize || !bytes.HasPrefix(r.data[r.pos:], magicXz) {
		return errCorruptData
	}
	flags := r.data[r.pos+6 : r.pos+8]
	if flags[0] != 0 || flags[1] > 0x0F || crc32.ChecksumIEEE(flags) != binary.LittleEndian.Uint32(r.data[r.pos+8:]) {
		return errCorruptData
	}
	r.checkSize = xzCheckSizes[flags[1]]
	r.pos += xzStreamHeaderSize
	return nil
}

func (r *xzReader) Read(p []byte) (int, error) {
	for {
		if r.block == nil {
			if r.done {
				return 0, io.EOF
			}
			if err := r.nextBlock(); err != nil {
				return 0, err
			}
			continue
		}
		n, err := r.block.Read(p)
		if err == io.EOF {
			if err := r.finishBlock(); err != nil {
				return n, err
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (r *xzReader) nextBlock() error {
	if r.pos >= len(r.data) {
		return errCorruptData
	}
	if r.data[r.pos] == 0x00 {
		return r.skipIndexAndFooter()
	}

	headerSize := (int(r.data[r.pos]) + 1) * 4
	if len(r.data)-r.pos < headerSize {
		return errCorruptData
	}
	header := r.data[r.pos : r.pos+headerSize]
	if crc32.ChecksumIEEE(header[:headerSize-4]) != binary.LittleEndian.Uint32(header[headerSize-4:]) {
		return errCorruptData
	}
	flags := header[1]
	if flags&0x3C != 0 {
		return ErrUnsupportedFormat
	}
	numberOfFilters := int(flags&0x03) + 1
	position := 2
	readVarint := func() (uint64, bool) {
		value, n := binary.Uvarint(header[position : headerSize-4])
		if n <= 0 {
			return 0, false
		}
		position += n
		return value, true
	}
	if flags&0x40 != 0 { // compressed size
		if _, ok := readVarint(); !ok {
			return errCorruptData
		}
	}
	if flags&0x80 != 0 { // uncompressed size
		if _, ok := readVarint(); !ok {
			return errCorruptData
		}
	}

	type filter struct {
		id         uint64
		properties []byte
	}
	filters := make([]filter, 0, numberOfFilters)
	for range numberOfFilters {
		id, ok := readVarint()
		if !ok {
			return errCorruptData
		}
		propertiesSize, ok := readVarint()
		if !ok || propertiesSize > uint64(headerSize-4-position) {
			return errCorruptData
		}
		filters = append(filters, filter{id: id, properties: header[position : position+int(propertiesSize)]})
		position += int(propertiesSize)
	}

	last := filters[len(filters)-1]
	if last.id != xzFilterLzma2 || len(last.properties) != 1 {
		return ErrUnsupportedFormat
	}
	dictionarySize, err := lzma2DictionarySize(last.properties[0])
	if err != nil {
		return err
	}

	r.blockStart = r.pos
	r.dataStart = r.pos + headerSize
	r.blockData = bytes.NewReader(r.data[r.dataStart:])
	var block io.Reader = newLzma2Reader(r.blockData, dictionarySize)
	// the filters are applied in reverse order when decoding
	for i := len(filters) - 2; i >= 0; i-- {
		switch {
		case filters[i].id == xzFilterX86 && len(filters[i].properties) == 0:
			block = newBcjX86Reader(block, 0)
		case filters[i].id == xzFilterX86 && len(filters[i].properties) == 4:
			block = newBcjX86Reader(block, binary.LittleEndian.Uint32(filters[i].properties))
		default:
			return ErrUnsupportedFormat
		}
	}
	r.block = block
	return nil
}

// finishBlock skips the block padding and the check
func (r *xzReader) finishBlock() error {
	end := r.dataStart + int(r.blockData.Size()) - r.blockData.Len()
	for (end-r.blockStart)%4 != 0 {
		end++
	}
	end += r.checkSize
	if end > len(r.data) {
		return errCorruptData
	}
	r.pos = end
	r.block = nil
	return nil
}

// skipIndexAndFooter skips the index, the stream footer and the stream padding.
// If another stream follows it is decoded as well.
func (r *xzReader) skipIndexAndFooter() error {
	indexStart := r.pos
	position := r.pos + 1
	readVarint := func() (uint64, bool) {
		if position >= len(r.data) {
			return 0, false
		}
		value, n := binary.Uvarint(r.data[position:])
		if n <= 0 {
			return 0, false
		}
		position += n
		return value, true
	}
	numberOfRecords, ok := readVarint()
	if !ok || numberOfRecords > uint64(len(r.data)) {
		return errCorruptData
	}
	for range 2 * numberOfRecords {
		if _, ok := readVarint(); !ok {
			return errCorruptData
		}
	}
	for (position-indexStart)%4 != 0 {
		position++
	}
	position += 4 + xzStreamHeaderSize // CRC32 of the index + stream footer
	if position > len(r.data) {
		return errCorruptData
	}
	// stream padding
	for position < len(r.data) && r.data[position] == 0x00 {
		position++
	}
	r.pos = position
	if len(r.data)-r.pos >= xzStreamHeaderSize && bytes.HasPrefix(r.data[r.pos:], magicXz) {
		return r.readStreamHeader()
	}
	r.done = true
	return nil
}
