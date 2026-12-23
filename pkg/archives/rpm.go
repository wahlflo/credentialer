package archives

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// An RPM package consists of
//   - the lead (96 bytes, magic ED AB EE DB),
//   - the signature header, padded to a multiple of 8 bytes,
//   - the header with the metadata,
//   - the payload: a cpio archive (newc), compressed with gzip, bzip2, xz, lzma or zstd.
//
// Both headers start with the magic 8E AD E8 01, 4 reserved bytes, the number of index entries
// and the size of the data store (both 32 bit big endian), followed by the index entries
// (16 bytes each) and the data store. The payload compression is detected by its magic bytes,
// so the tags of the header are not needed. Entries are reported like "package.rpm!/usr/bin/app".

const (
	rpmLeadSize        = 96
	rpmHeaderIntroSize = 16
	rpmIndexEntrySize  = 16
)

var magicRpmHeader = []byte{0x8e, 0xad, 0xe8, 0x01}

func (w *walker) walkRpm(archivePath string, content []byte, depth int) {
	offset, err := rpmPayloadOffset(content)
	if err != nil {
		w.skip(archivePath, err)
		return
	}
	payload := content[offset:]
	if len(payload) == 0 {
		w.skip(archivePath, fmt.Errorf("%w: rpm without payload", io.ErrUnexpectedEOF))
		return
	}

	switch payloadType := detectArchiveType(payload); payloadType {
	case archiveTypeCpio:
		w.walkCpio(archivePath, bytes.NewReader(payload), depth)
	case archiveTypeGzip, archiveTypeBzip2, archiveTypeXz:
		decompressed, closeFunc, err := openDecompressor(payloadType, payload)
		if err != nil {
			w.skip(archivePath, classifyError(err))
			return
		}
		defer closeFunc()
		w.walkCpio(archivePath, bufio.NewReaderSize(decompressed, 4096), depth)
	case archiveTypeZstd:
		w.skip(archivePath, ErrUnsupportedFormat)
	default:
		if reader, ok := newLzmaAloneReader(payload); ok {
			w.walkCpio(archivePath, bufio.NewReaderSize(reader, 4096), depth)
			return
		}
		w.skip(archivePath, ErrUnsupportedFormat)
	}
}

// rpmPayloadOffset returns the offset of the payload behind the lead, the signature and the header.
func rpmPayloadOffset(content []byte) (int, error) {
	if len(content) < rpmLeadSize {
		return 0, fmt.Errorf("%w: truncated rpm lead", io.ErrUnexpectedEOF)
	}
	signatureEnd, err := rpmHeaderEnd(content, rpmLeadSize)
	if err != nil {
		return 0, err
	}
	// the signature is padded to a multiple of 8 bytes
	headerStart := (signatureEnd + 7) &^ 7
	return rpmHeaderEnd(content, headerStart)
}

// rpmHeaderEnd validates the header structure starting at offset and returns the offset behind it.
func rpmHeaderEnd(content []byte, offset int) (int, error) {
	if offset > len(content) || len(content)-offset < rpmHeaderIntroSize {
		return 0, fmt.Errorf("%w: truncated rpm header", io.ErrUnexpectedEOF)
	}
	intro := content[offset : offset+rpmHeaderIntroSize]
	if !bytes.HasPrefix(intro, magicRpmHeader) {
		return 0, fmt.Errorf("%w: invalid rpm header magic", errCorruptArchive)
	}
	indexCount := int64(binary.BigEndian.Uint32(intro[8:12]))
	storeSize := int64(binary.BigEndian.Uint32(intro[12:16]))
	size := rpmHeaderIntroSize + indexCount*rpmIndexEntrySize + storeSize
	if size > int64(len(content)-offset) {
		return 0, fmt.Errorf("%w: truncated rpm header", io.ErrUnexpectedEOF)
	}
	return offset + int(size), nil
}

// newLzmaAloneReader opens a stream in the legacy .lzma format (LZMA_Alone), used by old RPM packages:
// 1 byte lc/lp/pb, 4 bytes dictionary size, 8 bytes uncompressed size (all bits set if unknown).
func newLzmaAloneReader(data []byte) (io.Reader, bool) {
	const headerSize = 13
	if len(data) < headerSize || data[0] >= 9*5*5 {
		return nil, false
	}
	unpackSize := int64(-1)
	if size := binary.LittleEndian.Uint64(data[5:13]); size != ^uint64(0) {
		if size > 1<<62 {
			return nil, false
		}
		unpackSize = int64(size)
	}
	reader, err := newLzmaReader(data[:5], data[headerSize:], unpackSize)
	if err != nil {
		return nil, false
	}
	return reader, true
}
