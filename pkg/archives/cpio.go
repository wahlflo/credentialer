package archives

import (
	"errors"
	"fmt"
	"io"
)

// cpio archives in the "newc" format (magic 070701, or 070702 with checksum) are the payload of RPM
// packages and used for Linux initramfs images. The old "odc" format (070707) is reported as not supported.
//
// Every entry starts with a header of 110 bytes: the magic (6) and 13 fields of 8 hex digits
// (ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor, rdevmajor, rdevminor, namesize, check),
// followed by the name (namesize bytes including the terminating NUL), padded so that header and name
// are a multiple of 4 bytes, and the data, padded to a multiple of 4 bytes.
// The archive ends with an entry named "TRAILER!!!".

const (
	cpioHeaderSize    = 110
	cpioOdcHeaderSize = 76
	cpioMaxNameSize   = 64 * 1024
	cpioTrailer       = "TRAILER!!!"
	cpioModeTypeMask  = 0170000
	cpioModeRegular   = 0100000
)

type cpioHeader struct {
	name  string
	mode  uint32
	nlink uint32
	size  int64
}

// cpioReader reads the entries of a cpio archive from a stream, similar to tar.Reader.
type cpioReader struct {
	source    io.Reader
	remaining int64 // unread bytes of the data of the current entry
	padding   int64 // padding after the data of the current entry
	header    [cpioHeaderSize]byte
}

func newCpioReader(source io.Reader) *cpioReader {
	return &cpioReader{source: source}
}

// Next skips the rest of the current entry and returns the header of the next one.
// Returns io.EOF at the trailer.
func (r *cpioReader) Next() (*cpioHeader, error) {
	if err := r.skip(r.remaining + r.padding); err != nil {
		return nil, err
	}
	r.remaining, r.padding = 0, 0

	if _, err := io.ReadFull(r.source, r.header[:]); err != nil {
		return nil, unexpectedEOF(err)
	}
	if string(r.header[:6]) != string(magicCpioNewc) && string(r.header[:6]) != string(magicCpioCrc) {
		return nil, fmt.Errorf("%w: invalid cpio header magic", errCorruptArchive)
	}
	var fields [13]uint32
	for i := range fields {
		value, ok := parseHex32(r.header[6+8*i : 14+8*i])
		if !ok {
			return nil, fmt.Errorf("%w: invalid cpio header field", errCorruptArchive)
		}
		fields[i] = value
	}
	nameSize := int64(fields[11])
	if nameSize == 0 || nameSize > cpioMaxNameSize {
		return nil, fmt.Errorf("%w: invalid cpio name size", errCorruptArchive)
	}
	name := make([]byte, nameSize)
	if _, err := io.ReadFull(r.source, name); err != nil {
		return nil, unexpectedEOF(err)
	}
	if name[nameSize-1] != 0 {
		return nil, fmt.Errorf("%w: cpio name is not terminated", errCorruptArchive)
	}
	if err := r.skip(padding4(cpioHeaderSize + nameSize)); err != nil {
		return nil, err
	}

	header := &cpioHeader{name: string(name[:nameSize-1]), mode: fields[1], nlink: fields[4], size: int64(fields[6])}
	if header.name == cpioTrailer {
		return nil, io.EOF
	}
	r.remaining = header.size
	r.padding = padding4(header.size)
	return header, nil
}

// Read reads the data of the current entry.
func (r *cpioReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.source.Read(p)
	r.remaining -= int64(n)
	if err == io.EOF && r.remaining > 0 {
		return n, io.ErrUnexpectedEOF
	}
	if err == io.EOF {
		err = nil
	}
	return n, err
}

func (r *cpioReader) skip(n int64) error {
	if n == 0 {
		return nil
	}
	_, err := io.CopyN(io.Discard, r.source, n)
	return unexpectedEOF(err)
}

func (w *walker) walkCpio(archivePath string, stream io.Reader, depth int) {
	reader := newCpioReader(stream)
	for !w.aborted {
		header, err := reader.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			w.skip(archivePath, classifyError(err))
			return
		}
		// only regular files, no directories, links or devices. Hard links store the data only
		// in the last entry, the other ones are empty.
		if header.mode&cpioModeTypeMask != cpioModeRegular || (header.nlink > 1 && header.size == 0) {
			continue
		}
		if err := w.processEntry(archivePath, header.name, reader, header.size, depth); err != nil && !errors.Is(err, ErrEntryTooLarge) {
			return
		}
		// rest of skipped entries (ignored, too large), counts towards the total size as it is decompressed
		if err := w.discard(reader); err != nil {
			if errors.Is(err, ErrTotalSizeExceeded) {
				w.skip(archivePath, err)
			} else {
				w.skip(archivePath, classifyError(err))
			}
			return
		}
	}
}

func padding4(size int64) int64 {
	return (4 - size%4) % 4
}

func parseHex32(field []byte) (uint32, bool) {
	var value uint32
	for _, c := range field {
		var digit byte
		switch {
		case c >= '0' && c <= '9':
			digit = c - '0'
		case c >= 'a' && c <= 'f':
			digit = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			digit = c - 'A' + 10
		default:
			return 0, false
		}
		value = value<<4 | uint32(digit)
	}
	return value, true
}

func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
