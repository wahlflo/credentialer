// Package archives allows scanning the content of archives (zip, 7z, tar, gzip, bzip2, xz)
// without extracting them to disk. Only the standard library is used, LZMA/LZMA2 (7z, xz) is
// implemented in this package. RAR and zstd are recognized, but reported as not supported.
// Entries are streamed one by one into memory, scanned and dropped
// again, so at most one entry per nesting level is held in memory at the same time.
package archives

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// PathSeparator separates the path of an archive from the path of an entry inside the archive,
// e.g. "backup.zip!/config/app.yml" or for nested archives "a.zip!/b.tar.gz!/c.txt".
const PathSeparator = "!/"

var (
	// ErrPasswordProtected is reported for archives or entries which are encrypted.
	ErrPasswordProtected = errors.New("archive or entry is password protected")
	// ErrEntryTooLarge is reported for entries which exceed Options.MaxEntrySize.
	ErrEntryTooLarge = errors.New("archive entry exceeds the maximum entry size")
	// ErrTotalSizeExceeded is reported when the decompressed data of one archive exceeds Options.MaxTotalSize.
	ErrTotalSizeExceeded = errors.New("archive exceeds the maximum total decompressed size")
	// ErrMaxDepthReached is reported for nested archives which exceed Options.MaxDepth.
	ErrMaxDepthReached = errors.New("maximum nesting depth of archives reached")
	// ErrUnsupportedFormat is reported for archive formats or compression methods which are not supported (e.g. RAR, zstd, PPMd).
	ErrUnsupportedFormat = errors.New("archive format or compression method is not supported")
	// ErrMalformedArchive is reported when an archive library panics on malformed input.
	ErrMalformedArchive = errors.New("malformed archive")
)

// Options configures the limits of the Inspector. They protect against archive bombs.
type Options struct {
	// MaxDepth is the maximum number of nested archive levels which are inspected.
	// 1 means only the content of the scanned archive itself, but no archives within it.
	MaxDepth int
	// MaxEntrySize is the maximum decompressed size in bytes of a single entry. Larger entries are skipped.
	MaxEntrySize int64
	// MaxTotalSize is the maximum number of decompressed bytes read from one top level archive
	// (including nested archives). When reached, the rest of the archive is skipped.
	MaxTotalSize int64
	// IsIgnored optionally excludes entries based on their file name (e.g. by file extension).
	IsIgnored func(filename string) bool
}

// DefaultOptions returns the default limits.
func DefaultOptions() Options {
	return Options{
		MaxDepth:     5,
		MaxEntrySize: 100 * 1024 * 1024,
		MaxTotalSize: 4 * 1024 * 1024 * 1024,
	}
}

// Inspector walks through the entries of archives. It holds no mutable state and
// can be used by multiple goroutines concurrently.
type Inspector struct {
	options Options
}

func NewInspector(options Options) *Inspector {
	return &Inspector{options: options}
}

// Walk calls onEntry for every file within the given file if the file is a supported archive
// (detected via magic bytes, not the file extension). Nested archives are walked recursively,
// onEntry is called for the nested archive itself as well as for its entries.
// Entries which can not be inspected (password protected, too large, corrupt) are reported via onSkipped.
// The LoadedFile passed to onEntry is only valid during the call.
// Returns true if the file was recognized as an archive.
func (inspector *Inspector) Walk(file interfaces.LoadedFile, onEntry func(interfaces.LoadedFile), onSkipped func(path string, reason error)) bool {
	if detectArchiveType(file.GetContent()) == archiveTypeNone {
		return false
	}
	w := &walker{
		options:   inspector.options,
		onEntry:   onEntry,
		onSkipped: onSkipped,
	}
	w.inspect(file.GetFilepath(), file.GetFilename(), file.GetContent(), 0)
	return true
}

type walker struct {
	options   Options
	onEntry   func(interfaces.LoadedFile)
	onSkipped func(path string, reason error)
	totalRead int64
	aborted   bool
}

// inspect walks the content if it is an archive and reports whether it was one.
func (w *walker) inspect(filepath string, filename string, content []byte, depth int) bool {
	archiveType := detectArchiveType(content)
	if archiveType == archiveTypeNone {
		return false
	}
	if depth >= w.options.MaxDepth {
		w.skip(filepath, ErrMaxDepthReached)
		return true
	}
	// the archive libraries process untrusted input, a panic on a malformed archive must not stop the whole scan
	defer func() {
		if recovered := recover(); recovered != nil {
			w.skip(filepath, fmt.Errorf("%w: %v", ErrMalformedArchive, recovered))
		}
	}()

	switch archiveType {
	case archiveTypeZip:
		w.walkZip(filepath, content, depth)
	case archiveType7z:
		w.walk7z(filepath, content, depth)
	case archiveTypeRar, archiveTypeZstd:
		w.skip(filepath, ErrUnsupportedFormat)
	case archiveTypeTar:
		w.walkTar(filepath, bytes.NewReader(content), depth)
	case archiveTypeGzip, archiveTypeBzip2, archiveTypeXz:
		w.walkCompressedStream(filepath, filename, archiveType, content, depth)
	}
	return true
}

func (w *walker) skip(filepath string, reason error) {
	if w.onSkipped != nil {
		w.onSkipped(filepath, reason)
	}
}

func (w *walker) isIgnored(filename string) bool {
	return w.options.IsIgnored != nil && w.options.IsIgnored(filename)
}

// processEntry reads the entry, passes it to onEntry and inspects it recursively if it is an archive itself.
// Returns the error if the entry could not be read (it is already reported via onSkipped).
func (w *walker) processEntry(parentPath string, entryName string, reader io.Reader, declaredSize int64, depth int) error {
	entryPath := parentPath + PathSeparator + entryName
	filename := path.Base(strings.ReplaceAll(entryName, "\\", "/"))
	if w.isIgnored(filename) {
		return nil
	}

	content, err := w.readEntry(reader, declaredSize)
	if err != nil {
		w.skip(entryPath, err)
		if errors.Is(err, ErrTotalSizeExceeded) {
			w.aborted = true
		}
		return err
	}

	w.onEntry(&entryFile{filename: filename, filepath: entryPath, content: content})
	w.inspect(entryPath, filename, content, depth+1)
	return nil
}

// discard skips the rest of the reader, the skipped bytes count towards Options.MaxTotalSize
// as they have to be decompressed as well.
func (w *walker) discard(reader io.Reader) error {
	remaining := w.options.MaxTotalSize - w.totalRead
	n, err := io.CopyN(io.Discard, reader, remaining+1)
	w.totalRead += n
	if n > remaining {
		w.aborted = true
		return ErrTotalSizeExceeded
	}
	if err == io.EOF {
		return nil
	}
	return err
}

// readEntry reads the complete entry into memory while respecting the size limits.
// declaredSize is the size stated in the archive header or -1 if unknown; it is only a hint,
// since it can not be trusted.
func (w *walker) readEntry(reader io.Reader, declaredSize int64) ([]byte, error) {
	limit := w.options.MaxEntrySize
	limitErr := ErrEntryTooLarge
	if remaining := w.options.MaxTotalSize - w.totalRead; remaining < limit {
		limit = remaining
		limitErr = ErrTotalSizeExceeded
	}
	if declaredSize > limit {
		return nil, limitErr
	}

	initialCapacity := int64(512)
	if declaredSize >= 0 {
		// do not trust huge declared sizes for allocations
		initialCapacity = min(declaredSize, 16*1024*1024) + 1
	}
	content, err := readAll(io.LimitReader(reader, limit+1), initialCapacity)
	w.totalRead += int64(len(content))
	if int64(len(content)) > limit {
		return nil, limitErr
	}
	if err != nil {
		return nil, classifyError(err)
	}
	return content, nil
}

// readAll is like io.ReadAll but starts with a buffer of the given capacity to avoid reallocations.
func readAll(reader io.Reader, initialCapacity int64) ([]byte, error) {
	buffer := make([]byte, 0, initialCapacity)
	for {
		if len(buffer) == cap(buffer) {
			buffer = append(buffer, 0)[:len(buffer)]
		}
		n, err := reader.Read(buffer[len(buffer):cap(buffer)])
		buffer = buffer[:len(buffer)+n]
		if err != nil {
			if err == io.EOF {
				return buffer, nil
			}
			return buffer, err
		}
	}
}

func (w *walker) walkZip(archivePath string, content []byte, depth int) {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		w.skip(archivePath, classifyError(err))
		return
	}
	for _, file := range reader.File {
		if w.aborted {
			return
		}
		if file.FileInfo().IsDir() {
			continue
		}
		if file.Flags&0x1 != 0 {
			w.skip(archivePath+PathSeparator+file.Name, ErrPasswordProtected)
			continue
		}
		entryReader, err := openZipEntry(file)
		if err != nil {
			w.skip(archivePath+PathSeparator+file.Name, classifyError(err))
			continue
		}
		_ = w.processEntry(archivePath, file.Name, entryReader, declaredSize(file.UncompressedSize64), depth)
		_ = entryReader.Close()
	}
}

const (
	zipMethodBzip2 = 12
	zipMethodLzma  = 14
)

// openZipEntry opens a zip entry. Besides Store and Deflate of the standard library BZip2 and LZMA are supported.
func openZipEntry(file *zip.File) (io.ReadCloser, error) {
	switch file.Method {
	case zip.Store, zip.Deflate:
		return file.Open()
	case zipMethodBzip2:
		raw, err := file.OpenRaw()
		if err != nil {
			return nil, err
		}
		return io.NopCloser(bzip2.NewReader(raw)), nil
	case zipMethodLzma:
		raw, err := file.OpenRaw()
		if err != nil {
			return nil, err
		}
		// the compressed data is part of the archive, which is in memory anyway
		compressed, err := io.ReadAll(raw)
		if err != nil {
			return nil, err
		}
		// 2 bytes LZMA SDK version, 2 bytes properties size, properties, LZMA stream
		if len(compressed) < 4 {
			return nil, errCorruptData
		}
		propertiesSize := int(compressed[2]) | int(compressed[3])<<8
		if propertiesSize < 5 || len(compressed) < 4+propertiesSize {
			return nil, errCorruptData
		}
		reader, err := newLzmaReader(compressed[4:4+propertiesSize], compressed[4+propertiesSize:], declaredSize(file.UncompressedSize64))
		if err != nil {
			return nil, err
		}
		return io.NopCloser(reader), nil
	}
	return nil, ErrUnsupportedFormat
}

func (w *walker) walkTar(archivePath string, stream io.Reader, depth int) {
	reader := tar.NewReader(stream)
	for !w.aborted {
		header, err := reader.Next()
		if err == io.EOF {
			return
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			w.skip(archivePath, classifyError(err))
			return
		}
		// only regular files, no directories, links or devices
		if header.Typeflag != tar.TypeReg && header.Typeflag != '\x00' {
			continue
		}
		if err := w.processEntry(archivePath, header.Name, reader, header.Size, depth); err != nil && !errors.Is(err, ErrEntryTooLarge) {
			return
		}
	}
}

// walkCompressedStream handles single stream compression formats (gzip, bzip2, xz).
// A compressed tar archive is walked as stream, i.e. without decompressing the complete tar into memory.
// Other content is treated as a single entry named like the archive without the compression extension.
func (w *walker) walkCompressedStream(archivePath string, filename string, archiveType archiveType, content []byte, depth int) {
	decompressed, closeFunc, err := openDecompressor(archiveType, content)
	if err != nil {
		w.skip(archivePath, classifyError(err))
		return
	}
	defer closeFunc()

	buffered := bufio.NewReaderSize(decompressed, 4096)
	header, _ := buffered.Peek(tarMagicOffset + len(tarMagic))
	if isTar(header) {
		w.walkTar(archivePath, buffered, depth)
		return
	}
	_ = w.processEntry(archivePath, stripCompressionExtension(filename), buffered, -1, depth)
}

func openDecompressor(archiveType archiveType, content []byte) (io.Reader, func(), error) {
	reader := bytes.NewReader(content)
	switch archiveType {
	case archiveTypeGzip:
		gzipReader, err := gzip.NewReader(reader)
		if err != nil {
			return nil, nil, err
		}
		return gzipReader, func() { _ = gzipReader.Close() }, nil
	case archiveTypeBzip2:
		return bzip2.NewReader(reader), func() {}, nil
	case archiveTypeXz:
		xzReader, err := newXzReader(content)
		if err != nil {
			return nil, nil, err
		}
		return xzReader, func() {}, nil
	}
	return nil, nil, errors.New("unsupported compression format")
}

// stripCompressionExtension derives the name of the compressed file, e.g. "config.yml.gz" → "config.yml".
func stripCompressionExtension(filename string) string {
	lowered := strings.ToLower(filename)
	for _, extension := range []string{".tgz", ".tbz2", ".tbz", ".txz"} {
		if strings.HasSuffix(lowered, extension) {
			return filename[:len(filename)-len(extension)] + ".tar"
		}
	}
	for _, extension := range []string{".gz", ".gzip", ".bz2", ".bzip2", ".xz"} {
		if strings.HasSuffix(lowered, extension) && len(filename) > len(extension) {
			return filename[:len(filename)-len(extension)]
		}
	}
	return filename
}

func declaredSize(size uint64) int64 {
	if size > uint64(1<<62) {
		return 1 << 62
	}
	return int64(size)
}

// classifyError maps errors of the archive libraries which indicate encryption to ErrPasswordProtected.
func classifyError(err error) error {
	if isPasswordError(err) {
		return ErrPasswordProtected
	}
	return err
}

func isPasswordError(err error) bool {
	if errors.Is(err, ErrPasswordProtected) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "password") || strings.Contains(message, "encrypt")
}

type entryFile struct {
	filename string
	filepath string
	content  []byte
}

func (e *entryFile) GetFilename() string { return e.filename }
func (e *entryFile) GetFilepath() string { return e.filepath }
func (e *entryFile) GetContent() []byte  { return e.content }
