package archives

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type testEntry struct {
	name      string
	content   []byte
	encrypted bool
}

type testFile struct {
	filename string
	filepath string
	content  []byte
}

func (f testFile) GetFilename() string { return f.filename }
func (f testFile) GetFilepath() string { return f.filepath }
func (f testFile) GetContent() []byte  { return f.content }

func newTestFile(filename string, content []byte) interfaces.LoadedFile {
	return testFile{filename: filename, filepath: "/data/" + filename, content: content}
}

func loadFixture(t testing.TB, filename string) interfaces.LoadedFile {
	content, err := os.ReadFile(filepath.Join("testdata", filename))
	require.NoError(t, err)
	return newTestFile(filename, content)
}

// walkResult collects everything reported by Inspector.Walk
type walkResult struct {
	mutex    sync.Mutex
	isArchiv bool
	entries  map[string]string
	skipped  map[string]error
}

func (r *walkResult) entryPaths() []string {
	result := make([]string, 0, len(r.entries))
	for path := range r.entries {
		result = append(result, path)
	}
	sort.Strings(result)
	return result
}

func walk(options Options, file interfaces.LoadedFile) *walkResult {
	result := &walkResult{entries: make(map[string]string), skipped: make(map[string]error)}
	result.isArchiv = NewInspector(options).Walk(file, func(entry interfaces.LoadedFile) {
		result.mutex.Lock()
		defer result.mutex.Unlock()
		result.entries[entry.GetFilepath()] = string(entry.GetContent())
	}, func(path string, reason error) {
		result.mutex.Lock()
		defer result.mutex.Unlock()
		result.skipped[path] = reason
	})
	return result
}

func buildZip(t testing.TB, entries ...testEntry) []byte {
	buffer := &bytes.Buffer{}
	writer := zip.NewWriter(buffer)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.encrypted {
			// only the flag is set, which is how encrypted entries are recognized
			header.Flags |= 0x1
		}
		entryWriter, err := writer.CreateHeader(header)
		require.NoError(t, err)
		_, err = entryWriter.Write(entry.content)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return buffer.Bytes()
}

func buildTar(t testing.TB, entries ...testEntry) []byte {
	buffer := &bytes.Buffer{}
	writer := tar.NewWriter(buffer)
	for _, entry := range entries {
		require.NoError(t, writer.WriteHeader(&tar.Header{
			Name:     entry.name,
			Mode:     0600,
			Size:     int64(len(entry.content)),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatPAX,
		}))
		_, err := writer.Write(entry.content)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return buffer.Bytes()
}

func gzipBytes(t testing.TB, content []byte) []byte {
	buffer := &bytes.Buffer{}
	writer := gzip.NewWriter(buffer)
	_, err := writer.Write(content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buffer.Bytes()
}

func zstdBytes(t testing.TB, content []byte) []byte {
	encoder, err := zstd.NewWriter(nil)
	require.NoError(t, err)
	defer encoder.Close()
	return encoder.EncodeAll(content, nil)
}

// buildRar5 creates a RAR 5 archive with uncompressed ("stored") entries, as no RAR writer
// is available in Go. Encrypted entries only get an encryption record, their data is not really encrypted.
func buildRar5(entries ...testEntry) []byte {
	output := &bytes.Buffer{}
	output.WriteString("Rar!\x1a\x07\x01\x00")

	// main archive header: type 1, no flags, no archive flags
	writeRar5Header(output, joinVarints(1, 0, 0))

	for _, entry := range entries {
		var extra []byte
		if entry.encrypted {
			record := joinVarints(0x01, 0, 0) // type: encryption, version 0, flags 0
			record = append(record, 15)       // KDF count
			record = append(record, make([]byte, 32)...)
			extra = append(varint(uint64(len(record))), record...)
		}

		headerFlags := uint64(0x2) // data area present
		if extra != nil {
			headerFlags |= 0x1
		}
		header := joinVarints(2, headerFlags)
		if extra != nil {
			header = append(header, varint(uint64(len(extra)))...)
		}
		header = append(header, varint(uint64(len(entry.content)))...)
		// file flags: CRC32 present; unpacked size; attributes
		header = append(header, joinVarints(0x4, uint64(len(entry.content)), 0x20)...)
		header = binary.LittleEndian.AppendUint32(header, crc32.ChecksumIEEE(entry.content))
		// compression info (store), host OS windows, name
		header = append(header, joinVarints(0, 0, uint64(len(entry.name)))...)
		header = append(header, entry.name...)
		header = append(header, extra...)

		writeRar5Header(output, header)
		output.Write(entry.content)
	}

	// end of archive header: type 5, no flags, no end of archive flags
	writeRar5Header(output, joinVarints(5, 0, 0))
	return output.Bytes()
}

func writeRar5Header(output *bytes.Buffer, header []byte) {
	withSize := append(varint(uint64(len(header))), header...)
	output.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(withSize)))
	output.Write(withSize)
}

func varint(value uint64) []byte {
	return binary.AppendUvarint(nil, value)
}

func joinVarints(values ...uint64) []byte {
	result := make([]byte, 0)
	for _, value := range values {
		result = binary.AppendUvarint(result, value)
	}
	return result
}
