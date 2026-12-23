package archives

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"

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

func sha256Hex(content string) string {
	hash := sha256.Sum256([]byte(content))
	return hex.EncodeToString(hash[:])
}

// entryHashes returns the SHA-256 of every entry, the paths are relative to the archive
func (r *walkResult) entryHashes(archivePath string) map[string]string {
	result := make(map[string]string, len(r.entries))
	for path, content := range r.entries {
		result[path[len(archivePath+PathSeparator):]] = sha256Hex(content)
	}
	return result
}
