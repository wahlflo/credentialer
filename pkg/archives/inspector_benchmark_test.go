package archives

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// benchmarkContent creates text which compresses similar to source code
func benchmarkContent(size int) []byte {
	buffer := &bytes.Buffer{}
	for i := 0; buffer.Len() < size; i++ {
		fmt.Fprintf(buffer, "func handler%d(w http.ResponseWriter, r *http.Request) { log.Println(%d) }\r\n", i, i*7919)
	}
	return buffer.Bytes()[:size]
}

func benchmarkWalk(b *testing.B, file interfaces.LoadedFile, decompressedSize int) {
	inspector := NewInspector(DefaultOptions())
	b.SetBytes(int64(decompressedSize))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		inspector.Walk(file, func(interfaces.LoadedFile) {}, func(path string, reason error) { b.Fatal(path, reason) })
	}
}

// 40 entries of 256 KB = 10 MB decompressed
func BenchmarkWalk_zip(b *testing.B) {
	entries := make([]testEntry, 0)
	for i := range 40 {
		entries = append(entries, testEntry{name: fmt.Sprintf("src/file%d.go", i), content: benchmarkContent(256 * 1024)})
	}
	benchmarkWalk(b, newTestFile("a.zip", buildZip(b, entries...)), 40*256*1024)
}

func BenchmarkWalk_tar_gz(b *testing.B) {
	entries := make([]testEntry, 0)
	for i := range 40 {
		entries = append(entries, testEntry{name: fmt.Sprintf("src/file%d.go", i), content: benchmarkContent(256 * 1024)})
	}
	benchmarkWalk(b, newTestFile("a.tar.gz", gzipBytes(b, buildTar(b, entries...))), 40*256*1024)
}

// files which are no archive must not cost anything
func BenchmarkWalk_no_archive(b *testing.B) {
	content := benchmarkContent(10 * 1024 * 1024)
	inspector := NewInspector(DefaultOptions())
	file := newTestFile("a.txt", content)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		inspector.Walk(file, func(interfaces.LoadedFile) {}, nil)
	}
}

// LZMA2 decoding speed (own implementation), large.txt.xz repeated to ~6 MB
func BenchmarkWalk_xz(b *testing.B) {
	fixture := loadFixture(b, "large.txt.xz").GetContent()
	content := make([]byte, 0, 100*len(fixture))
	for range 100 {
		content = append(content, fixture...)
	}
	benchmarkWalk(b, newTestFile("large.txt.xz", content), 100*60013)
}

func BenchmarkWalk_7z_lzma(b *testing.B) {
	benchmarkWalk(b, loadFixture(b, "lzma.7z"), 60013+8000+46)
}
