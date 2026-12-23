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

func benchmarkTarEntries(b *testing.B) []testEntry {
	entries := make([]testEntry, 0)
	for i := range 40 {
		entries = append(entries, testEntry{name: fmt.Sprintf("./usr/share/app/file%d.conf", i), content: benchmarkContent(256 * 1024)})
	}
	return entries
}

// Debian package with a gzip compressed data.tar of 10 MB
func BenchmarkWalk_deb(b *testing.B) {
	data := gzipBytes(b, buildTar(b, benchmarkTarEntries(b)...))
	control := gzipBytes(b, buildTar(b, testEntry{name: "./control", content: []byte("Package: app\n")}))
	deb := buildAr(true,
		arMember{name: "debian-binary", content: []byte("2.0\n")},
		arMember{name: "control.tar.gz", content: control},
		arMember{name: "data.tar.gz", content: data},
	)
	benchmarkWalk(b, newTestFile("app.deb", deb), 40*256*1024)
}

// RPM package with a gzip compressed cpio payload of 10 MB
func BenchmarkWalk_rpm(b *testing.B) {
	entries := make([]cpioEntry, 0)
	for _, entry := range benchmarkTarEntries(b) {
		entries = append(entries, cpioEntry{name: entry.name, mode: 0100644, nlink: 1, content: entry.content})
	}
	benchmarkWalk(b, newTestFile("app.rpm", buildRpm(gzipBytes(b, buildCpio(entries...)))), 40*256*1024)
}

// static library with 40 uncompressed members of 256 KB, the members are not copied
func BenchmarkWalk_ar(b *testing.B) {
	members := make([]arMember, 0)
	for i := range 40 {
		members = append(members, arMember{name: fmt.Sprintf("object_file_number_%d.o", i), content: benchmarkContent(256 * 1024)})
	}
	benchmarkWalk(b, newTestFile("lib.a", buildAr(true, members...)), 40*256*1024)
}
