package archives

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

// Fixtures: app.deb, app_gzip.deb and app_zstd.deb were created with dpkg-deb (-Zxz, -Zgzip, -Zzstd),
// app.cpio.xz, app.cpio.lzma (LZMA_Alone) and app.cpio.bz2 with Python (lzma, bz2) from a cpio archive
// in the newc format with a directory, a regular file with CRLF line endings, a symlink and a README.
const (
	debConfigIni = "[database]\r\npassword = deb-example\r\n"
	rpmConfigIni = "[database]\r\npassword = rpm-example\r\n"
)

var packageFixtures = []string{"app.deb", "app_gzip.deb", "app_zstd.deb", "app.cpio.xz", "app.cpio.lzma", "app.cpio.bz2"}

type arMember struct {
	name    string
	content []byte
}

// buildAr creates an ar archive. With gnu long names (> 15 characters) are stored in the "//" member,
// otherwise in the BSD variant ("#1/<length>").
func buildAr(gnu bool, members ...arMember) []byte {
	buffer := bytes.NewBufferString("!<arch>\n")
	writeMember := func(name string, content []byte) {
		fmt.Fprintf(buffer, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 1700000000, 0, 0, 0644, len(content))
		buffer.Write(content)
		if len(content)%2 == 1 {
			buffer.WriteByte('\n')
		}
	}
	longNames := &bytes.Buffer{}
	names := make([]string, len(members))
	for i, member := range members {
		names[i] = member.name + "/"
		if gnu && len(member.name) > 15 {
			names[i] = fmt.Sprintf("/%d", longNames.Len())
			longNames.WriteString(member.name + "/\n")
		}
	}
	if longNames.Len() > 0 {
		writeMember("//", longNames.Bytes())
	}
	for i, member := range members {
		if !gnu && (len(member.name) > 15 || strings.Contains(member.name, " ")) {
			writeMember(fmt.Sprintf("#1/%d", len(member.name)), append([]byte(member.name), member.content...))
			continue
		}
		writeMember(names[i], member.content)
	}
	return buffer.Bytes()
}

type cpioEntry struct {
	name    string
	mode    uint32
	nlink   uint32
	content []byte
}

func cpioFile(name string, content string) cpioEntry {
	return cpioEntry{name: name, mode: 0100644, nlink: 1, content: []byte(content)}
}

// buildCpio creates a cpio archive in the newc format including the trailer
func buildCpio(entries ...cpioEntry) []byte {
	buffer := &bytes.Buffer{}
	for i, entry := range append(entries, cpioEntry{name: cpioTrailer}) {
		writeCpioHeader(buffer, uint32(i), entry.mode, entry.nlink, uint32(len(entry.content)), uint32(len(entry.name)+1))
		buffer.WriteString(entry.name + "\x00")
		buffer.Write(make([]byte, padding4(int64(buffer.Len()))))
		buffer.Write(entry.content)
		buffer.Write(make([]byte, padding4(int64(len(entry.content)))))
	}
	return buffer.Bytes()
}

func writeCpioHeader(buffer *bytes.Buffer, ino, mode, nlink, size, nameSize uint32) {
	fmt.Fprintf(buffer, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", ino, mode, 0, 0, nlink, 1700000000, size, 0, 0, 0, 0, nameSize, 0)
}

// buildRpm creates an RPM package with the given payload. The size of the signature header
// is not a multiple of 8, so the padding is tested as well.
func buildRpm(payload []byte) []byte {
	lead := make([]byte, rpmLeadSize)
	copy(lead, magicRpmLead)
	lead[4] = 3
	copy(lead[10:], "app-1.0-1")
	result := append(lead, rpmHeader(1, 5)...)
	result = append(result, 0, 0, 0) // padding of the signature to 8 bytes
	result = append(result, rpmHeader(3, 42)...)
	return append(result, payload...)
}

func rpmHeader(indexCount uint32, storeSize uint32) []byte {
	header := append([]byte{}, magicRpmHeader...)
	header = append(header, 0, 0, 0, 0)
	header = binary.BigEndian.AppendUint32(header, indexCount)
	header = binary.BigEndian.AppendUint32(header, storeSize)
	header = append(header, bytes.Repeat([]byte{0x01}, int(indexCount)*rpmIndexEntrySize)...)
	return append(header, bytes.Repeat([]byte{0x02}, int(storeSize))...)
}

func requireNoPanics(t *testing.T, result *walkResult, context string) {
	for path, reason := range result.skipped {
		require.NotErrorIs(t, reason, ErrMalformedArchive, "%s: %s", context, path)
	}
}

func Test_detectArchiveType_packages(t *testing.T) {
	cpioHeader := func(magic string) []byte {
		buffer := &bytes.Buffer{}
		writeCpioHeader(buffer, 1, 0100644, 1, 0, 2)
		return append([]byte(magic), buffer.Bytes()[6:]...)
	}
	cases := map[string]struct {
		content  []byte
		expected archiveType
	}{
		"ar":                 {[]byte("!<arch>\n"), archiveTypeAr},
		"ar thin":            {[]byte("!<thin>\n"), archiveTypeNone},
		"rpm":                {[]byte{0xed, 0xab, 0xee, 0xdb, 3, 0}, archiveTypeRpm},
		"cpio newc":          {cpioHeader("070701"), archiveTypeCpio},
		"cpio crc":           {cpioHeader("070702"), archiveTypeCpio},
		"cpio odc":           {append([]byte("070707"), bytes.Repeat([]byte("0"), 70)...), archiveTypeCpioOdc},
		"cpio truncated":     {cpioHeader("070701")[:100], archiveTypeNone},
		"digits in text":     {append([]byte("070701 "), bytes.Repeat([]byte("x"), 200)...), archiveTypeNone},
		"odc digits in text": {append([]byte("070707 "), bytes.Repeat([]byte("x"), 200)...), archiveTypeNone},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, testCase.expected, detectArchiveType(testCase.content))
		})
	}
}

func Test_deb(t *testing.T) {
	for fixture, compression := range map[string]string{"app.deb": "xz", "app_gzip.deb": "gz"} {
		t.Run(fixture, func(t *testing.T) {
			result := walkFixture(t, DefaultOptions(), fixture)
			base := "/data/" + fixture + PathSeparator

			require.Empty(t, result.skipped)
			require.Equal(t, []string{
				base + "control.tar." + compression,
				base + "control.tar." + compression + "!/control",
				base + "control.tar." + compression + "!/postinst",
				base + "data.tar." + compression,
				base + "data.tar." + compression + "!/etc/app/config.ini",
				base + "data.tar." + compression + "!/usr/share/doc/app/README",
				base + "debian-binary",
			}, result.entryPaths())
			require.Equal(t, debConfigIni, result.entries[base+"data.tar."+compression+"!/etc/app/config.ini"])
			require.Equal(t, "2.0\n", result.entries[base+"debian-binary"])
			require.Contains(t, result.entries[base+"control.tar."+compression+"!/control"], "Package: app\n")
		})
	}
}

func Test_deb_with_zstd_is_reported_as_not_supported(t *testing.T) {
	result := walkFixture(t, DefaultOptions(), "app_zstd.deb")

	require.Equal(t, []string{
		"/data/app_zstd.deb!/control.tar.zst",
		"/data/app_zstd.deb!/data.tar.zst",
		"/data/app_zstd.deb!/debian-binary",
	}, result.entryPaths())
	require.Equal(t, map[string]error{
		"/data/app_zstd.deb!/control.tar.zst": ErrUnsupportedFormat,
		"/data/app_zstd.deb!/data.tar.zst":    ErrUnsupportedFormat,
	}, result.skipped)
}

func Test_deb_max_depth(t *testing.T) {
	options := DefaultOptions()
	options.MaxDepth = 1
	result := walkFixture(t, options, "app.deb")

	require.Equal(t, []string{"/data/app.deb!/control.tar.xz", "/data/app.deb!/data.tar.xz", "/data/app.deb!/debian-binary"}, result.entryPaths())
	require.Equal(t, map[string]error{
		"/data/app.deb!/control.tar.xz": ErrMaxDepthReached,
		"/data/app.deb!/data.tar.xz":    ErrMaxDepthReached,
	}, result.skipped)
}

func Test_ar_long_names(t *testing.T) {
	members := []arMember{
		{name: "a_very_long_member_name.txt", content: []byte("long")},
		{name: "short.txt", content: []byte("odd")}, // odd size, padded
		{name: "another_long_member_name.o", content: []byte("token\r\n")},
		{name: "with space.txt", content: []byte("x")},
	}
	for _, gnu := range []bool{true, false} {
		t.Run(fmt.Sprintf("gnu=%v", gnu), func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("lib.a", buildAr(gnu, members...)))

			require.True(t, result.isArchiv)
			require.Empty(t, result.skipped)
			require.Equal(t, map[string]string{
				"/data/lib.a!/a_very_long_member_name.txt": "long",
				"/data/lib.a!/short.txt":                   "odd",
				"/data/lib.a!/another_long_member_name.o":  "token\r\n",
				"/data/lib.a!/with space.txt":              "x",
			}, result.entries)
		})
	}
}

func Test_ar_symbol_tables_are_skipped(t *testing.T) {
	archive := buildAr(true, arMember{name: "a.o", content: []byte("object")})
	// GNU symbol table "/" in front of the members
	withSymbols := append([]byte{}, archive[:8]...)
	withSymbols = fmt.Appendf(withSymbols, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", "/", 0, 0, 0, 0, 4)
	withSymbols = append(withSymbols, 0, 0, 0, 0)
	withSymbols = append(withSymbols, archive[8:]...)

	result := walk(DefaultOptions(), newTestFile("lib.a", withSymbols))
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/lib.a!/a.o": "object"}, result.entries)

	bsd := buildAr(false, arMember{name: "__.SYMDEF SORTED", content: []byte{1, 2, 3}}, arMember{name: "b.o", content: []byte("b")})
	result = walk(DefaultOptions(), newTestFile("lib.a", bsd))
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/lib.a!/b.o": "b"}, result.entries)
}

func Test_ar_empty_archive_and_empty_member(t *testing.T) {
	result := walk(DefaultOptions(), newTestFile("empty.a", []byte("!<arch>\n")))
	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.Empty(t, result.skipped)

	result = walk(DefaultOptions(), newTestFile("a.a", buildAr(true, arMember{name: "empty.txt"})))
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/a.a!/empty.txt": ""}, result.entries)
}

func Test_ar_trailing_newline_padding(t *testing.T) {
	archive := append(buildAr(true, arMember{name: "a.txt", content: []byte("ab")}), '\n')
	result := walk(DefaultOptions(), newTestFile("a.a", archive))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/a.a!/a.txt": "ab"}, result.entries)
}

func Test_ar_last_member_without_padding(t *testing.T) {
	archive := buildAr(true, arMember{name: "a.txt", content: []byte("abc")})
	result := walk(DefaultOptions(), newTestFile("a.a", archive[:len(archive)-1]))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/a.a!/a.txt": "abc"}, result.entries)
}

func Test_ar_corrupt(t *testing.T) {
	valid := buildAr(true, arMember{name: "first.txt", content: []byte("first")}, arMember{name: "second.txt", content: []byte("second content")})
	secondHeader := 8 + 60 + 6
	corrupt := func(position int, value string) []byte {
		content := append([]byte{}, valid...)
		copy(content[position:], value)
		return content
	}
	cases := map[string]struct {
		content []byte
		reason  error
	}{
		"truncated header":    {valid[:secondHeader+30], io.ErrUnexpectedEOF},
		"truncated member":    {valid[:len(valid)-3], io.ErrUnexpectedEOF},
		"invalid end marker":  {corrupt(secondHeader+58, "xx"), errCorruptArchive},
		"invalid size":        {corrupt(secondHeader+48, "-1        "), errCorruptArchive},
		"empty size":          {corrupt(secondHeader+48, "          "), errCorruptArchive},
		"size too large":      {corrupt(secondHeader+48, "9999999999"), io.ErrUnexpectedEOF},
		"missing name table":  {corrupt(secondHeader, "/0              "), errCorruptArchive},
		"invalid BSD name":    {corrupt(secondHeader, "#1/99           "), errCorruptArchive},
		"invalid BSD length":  {corrupt(secondHeader, "#1/x            "), errCorruptArchive},
		"invalid name offset": {corrupt(secondHeader, "/abc            "), errCorruptArchive},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("a.a", testCase.content))

			require.True(t, result.isArchiv)
			// the first member is reported, the walk stops at the corrupt one
			require.Equal(t, map[string]string{"/data/a.a!/first.txt": "first"}, result.entries)
			require.Len(t, result.skipped, 1)
			require.ErrorIs(t, result.skipped["/data/a.a"], testCase.reason)
		})
	}
}

func Test_ar_gnu_long_name_without_newline(t *testing.T) {
	archive := []byte("!<arch>\n")
	archive = fmt.Appendf(archive, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", "//", 0, 0, 0, 0, 20)
	archive = append(archive, "a_long_name_no_end/"+"\x00"...)
	archive = fmt.Appendf(archive, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", "/0", 0, 0, 0, 0, 2)
	archive = append(archive, "ok"...)

	result := walk(DefaultOptions(), newTestFile("a.a", archive))
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/a.a!/a_long_name_no_end/\x00": "ok"}, result.entries)
}

func Test_ar_limits(t *testing.T) {
	archive := buildAr(true,
		arMember{name: "big.txt", content: bytes.Repeat([]byte("A"), 2000)},
		arMember{name: "small.txt", content: []byte("small")},
		arMember{name: "image.png", content: []byte("png")},
		arMember{name: "medium1.txt", content: bytes.Repeat([]byte("B"), 900)},
		arMember{name: "medium2.txt", content: bytes.Repeat([]byte("C"), 900)},
		arMember{name: "last.txt", content: []byte("last")},
	)
	options := DefaultOptions()
	options.MaxEntrySize = 1000
	options.MaxTotalSize = 1500
	options.IsIgnored = func(filename string) bool { return strings.HasSuffix(filename, ".png") }
	result := walk(options, newTestFile("a.a", archive))

	require.Equal(t, []string{"/data/a.a!/medium1.txt", "/data/a.a!/small.txt"}, result.entryPaths())
	require.Equal(t, map[string]error{
		"/data/a.a!/big.txt":     ErrEntryTooLarge,
		"/data/a.a!/medium2.txt": ErrTotalSizeExceeded,
	}, result.skipped)
}

func Test_ar_entries_are_not_copied(t *testing.T) {
	archive := buildAr(true, arMember{name: "a.txt", content: []byte("content")})
	file := newTestFile("a.a", archive)
	var entryContent []byte
	NewInspector(DefaultOptions()).Walk(file, func(entry interfaces.LoadedFile) { entryContent = entry.GetContent() }, nil)

	require.Equal(t, "content", string(entryContent))
	require.Same(t, &archive[8+60], &entryContent[0])
}

func Test_rpm(t *testing.T) {
	payload := buildCpio(
		cpioEntry{name: ".", mode: 040755, nlink: 2},
		cpioEntry{name: "./etc", mode: 040755, nlink: 2},
		cpioFile("./etc/app/config.ini", rpmConfigIni),
		cpioEntry{name: "./etc/app/link.ini", mode: 0120777, nlink: 1, content: []byte("config.ini")},
		cpioFile("./usr/share/doc/app/README", "readme\n"),
		cpioFile("./usr/share/doc/app/empty", ""),
	)
	cases := map[string][]byte{
		"uncompressed": payload,
		"gzip":         gzipBytes(t, payload),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("app.rpm", buildRpm(content)))

			require.True(t, result.isArchiv)
			require.Empty(t, result.skipped)
			require.Equal(t, map[string]string{
				"/data/app.rpm!/etc/app/config.ini":       rpmConfigIni,
				"/data/app.rpm!/usr/share/doc/app/README": "readme\n",
				"/data/app.rpm!/usr/share/doc/app/empty":  "",
			}, result.entries)
		})
	}
}

func Test_rpm_xz_lzma_bzip2_payloads(t *testing.T) {
	for _, fixture := range []string{"app.cpio.xz", "app.cpio.lzma", "app.cpio.bz2"} {
		t.Run(fixture, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("app.rpm", buildRpm(loadFixture(t, fixture).GetContent())))

			require.Empty(t, result.skipped)
			require.Equal(t, map[string]string{
				"/data/app.rpm!/etc/app/config.ini":       rpmConfigIni,
				"/data/app.rpm!/usr/share/doc/app/README": "readme\n",
			}, result.entries)
		})
	}
}

func Test_rpm_unsupported_payloads(t *testing.T) {
	cases := map[string][]byte{
		"zstd":    {0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01},
		"unknown": bytes.Repeat([]byte{0xff}, 20),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("app.rpm", buildRpm(payload)))

			require.Empty(t, result.entries)
			require.Equal(t, map[string]error{"/data/app.rpm": ErrUnsupportedFormat}, result.skipped)
		})
	}
}

func Test_rpm_corrupt(t *testing.T) {
	valid := buildRpm(gzipBytes(t, buildCpio(cpioFile("a.txt", "a"))))
	withHeader := func(position int, value ...byte) []byte {
		content := append([]byte{}, valid...)
		copy(content[position:], value)
		return content
	}
	headerStart := rpmLeadSize + 16 + 16 + 5 + 3
	cases := map[string]struct {
		content []byte
		reason  error
	}{
		"only lead magic":          {valid[:4], io.ErrUnexpectedEOF},
		"truncated lead":           {valid[:50], io.ErrUnexpectedEOF},
		"no signature":             {valid[:rpmLeadSize], io.ErrUnexpectedEOF},
		"truncated signature":      {valid[:rpmLeadSize+20], io.ErrUnexpectedEOF},
		"truncated header":         {valid[:headerStart+40], io.ErrUnexpectedEOF},
		"without payload":          {valid[:headerStart+16+3*16+42], io.ErrUnexpectedEOF},
		"invalid signature magic":  {withHeader(rpmLeadSize, 0x00), errCorruptArchive},
		"invalid header magic":     {withHeader(headerStart, 0x00), errCorruptArchive},
		"huge index count":         {withHeader(rpmLeadSize+8, 0xff, 0xff, 0xff, 0xff), io.ErrUnexpectedEOF},
		"huge store size":          {withHeader(headerStart+12, 0xff, 0xff, 0xff, 0xff), io.ErrUnexpectedEOF},
		"truncated payload":        {buildRpm(buildCpio(cpioFile("a.txt", "a")))[:len(buildRpm(buildCpio(cpioFile("a.txt", "a"))))-10], io.ErrUnexpectedEOF},
		"payload is no cpio":       {buildRpm(gzipBytes(t, []byte("not a cpio archive, just text which is long enough for a header "+strings.Repeat(".", 200)))), errCorruptArchive},
		"truncated lzma payload":   {buildRpm(loadFixture(t, "app.cpio.lzma").GetContent()[:60]), nil},
		"truncated xz payload":     {buildRpm(loadFixture(t, "app.cpio.xz").GetContent()[:60]), nil},
		"corrupt gzip header":      {buildRpm([]byte{0x1f, 0x8b, 0x00}), nil},
		"cpio payload without end": {buildRpm(buildCpio(cpioFile("a.txt", "a"))[:120]), io.ErrUnexpectedEOF},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("app.rpm", testCase.content))

			require.True(t, result.isArchiv)
			require.Len(t, result.skipped, 1)
			requireNoPanics(t, result, name)
			if testCase.reason != nil {
				require.ErrorIs(t, result.skipped["/data/app.rpm"], testCase.reason)
			}
		})
	}
}

func Test_cpio(t *testing.T) {
	archive := buildCpio(
		cpioEntry{name: "etc", mode: 040755, nlink: 2},
		cpioFile("etc/shadow", "root:$6$abc:19000::::::\r\n"),
		cpioEntry{name: "dev/null", mode: 020666, nlink: 1},
		cpioEntry{name: "bin/sh", mode: 0120777, nlink: 1, content: []byte("busybox")},
		// hard links: only the last entry contains the data
		cpioEntry{name: "bin/a", mode: 0100755, nlink: 2},
		cpioEntry{name: "bin/b", mode: 0100755, nlink: 2, content: []byte("binary")},
		cpioFile("init", "#!/bin/sh\n"),
	)
	result := walk(DefaultOptions(), newTestFile("initramfs.cpio", archive))

	require.True(t, result.isArchiv)
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"/data/initramfs.cpio!/etc/shadow": "root:$6$abc:19000::::::\r\n",
		"/data/initramfs.cpio!/bin/b":      "binary",
		"/data/initramfs.cpio!/init":       "#!/bin/sh\n",
	}, result.entries)
}

func Test_cpio_all_name_and_data_paddings(t *testing.T) {
	entries := make([]cpioEntry, 0)
	expected := make(map[string]string)
	for nameLength := 1; nameLength <= 4; nameLength++ {
		for dataLength := 0; dataLength <= 4; dataLength++ {
			name := fmt.Sprintf("%d%s", dataLength, strings.Repeat("n", nameLength))
			entries = append(entries, cpioFile(name, strings.Repeat("d", dataLength)))
			expected["/data/a.cpio!/"+name] = strings.Repeat("d", dataLength)
		}
	}
	result := walk(DefaultOptions(), newTestFile("a.cpio", buildCpio(entries...)))

	require.Empty(t, result.skipped)
	require.Equal(t, expected, result.entries)
}

func Test_cpio_compressed_initramfs(t *testing.T) {
	archive := gzipBytes(t, buildCpio(cpioFile("etc/passwd", "root:x:0:0::/root:/bin/sh\n")))
	result := walk(DefaultOptions(), newTestFile("initrd.img", archive))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/initrd.img!/etc/passwd": "root:x:0:0::/root:/bin/sh\n"}, result.entries)

	result = walk(DefaultOptions(), loadFixture(t, "app.cpio.xz"))
	require.Empty(t, result.skipped)
	require.Equal(t, rpmConfigIni, result.entries["/data/app.cpio.xz!/etc/app/config.ini"])
}

func Test_cpio_empty_archive(t *testing.T) {
	result := walk(DefaultOptions(), newTestFile("a.cpio", buildCpio()))

	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.Empty(t, result.skipped)
}

func Test_cpio_limits(t *testing.T) {
	archive := buildCpio(
		cpioFile("big.txt", strings.Repeat("A", 2000)),
		cpioFile("image.png", strings.Repeat("P", 300)),
		cpioFile("small.txt", "small"),
		cpioFile("medium.txt", strings.Repeat("B", 900)),
		cpioFile("last.txt", "last"),
	)
	options := DefaultOptions()
	options.MaxEntrySize = 1000
	options.MaxTotalSize = 3000
	options.IsIgnored = func(filename string) bool { return strings.HasSuffix(filename, ".png") }
	result := walk(options, newTestFile("a.cpio", archive))

	// skipped and ignored entries count towards the total size, as they are decompressed as well
	require.Equal(t, []string{"/data/a.cpio!/small.txt"}, result.entryPaths())
	require.Equal(t, map[string]error{
		"/data/a.cpio!/big.txt":    ErrEntryTooLarge,
		"/data/a.cpio!/medium.txt": ErrTotalSizeExceeded,
	}, result.skipped)
}

func Test_cpio_too_large_entry_with_wrong_declared_size_exceeds_total_size(t *testing.T) {
	options := DefaultOptions()
	options.MaxEntrySize = 100
	options.MaxTotalSize = 1000
	result := walk(options, newTestFile("a.cpio", buildCpio(cpioFile("big.txt", strings.Repeat("A", 2000)), cpioFile("b.txt", "b"))))

	require.Empty(t, result.entries)
	require.Equal(t, map[string]error{
		"/data/a.cpio!/big.txt": ErrEntryTooLarge,
		"/data/a.cpio":          ErrTotalSizeExceeded,
	}, result.skipped)
}

func Test_cpio_corrupt(t *testing.T) {
	valid := buildCpio(cpioFile("first.txt", "first"), cpioFile("second.txt", "second"))
	second := 128 // header (110) + name "first.txt\0" (10) + data (5) padded to 8
	corrupt := func(position int, value string) []byte {
		content := append([]byte{}, valid...)
		copy(content[position:], value)
		return content
	}
	cases := map[string]struct {
		content []byte
		reason  error
	}{
		"missing trailer":       {valid[:second+124+8], io.ErrUnexpectedEOF},
		"truncated header":      {valid[:second+50], io.ErrUnexpectedEOF},
		"truncated name":        {valid[:second+115], io.ErrUnexpectedEOF},
		"truncated data":        {valid[:second+124+2], io.ErrUnexpectedEOF},
		"invalid magic":         {corrupt(second, "070799"), errCorruptArchive},
		"invalid hex":           {corrupt(second+6, "0000000g"), errCorruptArchive},
		"name size 0":           {corrupt(second+6+11*8, "00000000"), errCorruptArchive},
		"name size too large":   {corrupt(second+6+11*8, "FFFFFFFF"), errCorruptArchive},
		"name not terminated":   {corrupt(second+6+11*8, "0000000A"), errCorruptArchive},
		"file size too large":   {corrupt(second+6+6*8, "00000100"), io.ErrUnexpectedEOF},
		"garbage after entries": {corrupt(second, strings.Repeat("x", 110)), errCorruptArchive},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("a.cpio", testCase.content))

			require.True(t, result.isArchiv)
			require.Equal(t, "first", result.entries["/data/a.cpio!/first.txt"])
			require.Len(t, result.skipped, 1)
			for _, reason := range result.skipped {
				require.ErrorIs(t, reason, testCase.reason, "%v", result.skipped)
			}
		})
	}
}

func Test_cpio_odc_is_reported_as_not_supported(t *testing.T) {
	archive := append([]byte("070707"), bytes.Repeat([]byte("0"), 100)...)
	result := walk(DefaultOptions(), newTestFile("a.cpio", archive))

	require.True(t, result.isArchiv)
	require.Equal(t, map[string]error{"/data/a.cpio": ErrUnsupportedFormat}, result.skipped)
}

func Test_apk_android(t *testing.T) {
	archive := buildZip(t,
		testEntry{name: "AndroidManifest.xml", content: []byte{0x03, 0x00, 0x08, 0x00}},
		testEntry{name: "res/raw/config.json", content: []byte("{\"api_key\": \"example\"}")},
		testEntry{name: "assets/www/index.html", content: []byte("<html></html>\r\n")},
	)
	result := walk(DefaultOptions(), newTestFile("app.apk", archive))

	require.True(t, result.isArchiv)
	require.Empty(t, result.skipped)
	require.Equal(t, []string{
		"/data/app.apk!/AndroidManifest.xml",
		"/data/app.apk!/assets/www/index.html",
		"/data/app.apk!/res/raw/config.json",
	}, result.entryPaths())
}

// Alpine packages consist of three concatenated gzip streams: signature, control and data.
// The signature and the control segment are tar archives without the end of archive marker.
func Test_apk_alpine(t *testing.T) {
	cut := func(archive []byte) []byte { return archive[:len(archive)-2*tarBlockSize] }
	signature := gzipBytes(t, cut(buildTar(t, testEntry{name: ".SIGN.RSA.alpine-devel.rsa.pub", content: []byte{0x30, 0x82, 0x01}})))
	control := gzipBytes(t, cut(buildTar(t, testEntry{name: ".PKGINFO", content: []byte("pkgname = app\n")})))
	data := gzipBytes(t, buildTar(t,
		testEntry{name: "etc/app/config.ini", content: []byte(debConfigIni)},
		testEntry{name: "usr/bin/app", content: []byte("ELF")},
	))
	archive := append(append(append([]byte{}, signature...), control...), data...)
	result := walk(DefaultOptions(), newTestFile("app-1.0-r0.apk", archive))

	require.True(t, result.isArchiv)
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"/data/app-1.0-r0.apk!/.SIGN.RSA.alpine-devel.rsa.pub": "\x30\x82\x01",
		"/data/app-1.0-r0.apk!/.PKGINFO":                       "pkgname = app\n",
		"/data/app-1.0-r0.apk!/etc/app/config.ini":             debConfigIni,
		"/data/app-1.0-r0.apk!/usr/bin/app":                    "ELF",
	}, result.entries)
}

func Test_tar_concatenated_archives(t *testing.T) {
	first := buildTar(t, testEntry{name: "a.txt", content: []byte("a")})
	second := buildTar(t, testEntry{name: "b.txt", content: []byte("b")})
	// with zero padding to the record size of 10 KB like GNU tar
	padded := append(append([]byte{}, first...), make([]byte, 10240-len(first))...)
	expected := map[string]string{"/data/a.tar!/a.txt": "a", "/data/a.tar!/b.txt": "b"}

	for name, archive := range map[string][]byte{
		"plain":      append(append([]byte{}, first...), second...),
		"padded":     append(append([]byte{}, padded...), second...),
		"gzip":       gzipBytes(t, append(append([]byte{}, padded...), second...)),
		"gzip twice": append(gzipBytes(t, padded), gzipBytes(t, second)...),
	} {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("a.tar", archive))

			require.Empty(t, result.skipped)
			require.Equal(t, expected, result.entries)
		})
	}
}

func Test_tar_trailing_zeros_and_garbage(t *testing.T) {
	archive := buildTar(t, testEntry{name: "a.txt", content: []byte("a")})
	for name, suffix := range map[string][]byte{
		"zeros":         make([]byte, 9000),
		"partial block": make([]byte, 100),
		"garbage":       bytes.Repeat([]byte{0xff}, 1024),
	} {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile("a.tar", append(append([]byte{}, archive...), suffix...)))

			require.Empty(t, result.skipped)
			require.Equal(t, map[string]string{"/data/a.tar!/a.txt": "a"}, result.entries)
		})
	}
}

func Test_tar_zero_padding_counts_towards_total_size(t *testing.T) {
	archive := append(buildTar(t, testEntry{name: "a.txt", content: []byte("a")}), make([]byte, 100*tarBlockSize)...)
	options := DefaultOptions()
	options.MaxTotalSize = 10 * tarBlockSize
	result := walk(options, newTestFile("a.tar", archive))

	require.Equal(t, map[string]string{"/data/a.tar!/a.txt": "a"}, result.entries)
	require.Equal(t, map[string]error{"/data/a.tar": ErrTotalSizeExceeded}, result.skipped)
}

func Test_entryPathAndName(t *testing.T) {
	cases := map[string][2]string{
		"./etc/app/config": {"a.deb!/etc/app/config", "config"},
		"././a.txt":        {"a.deb!/a.txt", "a.txt"},
		"etc/.env":         {"a.deb!/etc/.env", ".env"},
		".hidden":          {"a.deb!/.hidden", ".hidden"},
		"dir\\file.txt":    {"a.deb!/dir\\file.txt", "file.txt"},
		"/abs/path":        {"a.deb!//abs/path", "path"},
	}
	for entryName, expected := range cases {
		entryPath, filename := entryPathAndName("a.deb", entryName)
		require.Equal(t, expected[0], entryPath, entryName)
		require.Equal(t, expected[1], filename, entryName)
	}
}

func Test_packages_truncated_and_corrupted_do_not_panic(t *testing.T) {
	sources := map[string][]byte{
		"app.rpm":  buildRpm(gzipBytes(t, buildCpio(cpioFile("etc/a.conf", rpmConfigIni), cpioFile("b", "b")))),
		"xz.rpm":   buildRpm(loadFixture(t, "app.cpio.xz").GetContent()),
		"lzma.rpm": buildRpm(loadFixture(t, "app.cpio.lzma").GetContent()),
		"a.cpio":   buildCpio(cpioFile("etc/a.conf", rpmConfigIni), cpioFile("b", "b")),
		"lib.a":    buildAr(true, arMember{name: "a_very_long_member_name.o", content: []byte("abc")}, arMember{name: "b.o", content: []byte("b")}),
		"bsd.a":    buildAr(false, arMember{name: "a_very_long_member_name.o", content: []byte("abc")}),
	}
	for _, fixture := range packageFixtures {
		sources[fixture] = loadFixture(t, fixture).GetContent()
	}
	for name, original := range sources {
		for length := 0; length < len(original); length++ {
			requireNoPanics(t, walk(DefaultOptions(), newTestFile(name, original[:length])), fmt.Sprintf("%s truncated to %d", name, length))
		}
		for position := 0; position < len(original); position++ {
			content := append([]byte{}, original...)
			content[position] ^= 0x55
			requireNoPanics(t, walk(DefaultOptions(), newTestFile(name, content)), fmt.Sprintf("%s byte %d", name, position))
		}
	}
}

func Test_packages_truncated_are_reported(t *testing.T) {
	for _, fixture := range []string{"app.cpio.xz", "app.cpio.lzma", "app.cpio.bz2"} {
		// the end of the compressed stream (checksums) is not verified once the cpio trailer was read
		rpm := buildRpm(loadFixture(t, fixture).GetContent())
		for length := 8; length < len(rpm)-64; length++ {
			result := walk(DefaultOptions(), newTestFile("app.rpm", rpm[:length]))
			require.NotEmpty(t, result.skipped, "%s truncated to %d", fixture, length)
		}
	}
	for _, fixture := range []string{"app.deb", "app_gzip.deb"} {
		deb := loadFixture(t, fixture).GetContent()
		for length := len(deb) - 300; length < len(deb)-40; length++ {
			result := walk(DefaultOptions(), newTestFile(fixture, deb[:length]))
			require.NotEmpty(t, result.skipped, "%s truncated to %d", fixture, length)
		}
	}
}
