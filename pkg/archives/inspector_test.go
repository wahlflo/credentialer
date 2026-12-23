package archives

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_detectArchiveType(t *testing.T) {
	cases := map[string]struct {
		content  []byte
		expected archiveType
	}{
		"zip":            {[]byte("PK\x03\x04rest"), archiveTypeZip},
		"empty zip":      {[]byte("PK\x05\x06"), archiveTypeZip},
		"7z":             {[]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}, archiveType7z},
		"rar4":           {[]byte("Rar!\x1a\x07\x00"), archiveTypeRar},
		"rar5":           {[]byte("Rar!\x1a\x07\x01\x00"), archiveTypeRar},
		"gzip":           {[]byte{0x1f, 0x8b, 0x08}, archiveTypeGzip},
		"bzip2":          {[]byte("BZh91AY&SY"), archiveTypeBzip2},
		"xz":             {[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, archiveTypeXz},
		"zstd":           {[]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00}, archiveTypeZstd},
		"tar":            {append(make([]byte, 257), []byte("ustar\x0000")...), archiveTypeTar},
		"empty file":     {[]byte{}, archiveTypeNone},
		"text":           {[]byte("password = \"secret\"\r\n"), archiveTypeNone},
		"only PK":        {[]byte("PK"), archiveTypeNone},
		"BZh without nr": {[]byte("BZhello"), archiveTypeNone},
		"7z truncated":   {[]byte{'7', 'z', 0xbc}, archiveTypeNone},
		"short tar":      {make([]byte, 260), archiveTypeNone},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, testCase.expected, detectArchiveType(testCase.content))
		})
	}
}

func Test_Walk_non_archive_is_ignored(t *testing.T) {
	for _, content := range [][]byte{nil, []byte("token: abc\r\n"), {0x00, 0xff, 0x13, 0x37}} {
		result := walk(DefaultOptions(), newTestFile("file.zip", content))
		require.False(t, result.isArchiv)
		require.Empty(t, result.entries)
		require.Empty(t, result.skipped)
	}
}

func Test_Walk_zip(t *testing.T) {
	archive := buildZip(t,
		testEntry{name: "config/"},
		testEntry{name: "config/app.ini", content: []byte("db_password=foo\r\n")},
		testEntry{name: "readme.txt", content: []byte("hello")},
		testEntry{name: "empty.txt", content: []byte{}},
	)
	result := walk(DefaultOptions(), newTestFile("backup.zip", archive))

	require.True(t, result.isArchiv)
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"/data/backup.zip!/config/app.ini": "db_password=foo\r\n",
		"/data/backup.zip!/readme.txt":     "hello",
		"/data/backup.zip!/empty.txt":      "",
	}, result.entries)
}

func Test_Walk_entry_has_base_name_as_filename(t *testing.T) {
	archive := buildZip(t, testEntry{name: "home/user/.ssh/id_rsa", content: []byte("key")}, testEntry{name: "win\\dir\\.env", content: []byte("x")})
	filenames := make([]string, 0)
	NewInspector(DefaultOptions()).Walk(newTestFile("a.zip", archive), func(entry interfaces.LoadedFile) {
		filenames = append(filenames, entry.GetFilename())
	}, nil)
	require.Equal(t, []string{"id_rsa", ".env"}, filenames)
}

func Test_Walk_empty_zip(t *testing.T) {
	result := walk(DefaultOptions(), newTestFile("empty.zip", buildZip(t)))
	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.Empty(t, result.skipped)
}

func Test_Walk_nested_archives(t *testing.T) {
	innerZip := buildZip(t, testEntry{name: "deep.txt", content: []byte("deep content")})
	tarGz := gzipBytes(t, buildTar(t,
		testEntry{name: "dir/file.txt", content: []byte("tar content")},
		testEntry{name: "inner.zip", content: innerZip},
	))
	outer := buildZip(t, testEntry{name: "bundle.tar.gz", content: tarGz})

	result := walk(DefaultOptions(), newTestFile("outer.zip", outer))

	require.Empty(t, result.skipped)
	require.Equal(t, []string{
		"/data/outer.zip!/bundle.tar.gz",
		"/data/outer.zip!/bundle.tar.gz!/dir/file.txt",
		"/data/outer.zip!/bundle.tar.gz!/inner.zip",
		"/data/outer.zip!/bundle.tar.gz!/inner.zip!/deep.txt",
	}, result.entryPaths())
	require.Equal(t, "deep content", result.entries["/data/outer.zip!/bundle.tar.gz!/inner.zip!/deep.txt"])
}

func Test_Walk_max_depth(t *testing.T) {
	inner := buildZip(t, testEntry{name: "deep.txt", content: []byte("deep")})
	outer := buildZip(t, testEntry{name: "inner.zip", content: inner}, testEntry{name: "top.txt", content: []byte("top")})

	options := DefaultOptions()
	options.MaxDepth = 1
	result := walk(options, newTestFile("outer.zip", outer))

	// the nested archive itself is still scanned as a file, but not its content
	require.Equal(t, []string{"/data/outer.zip!/inner.zip", "/data/outer.zip!/top.txt"}, result.entryPaths())
	require.Equal(t, map[string]error{"/data/outer.zip!/inner.zip": ErrMaxDepthReached}, result.skipped)
}

func Test_Walk_zip_password_protected_entries_are_skipped(t *testing.T) {
	archive := buildZip(t,
		testEntry{name: "secret.txt", content: []byte("encrypted"), encrypted: true},
		testEntry{name: "plain.txt", content: []byte("plain")},
	)
	result := walk(DefaultOptions(), newTestFile("a.zip", archive))

	require.Equal(t, map[string]string{"/data/a.zip!/plain.txt": "plain"}, result.entries)
	require.Equal(t, map[string]error{"/data/a.zip!/secret.txt": ErrPasswordProtected}, result.skipped)
}

func Test_Walk_zip_aes_encrypted(t *testing.T) {
	result := walk(DefaultOptions(), loadFixture(t, "encrypted_aes.zip"))

	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.Len(t, result.skipped, 1)
	for path, reason := range result.skipped {
		require.True(t, strings.HasSuffix(path, "encrypted_aes.zip!/readme.txt"), path)
		require.ErrorIs(t, reason, ErrPasswordProtected)
	}
}

func Test_Walk_7z(t *testing.T) {
	result := walk(DefaultOptions(), loadFixture(t, "plain.7z"))

	require.True(t, result.isArchiv)
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"/data/plain.7z!/config/app.ini": "db_host=localhost\r\ndb_password=7z-fixture-value\r\n",
		"/data/plain.7z!/readme.txt":     "hello from 7z\n",
	}, result.entries)
}

func Test_Walk_7z_with_encrypted_headers(t *testing.T) {
	result := walk(DefaultOptions(), loadFixture(t, "encrypted_headers.7z"))

	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.Equal(t, map[string]error{"/data/encrypted_headers.7z": ErrPasswordProtected}, result.skipped)
}

func Test_Walk_7z_with_encrypted_content(t *testing.T) {
	result := walk(DefaultOptions(), loadFixture(t, "encrypted_content.7z"))

	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.NotEmpty(t, result.skipped)
	for path, reason := range result.skipped {
		require.Contains(t, path, "encrypted_content.7z!/")
		require.ErrorIs(t, reason, ErrPasswordProtected)
	}
}

func Test_Walk_rar(t *testing.T) {
	archive := buildRar5(
		testEntry{name: "config/app.ini", content: []byte("db_password=rar\r\n")},
		testEntry{name: "readme.txt", content: []byte("hello from rar")},
	)
	result := walk(DefaultOptions(), newTestFile("a.rar", archive))

	require.True(t, result.isArchiv)
	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"/data/a.rar!/config/app.ini": "db_password=rar\r\n",
		"/data/a.rar!/readme.txt":     "hello from rar",
	}, result.entries)
}

func Test_Walk_rar_password_protected_entries_are_skipped(t *testing.T) {
	archive := buildRar5(
		testEntry{name: "secret.txt", content: []byte("encrypted"), encrypted: true},
		testEntry{name: "plain.txt", content: []byte("plain")},
	)
	result := walk(DefaultOptions(), newTestFile("a.rar", archive))

	require.Equal(t, map[string]string{"/data/a.rar!/plain.txt": "plain"}, result.entries)
	require.Equal(t, map[string]error{"/data/a.rar!/secret.txt": ErrPasswordProtected}, result.skipped)
}

func Test_Walk_tar(t *testing.T) {
	archive := buildTar(t, testEntry{name: "etc/shadow", content: []byte("root:$6$abc:19000::::::\n")})
	result := walk(DefaultOptions(), newTestFile("a.tar", archive))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/a.tar!/etc/shadow": "root:$6$abc:19000::::::\n"}, result.entries)
}

func Test_Walk_tar_xz(t *testing.T) {
	result := walk(DefaultOptions(), loadFixture(t, "bundle.tar.xz"))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/bundle.tar.xz!/etc/secret.conf": "xz tar content\n"}, result.entries)
}

func Test_Walk_bzip2_single_file(t *testing.T) {
	result := walk(DefaultOptions(), loadFixture(t, "config.yml.bz2"))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/config.yml.bz2!/config.yml": "bzip2: yes\n"}, result.entries)
}

func Test_Walk_gzip_single_file(t *testing.T) {
	result := walk(DefaultOptions(), newTestFile("settings.json.gz", gzipBytes(t, []byte("{\"password\": \"x\"}"))))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/settings.json.gz!/settings.json": "{\"password\": \"x\"}"}, result.entries)
}

func Test_Walk_tgz(t *testing.T) {
	archive := gzipBytes(t, buildTar(t, testEntry{name: "a.txt", content: []byte("a")}))
	result := walk(DefaultOptions(), newTestFile("backup.tgz", archive))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/backup.tgz!/a.txt": "a"}, result.entries)
}

func Test_Walk_zstd(t *testing.T) {
	archive := zstdBytes(t, buildTar(t, testEntry{name: "a.txt", content: []byte("zstd")}))
	result := walk(DefaultOptions(), newTestFile("backup.tar.zst", archive))

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"/data/backup.tar.zst!/a.txt": "zstd"}, result.entries)
}

func Test_Walk_entry_too_large(t *testing.T) {
	archive := buildZip(t,
		testEntry{name: "big.txt", content: bytes.Repeat([]byte("A"), 2000)},
		testEntry{name: "small.txt", content: []byte("small")},
	)
	options := DefaultOptions()
	options.MaxEntrySize = 1000
	result := walk(options, newTestFile("a.zip", archive))

	require.Equal(t, map[string]string{"/data/a.zip!/small.txt": "small"}, result.entries)
	require.Equal(t, map[string]error{"/data/a.zip!/big.txt": ErrEntryTooLarge}, result.skipped)
}

func Test_Walk_entry_too_large_with_unknown_size(t *testing.T) {
	options := DefaultOptions()
	options.MaxEntrySize = 1000
	result := walk(options, newTestFile("big.txt.gz", gzipBytes(t, bytes.Repeat([]byte("A"), 5000))))

	require.Empty(t, result.entries)
	require.Equal(t, map[string]error{"/data/big.txt.gz!/big.txt": ErrEntryTooLarge}, result.skipped)
}

func Test_Walk_entry_with_exactly_max_size(t *testing.T) {
	options := DefaultOptions()
	options.MaxEntrySize = 1000
	result := walk(options, newTestFile("a.zip", buildZip(t, testEntry{name: "a.txt", content: bytes.Repeat([]byte("A"), 1000)})))

	require.Empty(t, result.skipped)
	require.Len(t, result.entries["/data/a.zip!/a.txt"], 1000)
}

func Test_Walk_total_size_exceeded_aborts_archive(t *testing.T) {
	// highly compressible data, like an archive bomb
	archive := buildZip(t,
		testEntry{name: "1.txt", content: bytes.Repeat([]byte("A"), 600)},
		testEntry{name: "2.txt", content: bytes.Repeat([]byte("A"), 600)},
		testEntry{name: "3.txt", content: bytes.Repeat([]byte("A"), 600)},
	)
	options := DefaultOptions()
	options.MaxEntrySize = 1000
	options.MaxTotalSize = 1000
	result := walk(options, newTestFile("bomb.zip", archive))

	require.Equal(t, []string{"/data/bomb.zip!/1.txt"}, result.entryPaths())
	require.Equal(t, map[string]error{"/data/bomb.zip!/2.txt": ErrTotalSizeExceeded}, result.skipped)
}

func Test_Walk_ignored_entries(t *testing.T) {
	archive := buildZip(t,
		testEntry{name: "image.PNG", content: []byte("png")},
		testEntry{name: "app.env", content: []byte("env")},
	)
	options := DefaultOptions()
	options.IsIgnored = func(filename string) bool { return strings.HasSuffix(strings.ToLower(filename), ".png") }
	result := walk(options, newTestFile("a.zip", archive))

	require.Equal(t, []string{"/data/a.zip!/app.env"}, result.entryPaths())
	require.Empty(t, result.skipped)
}

func Test_Walk_corrupt_archives_are_reported(t *testing.T) {
	validZip := buildZip(t, testEntry{name: "a.txt", content: bytes.Repeat([]byte("abc"), 100)})
	validGzip := gzipBytes(t, bytes.Repeat([]byte("abc"), 1000))
	cases := map[string][]byte{
		"zip.zip":     append([]byte("PK\x03\x04"), bytes.Repeat([]byte{0xff}, 100)...),
		"trunc.zip":   validZip[:len(validZip)/2],
		"7z.7z":       append([]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, make([]byte, 40)...),
		"rar.rar":     append([]byte("Rar!\x1a\x07\x01\x00"), bytes.Repeat([]byte{0xff}, 40)...),
		"gzip.gz":     validGzip[:len(validGzip)/2],
		"bzip2.bz2":   []byte("BZh9garbage"),
		"xz.xz":       append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, 0xff, 0xff),
		"zstd.zst":    append([]byte{0x28, 0xb5, 0x2f, 0xfd}, 0xff, 0xff, 0xff),
		"gzip_hdr.gz": {0x1f, 0x8b},
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			result := walk(DefaultOptions(), newTestFile(name, content))
			require.True(t, result.isArchiv)
			require.NotEmpty(t, result.skipped)
		})
	}
}

func Test_Walk_is_safe_for_concurrent_use(t *testing.T) {
	inspector := NewInspector(DefaultOptions())
	archive := newTestFile("a.zip", buildZip(t,
		testEntry{name: "nested.tgz", content: gzipBytes(t, buildTar(t, testEntry{name: "x", content: []byte("x")}))},
		testEntry{name: "b.txt", content: []byte("b")},
	))
	waitGroup := sync.WaitGroup{}
	for range 8 {
		waitGroup.Go(func() {
			count := 0
			inspector.Walk(archive, func(interfaces.LoadedFile) { count++ }, nil)
			require.Equal(t, 3, count)
		})
	}
	waitGroup.Wait()
}

func Test_stripCompressionExtension(t *testing.T) {
	cases := map[string]string{
		"config.yml.gz":   "config.yml",
		"CONFIG.YML.GZ":   "CONFIG.YML",
		"backup.tgz":      "backup.tar",
		"backup.tar.bz2":  "backup.tar",
		"dump.sql.xz":     "dump.sql",
		"data.zst":        "data",
		"no_extension":    "no_extension",
		".gz":             ".gz",
		"compressed.gzip": "compressed",
	}
	for input, expected := range cases {
		require.Equal(t, expected, stripCompressionExtension(input), input)
	}
}

func Test_Walk_recovers_from_panics(t *testing.T) {
	archive := buildZip(t, testEntry{name: "a.txt", content: []byte("a")})
	skipped := make(map[string]error)
	NewInspector(DefaultOptions()).Walk(newTestFile("a.zip", archive), func(interfaces.LoadedFile) {
		panic("boom")
	}, func(path string, reason error) { skipped[path] = reason })

	require.Len(t, skipped, 1)
	require.ErrorIs(t, skipped["/data/a.zip"], ErrMalformedArchive)
}

func FuzzWalk(f *testing.F) {
	f.Add(buildZip(f, testEntry{name: "a.txt", content: []byte("a")}))
	f.Add(gzipBytes(f, buildTar(f, testEntry{name: "a.txt", content: []byte("a")})))
	f.Add(buildRar5(testEntry{name: "a.txt", content: []byte("a")}))
	f.Add(zstdBytes(f, []byte("zstd")))
	for _, fixture := range []string{"plain.7z", "bundle.tar.xz", "config.yml.bz2", "encrypted_headers.7z"} {
		f.Add(loadFixture(f, fixture).GetContent())
	}
	options := DefaultOptions()
	options.MaxEntrySize = 1024 * 1024
	options.MaxTotalSize = 4 * 1024 * 1024
	inspector := NewInspector(options)
	f.Fuzz(func(t *testing.T, content []byte) {
		inspector.Walk(newTestFile("fuzz", content), func(entry interfaces.LoadedFile) {
			require.LessOrEqual(t, int64(len(entry.GetContent())), options.MaxEntrySize)
		}, nil)
	})
}
