package archives

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The fixtures were created with 7-Zip from deterministically generated files, the SHA-256 of the
// original files are listed here. large.txt (60 KB) is larger than the 16 KB dictionary used for
// lzma.7z, non_solid.7z and large.txt.xz, so the wrap around of the sliding window is tested.
// random.bin is not compressible and stored in uncompressed LZMA2 chunks, app.exe contains many
// x86 CALL/JMP instructions for the BCJ filter.
const (
	hashLarge     = "121a2b908249662400a5b75be46973b3af02c03185253de2d215a00685c7f16a"
	hashRandom    = "d55b4f8f8e52d3ca058395af9d0ecd39892496b164b88398c67663818720a153"
	hashApp       = "d806429db8050f7bc340723b1b7213c79960ae56d0db614316e04739ab4ec53d"
	hashConfigIni = "2507799a9e57711fb77224f41ba39c062582f9936c18514e3017915dc1cb87b7"
	hashWords     = "95265e651b8b44d401dd2eab0d3760a329d7a118622cd3af72b20950a56a3967"
	hashEmpty     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var allFixtures = []string{
	"app.exe.xz", "bcj.7z", "bcj2.7z", "bundle.tar.xz", "bzip2.7z", "bzip2.zip", "config.yml.bz2", "copy.7z",
	"deflate.7z", "encrypted_aes.zip", "encrypted_content.7z", "encrypted_headers.7z", "large.txt.xz",
	"lzma.7z", "lzma.zip", "non_solid.7z", "plain.7z", "ppmd.7z", "random.bin.xz",
}

func walkFixture(t *testing.T, options Options, fixture string) *walkResult {
	result := walk(options, loadFixture(t, fixture))
	require.True(t, result.isArchiv)
	return result
}

func Test_7z_lzma_solid(t *testing.T) {
	result := walkFixture(t, DefaultOptions(), "lzma.7z")

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"text/large.txt":  hashLarge,
		"text/config.ini": hashConfigIni,
		"text/empty.txt":  hashEmpty,
		"random.bin":      hashRandom,
	}, result.entryHashes("/data/lzma.7z"))
}

func Test_7z_lzma2_non_solid_with_uncompressed_header(t *testing.T) {
	result := walkFixture(t, DefaultOptions(), "non_solid.7z")

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"text/large.txt":  hashLarge,
		"text/config.ini": hashConfigIni,
		"text/empty.txt":  hashEmpty,
		"random.bin":      hashRandom,
	}, result.entryHashes("/data/non_solid.7z"))
}

func Test_7z_copy_deflate_bzip2(t *testing.T) {
	for _, fixture := range []string{"copy.7z", "deflate.7z", "bzip2.7z"} {
		t.Run(fixture, func(t *testing.T) {
			result := walkFixture(t, DefaultOptions(), fixture)

			require.Empty(t, result.skipped)
			require.Equal(t, map[string]string{
				"small/config.ini": hashConfigIni,
				"small/words.txt":  hashWords,
			}, result.entryHashes("/data/"+fixture))
		})
	}
}

func Test_7z_bcj_x86_filter(t *testing.T) {
	result := walkFixture(t, DefaultOptions(), "bcj.7z")

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{"bin/app.exe": hashApp}, result.entryHashes("/data/bcj.7z"))
}

func Test_7z_unsupported_methods_are_reported(t *testing.T) {
	cases := map[string][]string{
		"bcj2.7z": {"bin/app.exe"},
		"ppmd.7z": {"small/config.ini", "small/words.txt"},
	}
	for fixture, files := range cases {
		t.Run(fixture, func(t *testing.T) {
			result := walkFixture(t, DefaultOptions(), fixture)

			require.Empty(t, result.entries)
			expected := make(map[string]error)
			for _, file := range files {
				expected["/data/"+fixture+PathSeparator+file] = ErrUnsupportedFormat
			}
			require.Equal(t, expected, result.skipped)
		})
	}
}

func Test_7z_too_large_entry_in_solid_folder_does_not_affect_other_entries(t *testing.T) {
	options := DefaultOptions()
	options.MaxEntrySize = 10 * 1024
	result := walkFixture(t, options, "lzma.7z")

	require.Equal(t, map[string]error{"/data/lzma.7z!/text/large.txt": ErrEntryTooLarge}, result.skipped)
	require.Equal(t, map[string]string{
		"text/config.ini": hashConfigIni,
		"text/empty.txt":  hashEmpty,
		"random.bin":      hashRandom,
	}, result.entryHashes("/data/lzma.7z"))
}

func Test_7z_ignored_entries_in_solid_folder(t *testing.T) {
	options := DefaultOptions()
	options.IsIgnored = func(filename string) bool { return strings.HasSuffix(filename, ".txt") }
	result := walkFixture(t, options, "lzma.7z")

	require.Empty(t, result.skipped)
	require.Equal(t, map[string]string{
		"text/config.ini": hashConfigIni,
		"random.bin":      hashRandom,
	}, result.entryHashes("/data/lzma.7z"))
}

func Test_7z_total_size_exceeded(t *testing.T) {
	options := DefaultOptions()
	options.MaxTotalSize = 20 * 1024
	result := walkFixture(t, options, "lzma.7z")

	require.NotEmpty(t, result.skipped)
	for _, reason := range result.skipped {
		require.ErrorIs(t, reason, ErrTotalSizeExceeded)
	}
	require.NotContains(t, result.entryHashes("/data/lzma.7z"), "text/large.txt")
}

func Test_7z_empty_archive(t *testing.T) {
	// signature header without a next header
	archive := append([]byte{}, magic7z...)
	archive = append(archive, 0, 4)
	startHeader := make([]byte, 20)
	archive = binary.LittleEndian.AppendUint32(archive, crc32.ChecksumIEEE(startHeader))
	archive = append(archive, startHeader...)

	result := walk(DefaultOptions(), newTestFile("empty.7z", archive))
	require.True(t, result.isArchiv)
	require.Empty(t, result.entries)
	require.Empty(t, result.skipped)
}

func Test_7z_nested_in_zip(t *testing.T) {
	archive := buildZip(t, testEntry{name: "backup/bcj.7z", content: loadFixture(t, "bcj.7z").GetContent()})
	result := walk(DefaultOptions(), newTestFile("outer.zip", archive))

	require.Empty(t, result.skipped)
	require.Equal(t, hashApp, sha256Hex(result.entries["/data/outer.zip!/backup/bcj.7z!/bin/app.exe"]))
}

func Test_xz(t *testing.T) {
	cases := map[string]map[string]string{
		"large.txt.xz":  {"large.txt": hashLarge},
		"random.bin.xz": {"random.bin": hashRandom},
		"app.exe.xz":    {"app.exe": hashApp}, // with BCJ x86 filter
	}
	for fixture, expected := range cases {
		t.Run(fixture, func(t *testing.T) {
			result := walkFixture(t, DefaultOptions(), fixture)
			require.Empty(t, result.skipped)
			require.Equal(t, expected, result.entryHashes("/data/"+fixture))
		})
	}
}

func Test_xz_concatenated_streams_with_padding(t *testing.T) {
	content := append([]byte{}, loadFixture(t, "random.bin.xz").GetContent()...)
	content = append(content, 0, 0, 0, 0) // stream padding
	content = append(content, loadFixture(t, "large.txt.xz").GetContent()...)

	reader, err := newXzReader(content)
	require.NoError(t, err)
	decompressed, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Len(t, decompressed, 8000+60013)
	require.Equal(t, hashRandom, sha256Hex(string(decompressed[:8000])))
	require.Equal(t, hashLarge, sha256Hex(string(decompressed[8000:])))
}

func Test_xz_corrupt_header_checksum(t *testing.T) {
	content := append([]byte{}, loadFixture(t, "large.txt.xz").GetContent()...)
	content[13] ^= 0xFF // block header
	result := walk(DefaultOptions(), newTestFile("large.txt.xz", content))
	require.Empty(t, result.entries)
	require.NotEmpty(t, result.skipped)
}

func Test_zip_lzma_and_bzip2_methods(t *testing.T) {
	for _, fixture := range []string{"lzma.zip", "bzip2.zip"} {
		t.Run(fixture, func(t *testing.T) {
			result := walkFixture(t, DefaultOptions(), fixture)
			require.Empty(t, result.skipped)
			require.Equal(t, map[string]string{
				"small/config.ini": hashConfigIni,
				"small/words.txt":  hashWords,
			}, result.entryHashes("/data/"+fixture))
		})
	}
}

func Test_truncated_archives_are_reported_without_panic(t *testing.T) {
	for _, fixture := range []string{"lzma.7z", "non_solid.7z", "bcj.7z", "large.txt.xz", "app.exe.xz", "lzma.zip"} {
		content := loadFixture(t, fixture).GetContent()
		// start after the magic bytes, shorter files are not recognized as archive
		for length := 8; length < len(content); length += 1 + len(content)/97 {
			result := walk(DefaultOptions(), newTestFile(fixture, content[:length]))
			for path, reason := range result.skipped {
				require.NotErrorIs(t, reason, ErrMalformedArchive, path)
			}
			require.NotEmpty(t, result.skipped, "%s truncated to %d bytes", fixture, length)
		}
	}
}

func Test_corrupted_archives_do_not_panic(t *testing.T) {
	for _, fixture := range []string{"lzma.7z", "non_solid.7z", "bcj.7z", "large.txt.xz", "app.exe.xz", "random.bin.xz", "lzma.zip"} {
		original := loadFixture(t, fixture).GetContent()
		for position := 0; position < len(original); position += 1 + len(original)/211 {
			content := append([]byte{}, original...)
			content[position] ^= 0x55
			result := walk(DefaultOptions(), newTestFile(fixture, content))
			for path, reason := range result.skipped {
				require.NotErrorIs(t, reason, ErrMalformedArchive, "%s byte %d: %s", fixture, position, path)
			}
		}
	}
}

func Test_lzma2DictionarySize(t *testing.T) {
	cases := map[byte]uint32{0: 4 * 1024, 1: 6 * 1024, 18: 2 * 1024 * 1024, 39: 3 << 30, 40: 0xFFFFFFFF}
	for property, expected := range cases {
		size, err := lzma2DictionarySize(property)
		require.NoError(t, err)
		require.Equal(t, expected, size, property)
	}
	_, err := lzma2DictionarySize(41)
	require.Error(t, err)
}

func Test_decodeProperties(t *testing.T) {
	lc, lp, pb, err := decodeProperties(0x5D)
	require.NoError(t, err)
	require.Equal(t, []uint{3, 0, 2}, []uint{lc, lp, pb})

	_, _, _, err = decodeProperties(225)
	require.Error(t, err)
}

func Test_lzma2_invalid_streams(t *testing.T) {
	cases := map[string][]byte{
		"empty":                       {},
		"invalid control byte":        {0x03},
		"chunk without dict reset":    {0x02, 0x00, 0x00, 'a'},
		"lzma chunk without props":    {0x80, 0x00, 0x00, 0x00, 0x05},
		"lc+lp > 4":                   {0xE0, 0x00, 0x00, 0x00, 0x05, 0xE1},
		"truncated uncompressed":      {0x01, 0x00, 0x10, 'a'},
		"range coder first byte != 0": {0xE0, 0x00, 0x00, 0x00, 0x04, 0x5D, 0x01, 0x00, 0x00, 0x00, 0x00},
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := io.ReadAll(newLzma2Reader(bytes.NewReader(content), 1<<16))
			require.ErrorIs(t, err, errCorruptData)
		})
	}

	// uncompressed chunks only
	decompressed, err := io.ReadAll(newLzma2Reader(bytes.NewReader([]byte{0x01, 0x00, 0x02, 'a', 'b', 'c', 0x02, 0x00, 0x00, '\n', 0x00}), 1<<16))
	require.NoError(t, err)
	require.Equal(t, "abc\n", string(decompressed))
}

func Test_lzma_invalid_streams(t *testing.T) {
	_, err := newLzmaReader([]byte{0x5D, 0, 0, 1}, []byte{0, 0, 0, 0, 0}, 10)
	require.Error(t, err, "properties too short")
	_, err = newLzmaReader([]byte{0xFF, 0, 0, 1, 0}, []byte{0, 0, 0, 0, 0}, 10)
	require.Error(t, err, "invalid lc/lp/pb")
	_, err = newLzmaReader([]byte{0x5D, 0, 0, 1, 0}, []byte{1, 0, 0, 0, 0}, 10)
	require.Error(t, err, "range coder first byte")

	// stream ends before the declared size
	reader, err := newLzmaReader([]byte{0x5D, 0, 0, 1, 0}, []byte{0, 0, 0, 0, 0}, 1000)
	require.NoError(t, err)
	_, err = io.ReadAll(reader)
	require.Error(t, err)
	require.True(t, errors.Is(err, errCorruptData) || errors.Is(err, io.ErrUnexpectedEOF), err)
}

func Test_bcjX86Reader_small_reads(t *testing.T) {
	// reading byte by byte must give the same result as reading at once
	result := walkFixture(t, DefaultOptions(), "app.exe.xz")
	expected := result.entries["/data/app.exe.xz!/app.exe"]

	reader, err := newXzReader(loadFixture(t, "app.exe.xz").GetContent())
	require.NoError(t, err)
	decompressed := make([]byte, 0)
	buffer := make([]byte, 1)
	for {
		n, err := reader.Read(buffer)
		decompressed = append(decompressed, buffer[:n]...)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
	}
	require.Equal(t, expected, string(decompressed))
}
