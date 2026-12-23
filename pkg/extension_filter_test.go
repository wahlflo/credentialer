package pkg

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_ExtensionFilter_ignores_listed_extensions(t *testing.T) {
	filter := NewExtensionFilter(".exe, dll,.ZIP,.tar.gz")
	for _, name := range []string{"setup.exe", "lib.dll", "archive.zip", "ARCHIVE.Zip", "backup.tar.gz", "my.app.EXE"} {
		require.True(t, filter.IsIgnored(name), name)
	}
}

func Test_ExtensionFilter_keeps_other_files(t *testing.T) {
	filter := NewExtensionFilter(".exe,.dll,.zip,.tar.gz")
	for _, name := range []string{"main.go", "exe", ".exe", "notes.exe.txt", "archive.gz", "zip", "dll.go", ""} {
		require.False(t, filter.IsIgnored(name), name)
	}
}

func Test_ExtensionFilter_hidden_file_is_not_an_extension(t *testing.T) {
	// ".env" is a file name, not a file with extension "env"
	require.False(t, NewExtensionFilter("env").IsIgnored(".env"))
	require.True(t, NewExtensionFilter("env").IsIgnored("prod.env"))
}

func Test_ExtensionFilter_empty(t *testing.T) {
	for _, list := range []string{"", " ", ",", ".", " , . "} {
		filter := NewExtensionFilter(list)
		require.True(t, filter.IsEmpty(), list)
		require.False(t, filter.IsIgnored("setup.exe"), list)
	}
	require.False(t, NewExtensionFilter(".exe").IsEmpty())
}

func BenchmarkExtensionFilter_IsIgnored(b *testing.B) {
	filter := NewExtensionFilter(".exe,.dll,.zip,.tar.gz,.png,.jpg,.pdf,.iso")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		filter.IsIgnored("src/github.com/example/project/internal/some_file_name.go")
	}
}
