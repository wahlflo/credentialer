package archives

import "bytes"

type archiveType int

const (
	archiveTypeNone archiveType = iota
	archiveTypeZip
	archiveType7z
	archiveTypeRar
	archiveTypeTar
	archiveTypeGzip
	archiveTypeBzip2
	archiveTypeXz
	archiveTypeZstd
)

var (
	magicZipLocalFile = []byte("PK\x03\x04")
	magicZipEmpty     = []byte("PK\x05\x06")
	magicZipSpanned   = []byte("PK\x07\x08")
	magic7z           = []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}
	magicRar          = []byte("Rar!\x1a\x07")
	magicGzip         = []byte{0x1f, 0x8b}
	magicBzip2        = []byte("BZh")
	magicXz           = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
	magicZstd         = []byte{0x28, 0xb5, 0x2f, 0xfd}
	tarMagic          = []byte("ustar")
	tarMagicOffset    = 257
)

// detectArchiveType detects supported archive formats by their magic bytes.
func detectArchiveType(content []byte) archiveType {
	switch {
	case bytes.HasPrefix(content, magicZipLocalFile),
		bytes.HasPrefix(content, magicZipEmpty),
		bytes.HasPrefix(content, magicZipSpanned):
		return archiveTypeZip
	case bytes.HasPrefix(content, magic7z):
		return archiveType7z
	case bytes.HasPrefix(content, magicRar):
		return archiveTypeRar
	case bytes.HasPrefix(content, magicGzip):
		return archiveTypeGzip
	case bytes.HasPrefix(content, magicBzip2) && len(content) > 3 && content[3] >= '1' && content[3] <= '9':
		return archiveTypeBzip2
	case bytes.HasPrefix(content, magicXz):
		return archiveTypeXz
	case bytes.HasPrefix(content, magicZstd):
		return archiveTypeZstd
	case isTar(content):
		return archiveTypeTar
	}
	return archiveTypeNone
}

// isTar checks for the "ustar" magic of POSIX / GNU tar archives.
func isTar(content []byte) bool {
	return len(content) >= tarMagicOffset+len(tarMagic) &&
		bytes.Equal(content[tarMagicOffset:tarMagicOffset+len(tarMagic)], tarMagic)
}
