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
	archiveTypeAr
	archiveTypeRpm
	archiveTypeCpio
	archiveTypeCpioOdc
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
	magicAr           = []byte("!<arch>\n")
	magicRpmLead      = []byte{0xed, 0xab, 0xee, 0xdb}
	magicCpioNewc     = []byte("070701")
	magicCpioCrc      = []byte("070702")
	magicCpioOdc      = []byte("070707")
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
	case bytes.HasPrefix(content, magicAr):
		return archiveTypeAr
	case bytes.HasPrefix(content, magicRpmLead):
		return archiveTypeRpm
	case isCpio(content):
		return archiveTypeCpio
	case len(content) >= cpioOdcHeaderSize && bytes.HasPrefix(content, magicCpioOdc) && isHex(content[len(magicCpioOdc):cpioOdcHeaderSize]):
		return archiveTypeCpioOdc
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

// isCpio checks for the header of a cpio archive in the "newc" format (magic 070701 or 070702 with CRC),
// the header has to consist of hex digits to avoid false positives on text files starting with these digits.
func isCpio(content []byte) bool {
	return len(content) >= cpioHeaderSize &&
		(bytes.HasPrefix(content, magicCpioNewc) || bytes.HasPrefix(content, magicCpioCrc)) &&
		isHex(content[len(magicCpioNewc):cpioHeaderSize])
}

func isHex(content []byte) bool {
	for _, c := range content {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
