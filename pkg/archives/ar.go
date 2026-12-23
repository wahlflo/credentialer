package archives

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ar archives are used by Debian packages (.deb, .udeb, .ipk) and static libraries (.a).
// A Debian package contains the members "debian-binary", "control.tar.*" and "data.tar.*",
// the tar archives are inspected recursively: "package.deb!/data.tar.xz!/etc/app/config".
//
// Format: the magic "!<arch>\n" followed by members, each with a header of 60 bytes:
// name (16), mtime (12), uid (6), gid (6), mode (8), size (10, decimal), "`\n" (2).
// The data of a member is padded to an even length. Long names are stored in the GNU
// variant in the member "//" and referenced as "/<offset>", in the BSD variant as
// "#1/<length>" in front of the data.

const (
	arHeaderSize     = 60
	arMaxLongNameLen = 4096
)

var errCorruptArchive = errors.New("corrupt archive")

func (w *walker) walkAr(archivePath string, content []byte, depth int) {
	offset := len(magicAr)
	var longNames []byte
	for offset < len(content) && !w.aborted {
		// some writers pad the archive with a newline
		if len(content)-offset < arHeaderSize && isPadding(content[offset:]) {
			return
		}
		name, data, next, err := nextArMember(content, offset, longNames)
		if err != nil {
			w.skip(archivePath, err)
			return
		}
		offset = next
		switch name {
		case "//":
			longNames = data
		case "/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED":
			// symbol tables of static libraries
		case "":
			w.skip(archivePath, fmt.Errorf("%w: ar member without name", errCorruptArchive))
		default:
			_ = w.processStoredEntry(archivePath, name, data, depth)
		}
	}
}

// nextArMember parses the member starting at offset and returns its name, data and the offset of the next member.
func nextArMember(content []byte, offset int, longNames []byte) (string, []byte, int, error) {
	if len(content)-offset < arHeaderSize {
		return "", nil, 0, fmt.Errorf("%w: truncated ar member header", io.ErrUnexpectedEOF)
	}
	header := content[offset : offset+arHeaderSize]
	if header[58] != '`' || header[59] != '\n' {
		return "", nil, 0, fmt.Errorf("%w: invalid ar member header", errCorruptArchive)
	}
	size, ok := parseDecimal(header[48:58])
	if !ok {
		return "", nil, 0, fmt.Errorf("%w: invalid ar member size", errCorruptArchive)
	}
	dataStart := offset + arHeaderSize
	if size > int64(len(content)-dataStart) {
		return "", nil, 0, fmt.Errorf("%w: truncated ar member", io.ErrUnexpectedEOF)
	}
	data := content[dataStart : dataStart+int(size)]
	next := dataStart + int(size) + int(size&1)

	name := strings.TrimRight(string(header[:16]), " ")
	switch {
	case name == "/" || name == "//" || name == "/SYM64/":
		// special members of the GNU variant
	case strings.HasPrefix(name, "#1/"):
		length, ok := parseDecimal([]byte(name[3:]))
		if !ok || length > int64(len(data)) || length > arMaxLongNameLen {
			return "", nil, 0, fmt.Errorf("%w: invalid BSD ar member name", errCorruptArchive)
		}
		name = string(bytes.TrimRight(data[:length], "\x00"))
		data = data[length:]
	case strings.HasPrefix(name, "/"):
		nameOffset, ok := parseDecimal([]byte(name[1:]))
		if !ok || nameOffset >= int64(len(longNames)) {
			return "", nil, 0, fmt.Errorf("%w: invalid GNU ar long name reference", errCorruptArchive)
		}
		longName := longNames[nameOffset:]
		if end := bytes.IndexByte(longName, '\n'); end >= 0 {
			longName = longName[:end]
		}
		name = strings.TrimSuffix(string(longName), "/")
	default:
		name = strings.TrimSuffix(name, "/")
	}
	return name, data, next, nil
}

func isPadding(content []byte) bool {
	return len(bytes.Trim(content, "\n\x00")) == 0
}

// parseDecimal parses a decimal number padded with spaces, at most 18 digits so that it fits into an int64.
func parseDecimal(field []byte) (int64, bool) {
	field = bytes.Trim(field, " ")
	if len(field) == 0 || len(field) > 18 {
		return 0, false
	}
	var value int64
	for _, c := range field {
		if c < '0' || c > '9' {
			return 0, false
		}
		value = value*10 + int64(c-'0')
	}
	return value, true
}
