package patterns

// KeywordPattern can optionally be implemented by a Pattern to enable a cheap prefilter.
// A pattern which returns keywords is only evaluated if at least one of its keywords
// occurs in the file (compared case-insensitively). Patterns which return no keywords are
// always evaluated.
//
// Every match of the pattern must contain at least one of the keywords, otherwise
// findings get lost because of the prefilter.
type KeywordPattern interface {
	GetKeywords() []string
}

// ToLowerASCII returns a copy of the content where only the ASCII letters are converted
// to lower case. Unlike bytes.ToLower it never changes the length of the content and
// is safe to use on binary files.
func ToLowerASCII(content []byte) []byte {
	lowered := make([]byte, len(content))
	for i, c := range content {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		lowered[i] = c
	}
	return lowered
}

func toLowerASCIIString(s string) string {
	return string(ToLowerASCII([]byte(s)))
}
