package patterns

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_ToLowerASCII(t *testing.T) {
	require.Equal(t, []byte("abc-xyz_09"), ToLowerASCII([]byte("AbC-XyZ_09")))
	require.Equal(t, []byte{}, ToLowerASCII([]byte{}))
}

func Test_ToLowerASCII_keeps_length_of_non_ascii_and_binary_content(t *testing.T) {
	content := []byte{0x00, 0xff, 'A', 0xc3, 0x84, 0x80, 'Z'} // contains invalid UTF-8 and "Ä"
	lowered := ToLowerASCII(content)
	require.Equal(t, []byte{0x00, 0xff, 'a', 0xc3, 0x84, 0x80, 'z'}, lowered)
	require.Equal(t, byte('A'), content[2], "input must not be modified")
}

func Test_AddKeywords_stores_lower_case(t *testing.T) {
	pattern := NewSimpleRegexPattern("test", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
	require.Empty(t, pattern.GetKeywords())
	pattern.AddKeywords("GHP_", "sk_live_")
	pattern.AddKeywords("AKIA")
	require.Equal(t, []string{"ghp_", "sk_live_", "akia"}, pattern.GetKeywords())

	var _ KeywordPattern = pattern
}

func Test_GetMatches_returns_searched_group(t *testing.T) {
	pattern := NewSimpleRegexPattern("test", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
	pattern.AddRegexPattern(regexp.MustCompile(`(\W|^)(tok_[a-z]+)(\W|$)`), 2)
	require.Equal(t, []string{"tok_abc", "tok_def"}, pattern.GetMatches("", []byte("tok_abc\n x=tok_def;")))
	require.Equal(t, []string{}, pattern.GetMatches("", []byte("nothing")))
	require.Equal(t, []string{}, pattern.GetMatches("", nil))
}

func Test_GetMatches_skips_group_which_did_not_participate(t *testing.T) {
	pattern := NewSimpleRegexPattern("test", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
	pattern.AddRegexPattern(regexp.MustCompile(`a(b)?c`), 1)
	require.Equal(t, []string{"b"}, pattern.GetMatches("", []byte("ac abc")))
}

func Test_GetMatches_multiple_expressions(t *testing.T) {
	pattern := NewSimpleRegexPattern("test", interfaces.FindingSeverityLow, interfaces.FindingConfidenceLow)
	pattern.AddRegexPattern(regexp.MustCompile(`x[0-9]`), 0)
	pattern.AddRegexPattern(regexp.MustCompile(`y[0-9]`), 0)
	require.Equal(t, []string{"x1", "x2", "y3"}, pattern.GetMatches("", []byte("x1 y3 x2")))
}
