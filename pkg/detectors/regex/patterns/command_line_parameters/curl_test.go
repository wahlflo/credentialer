package command_line_parameters

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func Test_HardcodedPasswordParameterInCurl_1(t *testing.T) {
	testContent := `
curl -u username:password https://example.com
`
	pattern := HardcodedPasswordParameterInCurl()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "curl -u username:password https://example.com", matches[0])
}

func Test_HardcodedPasswordParameterInCurl_name(t *testing.T) {
	require.Equal(t, "Hardcoded curl password parameter", HardcodedPasswordParameterInCurl().GetPatternName())
}

func Test_HardcodedPasswordParameterInCurl_username_with_dot_and_dash(t *testing.T) {
	testContent := `
curl -u first.last-name:password https://example.com
`
	matches := HardcodedPasswordParameterInCurl().GetMatches("", []byte(testContent))
	require.Equal(t, []string{"curl -u first.last-name:password https://example.com"}, matches)
}

func Test_HardcodedPasswordParameterInCurl_no_special_characters_in_username(t *testing.T) {
	// [a-zA-z] also matched [ \ ] ^ _ and ` (issue #26)
	testContent := "curl -u user^name:password https://example.com\ncurl -u `user`:password https://example.com\n"
	matches := HardcodedPasswordParameterInCurl().GetMatches("", []byte(testContent))
	require.Empty(t, matches)
}
