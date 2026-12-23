package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_OpenAiProjectApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"sk-" + "proj-" + strings.Repeat("aB3_-x", 26),
		"sk-" + "svcacct-" + strings.Repeat("aB3", 20) + "T3Blbk" + "FJ" + strings.Repeat("aB3", 20),
		"sk-" + "admin-" + strings.Repeat("9", 40),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, OpenAiProjectApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_OpenAiProjectApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"sk-" + "proj-" + strings.Repeat("a", 39),
		"xsk-" + "proj-" + strings.Repeat("a", 50),
		"sk-" + "other-" + strings.Repeat("a", 50),
		"sk-proj-...",
	} {
		require.Empty(t, OpenAiProjectApiKey().GetMatches("", []byte(content)), content)
	}
}

func Test_OpenAiLegacyApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"sk-" + strings.Repeat("aB3Zq", 4) + "T3Blbk" + "FJ" + strings.Repeat("9xY0w", 4),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, OpenAiLegacyApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_OpenAiLegacyApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"sk-" + strings.Repeat("aB3Zq", 4) + "T3Blbk" + "FK" + strings.Repeat("9xY0w", 4),
		"sk-" + strings.Repeat("aB3Zq", 4) + "x" + "T3Blbk" + "FJ" + strings.Repeat("9xY0w", 4),
		"sk-" + strings.Repeat("aB3Zq", 4) + "T3Blbk" + "FJ" + strings.Repeat("9xY0w", 4) + "z",
		"t3blbkfj",
	} {
		require.Empty(t, OpenAiLegacyApiKey().GetMatches("", []byte(content)), content)
	}
}
