package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_LinearApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"li" + "n_api_" + strings.Repeat("aB3xY9Zq", 5),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, LinearApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_LinearApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"li" + "n_api_" + strings.Repeat("a", 39),
		"li" + "n_api_" + strings.Repeat("a", 41),
		"x" + "li" + "n_api_" + strings.Repeat("a", 40),
	} {
		require.Empty(t, LinearApiKey().GetMatches("", []byte(content)), content)
	}
}
