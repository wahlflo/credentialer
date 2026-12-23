package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_AgeSecretKey_positive(t *testing.T) {
	for _, token := range []string{
		"AGE-SECRET-" + "KEY-1" + strings.Repeat("QZ2X8", 10) + "ACDEF" + "GHJ",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AgeSecretKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AgeSecretKey_negative(t *testing.T) {
	for _, content := range []string{
		"AGE-SECRET-" + "KEY-1" + strings.Repeat("Q", 57),
		"AGE-SECRET-" + "KEY-1" + strings.Repeat("Q", 59),
		"AGE-SECRET-" + "KEY-1" + strings.Repeat("Q", 57) + "B",
		"age-secret-" + "key-1" + strings.Repeat("q", 58),
		"AGE-SECRET-KEY-1...",
	} {
		require.Empty(t, AgeSecretKey().GetMatches("", []byte(content)), content)
	}
}
