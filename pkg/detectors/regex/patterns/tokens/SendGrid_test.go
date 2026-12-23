package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SendGridApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"S" + "G." + strings.Repeat("aB3_-z9", 3) + "Q" + "." + strings.Repeat("xY9-_", 8) + "Lm7",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SendGridApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SendGridApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"S" + "G." + strings.Repeat("a", 21) + "." + strings.Repeat("a", 43),
		"S" + "G." + strings.Repeat("a", 22) + "." + strings.Repeat("a", 44),
		"xS" + "G." + strings.Repeat("a", 22) + "." + strings.Repeat("a", 43),
		"s" + "g." + strings.Repeat("a", 22) + "." + strings.Repeat("a", 43),
	} {
		require.Empty(t, SendGridApiKey().GetMatches("", []byte(content)), content)
	}
}
