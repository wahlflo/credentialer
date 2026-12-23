package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_NewRelicUserApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"NR" + "AK-" + strings.Repeat("A1B2C3Z9", 3) + "XY7",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, NewRelicUserApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_NewRelicUserApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"NR" + "AK-" + strings.Repeat("A", 26),
		"NR" + "AK-" + strings.Repeat("A", 28),
		"NR" + "AK-" + strings.Repeat("a", 27),
	} {
		require.Empty(t, NewRelicUserApiKey().GetMatches("", []byte(content)), content)
	}
}
