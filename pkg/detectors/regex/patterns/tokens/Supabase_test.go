package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SupabaseAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"sb" + "p_" + strings.Repeat("0123456789abcdef", 4)[:40],
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SupabaseAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SupabaseAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"sb" + "p_" + strings.Repeat("0123456789abcdef", 4)[:39],
		"sb" + "p_" + strings.Repeat("0123456789abcdef", 4)[:41],
		"sb" + "p_" + strings.Repeat("0123456789ABCDEF", 3)[:40],
	} {
		require.Empty(t, SupabaseAccessToken().GetMatches("", []byte(content)), content)
	}
}
