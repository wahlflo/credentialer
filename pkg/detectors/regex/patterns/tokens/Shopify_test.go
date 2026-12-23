package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_ShopifyAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"sh" + "pat_" + strings.Repeat("0123456789abcdef", 2),
		"sh" + "pss_" + strings.Repeat("ABCDEF0123456789", 2),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, ShopifyAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_ShopifyAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"sh" + "pat_" + strings.Repeat("0123456789abcdef", 2)[:31],
		"sh" + "pat_" + strings.Repeat("0123456789abcdef", 2) + "0",
		"sh" + "pxx_" + strings.Repeat("0123456789abcdef", 2),
		"x" + "sh" + "pat_" + strings.Repeat("0123456789abcdef", 2),
	} {
		require.Empty(t, ShopifyAccessToken().GetMatches("", []byte(content)), content)
	}
}
