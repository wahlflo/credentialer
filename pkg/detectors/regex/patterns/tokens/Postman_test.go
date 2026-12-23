package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_PostmanApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"PM" + "AK-" + strings.Repeat("0123456789abcdef", 2)[:24] + "-" + strings.Repeat("0123456789abcdef", 4)[:34],
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, PostmanApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_PostmanApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"PM" + "AK-" + strings.Repeat("0123456789abcdef", 2)[:23] + "-" + strings.Repeat("0123456789abcdef", 4)[:34],
		"PM" + "AK-" + strings.Repeat("0123456789abcdef", 2)[:24] + "-" + strings.Repeat("0123456789abcdef", 4)[:35],
		"pm" + "ak-" + strings.Repeat("0123456789abcdef", 2)[:24] + "-" + strings.Repeat("0123456789abcdef", 4)[:34],
	} {
		require.Empty(t, PostmanApiKey().GetMatches("", []byte(content)), content)
	}
}
