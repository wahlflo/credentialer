package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_CircleCiPersonalApiToken_positive(t *testing.T) {
	for _, token := range []string{
		"CCI" + "PAT_" + strings.Repeat("aB3xY9Zq", 2) + "aB3xY9" + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
	} {
		requireTokenMatches(t, CircleCiPersonalApiToken(), token)
	}
}

func Test_CircleCiPersonalApiToken_negative(t *testing.T) {
	for _, content := range []string{
		"CCI" + "PAT_" + strings.Repeat("aB3xY9Zq", 2) + "aB3xY9" + "_" + strings.Repeat("0123456789abcdef", 2) + "0123456g",
		"CCI" + "PAT_" + strings.Repeat("aB3xY9Zq", 2) + "aB3xY" + "_" + strings.Repeat("0123456789abcdef", 2) + "01234567",
		"CCIPAT_EXAMPLE",
	} {
		require.Empty(t, CircleCiPersonalApiToken().GetMatches("", []byte(content)), content)
	}
}
