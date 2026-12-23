package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_PrefectApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"pn" + "u_" + strings.Repeat("aB3xY9Zq", 4) + "aB3x",
	} {
		requireTokenMatches(t, PrefectApiKey(), token)
	}
}

func Test_PrefectApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"pn" + "u_" + strings.Repeat("aB3xY9Zq", 4) + "aB3",
		"pn" + "u_" + strings.Repeat("aB3xY9Zq", 4) + "aB3xY",
		"pnu_EXAMPLE",
	} {
		require.Empty(t, PrefectApiKey().GetMatches("", []byte(content)), content)
	}
}
