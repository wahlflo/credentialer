package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_CloudflareGlobalApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"cf" + "k_" + strings.Repeat("aB3xY9Zq", 5) + "0123abcd",
	} {
		requireTokenMatches(t, CloudflareGlobalApiKey(), token)
	}
}

func Test_CloudflareGlobalApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"cf" + "k_" + strings.Repeat("aB3xY9Zq", 5) + "0123ABCD",
		"cf" + "k_" + strings.Repeat("aB3xY9Zq", 5) + "0123abc",
		"cfk_EXAMPLE",
	} {
		require.Empty(t, CloudflareGlobalApiKey().GetMatches("", []byte(content)), content)
	}
}
