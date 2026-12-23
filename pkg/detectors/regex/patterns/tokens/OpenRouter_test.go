package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_OpenRouterApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"sk-" + "or-v1-" + strings.Repeat("0123456789abcdef", 4),
	} {
		requireTokenMatches(t, OpenRouterApiKey(), token)
	}
}

func Test_OpenRouterApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"sk-" + "or-v1-" + strings.Repeat("0123456789ABCDEF", 4),
		"sk-" + "or-v1-" + strings.Repeat("0123456789abcdef", 3) + "0123456789abcde",
		"sk-" + "or-v1-" + strings.Repeat("0123456789abcdef", 4) + "0",
		"sk-or-v1-...",
	} {
		require.Empty(t, OpenRouterApiKey().GetMatches("", []byte(content)), content)
	}
}
