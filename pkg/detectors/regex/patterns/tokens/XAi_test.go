package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_XAiApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"xa" + "i-" + strings.Repeat("aB3xY9Zq", 10),
	} {
		requireTokenMatches(t, XAiApiKey(), token)
	}
}

func Test_XAiApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"xa" + "i-" + strings.Repeat("aB3xY9Zq", 9) + "aB3xY9Z",
		"xa" + "i-" + strings.Repeat("aB3xY9Zq", 10) + "Q",
		"xai-EXAMPLE",
	} {
		require.Empty(t, XAiApiKey().GetMatches("", []byte(content)), content)
	}
}
