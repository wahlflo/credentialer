package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_NvidiaApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"nv" + "api-" + strings.Repeat("aB3_-xY9", 8),
	} {
		requireTokenMatches(t, NvidiaApiKey(), token)
	}
}

func Test_NvidiaApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"nv" + "api-" + strings.Repeat("aB3_-xY9", 7) + "aB3_-xY",
		"nv" + "api-" + strings.Repeat("aB3_-xY9", 8) + "Q",
		"x" + "nv" + "api-" + strings.Repeat("aB3_-xY9", 8),
		"nvapi-EXAMPLE",
	} {
		require.Empty(t, NvidiaApiKey().GetMatches("", []byte(content)), content)
	}
}
