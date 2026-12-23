package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_LoopsApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"lo" + "ops_ak_" + strings.Repeat("aB3xY9Zq", 6) + "_" + "aB3xY9",
	} {
		requireTokenMatches(t, LoopsApiKey(), token)
	}
}

func Test_LoopsApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"lo" + "ops_ak_" + strings.Repeat("aB3xY9Zq", 6) + "_" + "aB3xY",
		"lo" + "ops_ak_" + strings.Repeat("aB3xY9Zq", 5) + "aB3xY9Z" + "_" + "aB3xY9",
		"loops_ak_EXAMPLE",
	} {
		require.Empty(t, LoopsApiKey().GetMatches("", []byte(content)), content)
	}
}
