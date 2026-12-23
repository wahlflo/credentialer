package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_GroqApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3x",
	} {
		requireTokenMatches(t, GroqApiKey(), token)
	}
}

func Test_GroqApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3",
		"gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3xY",
		"x" + "gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3x",
		"gs" + "k_" + strings.Repeat("aB3xY9Zq", 6) + "aB3-",
		"gsk_EXAMPLE",
	} {
		require.Empty(t, GroqApiKey().GetMatches("", []byte(content)), content)
	}
}
