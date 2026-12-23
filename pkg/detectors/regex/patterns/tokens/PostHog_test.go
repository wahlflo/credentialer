package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_PostHogPersonalApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"ph" + "x_" + strings.Repeat("aB3xY9Zq", 5) + "aB3",
	} {
		requireTokenMatches(t, PostHogPersonalApiKey(), token)
	}
}

func Test_PostHogPersonalApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"ph" + "x_" + strings.Repeat("aB3xY9Zq", 5) + "aB",
		"ph" + "x_" + strings.Repeat("aB3xY9Zq", 6) + "a",
		"phx_EXAMPLE",
	} {
		require.Empty(t, PostHogPersonalApiKey().GetMatches("", []byte(content)), content)
	}
}
