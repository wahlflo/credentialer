package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_TypeformPersonalAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"tf" + "p_" + strings.Repeat("aB3xY9Zq", 5) + "_" + "aB3x",
	} {
		requireTokenMatches(t, TypeformPersonalAccessToken(), token)
	}
}

func Test_TypeformPersonalAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"tf" + "p_" + strings.Repeat("aB3xY9Zq", 4) + "aB3xY9Z",
		"tf" + "p_" + strings.Repeat("aB3xY9Zq", 8),
		"tfp_EXAMPLE",
	} {
		require.Empty(t, TypeformPersonalAccessToken().GetMatches("", []byte(content)), content)
	}
}
