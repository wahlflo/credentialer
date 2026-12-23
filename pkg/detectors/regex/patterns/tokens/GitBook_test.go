package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_GitBookApiToken_positive(t *testing.T) {
	for _, token := range []string{
		"gb" + "_api_" + strings.Repeat("aB3xY9Zq", 5),
	} {
		requireTokenMatches(t, GitBookApiToken(), token)
	}
}

func Test_GitBookApiToken_negative(t *testing.T) {
	for _, content := range []string{
		"gb" + "_api_" + strings.Repeat("aB3xY9Zq", 4) + "aB3xY9Z",
		"gb" + "_api_" + strings.Repeat("aB3xY9Zq", 5) + "Q",
		"gb_api_EXAMPLE",
	} {
		require.Empty(t, GitBookApiToken().GetMatches("", []byte(content)), content)
	}
}
