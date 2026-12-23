package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_FigmaPersonalAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"fi" + "gp_" + strings.Repeat("aB3_-xY9", 5) + "Ab3Q",
	} {
		requireTokenMatches(t, FigmaPersonalAccessToken(), token)
	}
}

func Test_FigmaPersonalAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"fi" + "gp_" + strings.Repeat("aB3_-xY9", 4) + "Ab3Q_-x",
		"fi" + "gp_" + strings.Repeat("aB3xY9Zq", 7),
		"figp_EXAMPLE",
	} {
		require.Empty(t, FigmaPersonalAccessToken().GetMatches("", []byte(content)), content)
	}
}
