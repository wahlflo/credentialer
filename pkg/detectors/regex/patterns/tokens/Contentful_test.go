package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_ContentfulPersonalAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"CF" + "PAT-" + strings.Repeat("aB3_-xY9", 5) + "Ab3",
	} {
		requireTokenMatches(t, ContentfulPersonalAccessToken(), token)
	}
}

func Test_ContentfulPersonalAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"CF" + "PAT-" + strings.Repeat("aB3_-xY9", 5) + "Ab",
		"CF" + "PAT-" + strings.Repeat("aB3_-xY9", 5) + "Ab3Q",
		"CFPAT-EXAMPLE",
	} {
		require.Empty(t, ContentfulPersonalAccessToken().GetMatches("", []byte(content)), content)
	}
}
