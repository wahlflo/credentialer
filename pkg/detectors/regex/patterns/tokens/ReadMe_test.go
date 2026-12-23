package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_ReadMeApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"rd" + "me_" + strings.Repeat("a1b2c3d4", 8) + "a1b2c3",
	} {
		requireTokenMatches(t, ReadMeApiKey(), token)
	}
}

func Test_ReadMeApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"rd" + "me_" + strings.Repeat("aB3xY9Zq", 8) + "a1b2c3",
		"rd" + "me_" + strings.Repeat("a1b2c3d4", 8) + "a1b2c",
		"rdme_EXAMPLE",
	} {
		require.Empty(t, ReadMeApiKey().GetMatches("", []byte(content)), content)
	}
}
