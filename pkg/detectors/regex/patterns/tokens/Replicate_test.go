package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_ReplicateApiToken_positive(t *testing.T) {
	for _, token := range []string{
		"r8" + "_" + strings.Repeat("aB3xY9Zq", 4) + "aB-x9",
	} {
		requireTokenMatches(t, ReplicateApiToken(), token)
	}
}

func Test_ReplicateApiToken_negative(t *testing.T) {
	for _, content := range []string{
		"r8" + "_" + strings.Repeat("aB3xY9Zq", 4) + "aB-x",
		"r8" + "_" + strings.Repeat("aB3xY9Zq", 4) + "aB-x9Q",
		"x" + "r8" + "_" + strings.Repeat("aB3xY9Zq", 4) + "aB-x9",
		"r8_test",
	} {
		require.Empty(t, ReplicateApiToken().GetMatches("", []byte(content)), content)
	}
}
