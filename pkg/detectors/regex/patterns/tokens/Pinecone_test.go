package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_PineconeApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"pc" + "sk_" + "4Xyz9" + "_" + strings.Repeat("aB3xY9Zq", 7) + "aB3xY9Z",
		"pc" + "sk_" + "4Xyz9Q" + "_" + strings.Repeat("aB3xY9Zq", 7) + "aB3xY9Z",
	} {
		requireTokenMatches(t, PineconeApiKey(), token)
	}
}

func Test_PineconeApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"pc" + "sk_" + "4Xyz9" + "_" + strings.Repeat("aB3xY9Zq", 7) + "aB3xY9",
		"pc" + "sk_" + "4Xyz" + "_" + strings.Repeat("aB3xY9Zq", 7) + "aB3xY9Z",
		"pcsk_EXAMPLE",
	} {
		require.Empty(t, PineconeApiKey().GetMatches("", []byte(content)), content)
	}
}
