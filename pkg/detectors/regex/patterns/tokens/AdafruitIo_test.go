package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_AdafruitIoApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"ai" + "o_" + strings.Repeat("aB3xY9Zq", 3) + "aB3x",
	} {
		requireTokenMatches(t, AdafruitIoApiKey(), token)
	}
}

func Test_AdafruitIoApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"ai" + "o_" + strings.Repeat("aB3xY9Zq", 3) + "aB3",
		"ai" + "o_" + strings.Repeat("aB3xY9Zq", 3) + "aB3xY",
		"aio_http_client_session",
	} {
		require.Empty(t, AdafruitIoApiKey().GetMatches("", []byte(content)), content)
	}
}
