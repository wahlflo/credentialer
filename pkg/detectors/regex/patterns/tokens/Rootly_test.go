package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_RootlyApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"ro" + "otly_" + strings.Repeat("0123456789abcdef", 4),
	} {
		requireTokenMatches(t, RootlyApiKey(), token)
	}
}

func Test_RootlyApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"ro" + "otly_" + strings.Repeat("0123456789abcdef", 3) + "0123456789abcde",
		"ro" + "otly_" + strings.Repeat("0123456789ABCDEF", 4),
		"rootly_EXAMPLE",
	} {
		require.Empty(t, RootlyApiKey().GetMatches("", []byte(content)), content)
	}
}
