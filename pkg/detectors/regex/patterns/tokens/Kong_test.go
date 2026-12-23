package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_KongKonnectAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"kp" + "at_" + strings.Repeat("aB3xY9Zq", 6) + "a",
		"sp" + "at_" + strings.Repeat("aB3xY9Zq", 6) + "a",
	} {
		requireTokenMatches(t, KongKonnectAccessToken(), token)
	}
}

func Test_KongKonnectAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"kp" + "at_" + strings.Repeat("aB3xY9Zq", 6),
		"kp" + "at_" + strings.Repeat("aB3xY9Zq", 6) + "ab",
		"kpat_EXAMPLE",
	} {
		require.Empty(t, KongKonnectAccessToken().GetMatches("", []byte(content)), content)
	}
}
