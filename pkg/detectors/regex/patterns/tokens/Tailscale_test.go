package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_TailscaleKey_positive(t *testing.T) {
	for _, token := range []string{
		"ts" + "key-auth-" + "kABCDEF1CNTRL" + "-" + strings.Repeat("aB3xY9Zq", 4),
		"ts" + "key-api-" + "kABCDEF1CNTRL" + "-" + strings.Repeat("aB3xY9Zq", 4),
		"ts" + "key-client-" + "kABCDEF1CNTRL" + "-" + strings.Repeat("aB3xY9Zq", 4),
	} {
		requireTokenMatches(t, TailscaleKey(), token)
	}
}

func Test_TailscaleKey_negative(t *testing.T) {
	for _, content := range []string{
		"tskey-auth-XXXXX",
		"ts" + "key-auth-" + "k123" + "-" + strings.Repeat("aB3xY9Zq", 4),
		"ts" + "key-auth-" + "kABCDEF1CNTRL" + "-abc",
		"x" + "ts" + "key-auth-" + "kABCDEF1CNTRL" + "-" + strings.Repeat("aB3xY9Zq", 4),
	} {
		require.Empty(t, TailscaleKey().GetMatches("", []byte(content)), content)
	}
}
