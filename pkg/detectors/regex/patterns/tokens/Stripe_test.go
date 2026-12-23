package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const stripeLivePrefix = "sk_" + "live_"

func Test_StripeApiKey_24_characters(t *testing.T) {
	key := stripeLivePrefix + strings.Repeat("aB3", 8)
	matches := StripeApiKey().GetMatches("", []byte("STRIPE_KEY = \""+key+"\"\n"))
	require.Equal(t, []string{key}, matches)
}

func Test_StripeApiKey_long_key(t *testing.T) {
	// newer keys are much longer than 24 characters (issue #30)
	key := stripeLivePrefix + strings.Repeat("aB3", 33)
	matches := StripeApiKey().GetMatches("", []byte("STRIPE_KEY="+key+"\r\n"))
	require.Equal(t, []string{key}, matches)
}

func Test_StripeApiKey_negative(t *testing.T) {
	content := strings.Join([]string{
		stripeLivePrefix + strings.Repeat("a", 23),  // too short
		stripeLivePrefix + strings.Repeat("a", 248), // too long
		"x" + stripeLivePrefix + strings.Repeat("a", 30),
		"sk_" + "test_" + strings.Repeat("a", 30),
	}, "\n")
	require.Empty(t, StripeApiKey().GetMatches("", []byte(content)))
}
