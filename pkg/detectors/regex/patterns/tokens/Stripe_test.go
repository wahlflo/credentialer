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

func Test_StripeRestrictedApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"rk_" + "live_" + strings.Repeat("aB3", 8),
		"rk_" + "live_" + strings.Repeat("aB3", 33),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, StripeRestrictedApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_StripeRestrictedApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"rk_" + "live_" + strings.Repeat("a", 23),
		"rk_" + "live_" + strings.Repeat("a", 248),
		"xrk_" + "live_" + strings.Repeat("a", 30),
		"rk_" + "test_" + strings.Repeat("a", 30),
	} {
		require.Empty(t, StripeRestrictedApiKey().GetMatches("", []byte(content)), content)
	}
}

func Test_StripeWebhookSigningSecret_positive(t *testing.T) {
	for _, token := range []string{
		"wh" + "sec_" + strings.Repeat("aB3xY9Zq", 4),
		"wh" + "sec_" + strings.Repeat("aB3", 20),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, StripeWebhookSigningSecret().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_StripeWebhookSigningSecret_negative(t *testing.T) {
	for _, content := range []string{
		"wh" + "sec_" + strings.Repeat("a", 31),
		"xwh" + "sec_" + strings.Repeat("a", 32),
		"wh" + "sec_" + strings.Repeat("a", 20) + "_" + strings.Repeat("a", 20),
	} {
		require.Empty(t, StripeWebhookSigningSecret().GetMatches("", []byte(content)), content)
	}
}
