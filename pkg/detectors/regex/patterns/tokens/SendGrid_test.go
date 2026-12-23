package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_SendGridApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"S" + "G." + strings.Repeat("aB3_-z9", 3) + "Q" + "." + strings.Repeat("xY9-_", 8) + "Lm7",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, SendGridApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_SendGridApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"S" + "G." + strings.Repeat("a", 21) + "." + strings.Repeat("a", 43),
		"xS" + "G." + strings.Repeat("a", 22) + "." + strings.Repeat("a", 43),
		"s" + "g." + strings.Repeat("a", 22) + "." + strings.Repeat("a", 43),
	} {
		require.Empty(t, SendGridApiKey().GetMatches("", []byte(content)), content)
	}
}

func Test_SendGridApiKey_can_be_longer(t *testing.T) {
	// "Twilio supports a key longer than 69 characters", see
	// https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys
	token := "S" + "G." + strings.Repeat("a", 22) + "." + strings.Repeat("a", 60)
	require.Equal(t, []string{token}, SendGridApiKey().GetMatches("", []byte(token)))
}
