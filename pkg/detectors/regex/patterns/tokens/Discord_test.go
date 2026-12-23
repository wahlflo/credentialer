package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_DiscordWebhookUrl_positive(t *testing.T) {
	for _, token := range []string{
		"https://discord.com/api/" + "webhooks/" + "123456789012345678/" + strings.Repeat("aB3_-x", 11),
		"https://canary.discordapp.com/api/" + "webhooks/" + "12345678901234567/" + strings.Repeat("aB3", 22),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, DiscordWebhookUrl().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_DiscordWebhookUrl_negative(t *testing.T) {
	for _, content := range []string{
		"https://discord.com/api/" + "webhooks/" + "1234/" + strings.Repeat("a", 66),
		"https://discord.com/api/" + "webhooks/" + "123456789012345678/" + strings.Repeat("a", 59),
		"https://example.com/api/" + "webhooks/" + "123456789012345678/" + strings.Repeat("a", 66),
	} {
		require.Empty(t, DiscordWebhookUrl().GetMatches("", []byte(content)), content)
	}
}
