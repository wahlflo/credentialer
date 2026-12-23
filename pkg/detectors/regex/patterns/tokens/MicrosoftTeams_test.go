package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_MicrosoftTeamsWebhookUrl_positive(t *testing.T) {
	for _, token := range []string{
		"https://contoso.webhook.office.com/" + "webhookb2/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "@" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "/IncomingWebhook/" + strings.Repeat("0123456789abcdef", 2) + "/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
		"https://contoso.webhook.office.com/" + "webhookb2/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "@" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "/IncomingWebhook/" + strings.Repeat("0123456789abcdef", 2) + "/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "/V2aB3_-x",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, MicrosoftTeamsWebhookUrl().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_MicrosoftTeamsWebhookUrl_negative(t *testing.T) {
	for _, content := range []string{
		"https://contoso.webhook.office.com/" + "webhookb2/" + "0a1b2c3d",
		"https://contoso.example.com/" + "webhookb2/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "@" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f" + "/IncomingWebhook/" + strings.Repeat("0123456789abcdef", 2) + "/" + "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f",
	} {
		require.Empty(t, MicrosoftTeamsWebhookUrl().GetMatches("", []byte(content)), content)
	}
}
