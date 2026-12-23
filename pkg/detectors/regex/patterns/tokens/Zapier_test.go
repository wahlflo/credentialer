package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_ZapierWebhookUrl_positive(t *testing.T) {
	for _, token := range []string{
		"https://hooks.zapier.com/" + "hooks/catch/" + "1234567/" + "abc12de",
	} {
		requireTokenMatches(t, ZapierWebhookUrl(), token)
	}
}

func Test_ZapierWebhookUrl_negative(t *testing.T) {
	for _, content := range []string{
		"https://hooks.zapier.com/" + "hooks/catch/",
		"https://hooks.zapier.com/" + "hooks/catch/" + "123/",
		"https://hooks.zapier.com/" + "hooks/catch/" + "12/" + "abc12de",
	} {
		require.Empty(t, ZapierWebhookUrl().GetMatches("", []byte(content)), content)
	}
}
