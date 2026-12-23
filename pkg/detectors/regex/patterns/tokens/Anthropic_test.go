package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_AnthropicApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"sk-ant-" + "api03-" + strings.Repeat("aB3", 31) + "AA",
		"sk-ant-" + "api03-" + strings.Repeat("x_-9", 23) + "Q" + "AA",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AnthropicApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AnthropicApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"sk-ant-" + "api03-" + strings.Repeat("aB3", 30) + "aB" + "AA",
		"sk-ant-" + "api03-" + strings.Repeat("aB3", 31) + "AB",
		"sk-ant-" + "api03-" + strings.Repeat("aB3", 31) + "AAx",
		"xsk-ant-" + "api03-" + strings.Repeat("aB3", 31) + "AA",
		"sk-ant-api03-...",
	} {
		require.Empty(t, AnthropicApiKey().GetMatches("", []byte(content)), content)
	}
}

func Test_AnthropicAdminApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"sk-ant-" + "admin01-" + strings.Repeat("aB3", 31) + "AA",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AnthropicAdminApiKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AnthropicAdminApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"sk-ant-" + "admin01-" + strings.Repeat("aB3", 30) + "AA",
		"sk-ant-" + "admin02-" + strings.Repeat("aB3", 31) + "AA",
	} {
		require.Empty(t, AnthropicAdminApiKey().GetMatches("", []byte(content)), content)
	}
}
