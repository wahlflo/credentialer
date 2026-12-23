package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_GrafanaServiceAccountToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "sa_" + strings.Repeat("aB3xY9Zq", 4) + "_" + "0a1b2c3d",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GrafanaServiceAccountToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GrafanaServiceAccountToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "sa_" + strings.Repeat("a", 31) + "_" + "0a1b2c3d",
		"gl" + "sa_" + strings.Repeat("a", 32) + "_" + "0a1b2c3g",
		"x" + "gl" + "sa_" + strings.Repeat("a", 32) + "_" + "0a1b2c3d",
	} {
		require.Empty(t, GrafanaServiceAccountToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GrafanaCloudToken_positive(t *testing.T) {
	for _, token := range []string{
		"gl" + "c_" + strings.Repeat("eyJvIjoiMTIz", 8) + "==",
		"gl" + "c_" + strings.Repeat("aB3+/", 10),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, GrafanaCloudToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_GrafanaCloudToken_negative(t *testing.T) {
	for _, content := range []string{
		"gl" + "c_" + strings.Repeat("a", 31),
		"x" + "gl" + "c_" + strings.Repeat("a", 40),
	} {
		require.Empty(t, GrafanaCloudToken().GetMatches("", []byte(content)), content)
	}
}

func Test_GrafanaCloudToken_no_maximum_length(t *testing.T) {
	token := "gl" + "c_" + strings.Repeat("eyJvIjoiMTIz", 50) + "="
	require.Equal(t, []string{token}, GrafanaCloudToken().GetMatches("", []byte("GRAFANA_TOKEN="+token+"\n")))
}

func Test_GrafanaServiceAccountToken_documentation_example_format(t *testing.T) {
	// same structure as the example in https://grafana.com/docs/grafana/latest/administration/service-accounts/
	token := "gl" + "sa_" + "iNValIdinValiDinvalidinvalidinva" + "_5b582697"
	require.Equal(t, []string{token}, GrafanaServiceAccountToken().GetMatches("", []byte("Authorization: Bearer "+token)))
}
