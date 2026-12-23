package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_HashiCorpVaultServiceToken_positive(t *testing.T) {
	for _, token := range []string{
		"hv" + "s." + strings.Repeat("aB3_-z", 4),
		"hv" + "s." + "CAESI" + strings.Repeat("aB3", 30),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, HashiCorpVaultServiceToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_HashiCorpVaultServiceToken_negative(t *testing.T) {
	for _, content := range []string{
		"hv" + "s." + strings.Repeat("a", 23),
		"xhv" + "s." + strings.Repeat("a", 24),
		"hv" + "sx" + strings.Repeat("a", 24),
	} {
		require.Empty(t, HashiCorpVaultServiceToken().GetMatches("", []byte(content)), content)
	}
}

func Test_HashiCorpVaultBatchToken_positive(t *testing.T) {
	for _, token := range []string{
		"hv" + "b." + strings.Repeat("aB3_-z", 20),
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, HashiCorpVaultBatchToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_HashiCorpVaultBatchToken_negative(t *testing.T) {
	for _, content := range []string{
		"hv" + "b." + strings.Repeat("a", 23),
		"xhv" + "b." + strings.Repeat("a", 24),
	} {
		require.Empty(t, HashiCorpVaultBatchToken().GetMatches("", []byte(content)), content)
	}
}

func Test_TerraformCloudApiToken_positive(t *testing.T) {
	for _, token := range []string{
		"aB3dE6gH9jK2mN" + ".atlas" + "v1." + strings.Repeat("xY9_=-z", 9) + "Ab3Cd",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, TerraformCloudApiToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_TerraformCloudApiToken_negative(t *testing.T) {
	for _, content := range []string{
		"aB3dE6gH9jK2m" + ".atlas" + "v1." + strings.Repeat("a", 67),
		"aB3dE6gH9jK2mN" + ".atlas" + "v1." + strings.Repeat("a", 59),
		"aB3dE6gH9jK2mN" + ".atlas" + "v1." + strings.Repeat("a", 71),
		"aB3dE6gH9jK2mN" + ".atlas" + "v2." + strings.Repeat("a", 67),
	} {
		require.Empty(t, TerraformCloudApiToken().GetMatches("", []byte(content)), content)
	}
}
