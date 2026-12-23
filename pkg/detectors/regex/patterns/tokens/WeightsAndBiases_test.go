package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_WeightsAndBiasesApiKey_positive(t *testing.T) {
	for _, token := range []string{
		"wandb" + "_v1_" + strings.Repeat("aB3xY9Zq", 3) + "aB3" + "_" + strings.Repeat("aB3xY9Zq", 6) + "a",
	} {
		requireTokenMatches(t, WeightsAndBiasesApiKey(), token)
	}
}

func Test_WeightsAndBiasesApiKey_negative(t *testing.T) {
	for _, content := range []string{
		"wandb" + "_v1_" + strings.Repeat("aB3xY9Zq", 3) + "aB3" + "_" + strings.Repeat("aB3xY9Zq", 6),
		"wandb" + "_v1_" + strings.Repeat("aB3xY9Zq", 3) + "aB" + "_" + strings.Repeat("aB3xY9Zq", 6) + "a",
		"wandb_v1_EXAMPLE",
	} {
		require.Empty(t, WeightsAndBiasesApiKey().GetMatches("", []byte(content)), content)
	}
}
