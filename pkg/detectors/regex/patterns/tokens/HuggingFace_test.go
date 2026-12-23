package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_HuggingFaceAccessToken_positive(t *testing.T) {
	for _, token := range []string{
		"hf" + "_" + strings.Repeat("aB3xY9Zq", 4) + "Lm",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, HuggingFaceAccessToken().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_HuggingFaceAccessToken_negative(t *testing.T) {
	for _, content := range []string{
		"hf" + "_" + strings.Repeat("a", 33),
		"hf" + "_" + strings.Repeat("a", 35),
		"xhf" + "_" + strings.Repeat("a", 34),
		"from huggingface_hub import hf_hub_download",
		"hf" + "_" + strings.Repeat("a", 20) + "_" + strings.Repeat("a", 13),
	} {
		require.Empty(t, HuggingFaceAccessToken().GetMatches("", []byte(content)), content)
	}
}
