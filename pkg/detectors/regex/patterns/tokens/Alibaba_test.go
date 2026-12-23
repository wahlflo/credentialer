package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_AlibabaCloudAccessKeyId_positive(t *testing.T) {
	for _, token := range []string{
		"LT" + "AI" + "5tXgRPqwF1DhBf6Q1uZ5",
		"LT" + "AI" + "XgRPqwF1DhBf",
	} {
		requireTokenMatches(t, AlibabaCloudAccessKeyId(), token)
	}
}

func Test_AlibabaCloudAccessKeyId_negative(t *testing.T) {
	for _, content := range []string{
		"LT" + "AI" + "XgRPqwF1DhB",
		"LT" + "AI" + strings.Repeat("aB3xY9Zq", 3),
		"x" + "LT" + "AI" + "5tXgRPqwF1DhBf6Q1uZ5",
		"LTAI_EXAMPLE",
	} {
		require.Empty(t, AlibabaCloudAccessKeyId().GetMatches("", []byte(content)), content)
	}
}
