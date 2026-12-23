package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_RazorpayLiveKeyId_positive(t *testing.T) {
	for _, token := range []string{
		"rz" + "p_live_" + "aB3xY9ZqLm7Kp2",
	} {
		requireTokenMatches(t, RazorpayLiveKeyId(), token)
	}
}

func Test_RazorpayLiveKeyId_negative(t *testing.T) {
	for _, content := range []string{
		"rz" + "p_live_" + "aB3xY9ZqLm7Kp",
		"rz" + "p_live_" + "aB3xY9ZqLm7Kp2Q",
		"rz" + "p_test_" + "aB3xY9ZqLm7Kp2",
	} {
		require.Empty(t, RazorpayLiveKeyId().GetMatches("", []byte(content)), content)
	}
}
