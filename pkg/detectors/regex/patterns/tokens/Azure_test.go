package tokens

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var _ = strings.Repeat

func Test_AzureStorageAccountKey_positive(t *testing.T) {
	for _, token := range []string{
		"AccountName=" + "mystorage01;" + "AccountKey=" + strings.Repeat("aB3+/x", 14) + "Qz" + "==",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AzureStorageAccountKey().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AzureStorageAccountKey_negative(t *testing.T) {
	for _, content := range []string{
		"AccountName=" + "mystorage01;" + "AccountKey=" + strings.Repeat("aB3+/x", 14) + "Q" + "==",
		"AccountName=" + "mystorage01;" + "AccountKey=" + strings.Repeat("aB3+/x", 14) + "Qz" + "=",
		"AccountName=" + "My_Storage;" + "AccountKey=" + strings.Repeat("aB3+/x", 14) + "Qz" + "==",
		"AccountName=" + "mystorage01;" + "AccountKey=" + "<your-key>",
	} {
		require.Empty(t, AzureStorageAccountKey().GetMatches("", []byte(content)), content)
	}
}

func Test_AzureStorageAccountKey_in_connection_string(t *testing.T) {
	key := "AccountName=" + "mystorage01;" + "AccountKey=" + strings.Repeat("aB3+/x", 14) + "Qz" + "=="
	content := "DefaultEndpointsProtocol=https;" + key + ";EndpointSuffix=core.windows.net"
	require.Equal(t, []string{key}, AzureStorageAccountKey().GetMatches("", []byte(content)))
}

func Test_AzureEntraIdClientSecret_positive(t *testing.T) {
	for _, token := range []string{
		"abc" + "8Q~" + strings.Repeat("xY9_~.-z", 4) + "Ab",
		"Zz_" + "1Q~" + strings.Repeat("aB3", 10) + "q",
	} {
		for _, content := range []string{token, "KEY=" + token + "\n", "x = \"" + token + "\"\r\n", "'" + token + "'"} {
			require.Equal(t, []string{token}, AzureEntraIdClientSecret().GetMatches("", []byte(content)), content)
		}
	}
}

func Test_AzureEntraIdClientSecret_negative(t *testing.T) {
	for _, content := range []string{
		"abc" + "8Q~" + strings.Repeat("x", 30),
		"abc" + "8Q~" + strings.Repeat("x", 35),
		"abc" + "xQ~" + strings.Repeat("x", 34),
		"abc" + "8q~" + strings.Repeat("x", 34),
		"wabc" + "8Q~" + strings.Repeat("x", 34),
	} {
		require.Empty(t, AzureEntraIdClientSecret().GetMatches("", []byte(content)), content)
	}
}
