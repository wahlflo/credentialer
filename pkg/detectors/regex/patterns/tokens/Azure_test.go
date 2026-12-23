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
