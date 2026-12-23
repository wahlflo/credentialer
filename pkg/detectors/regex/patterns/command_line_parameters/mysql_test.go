package command_line_parameters

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func Test_HardcodedPasswordParameterInMySqlCli_1(t *testing.T) {
	testContent := `
mysql -u username -p'password' -h hostname database_name
`
	pattern := HardcodedPasswordParameterInMySqlCli()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "mysql -u username -p'password'", matches[0])
}

func Test_HardcodedPasswordParameterInMySqlCli_2(t *testing.T) {
	testContent := `
mysql -u username -p"password" -h hostname database_name
`
	pattern := HardcodedPasswordParameterInMySqlCli()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "mysql -u username -p\"password\"", matches[0])
}

func Test_HardcodedPasswordParameterInMySqlCli_3(t *testing.T) {
	testContent := `
mysql -p"password" -u username -h hostname database_name
`
	pattern := HardcodedPasswordParameterInMySqlCli()
	matches := pattern.GetMatches("", []byte(testContent))
	require.Equal(t, 1, len(matches))
	require.Equal(t, "mysql -p\"password\"", matches[0])
}

func Test_HardcodedPasswordParameterInMySqlCli_hostname_with_dots(t *testing.T) {
	testContent := `
mysql -h db.example.com -u root -p"password" database_name
`
	matches := HardcodedPasswordParameterInMySqlCli().GetMatches("", []byte(testContent))
	require.Equal(t, []string{"mysql -h db.example.com -u root -p\"password\""}, matches)
}

func Test_HardcodedPasswordParameterInMySqlCli_no_special_characters_in_option_value(t *testing.T) {
	testContent := "mysql -u user^name -p\"password\" database_name\n"
	matches := HardcodedPasswordParameterInMySqlCli().GetMatches("", []byte(testContent))
	require.Empty(t, matches)
}
