package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_credential_config_files_positive(t *testing.T) {
	requireFindingForPath(t, "/home/user/.git-credentials", "Credential store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/.netrc", "Credential store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "C:/Users/user/_netrc", "Credential store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/.pgpass", "Credential store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/repo/.npmrc", "Package manager", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium)
	requireFindingForPath(t, "/home/user/.pypirc", "Package manager", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium)
}

func Test_credential_config_files_negative(t *testing.T) {
	requireNoFindingForPath(t, "/src/netrc.go")
	requireNoFindingForPath(t, "/src/pgpass.c")
	requireNoFindingForPath(t, "/docs/.git-credentials.md")
	requireNoFindingForPath(t, "/repo/npmrc.example")
}
