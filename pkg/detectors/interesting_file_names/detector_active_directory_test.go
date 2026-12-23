package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_active_directory_database_positive(t *testing.T) {
	requireFindingForPath(t, "C:/Windows/NTDS/ntds.dit", "Active Directory database", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/mnt/backup/NTDS.dit", "Active Directory database", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "C:/Windows/System32/config/SYSTEM", "registry hive", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/mnt/w/Windows/System32/config/SECURITY", "registry hive", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
}

func Test_active_directory_database_negative(t *testing.T) {
	requireNoFindingForPath(t, "/backup/ntds.dit.txt")
	requireNoFindingForPath(t, "/backup/SYSTEM")
	requireNoFindingForPath(t, "/repo/config/system.go")
	requireNoFindingForPath(t, "/repo/myconfig/SYSTEM")
}
