package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_ssh_private_key_files_positive(t *testing.T) {
	requireFindingForPath(t, "/home/user/.ssh/id_rsa", "SSH private key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/.ssh/id_ed25519", "SSH private key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/.ssh/id_ecdsa_sk", "SSH private key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "C:/Users/user/.ssh/id_dsa", "SSH private key", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
}

func Test_ssh_private_key_files_negative(t *testing.T) {
	requireNoFindingForPath(t, "/home/user/.ssh/id_rsa.pub")
	requireNoFindingForPath(t, "/home/user/.ssh/id_ed25519_sk.pub")
	requireNoFindingForPath(t, "/home/user/.ssh/known_hosts")
	requireNoFindingForPath(t, "/src/valid_rsa.go")
}
