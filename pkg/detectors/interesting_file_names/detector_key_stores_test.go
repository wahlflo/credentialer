package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_key_store_extensions_positive(t *testing.T) {
	requireFindingForPath(t, "/certs/server.pfx", "Key store", interfaces.FindingPriorityHigh)
	requireFindingForPath(t, "/certs/CERT.P12", "Key store", interfaces.FindingPriorityHigh)
	requireFindingForPath(t, "/android/release.keystore", "Key store", interfaces.FindingPriorityHigh)
	requireFindingForPath(t, "/java/app.jks", "Key store", interfaces.FindingPriorityHigh)
	requireFindingForPath(t, "/home/user/putty.ppk", "Key store", interfaces.FindingPriorityHigh)
	requireFindingForPath(t, "/home/user/vault.kdbx", "Key store", interfaces.FindingPriorityHigh)
	requireFindingForPath(t, "/home/user/client.ovpn", "OpenVPN", interfaces.FindingPriorityMedium)
}

func Test_key_store_extensions_negative(t *testing.T) {
	requireNoFindingForPath(t, "/src/p12.go")
	requireNoFindingForPath(t, "/src/keystore.go")
	requireNoFindingForPath(t, "/docs/kdbx.md")
	requireNoFindingForPath(t, "/src/pfx_test.py")
}
