package interesting_file_names

import (
	"testing"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

func Test_key_store_extensions_positive(t *testing.T) {
	requireFindingForPath(t, "/certs/server.pfx", "Key store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/certs/CERT.P12", "Key store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/android/release.keystore", "Key store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/java/app.jks", "Key store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/putty.ppk", "Key store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/vault.kdbx", "Key store", interfaces.FindingSeverityHigh, interfaces.FindingConfidenceHigh)
	requireFindingForPath(t, "/home/user/client.ovpn", "OpenVPN", interfaces.FindingSeverityMedium, interfaces.FindingConfidenceMedium)
}

func Test_key_store_extensions_negative(t *testing.T) {
	requireNoFindingForPath(t, "/src/p12.go")
	requireNoFindingForPath(t, "/src/keystore.go")
	requireNoFindingForPath(t, "/docs/kdbx.md")
	requireNoFindingForPath(t, "/src/pfx_test.py")
}
