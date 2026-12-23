package magic_byte_detectors

import (
	"encoding/hex"
	"strings"

	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type Pattern interface {
	GetMagicBytes() []byte
	GetDetectedFileType() string
	// GetConfidence states how likely a file starting with the magic bytes is of the detected file type,
	// short or generic magic bytes also occur in other binary files.
	GetConfidence() interfaces.FindingConfidence
}

type pattern struct {
	magicBytesInHex string
	fileType        string
	confidence      interfaces.FindingConfidence
}

func (receiver pattern) GetMagicBytes() []byte {
	data, err := hex.DecodeString(strings.ToUpper(receiver.magicBytesInHex))
	if err != nil {
		panic(err)
	}
	return data
}

func (receiver pattern) GetDetectedFileType() string {
	return receiver.fileType
}

func (receiver pattern) GetConfidence() interfaces.FindingConfidence {
	return receiver.confidence
}
