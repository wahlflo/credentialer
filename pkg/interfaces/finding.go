package interfaces

type Finding interface {
	GetName() string

	GetFile() LoadedFile

	GetContainsValue() bool
	GetValue() string

	GetIsCompleteFileImportant() bool

	GetSeverity() FindingSeverity
	GetConfidence() FindingConfidence
}

type FindingInstance struct {
	File                    LoadedFile
	Name                    string
	Value                   string
	ContainsValue           bool
	IsCompleteFileImportant bool
	Severity                FindingSeverity
	Confidence              FindingConfidence
}

func (f FindingInstance) GetFile() LoadedFile {
	return f.File
}

func (f FindingInstance) GetName() string {
	return f.Name
}

func (f FindingInstance) GetContainsValue() bool {
	return f.ContainsValue
}

func (f FindingInstance) GetValue() string {
	return f.Value
}

func (f FindingInstance) GetIsCompleteFileImportant() bool {
	return f.IsCompleteFileImportant
}

func (f FindingInstance) GetSeverity() FindingSeverity {
	return f.Severity
}

func (f FindingInstance) GetConfidence() FindingConfidence {
	return f.Confidence
}
