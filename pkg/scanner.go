package pkg

import (
	"io"
	"log/slog"
	"os"

	"github.com/wahlflo/credentialer/pkg/archives"
	"github.com/wahlflo/credentialer/pkg/interfaces"
)

type Scanner struct {
	queuedFiles             chan interfaces.File
	scannedFiles            chan string
	errorFiles              chan string
	loadedFiles             chan interfaces.LoadedFile
	output                  interfaces.OutputFormatter
	detectors               []interfaces.Detector
	numberOfFilesScanned    safeCounter
	numberOfScannersRunning safeCounter
	llm                     interfaces.LlmConnector
	archiveInspector        *archives.Inspector
}

func NewScanner(queuedFiles chan interfaces.File, output interfaces.OutputFormatter, llm interfaces.LlmConnector) *Scanner {
	return &Scanner{
		queuedFiles:  queuedFiles,
		scannedFiles: nil,
		errorFiles:   nil,
		loadedFiles:  make(chan interfaces.LoadedFile, 20),
		detectors:    make([]interfaces.Detector, 0),
		output:       output,
		llm:          llm,
	}
}

func (scanner *Scanner) SetOptionLogScannedFiles() {
	scanner.scannedFiles = make(chan string, 100)
}

func (scanner *Scanner) GetScannedFiles() chan string {
	return scanner.scannedFiles
}

func (scanner *Scanner) SetOptionLogFilesWhichCouldNotBeScanned() {
	scanner.errorFiles = make(chan string, 100)
}

func (scanner *Scanner) GetFilesWhichCouldNotBeScanned() chan string {
	return scanner.errorFiles
}

// SetOptionInspectArchives enables scanning the content of archives (zip, 7z, rar, tar, gzip, ...).
// Archives are not extracted to disk, their entries are streamed one by one into memory.
func (scanner *Scanner) SetOptionInspectArchives(options archives.Options) {
	scanner.archiveInspector = archives.NewInspector(options)
}

// AddDetector adds a new detector to the scanner
// so that when the scan is started the added detectors are used to alert on findings
func (scanner *Scanner) AddDetector(detector interfaces.Detector) {
	scanner.detectors = append(scanner.detectors, detector)
}

// StartScanning starts the scanning routine.
func (scanner *Scanner) StartScanning(numberOfParallelScanners int) {
	scanner.injectLargeLanguageModelIntoScanner()
	scanner.numberOfFilesScanned.Set(0)
	go scanner.preloadFilesLoop()
	scanner.startScanLoops(numberOfParallelScanners)
}

func (scanner *Scanner) injectLargeLanguageModelIntoScanner() {
	for _, x := range scanner.detectors {
		x.Inject(scanner.llm)
	}
}

func (scanner *Scanner) preloadFilesLoop() {
	for {
		fileInfo, isOpen := <-scanner.queuedFiles
		if !isOpen {
			close(scanner.loadedFiles)
			return
		}

		fileContent, err := readBinaryFile(fileInfo.GetFilepath())
		if err != nil {
			if scanner.errorFiles != nil {
				scanner.errorFiles <- fileInfo.GetFilepath()
			}
			continue
		}
		loadedFile := newLoadedFile(fileInfo, fileContent)
		scanner.loadedFiles <- loadedFile
	}
}

func (scanner *Scanner) startScanLoops(numberOfParallelScanners int) {
	counter := 0
	scanner.numberOfScannersRunning.Set(int32(numberOfParallelScanners))
	for counter < numberOfParallelScanners {
		go scanner.scanLoop()
		counter += 1
	}
}

func (scanner *Scanner) scanLoop() {
	for {
		loadedFile, channelOpen := <-scanner.loadedFiles
		if !channelOpen {
			scanner.numberOfScannersRunning.Decrement()
			return
		}

		scanner.scanFile(loadedFile)
		if scanner.archiveInspector != nil {
			scanner.archiveInspector.Walk(loadedFile, scanner.scanFile, scanner.reportSkippedArchiveEntry)
		}
		scanner.numberOfFilesScanned.Increment()
		if scanner.scannedFiles != nil {
			scanner.scannedFiles <- loadedFile.GetFilepath()
		}
	}
}

func (scanner *Scanner) scanFile(loadedFile interfaces.LoadedFile) {
	for _, detector := range scanner.detectors {
		_ = detector.Check(scanner.output, loadedFile)
	}
}

// reportSkippedArchiveEntry handles archives or archive entries which could not be inspected,
// e.g. because they are password protected or exceed the size limits.
func (scanner *Scanner) reportSkippedArchiveEntry(path string, reason error) {
	slog.Debug("archive content could not be inspected", "path", path, "reason", reason)
	if scanner.errorFiles != nil {
		scanner.errorFiles <- path
	}
}

// IsRunning returns a boolean value if the scanner is still running
func (scanner *Scanner) IsRunning() bool {
	return scanner.numberOfScannersRunning.GetValue() > 0
}

// GetNumberOfFilesScanned returns the number of files which were already scanned
func (scanner *Scanner) GetNumberOfFilesScanned() int {
	return int(scanner.numberOfFilesScanned.GetValue())
}

func readBinaryFile(filename string) ([]byte, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	return io.ReadAll(file)
}
