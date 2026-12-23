package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/wahlflo/credentialer/llms"
	"github.com/wahlflo/credentialer/pkg"
	"github.com/wahlflo/credentialer/pkg/archives"
	"github.com/wahlflo/credentialer/pkg/detectors"
	"github.com/wahlflo/credentialer/pkg/interfaces"
	"github.com/wahlflo/credentialer/pkg/output_formatters"
)

type appOptions struct {
	pathToDirectory                      string
	optionOutputFormat                   string
	parsedOutputFormat                   interfaces.OutputFormatter
	findingDestination                   string
	parsedDestination                    *os.File
	showHelp                             bool
	silent                               bool
	noColor                              bool
	debug                                bool
	optionResumeFromFile                 string
	optionLogScannedFiles                string
	optionLogFilesWhichCouldNotBeScanned string
	largeLanguageModel                   string
	ollamaUrl                            string
	ollamaModel                          string
	ollamaSessions                       int
	ignoredExtensions                    string
	inspectArchives                      bool
	archiveMaxDepth                      int
	archiveMaxEntrySizeInMB              int64
	archiveMaxTotalSizeInMB              int64
	minSeverity                          string
	minConfidence                        string
}

const bytesPerMegabyte = 1024 * 1024

func (o *appOptions) parse() error {
	flag.StringVar(&o.pathToDirectory, "i", "", "path to the directory which should be scanned")
	flag.StringVar(&o.optionOutputFormat, "format", "text", "type of output [text, json, csv], default is text")
	flag.StringVar(&o.findingDestination, "o", "", "output file where findings will be stored, default is standard output")
	flag.BoolVar(&o.showHelp, "help", false, "shows help information")
	flag.BoolVar(&o.silent, "s", false, "suppress info messages for a clearer output")
	flag.BoolVar(&o.noColor, "no-color", false, "don't use ANSI escape color codes in output")
	flag.StringVar(&o.optionResumeFromFile, "resume", "", "resume scan based on file containing already scanned files")
	flag.StringVar(&o.optionLogScannedFiles, "success-log", "", "logs scanned files to a file, needed when you want to resume a paused scan")
	flag.StringVar(&o.optionLogFilesWhichCouldNotBeScanned, "failed-log", "", "logs files, which could not be scanned, to a file")
	flag.StringVar(&o.largeLanguageModel, "llm", "none", "which large language model should be used for fine tuning, possible options: [none, ollama], default is none")
	flag.StringVar(&o.ollamaUrl, "ollama-url", "http://127.0.0.1:11434", "URL of the ollama LLM, default value is http://127.0.0.1:11434")
	flag.IntVar(&o.ollamaSessions, "ollama-sessions", 1, "number of concurrent sessions, default is 1")
	flag.StringVar(&o.ollamaModel, "ollama-model", "llama3", "name of the model which should be used, default is llama3")
	flag.BoolVar(&o.debug, "debug", false, "displays debug information")
	flag.StringVar(&o.ignoredExtensions, "ignore-ext", "", "comma separated list of file extensions which are not scanned, e.g. \".exe,.dll,.zip\"")
	defaultArchiveOptions := archives.DefaultOptions()
	flag.BoolVar(&o.inspectArchives, "inspect-archives", false, "scan the content of archives (zip, 7z, tar, gz, bz2, xz) and packages (deb, rpm, apk, cpio), password protected archives are skipped")
	flag.IntVar(&o.archiveMaxDepth, "archive-max-depth", defaultArchiveOptions.MaxDepth, "maximum nesting depth of archives within archives, requires -inspect-archives")
	flag.Int64Var(&o.archiveMaxEntrySizeInMB, "archive-max-entry-size", defaultArchiveOptions.MaxEntrySize/bytesPerMegabyte, "maximum decompressed size in MB of a single file within an archive, larger files are skipped, requires -inspect-archives")
	flag.Int64Var(&o.archiveMaxTotalSizeInMB, "archive-max-total-size", defaultArchiveOptions.MaxTotalSize/bytesPerMegabyte, "maximum decompressed size in MB which is read from one archive, protects against archive bombs, requires -inspect-archives")
	flag.StringVar(&o.minSeverity, "min-severity", "low", "only report findings with at least this severity (how critical a finding is) [low, medium, high]")
	flag.StringVar(&o.minConfidence, "min-confidence", "low", "only report findings with at least this confidence (how likely a finding is a true positive) [low, medium, high]")
	flag.Parse()

	outputFile, err := o.parseFindingDestination()
	if err != nil {
		return err
	}

	if err := o.parseOutputFormatOption(outputFile); err != nil {
		return err
	}
	if err := o.applyFindingFilter(); err != nil {
		return err
	}
	if err := o.ensureThatOptionPathToDirectoryIsValid(); err != nil {
		return err
	}

	if o.largeLanguageModel != "ollama" {
		if o.ollamaUrl != "http://127.0.0.1:11434" {
			return errors.New("[!] the option -ollama-url can only be specified if the ollama LLM is used")
		}
		if o.ollamaSessions != 1 {
			return errors.New("[!] the option -ollama-sessions can only be specified if the ollama LLM is used")
		}
		if o.ollamaModel != "llama3" {
			return errors.New("[!] the option -ollama-model can only be specified if the ollama LLM is used")
		}
	}

	return o.validateArchiveOptions()
}

func (o *appOptions) validateArchiveOptions() error {
	defaults := archives.DefaultOptions()
	if !o.inspectArchives {
		if o.archiveMaxDepth != defaults.MaxDepth || o.archiveMaxEntrySizeInMB != defaults.MaxEntrySize/bytesPerMegabyte || o.archiveMaxTotalSizeInMB != defaults.MaxTotalSize/bytesPerMegabyte {
			return errors.New("[!] the options -archive-max-depth, -archive-max-entry-size and -archive-max-total-size can only be specified together with -inspect-archives")
		}
		return nil
	}
	if o.archiveMaxDepth < 1 {
		return errors.New("[!] the option -archive-max-depth has to be at least 1")
	}
	if o.archiveMaxEntrySizeInMB < 1 || o.archiveMaxTotalSizeInMB < 1 {
		return errors.New("[!] the options -archive-max-entry-size and -archive-max-total-size have to be at least 1")
	}
	return nil
}

// archiveOptions converts the CLI flags into options for the archive inspector.
func (o *appOptions) archiveOptions(isIgnored func(filename string) bool) archives.Options {
	return archives.Options{
		MaxDepth:     o.archiveMaxDepth,
		MaxEntrySize: o.archiveMaxEntrySizeInMB * bytesPerMegabyte,
		MaxTotalSize: o.archiveMaxTotalSizeInMB * bytesPerMegabyte,
		IsIgnored:    isIgnored,
	}
}

func (o *appOptions) parseOutputFormatOption(file *os.File) error {
	switch o.optionOutputFormat {
	case "text":
		o.parsedOutputFormat = output_formatters.NewOutputText(file, !o.noColor)
	case "json":
		o.parsedOutputFormat = output_formatters.NewOutputJson(file, !o.noColor)
	case "csv":
		o.parsedOutputFormat = output_formatters.NewOutputCsv(file, !o.noColor)
		break
	default:
		return errors.New("[!] invalid parameter for output: \"" + o.optionOutputFormat + "\"")
	}
	return nil
}

// applyFindingFilter wraps the output format so that only findings reaching
// the minimum severity and confidence are reported.
func (o *appOptions) applyFindingFilter() error {
	minSeverity, err := interfaces.ParseFindingSeverity(o.minSeverity)
	if err != nil {
		return errors.New("[!] invalid parameter for -min-severity: \"" + o.minSeverity + "\", supported values are low, medium and high")
	}
	minConfidence, err := interfaces.ParseFindingConfidence(o.minConfidence)
	if err != nil {
		return errors.New("[!] invalid parameter for -min-confidence: \"" + o.minConfidence + "\", supported values are low, medium and high")
	}
	if minSeverity > interfaces.FindingSeverityLow || minConfidence > interfaces.FindingConfidenceLow {
		o.parsedOutputFormat = output_formatters.NewFilteredOutput(o.parsedOutputFormat, minSeverity, minConfidence)
	}
	return nil
}

func (o *appOptions) ensureThatOptionPathToDirectoryIsValid() error {
	if o.pathToDirectory == "" {
		return errors.New("[!] path to the directory which should be scanned has to be specified")
	}

	if _, err := os.Stat(o.pathToDirectory); os.IsNotExist(err) {
		return errors.New("[!] path to the directory is not valid")
	}
	return nil
}

func (o *appOptions) parseFindingDestination() (*os.File, error) {
	if o.findingDestination == "" {
		return os.Stdout, nil
	}

	return os.OpenFile(o.findingDestination, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
}

func printBanner() {
	color.Green("  ____              _            _   _       _")
	color.Green(" / ___|_ __ ___  __| | ___ _ __ | |_(_) __ _| | ___ _ __")
	color.Green("| |   | '__/ _ \\/ _` |/ _ \\ '_ \\| __| |/ _` | |/ _ \\ '__|")
	color.Green("| |___| | |  __/ (_| |  __/ | | | |_| | (_| | |  __/ |")
	color.Green(" \\____|_|  \\___|\\__,_|\\___|_| |_|\\__|_|\\__,_|_|\\___|_|")
	println()
}

func exitWithError(err error) {
	printBanner()

	color.Red(err.Error())

	println()
	flag.Usage()
	os.Exit(1)
}

func logMessage(silent bool, message string) {
	if !silent {
		fmt.Println("[+] " + message)
	}
}

func loadAlreadyPreviousScannedFiles(optionResumeFromFile string) map[string]struct{} {
	resultMap := make(map[string]struct{})

	fileContent, err := os.ReadFile(optionResumeFromFile)
	if err != nil {
		color.Red("[!] fatal error while creating file: \"" + optionResumeFromFile + "\"" + err.Error())
		color.Red("[!] exiting due error")
		os.Exit(1)
	}

	for _, line := range strings.Split(string(fileContent), "\n") {
		resultMap[line] = struct{}{}
	}
	return resultMap
}

func logScannedFiles(scanner *pkg.Scanner, optionLogScannedFiles string) {
	channel := scanner.GetScannedFiles()

	outputFile, err := os.OpenFile(optionLogScannedFiles, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		color.Red("[!] fatal error while opening file: \"" + optionLogScannedFiles + "\" - error: " + err.Error())
		color.Red("[!] exiting due error")
		os.Exit(1)
	}
	defer outputFile.Close()

	for {
		scannedFile, channelOpen := <-channel
		if !channelOpen {
			return
		}
		if _, err := outputFile.WriteString(scannedFile + "\n"); err != nil {
			color.Red("[!] fatal error while writing to file: \"" + optionLogScannedFiles + "\" - error: " + err.Error())
			color.Red("[!] exiting due error")
			os.Exit(1)
		}
	}
}

func logFilesWithError(scanner *pkg.Scanner, optionLogFilesWhichCouldNotBeScanned string) {
	channel := scanner.GetFilesWhichCouldNotBeScanned()

	outputFile, err := os.OpenFile(optionLogFilesWhichCouldNotBeScanned, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		color.Red("[!] fatal error while opening file: \"" + optionLogFilesWhichCouldNotBeScanned + "\" - error: " + err.Error())
		color.Red("[!] exiting due error")
		os.Exit(1)
	}
	defer outputFile.Close()

	for {
		scannedFile, channelOpen := <-channel
		if !channelOpen {
			return
		}
		if _, err := outputFile.WriteString(scannedFile + "\n"); err != nil {
			color.Red("[!] fatal error while writing to file: \"" + optionLogFilesWhichCouldNotBeScanned + "\" - error: " + err.Error())
			color.Red("[!] exiting due error")
			os.Exit(1)
		}
	}
}

type file struct {
	filename string
	filepath string
}

func newFile(filename string, filepath string) interfaces.File {
	return &file{
		filename: filename,
		filepath: filepath,
	}
}

func (receiver file) GetFilename() string {
	return receiver.filename
}

func (receiver file) GetFilepath() string {
	return receiver.filepath
}

func createLlmConnector(options *appOptions) (interfaces.LlmConnector, error) {
	if options.largeLanguageModel == "none" {
		return nil, nil
	}

	if options.largeLanguageModel == "ollama" {
		connector := llms.NewOllamaConnector(options.ollamaUrl, options.ollamaSessions, options.ollamaModel)
		return connector, connector.CheckConnection()
	}

	return nil, errors.New("invalid value for -llm, see help for possible values")
}

func main() {
	options := appOptions{}
	if err := options.parse(); err != nil {
		exitWithError(err)
	}

	if options.debug {
		logMessage(options.silent, "debug messages will be displayed")
		log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
		slog.SetLogLoggerLevel(slog.LevelDebug)
	} else if options.silent {
		slog.SetLogLoggerLevel(slog.LevelError)
	} else {
		slog.SetLogLoggerLevel(slog.LevelWarn)
	}

	llmConnector, err := createLlmConnector(&options)
	if err != nil {
		color.Red("[!] fatal error while setting up connector to LLM: " + err.Error())
		color.Red("[!] exiting due error")
		os.Exit(1)
	}

	if llmConnector != nil {
		logMessage(options.silent, "a Large Language Model is used for pre-filtering the findings")
	}

	outputFormat := options.parsedOutputFormat

	alreadyPreviousScannedFiles := make(map[string]struct{})
	if options.optionResumeFromFile != "" {
		logMessage(options.silent, "load previous scanned files from file: "+options.optionResumeFromFile)
		alreadyPreviousScannedFiles = loadAlreadyPreviousScannedFiles(options.optionResumeFromFile)
		logMessage(options.silent, "loaded "+fmt.Sprint(len(alreadyPreviousScannedFiles))+" previous scanned files")
	}

	extensionFilter := pkg.NewExtensionFilter(options.ignoredExtensions)
	if !extensionFilter.IsEmpty() {
		logMessage(options.silent, "files with the following extensions are ignored: "+options.ignoredExtensions)
	}

	fileQueue := make(chan interfaces.File, 15000000)
	go func() {
		logMessage(options.silent, "start loading files which should be scanned")
		err := filepath.WalkDir(options.pathToDirectory, func(s string, d fs.DirEntry, err error) error {
			if err != nil {
				color.Red("[!] fatal error while crawling directory: " + err.Error())
				color.Red("[!] exiting due error")
				os.Exit(1)
			}

			// Ignore symbolic links
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}

			if !d.IsDir() && !extensionFilter.IsIgnored(d.Name()) {
				if _, previouslyScanned := alreadyPreviousScannedFiles[s]; !previouslyScanned {
					fileQueue <- newFile(d.Name(), s)
				}
			}
			return nil
		})
		if err != nil {
			color.Red("[!] fatal error while crawling directory: " + err.Error())
			color.Red("[!] exiting due error")
			os.Exit(1)
		}
		close(fileQueue)
		logMessage(options.silent, "loading files which should be scanned finished")
	}()

	scanner := pkg.NewScanner(fileQueue, outputFormat, llmConnector)
	for _, detector := range detectors.LoadBasicDetectors() {
		scanner.AddDetector(detector)
	}

	if options.inspectArchives {
		logMessage(options.silent, "content of archives is scanned (without extracting them to disk)")
		scanner.SetOptionInspectArchives(options.archiveOptions(extensionFilter.IsIgnored))
	}

	if options.optionLogScannedFiles != "" {
		logMessage(options.silent, "logging scanned files to: "+options.optionLogScannedFiles)
		scanner.SetOptionLogScannedFiles()
		go logScannedFiles(scanner, options.optionLogScannedFiles)
	}
	if options.optionLogFilesWhichCouldNotBeScanned != "" {
		logMessage(options.silent, "logging scanned files which could not be scanned to: "+options.optionLogFilesWhichCouldNotBeScanned)
		scanner.SetOptionLogFilesWhichCouldNotBeScanned()
		go logFilesWithError(scanner, options.optionLogFilesWhichCouldNotBeScanned)
	}

	numberOfScannerProcesses := int(math.Max(float64(runtime.NumCPU()-1), 1))
	logMessage(options.silent, "start "+fmt.Sprint(numberOfScannerProcesses)+" processes to scan for credentials")
	outputFormat.Start()
	scanner.StartScanning(numberOfScannerProcesses)

	startTime := time.Now()

	for scanner.IsRunning() {
		time.Sleep(5 * time.Second)

		timeRunning := time.Now().Sub(startTime)
		scannedFiles := scanner.GetNumberOfFilesScanned()
		totalNumberOfFiles := len(fileQueue) + scannedFiles

		var remainingTime string

		if scannedFiles == 0 {
			remainingTime = "unknown"
		} else {
			secondsPerFile := timeRunning.Seconds() / float64(scannedFiles)
			remainingTimeInMilliseconds := float64(len(fileQueue)) * secondsPerFile
			remainingTimeInSeconds := time.Second * time.Duration(remainingTimeInMilliseconds)
			remainingTime = remainingTimeInSeconds.String()
		}
		message := fmt.Sprintf("running for %v; processed files: %v / %v; remaining time: %s", timeRunning, scannedFiles, totalNumberOfFiles, remainingTime)
		logMessage(options.silent, message)
	}

	logMessage(options.silent, "finished scanning")
	outputFormat.Finished()
	logMessage(options.silent, "terminating")
}
