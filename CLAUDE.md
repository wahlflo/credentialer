# CLAUDE.md

Dokumentation für Claude Code zur Arbeit in diesem Repository.

## Projekt

`credentialer` ist ein Go-CLI-Tool (Modul `github.com/wahlflo/credentialer`, Go 1.27), das **große Mengen von Dateien**
nach sensiblen Informationen durchsucht (Private Keys, Tokens, hartkodierte Passwörter, Passwort-Hashes, Keystores …).
Ausgabe als `text`, `json` oder `csv`; abgebrochene Scans können über `-success-log` / `-resume` fortgesetzt werden.
Optional filtert ein LLM (Ollama) False Positives. Grundsatz: **lieber ein False Positive als ein übersehenes Secret.**

## Befehle

```sh
go build ./...          # Build
go vet ./...            # statische Prüfung
go test ./...           # alle Unittests (läuft auch in CI auf Ubuntu + Windows)
go test ./pkg/detectors/regex/patterns/tokens/ -run Test_pypi -v   # einzelner Test
go test -bench=. -benchmem ./pkg/...                                # Benchmarks
go run . -i <verzeichnis> -format json                             # Tool lokal ausführen
```

## Architektur

- `main.go` – Flag-Parsing, Datei-Walk (`filepath.WalkDir`) in den Channel `queuedFiles`, Resume-Logik, Fortschrittsanzeige, Logging von gescannten/fehlerhaften Dateien.
- `pkg/scanner.go` – Pipeline: `queuedFiles` → 1 Goroutine liest Dateien (`preloadFilesLoop`) → Channel `loadedFiles` (Puffer 20) → N parallele `scanLoop`-Worker, die jede Datei durch alle Detektoren schicken.
- `pkg/interfaces/` – zentrale Interfaces: `Detector` (`Check`, `Inject(llm)`), `LoadedFile`, `Finding`/`FindingInstance`, `FindingSeverity` (wie kritisch, low < medium < high) und `FindingConfidence` (wie sicher ein True Positive, low < medium < high), `RiskScore` = Severity × Confidence (1–9, bestimmt die Farbe), `OutputFormatter` (`Start`, `AddFinding`, `Finished`).
- `pkg/detectors/loading_basic_detectors.go` – registriert die Standard-Detektoren:
  - `interesting_file_names/` – Regex auf Dateinamen.
  - `magic_byte_detectors/` – Dateiheader (Hex-Magic-Bytes) für Keystores/Passwort-Vaults.
  - `regex/` – Liste `BasicPattern` in `regex/detector.go`; einzelne Patterns unter `regex/patterns/<kategorie>/` (u. a. `tokens`, `private_keys`, `password_hashes`, `command_line_parameters`). Basis ist `patterns.SimpleRegexPattern` (`NewSimpleRegexPattern(name, severity, confidence)` + `AddRegexPattern(regex, gruppe)` + optional `SetQualityCheck`).
  - `credential_assignments/` – Zuweisungen wie `password = "..."` abhängig von der Dateiendung, mit Finetuning (Zeichenhäufigkeit, ausgeschlossene Werte/Variablennamen) in `finetuning/`.
- `pkg/archives/` – optionale Archiv-Inspektion (`-inspect-archives`): `Inspector.Walk` erkennt zip/7z/tar/gz/bz2/xz sowie Pakete (ar/deb `ar.go`, rpm `rpm.go`, cpio newc `cpio.go`; Alpine-apk über verkettete tar-Streams in `walkTar`) über Magic Bytes (rar/zst/cpio-odc werden erkannt, aber als nicht unterstützt gemeldet) und streamt die Einträge einzeln in den RAM (kein Entpacken auf die Platte), rekursiv mit Limits (Tiefe, Eintragsgröße, Gesamtgröße gegen Archivbomben). Läuft im `scanLoop`-Worker nach dem Scan der Archivdatei selbst; Pfade der Einträge: `archiv.zip!/pfad/datei`. Übersprungene Einträge (Passwort, Limits, nicht unterstützt) gehen ins `-failed-log`. Ohne externe Abhängigkeiten: LZMA/LZMA2 (`lzma.go`), xz (`xz.go`), 7z (`sevenzip.go`) und BCJ-x86 (`bcj.go`) sind selbst implementiert – Parser verarbeiten nicht vertrauenswürdige Eingaben, daher Bounds-Checks + `FuzzWalk` (scheitert bei abgefangenen Panics).
- `pkg/output_formatters/` – Text/JSON/CSV-Ausgabe (müssen thread-safe sein, da mehrere Worker parallel `AddFinding` aufrufen). CSV wird über `encoding/csv` geschrieben (RFC 4180), nie Felder per Hand quoten. Farben nur bei Ausgabe auf stdout.
- `llms/` – Ollama-Connector für die False-Positive-Filterung.

### Neues Regex-Pattern hinzufügen
1. Datei in passender Kategorie unter `pkg/detectors/regex/patterns/` anlegen (Vorlage: `tokens/GitHub.go`).
2. **Severity und Confidence wählen**: Confidence `high` nur bei eindeutiger Struktur (festes Präfix, Prüfsumme, Key-Header), `medium` bei teilweise generischen Formaten (z. B. Hex-String mit kurzem Präfix), `low` bei generischen Patterns mit vielen False Positives. `-min-severity`/`-min-confidence` filtern die Ausgabe (`output_formatters.NewFilteredOutput`).
3. **Keywords setzen** (`pattern.AddKeywords("ghp_")`): Das Pattern läuft nur, wenn eines der Keywords (case-insensitive) in der Datei vorkommt. Jeder vollständige Regex-Match muss ein Keyword enthalten, sonst gehen Funde verloren (`Test_every_keyword_pattern_match_contains_keyword` prüft das).
4. **Token-Regexe mit festem Präfix** über `AddRegexPatternWithWordBoundaries(regexp.MustCompile("ghp_[a-zA-Z0-9]{36}"), 0)` statt `(\W|^)(...)(\W|$)` anlegen – das ist ~100× schneller, weil Go's regexp nur bei literalem Präfix schnell springen kann. Diese Regexe dürfen kein `^`, `$`, `\b` verwenden. Nur geeignet, wenn die Zeichenklassen nur Wortzeichen enthalten oder gierige Teile nicht auf Nicht-Wortzeichen enden können (sonst `AddRegexPattern` mit klassischer Form).
5. In `BasicPattern` in `pkg/detectors/regex/detector.go` eintragen und ein Beispiel zu `corpus()` in `pkg/detectors/regex/detector_test.go` hinzufügen (Äquivalenztest Prefilter an/aus).
6. `<Name>_test.go` daneben mit positiven **und** negativen Fällen.
7. README-Liste der Detektoren aktualisieren.

## Arbeitsregeln (verbindlich)

1. **Jedes neue Feature bekommt Unittests.** Tests liegen als `*_test.go` im selben Package, nutzen `testing` + `github.com/stretchr/testify/require`. Abdecken: Treffer, Nicht-Treffer (False-Positive-Fälle), Randfälle (leere Datei, Binärdaten, Datei-/Zeilenanfang und -ende, Windows-Zeilenenden `\r\n`).
2. **Nach der Implementierung jedes Features `go vet ./...` und `go test ./...` ausführen** – das gesamte Projekt, nicht nur das geänderte Package. Ein Feature gilt erst als fertig, wenn alle Tests grün sind. Ergebnis (inkl. Fehlerausgabe) ehrlich berichten.
3. **Performance & Skalierung haben Priorität** – das Tool scannt potenziell Millionen Dateien und sehr große Dateien:
   - Regexe einmalig kompilieren (`regexp.MustCompile` auf Paket-/Konstruktorebene), nie pro Datei oder pro Aufruf.
   - Unnötige Kopien vermeiden: `[]byte` ↔ `string`-Konvertierungen pro Pattern/Datei möglichst nur einmal; Regex-Methoden auf `[]byte` bevorzugen (`FindAllSubmatchIndex` etc.).
   - Keine Datenstrukturen, die mit der Anzahl der Dateien unbegrenzt wachsen, außer wenn nötig (z. B. Resume-Set); Lookups über `map`, nicht über Slices.
   - Günstige Vorfilter vor teuren Regexen (z. B. `bytes.Contains` auf ein festes Präfix wie `ghp_`, `AKIA`, `-----BEGIN`).
   - Speicher: Dateien werden aktuell komplett in den RAM geladen (`io.ReadAll`) – bei Änderungen am Lesepfad an sehr große Dateien und an die Anzahl parallel geladener Dateien denken.
   - Nebenläufigkeit: geteilten Zustand vermeiden bzw. absichern; Detektoren werden von mehreren Goroutinen gleichzeitig aufgerufen. Bei relevanten Änderungen `go test -race ./...` ausführen.
   - Für performancekritische Features einen Benchmark (`func BenchmarkXxx(b *testing.B)`, `b.ReportAllocs()`) mit großen Eingaben (z. B. mehrere MB) ergänzen und vorher/nachher vergleichen.
4. **Test-Tokens aus Teilstrings zusammensetzen** (z. B. `"sk_" + "live_" + strings.Repeat(...)`), damit GitHub Push Protection und andere Secret-Scanner nicht auf die Testdateien anschlagen. Keine echten Secrets verwenden.
5. **Nur geänderte Dateien formatieren** (`gofmt -w <datei>`), nicht ganze Verzeichnisse: Das Repo nutzt `core.autocrlf=true`, `gofmt -w` auf Ordner wandelt CRLF→LF und erzeugt Scheinänderungen in unbeteiligten Dateien.
6. Bestehende Code-Konventionen beibehalten (Konstruktoren `NewXxx`, Patterns als Funktionen, die `patterns.Pattern` zurückgeben).

## Performance

Benchmark: `go test -run '^$' -bench RegexDetector -benchtime 20x ./pkg/detectors/regex/`
(Stand: ~170 MB/s pro Worker bei 83 Patterns für Dateien ohne Keywords, keine Kopie der Datei).
Der Keyword-Prefilter ist ein Aho-Corasick-Automat (`pkg/detectors/regex/keyword_matcher.go`), der alle Keywords aller Patterns in **einem** Durchlauf findet – neue Keywords kosten daher praktisch nichts.
- Hauptkosten aktuell: AWS-Secret-Key-Regex (kein Keyword möglich).

Bekannte Hotspots:
- Regexe ohne literales Präfix (Passwort-Hashes mit `(^|:|;)`, `ssh-` mit `(?i)`, curl/mysql/sshpass) kosten ~50 ms/MB – aber nur, wenn ihr Keyword in der Datei vorkommt.
- Nur eine Goroutine liest Dateien (`preloadFilesLoop`) – bei langsamen Datenträgern/Netzlaufwerken potenzieller Engpass.
- Resume-Datei wird komplett per `os.ReadFile` + `strings.Split` geladen.
