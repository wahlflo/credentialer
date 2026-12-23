package archives

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"unicode/utf16"
)

// This file contains a reader for the 7z archive format, see DOC/7zFormat.txt of the 7-Zip sources.
// Supported coders: Copy, LZMA, LZMA2, Deflate, BZip2 and the x86 BCJ filter. Folders using other
// coders (e.g. PPMd, BCJ2, ARM filters) are reported as not supported, encrypted folders (AES)
// as password protected.

const (
	szIdEnd                   = 0x00
	szIdHeader                = 0x01
	szIdArchiveProperties     = 0x02
	szIdAdditionalStreamsInfo = 0x03
	szIdMainStreamsInfo       = 0x04
	szIdFilesInfo             = 0x05
	szIdPackInfo              = 0x06
	szIdUnpackInfo            = 0x07
	szIdSubStreamsInfo        = 0x08
	szIdSize                  = 0x09
	szIdCRC                   = 0x0A
	szIdFolder                = 0x0B
	szIdCodersUnpackSize      = 0x0C
	szIdNumUnpackStream       = 0x0D
	szIdEmptyStream           = 0x0E
	szIdEmptyFile             = 0x0F
	szIdName                  = 0x11
	szIdEncodedHeader         = 0x17

	szSignatureHeaderSize = 32
	szMaxCoders           = 32
)

var (
	szMethodCopy    = []byte{0x00}
	szMethodLzma    = []byte{0x03, 0x01, 0x01}
	szMethodLzma2   = []byte{0x21}
	szMethodDeflate = []byte{0x04, 0x01, 0x08}
	szMethodBzip2   = []byte{0x04, 0x02, 0x02}
	szMethodX86     = []byte{0x03, 0x03, 0x01, 0x03}
	szMethodAes     = []byte{0x06, 0xF1, 0x07, 0x01}
)

type szCoder struct {
	method     []byte
	numIn      int
	numOut     int
	properties []byte
}

type szBindPair struct {
	in, out int
}

type szFolder struct {
	coders           []szCoder
	bindPairs        []szBindPair
	packedStreams    []int
	unpackSizes      []uint64
	firstPackStream  int
	crcDefined       bool
	numUnpackStreams int
	substreamSizes   []uint64
}

type szStreamsInfo struct {
	packPositions []uint64 // absolute offset of every pack stream
	packSizes     []uint64
	folders       []*szFolder
}

type szFile struct {
	name      string
	hasStream bool
	isDir     bool
}

type szArchive struct {
	data    []byte
	streams *szStreamsInfo
	files   []szFile
}

// szHeaderReader reads the structures of the 7z header with bounds checks, as the input is untrusted
type szHeaderReader struct {
	data []byte
	pos  int
}

func (r *szHeaderReader) readByte() (byte, error) {
	if r.pos >= len(r.data) {
		return 0, errCorruptData
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *szHeaderReader) readBytes(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)-r.pos) {
		return nil, errCorruptData
	}
	result := r.data[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return result, nil
}

func (r *szHeaderReader) readUint32() (uint32, error) {
	b, err := r.readBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// readNumber reads the variable length number encoding of 7z
func (r *szHeaderReader) readNumber() (uint64, error) {
	first, err := r.readByte()
	if err != nil {
		return 0, err
	}
	var value uint64
	mask := byte(0x80)
	for i := range 8 {
		if first&mask == 0 {
			high := uint64(first) & (uint64(mask) - 1)
			return value | high<<(8*i), nil
		}
		b, err := r.readByte()
		if err != nil {
			return 0, err
		}
		value |= uint64(b) << (8 * i)
		mask >>= 1
	}
	return value, nil
}

// readCount reads a number which is used as the number of following items. Every item needs at
// least one bit in the header, which limits allocations for forged headers.
func (r *szHeaderReader) readCount() (int, error) {
	value, err := r.readNumber()
	if err != nil {
		return 0, err
	}
	if value > uint64(len(r.data)-r.pos)*8+8 {
		return 0, errCorruptData
	}
	return int(value), nil
}

func (r *szHeaderReader) readBitVector(n int) ([]bool, error) {
	data, err := r.readBytes(uint64((n + 7) / 8))
	if err != nil {
		return nil, err
	}
	result := make([]bool, n)
	for i := range result {
		result[i] = data[i/8]&(0x80>>(i%8)) != 0
	}
	return result, nil
}

func (r *szHeaderReader) readDigests(n int) ([]bool, error) {
	allDefined, err := r.readByte()
	if err != nil {
		return nil, err
	}
	var defined []bool
	if allDefined == 0 {
		if defined, err = r.readBitVector(n); err != nil {
			return nil, err
		}
	} else {
		defined = make([]bool, n)
		for i := range defined {
			defined[i] = true
		}
	}
	for _, isDefined := range defined {
		if isDefined {
			if _, err := r.readUint32(); err != nil {
				return nil, err
			}
		}
	}
	return defined, nil
}

func (r *szHeaderReader) expect(id byte) error {
	b, err := r.readByte()
	if err != nil {
		return err
	}
	if b != id {
		return errCorruptData
	}
	return nil
}

// openSevenZip parses the archive structure. maxHeaderSize limits the size of a compressed header.
func openSevenZip(data []byte, maxHeaderSize int64) (*szArchive, error) {
	if len(data) < szSignatureHeaderSize || !bytes.HasPrefix(data, magic7z) {
		return nil, errCorruptData
	}
	if crc32.ChecksumIEEE(data[12:32]) != binary.LittleEndian.Uint32(data[8:12]) {
		return nil, errCorruptData
	}
	nextHeaderOffset := binary.LittleEndian.Uint64(data[12:20])
	nextHeaderSize := binary.LittleEndian.Uint64(data[20:28])
	available := uint64(len(data) - szSignatureHeaderSize)
	if nextHeaderOffset > available || nextHeaderSize > available-nextHeaderOffset {
		return nil, errCorruptData
	}
	archive := &szArchive{data: data, streams: &szStreamsInfo{}}
	if nextHeaderSize == 0 {
		return archive, nil // empty archive
	}
	start := szSignatureHeaderSize + int(nextHeaderOffset)
	header := data[start : start+int(nextHeaderSize)]
	if crc32.ChecksumIEEE(header) != binary.LittleEndian.Uint32(data[28:32]) {
		return nil, errCorruptData
	}

	// the header can be compressed (encoded header), possibly multiple times
	for range 4 {
		reader := &szHeaderReader{data: header}
		id, err := reader.readByte()
		if err != nil {
			return nil, err
		}
		switch id {
		case szIdHeader:
			if err := archive.parseHeader(reader); err != nil {
				return nil, err
			}
			return archive, nil
		case szIdEncodedHeader:
			streams, err := archive.parseStreamsInfo(reader)
			if err != nil {
				return nil, err
			}
			if len(streams.folders) != 1 {
				return nil, errCorruptData
			}
			folder := streams.folders[0]
			folderReader, err := archive.folderReader(streams, folder)
			if err != nil {
				return nil, err
			}
			if folder.mainUnpackSize() > uint64(maxHeaderSize) {
				return nil, ErrEntryTooLarge
			}
			header, err = readAll(io.LimitReader(folderReader, int64(folder.mainUnpackSize())), int64(folder.mainUnpackSize()))
			if err != nil {
				return nil, classifyError(err)
			}
		default:
			return nil, errCorruptData
		}
	}
	return nil, errCorruptData
}

func (a *szArchive) parseHeader(r *szHeaderReader) error {
	id, err := r.readByte()
	if err != nil {
		return err
	}
	if id == szIdArchiveProperties {
		for {
			propertyType, err := r.readNumber()
			if err != nil {
				return err
			}
			if propertyType == szIdEnd {
				break
			}
			size, err := r.readNumber()
			if err != nil {
				return err
			}
			if _, err := r.readBytes(size); err != nil {
				return err
			}
		}
		if id, err = r.readByte(); err != nil {
			return err
		}
	}
	if id == szIdAdditionalStreamsInfo {
		return ErrUnsupportedFormat
	}
	if id == szIdMainStreamsInfo {
		if a.streams, err = a.parseStreamsInfo(r); err != nil {
			return err
		}
		if id, err = r.readByte(); err != nil {
			return err
		}
	}
	if id == szIdFilesInfo {
		if err := a.parseFilesInfo(r); err != nil {
			return err
		}
		if id, err = r.readByte(); err != nil {
			return err
		}
	}
	if id != szIdEnd {
		return errCorruptData
	}
	return nil
}

func (a *szArchive) parseStreamsInfo(r *szHeaderReader) (*szStreamsInfo, error) {
	streams := &szStreamsInfo{}
	id, err := r.readByte()
	if err != nil {
		return nil, err
	}
	if id == szIdPackInfo {
		if err := a.parsePackInfo(r, streams); err != nil {
			return nil, err
		}
		if id, err = r.readByte(); err != nil {
			return nil, err
		}
	}
	if id == szIdUnpackInfo {
		if err := parseUnpackInfo(r, streams); err != nil {
			return nil, err
		}
		if id, err = r.readByte(); err != nil {
			return nil, err
		}
	}
	for _, folder := range streams.folders {
		folder.numUnpackStreams = 1
		folder.substreamSizes = []uint64{folder.mainUnpackSize()}
	}
	if id == szIdSubStreamsInfo {
		if err := parseSubStreamsInfo(r, streams); err != nil {
			return nil, err
		}
		if id, err = r.readByte(); err != nil {
			return nil, err
		}
	}
	if id != szIdEnd {
		return nil, errCorruptData
	}

	// assign the pack streams to the folders
	nextPackStream := 0
	for _, folder := range streams.folders {
		folder.firstPackStream = nextPackStream
		nextPackStream += len(folder.packedStreams)
	}
	if nextPackStream > len(streams.packSizes) {
		return nil, errCorruptData
	}
	return streams, nil
}

func (a *szArchive) parsePackInfo(r *szHeaderReader, streams *szStreamsInfo) error {
	packPosition, err := r.readNumber()
	if err != nil {
		return err
	}
	numberOfPackStreams, err := r.readCount()
	if err != nil {
		return err
	}
	for {
		id, err := r.readByte()
		if err != nil {
			return err
		}
		switch id {
		case szIdEnd:
			if len(streams.packSizes) != numberOfPackStreams {
				return errCorruptData
			}
			return a.calculatePackPositions(streams, packPosition)
		case szIdSize:
			streams.packSizes = make([]uint64, numberOfPackStreams)
			for i := range streams.packSizes {
				if streams.packSizes[i], err = r.readNumber(); err != nil {
					return err
				}
			}
		case szIdCRC:
			if _, err := r.readDigests(numberOfPackStreams); err != nil {
				return err
			}
		default:
			return errCorruptData
		}
	}
}

func (a *szArchive) calculatePackPositions(streams *szStreamsInfo, packPosition uint64) error {
	available := uint64(len(a.data) - szSignatureHeaderSize)
	position := packPosition
	streams.packPositions = make([]uint64, len(streams.packSizes))
	for i, size := range streams.packSizes {
		if position > available || size > available-position {
			return errCorruptData
		}
		streams.packPositions[i] = szSignatureHeaderSize + position
		position += size
	}
	return nil
}

func parseUnpackInfo(r *szHeaderReader, streams *szStreamsInfo) error {
	if err := r.expect(szIdFolder); err != nil {
		return err
	}
	numberOfFolders, err := r.readCount()
	if err != nil {
		return err
	}
	if external, err := r.readByte(); err != nil || external != 0 {
		return errCorruptData
	}
	streams.folders = make([]*szFolder, numberOfFolders)
	for i := range streams.folders {
		if streams.folders[i], err = parseFolder(r); err != nil {
			return err
		}
	}
	if err := r.expect(szIdCodersUnpackSize); err != nil {
		return err
	}
	for _, folder := range streams.folders {
		for i := range folder.unpackSizes {
			if folder.unpackSizes[i], err = r.readNumber(); err != nil {
				return err
			}
		}
	}
	id, err := r.readByte()
	if err != nil {
		return err
	}
	if id == szIdCRC {
		defined, err := r.readDigests(numberOfFolders)
		if err != nil {
			return err
		}
		for i, folder := range streams.folders {
			folder.crcDefined = defined[i]
		}
		if id, err = r.readByte(); err != nil {
			return err
		}
	}
	if id != szIdEnd {
		return errCorruptData
	}
	return nil
}

func parseFolder(r *szHeaderReader) (*szFolder, error) {
	numberOfCoders, err := r.readNumber()
	if err != nil {
		return nil, err
	}
	if numberOfCoders == 0 || numberOfCoders > szMaxCoders {
		return nil, errCorruptData
	}
	folder := &szFolder{coders: make([]szCoder, numberOfCoders)}
	totalIn, totalOut := 0, 0
	for i := range folder.coders {
		flags, err := r.readByte()
		if err != nil {
			return nil, err
		}
		if flags&0x80 != 0 {
			return nil, ErrUnsupportedFormat
		}
		coder := &folder.coders[i]
		if coder.method, err = r.readBytes(uint64(flags & 0x0F)); err != nil {
			return nil, err
		}
		coder.numIn, coder.numOut = 1, 1
		if flags&0x10 != 0 {
			numIn, err := r.readNumber()
			if err != nil {
				return nil, err
			}
			numOut, err := r.readNumber()
			if err != nil {
				return nil, err
			}
			if numIn > szMaxCoders || numOut > szMaxCoders {
				return nil, errCorruptData
			}
			coder.numIn, coder.numOut = int(numIn), int(numOut)
		}
		if flags&0x20 != 0 {
			size, err := r.readNumber()
			if err != nil {
				return nil, err
			}
			if coder.properties, err = r.readBytes(size); err != nil {
				return nil, err
			}
		}
		totalIn += coder.numIn
		totalOut += coder.numOut
	}
	if totalOut == 0 {
		return nil, errCorruptData
	}

	folder.bindPairs = make([]szBindPair, totalOut-1)
	for i := range folder.bindPairs {
		in, err := r.readNumber()
		if err != nil {
			return nil, err
		}
		out, err := r.readNumber()
		if err != nil {
			return nil, err
		}
		if in >= uint64(totalIn) || out >= uint64(totalOut) {
			return nil, errCorruptData
		}
		folder.bindPairs[i] = szBindPair{in: int(in), out: int(out)}
	}

	numberOfPackedStreams := totalIn - len(folder.bindPairs)
	if numberOfPackedStreams < 1 {
		return nil, errCorruptData
	}
	if numberOfPackedStreams == 1 {
		for in := range totalIn {
			if folder.findBindPairForIn(in) < 0 {
				folder.packedStreams = []int{in}
				break
			}
		}
		if len(folder.packedStreams) != 1 {
			return nil, errCorruptData
		}
	} else {
		folder.packedStreams = make([]int, numberOfPackedStreams)
		for i := range folder.packedStreams {
			in, err := r.readNumber()
			if err != nil {
				return nil, err
			}
			if in >= uint64(totalIn) {
				return nil, errCorruptData
			}
			folder.packedStreams[i] = int(in)
		}
	}
	folder.unpackSizes = make([]uint64, totalOut)
	return folder, nil
}

func parseSubStreamsInfo(r *szHeaderReader, streams *szStreamsInfo) error {
	id, err := r.readByte()
	if err != nil {
		return err
	}
	if id == szIdNumUnpackStream {
		for _, folder := range streams.folders {
			if folder.numUnpackStreams, err = r.readCount(); err != nil {
				return err
			}
		}
		if id, err = r.readByte(); err != nil {
			return err
		}
	}

	for _, folder := range streams.folders {
		n := folder.numUnpackStreams
		folder.substreamSizes = nil
		if n == 0 {
			continue
		}
		if n > 1 && id != szIdSize {
			return errCorruptData
		}
		total := folder.mainUnpackSize()
		var sum uint64
		folder.substreamSizes = make([]uint64, 0, n)
		for range n - 1 {
			size, err := r.readNumber()
			if err != nil {
				return err
			}
			if size > total-sum {
				return errCorruptData
			}
			sum += size
			folder.substreamSizes = append(folder.substreamSizes, size)
		}
		folder.substreamSizes = append(folder.substreamSizes, total-sum)
	}
	if id == szIdSize {
		if id, err = r.readByte(); err != nil {
			return err
		}
	}

	if id == szIdCRC {
		numberOfDigests := 0
		for _, folder := range streams.folders {
			if folder.numUnpackStreams != 1 || !folder.crcDefined {
				numberOfDigests += folder.numUnpackStreams
			}
		}
		if _, err := r.readDigests(numberOfDigests); err != nil {
			return err
		}
		if id, err = r.readByte(); err != nil {
			return err
		}
	}
	if id != szIdEnd {
		return errCorruptData
	}
	return nil
}

func (a *szArchive) parseFilesInfo(r *szHeaderReader) error {
	numberOfFiles, err := r.readCount()
	if err != nil {
		return err
	}
	a.files = make([]szFile, numberOfFiles)
	var emptyStream, emptyFile []bool
	numberOfEmptyStreams := 0
	var names []string

	for {
		propertyType, err := r.readNumber()
		if err != nil {
			return err
		}
		if propertyType == szIdEnd {
			break
		}
		size, err := r.readNumber()
		if err != nil {
			return err
		}
		payload, err := r.readBytes(size)
		if err != nil {
			return err
		}
		property := &szHeaderReader{data: payload}
		switch propertyType {
		case szIdEmptyStream:
			if emptyStream, err = property.readBitVector(numberOfFiles); err != nil {
				return err
			}
			numberOfEmptyStreams = 0
			for _, isEmpty := range emptyStream {
				if isEmpty {
					numberOfEmptyStreams++
				}
			}
		case szIdEmptyFile:
			if emptyFile, err = property.readBitVector(numberOfEmptyStreams); err != nil {
				return err
			}
		case szIdName:
			if names, err = decodeSevenZipNames(payload); err != nil {
				return err
			}
		}
	}

	emptyIndex := 0
	for i := range a.files {
		file := &a.files[i]
		if i < len(names) {
			file.name = names[i]
		} else {
			file.name = fmt.Sprintf("file_%d", i)
		}
		file.hasStream = emptyStream == nil || !emptyStream[i]
		if !file.hasStream {
			file.isDir = emptyFile == nil || emptyIndex >= len(emptyFile) || !emptyFile[emptyIndex]
			emptyIndex++
		}
	}
	return nil
}

// decodeSevenZipNames decodes the null terminated UTF-16LE names
func decodeSevenZipNames(payload []byte) ([]string, error) {
	if len(payload) < 1 || payload[0] != 0 {
		return nil, ErrUnsupportedFormat // names stored outside the header
	}
	names := make([]string, 0)
	current := make([]uint16, 0, 64)
	data := payload[1:]
	for i := 0; i+1 < len(data); i += 2 {
		character := binary.LittleEndian.Uint16(data[i:])
		if character == 0 {
			names = append(names, string(utf16.Decode(current)))
			current = current[:0]
			continue
		}
		current = append(current, character)
	}
	return names, nil
}

func (f *szFolder) findBindPairForIn(in int) int {
	for i, pair := range f.bindPairs {
		if pair.in == in {
			return i
		}
	}
	return -1
}

func (f *szFolder) findBindPairForOut(out int) int {
	for i, pair := range f.bindPairs {
		if pair.out == out {
			return i
		}
	}
	return -1
}

// mainOutStream is the output stream of the folder, which is not bound to the input of another coder
func (f *szFolder) mainOutStream() int {
	for out := range f.unpackSizes {
		if f.findBindPairForOut(out) < 0 {
			return out
		}
	}
	return -1
}

func (f *szFolder) mainUnpackSize() uint64 {
	if out := f.mainOutStream(); out >= 0 {
		return f.unpackSizes[out]
	}
	return 0
}

func (f *szFolder) isEncrypted() bool {
	for _, coder := range f.coders {
		if bytes.Equal(coder.method, szMethodAes) {
			return true
		}
	}
	return false
}

// folderReader returns a reader of the decompressed folder content
func (a *szArchive) folderReader(streams *szStreamsInfo, folder *szFolder) (io.Reader, error) {
	if folder.isEncrypted() {
		return nil, ErrPasswordProtected
	}
	for _, coder := range folder.coders {
		// only simple coder chains are supported (e.g. BCJ2 has 4 input streams)
		if coder.numIn != 1 || coder.numOut != 1 {
			return nil, ErrUnsupportedFormat
		}
	}
	mainOut := folder.mainOutStream()
	if mainOut < 0 {
		return nil, errCorruptData
	}
	return a.coderReader(streams, folder, mainOut, 0)
}

// coderReader returns the output of a coder. As every coder has exactly one input and one output,
// the index of a coder is equal to the index of its input and output stream.
func (a *szArchive) coderReader(streams *szStreamsInfo, folder *szFolder, coderIndex int, depth int) (io.Reader, error) {
	if depth > len(folder.coders) {
		return nil, errCorruptData // cycle in bind pairs
	}
	coder := folder.coders[coderIndex]
	size := folder.unpackSizes[coderIndex]
	if size > 1<<62 {
		return nil, errCorruptData
	}

	var input io.Reader
	var inputBytes []byte
	if pair := folder.findBindPairForIn(coderIndex); pair >= 0 {
		var err error
		if input, err = a.coderReader(streams, folder, folder.bindPairs[pair].out, depth+1); err != nil {
			return nil, err
		}
	} else {
		packIndex := -1
		for i, in := range folder.packedStreams {
			if in == coderIndex {
				packIndex = i
			}
		}
		stream := folder.firstPackStream + packIndex
		if packIndex < 0 || stream >= len(streams.packSizes) {
			return nil, errCorruptData
		}
		position := streams.packPositions[stream]
		inputBytes = a.data[position : position+streams.packSizes[stream]]
		input = bytes.NewReader(inputBytes)
	}

	limit := int64(size)
	switch {
	case bytes.Equal(coder.method, szMethodCopy):
		return io.LimitReader(input, limit), nil
	case bytes.Equal(coder.method, szMethodLzma):
		if inputBytes == nil {
			return nil, ErrUnsupportedFormat
		}
		return newLzmaReader(coder.properties, inputBytes, limit)
	case bytes.Equal(coder.method, szMethodLzma2):
		if len(coder.properties) < 1 {
			return nil, errCorruptData
		}
		dictionarySize, err := lzma2DictionarySize(coder.properties[0])
		if err != nil {
			return nil, err
		}
		return io.LimitReader(newLzma2Reader(input, dictionarySize), limit), nil
	case bytes.Equal(coder.method, szMethodDeflate):
		return io.LimitReader(flate.NewReader(input), limit), nil
	case bytes.Equal(coder.method, szMethodBzip2):
		return io.LimitReader(bzip2.NewReader(input), limit), nil
	case bytes.Equal(coder.method, szMethodX86):
		return io.LimitReader(newBcjX86Reader(input, 0), limit), nil
	}
	return nil, ErrUnsupportedFormat
}

// walk7z scans all files of a 7z archive. Files of a folder are stored consecutively in one
// compressed stream ("solid"), so they are decompressed one after another.
func (w *walker) walk7z(archivePath string, content []byte, depth int) {
	archive, err := openSevenZip(content, w.options.MaxEntrySize)
	if err != nil {
		w.skip(archivePath, classifyError(err))
		return
	}

	streamFiles := make([]szFile, 0, len(archive.files))
	for _, file := range archive.files {
		switch {
		case file.hasStream:
			streamFiles = append(streamFiles, file)
		case !file.isDir:
			// empty file, the name can still be interesting
			_ = w.processEntry(archivePath, file.name, bytes.NewReader(nil), 0, depth)
		}
	}

	fileIndex := 0
	for _, folder := range archive.streams.folders {
		if len(folder.substreamSizes) == 0 {
			continue
		}
		files := streamFiles[fileIndex:min(fileIndex+len(folder.substreamSizes), len(streamFiles))]
		fileIndex += len(files)

		folderReader, err := archive.folderReader(archive.streams, folder)
		for i, file := range files {
			if w.aborted {
				return
			}
			if err != nil {
				w.skip(archivePath+PathSeparator+file.name, classifyError(err))
				continue
			}
			size := folder.substreamSizes[i]
			entryReader := io.LimitReader(folderReader, int64(size))
			if entryErr := w.processEntry(archivePath, file.name, entryReader, int64(size), depth); entryErr != nil && !errors.Is(entryErr, ErrEntryTooLarge) {
				// the stream of the folder is broken, the following files can not be decompressed
				err = entryErr
				continue
			}
			// skip the rest of the entry if it was not read completely (too large or ignored)
			err = w.discard(entryReader)
		}
	}
}
