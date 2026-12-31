package feeds

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// No real list comes near these sizes; a crafted file must not fill the memory. The EPSS list has some 350,000
// entries in 15 MB, the KEV list 1,600.
const (
	mostExploited = 100_000
	mostColumns   = 100
	mostChances   = 2_000_000
)

var (
	largest    = 200_000_000 // bytes unpacked, for all files of an upload together
	largestKEV = 20_000_000  // the real one has less than 2 MB

	errTooLarge = errors.New("The unpacked file is too large")
	errDamaged  = errors.New("The file is damaged")
	errZip      = errors.New("The zip file is damaged")

	listFile = regexp.MustCompile(`(?i)\.(json|csv|gz)$`)
	kevCSV   = regexp.MustCompile(`^"?cveID"?,`)
	epssCSV  = regexp.MustCompile(`^#|^cve,`)
)

// plain unpacks gzip and leaves out the mark some editors put in front of a text.
func plain(content []byte) ([]byte, error) {
	if bytes.HasPrefix(content, []byte{0x1f, 0x8b}) {
		r, err := gzip.NewReader(bytes.NewReader(content))
		if err == nil {
			content, err = limited(r, largest)
		}
		if err == errTooLarge {
			return nil, err
		}
		if err != nil {
			return nil, errDamaged
		}
	}
	if !utf8.Valid(content) {
		content = bytes.ToValidUTF8(content, []byte("\ufffd"))
	}
	return bytes.TrimPrefix(content, []byte("\ufeff")), nil
}

// ReadUpload reads an uploaded file: any of the lists, plain or gzip, or a zip with some of them. The content decides, not
// the name.
func ReadUpload(content []byte, from string) ([]*Part, error) {
	files := [][]byte{content}
	if len(content) > 22 && bytes.HasPrefix(content, []byte("PK\x03\x04")) {
		var err error
		if files, err = unzip(content); err != nil {
			return nil, err
		}
	}
	total := 0
	for i := range files {
		var err error
		if files[i], err = plain(files[i]); err != nil {
			return nil, err
		}
		if total += len(files[i]); total > largest {
			return nil, errTooLarge
		}
	}
	var parts []*Part
	for _, file := range files {
		p, err := recognize(file)
		if err != nil {
			return nil, err
		}
		parts = append(parts, p.read(from))
	}
	return parts, nil
}

func recognize(content []byte) (*Part, error) {
	begin := strings.TrimLeftFunc(string(content[:min(300, len(content))]), func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
	switch {
	case strings.HasPrefix(begin, "<"):
		return nil, errors.New("This is a web page, not a feed. The download was probably blocked: open the file to see why")
	case strings.HasPrefix(begin, "["):
		return parseEU(content)
	case strings.HasPrefix(begin, "{") || kevCSV.MatchString(begin):
		p, err := parseKEV(content)
		// The only error with another one inside is broken JSON.
		if errors.Unwrap(err) != nil {
			return nil, errPartial
		}
		return p, err
	case epssCSV.MatchString(begin):
		return parseEPSS(content)
	}
	return nil, errors.New("This is neither a list of exploited vulnerabilities nor the EPSS scores")
}

// unzip returns the files in a zip archive that can hold a list.
func unzip(content []byte) (files [][]byte, err error) {
	archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return nil, errZip
	}
	left := largest
	for _, f := range archive.File {
		if !listFile.MatchString(f.Name) || strings.HasPrefix(f.Name, "__MACOSX/") {
			continue
		}
		switch {
		case f.Flags&1 != 0:
			return nil, errors.New("The zip file has a password")
		case len(files) == 5:
			return nil, errors.New("The zip file holds too many files")
		case f.Method != zip.Store && f.Method != zip.Deflate:
			return nil, errors.New("The zip file uses an unknown compression")
		}
		file, err := unpack(f, left)
		if err != nil {
			return nil, err
		}
		left -= len(file)
		files = append(files, file)
	}
	if len(files) == 0 {
		return nil, errors.New("The zip file holds neither a list of exploited vulnerabilities nor the EPSS scores")
	}
	return files, nil
}

func unpack(f *zip.File, most int) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, errZip
	}
	defer r.Close()
	content, err := limited(r, most)
	switch {
	case errors.Is(err, zip.ErrChecksum):
		return nil, errZip
	case err != nil && err != errTooLarge:
		return nil, errDamaged
	}
	return content, err
}
