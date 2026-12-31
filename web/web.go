// Package web holds the pages and what they load.
package web

import (
	"embed"
	"io/fs"
	"path"
	"strings"
)

//go:embed public fonts
var files embed.FS

// File is served under its path.
type File struct {
	Type string
	Data []byte
}

var types = map[string]string{
	".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
}

// Files returns everything by the path it is served under. The page itself is "/".
func Files() map[string]File {
	out := map[string]File{}
	err := fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := files.ReadFile(name)
		at := "/" + strings.TrimPrefix(name, "public/")
		if at == "/index.html" {
			at = "/"
		}
		out[at] = File{types[path.Ext(name)], data}
		return err
	})
	if err != nil {
		panic(err) // the files are part of the program
	}
	return out
}
