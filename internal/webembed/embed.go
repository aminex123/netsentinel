package webembed

import (
	"embed"
	"io/fs"
)

//go:embed dist/*
var embeddedFS embed.FS

// FS returns the embedded frontend dist filesystem.
func FS() (fs.FS, error) {
	return fs.Sub(embeddedFS, "dist")
}
