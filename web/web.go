// Package web embeds the compiled web interface and serves it over HTTP (specs/011).
//
// The interface is built by `npm run build` into web/dist, which is not versioned. When
// web/dist does not exist, the package still compiles and serves a page that explains how
// to build the interface. An empty web/dist folder breaks compilation: build the interface
// or delete the folder.
package web

import (
	"embed"
	"io/fs"
)

// The pattern matches web/dist, when it exists, and web/dist-missing, which always exists.
// A plain "dist" would not compile without web/dist. The "all:" prefix keeps files whose
// names start with "_" or ".", which the build may produce. TestEmbeddedRoots fails if
// any other entry of web/ starts with "dist" and would be embedded too.
//
//go:embed all:dist*
var embedded embed.FS

const (
	builtDir   = "dist"
	missingDir = "dist-missing"
)

// Built reports whether the compiled interface is embedded in the binary.
func Built() bool {
	return built(embedded)
}

func built(fsys fs.FS) bool {
	info, err := fs.Stat(fsys, builtDir+"/index.html")
	return err == nil && !info.IsDir()
}

// FS returns the files of the interface, with index.html at the root: the compiled
// interface when it is embedded, or otherwise the page that explains how to build it.
func FS() fs.FS {
	return root(embedded)
}

func root(fsys fs.FS) fs.FS {
	dir := missingDir
	if built(fsys) {
		dir = builtDir
	}
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		// fs.Sub fails only for an invalid path, and both names are valid.
		panic(err)
	}
	return sub
}
