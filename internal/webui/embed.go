// Package webui embeds the console, node panel and their shared assets.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed static
var assets embed.FS
var aliases = map[string]string{
	"client.html":   "node/client.html",
	"operations.js": "console/operations.js",
	"favicon.svg":   "shared/favicon.svg",
	"style.css":     "shared/style.css",
	"cluster.js":    "console/cluster.js",
	"index.html":    "console/index.html",
	"app.js":        "console/app.js",
	"client.css":    "node/client.css",
	"peers.js":      "console/peers.js",
	"client.js":     "node/client.js",
	"ingresses.js":  "shared/ingresses.js"}

type files struct{}

func (files) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if alias, ok := aliases[name]; ok {
		name = alias
	}
	if name == "." {
		return assets.Open("static")
	}
	return assets.Open("static/" + name)
}

// Files preserves historical root asset URLs while serving the organized paths.
func Files() fs.FS { return files{} }
