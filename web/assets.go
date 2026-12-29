// Package web embeds the standalone design preview.
package web

import (
	"embed"
	"net/http"
)

//go:embed index.html tower.css
var assets embed.FS

func Preview() http.Handler {
	return http.FileServerFS(assets)
}
