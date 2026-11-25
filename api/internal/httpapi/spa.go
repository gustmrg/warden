package httpapi

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// spaHandler serve arquivos estáticos de webDistDir e faz fallback para index.html
// em requisições GET fora de /api/.
func spaHandler(webDistDir string) http.Handler {
	absRoot, err := filepath.Abs(webDistDir)
	if err != nil {
		absRoot = webDistDir
	}
	fileServer := http.FileServer(http.Dir(absRoot))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
			writeError(w, http.StatusNotFound, "Not found")
			return
		}

		cleanPath := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		if cleanPath == "." {
			cleanPath = "index.html"
		}
		candidate := filepath.Join(absRoot, cleanPath)
		if rel, err := filepath.Rel(absRoot, candidate); err == nil && !strings.HasPrefix(rel, "..") {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.ServeFile(w, r, filepath.Join(absRoot, "index.html"))
			return
		}
		writeError(w, http.StatusNotFound, "Not found")
	})
}
