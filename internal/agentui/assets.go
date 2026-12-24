package agentui

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
)

// The pages and the stylesheet of the gate. They are embedded: the binary
// carries them, the host needs no file for the sign-in.
//
//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets/gate.css
var assetFS embed.FS

// loadTemplates parses the pages of the gate. Every page is a complete
// document: the gate shares no layout with the dashboard.
func loadTemplates() (map[string]*template.Template, error) {
	entries, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	sets := map[string]*template.Template{}
	for _, name := range entries {
		b, err := templateFS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		t, err := template.New("gate").Parse(string(b))
		if err != nil {
			return nil, fmt.Errorf("gate template %s: %w", name, err)
		}
		sets[baseName(name)] = t
	}
	return sets, nil
}

// gateCSS returns the stylesheet of the gate.
func gateCSS() ([]byte, error) {
	return assetFS.ReadFile("assets/gate.css")
}

// baseName returns the file name of a path.
func baseName(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}
