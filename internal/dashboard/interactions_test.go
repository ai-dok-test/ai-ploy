package dashboard

// The interaction layer of the dashboard: the four modules of app.js that
// the redesign adds — the dropdown, the dialog, the tabs and the toast —
// and the markup they need.
//
// The tests walk the templates and check the contract where the markup is
// there: a template that does not use a widget yet is no failure, the
// checks only fire on the markup that exists. A later commit that adds the
// tabs therefore gets the tab checks for free.

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// --- a small scanner for the markup of the templates ------------------------
//
// The templates are Go templates: the actions {{...}} are not markup and a
// parser would choke on them. The scanner below finds the tags, treats the
// template actions as opaque text (a ">" inside an action does not end a
// tag) and returns the elements with their attributes and their content.

// interactionElement is one element of a template.
type interactionElement struct {
	name  string            // the tag name, lower case
	attrs map[string]string // the attributes of the open tag
	inner string            // the content between the open and the close tag
}

// interactionTemplate is one template file.
type interactionTemplate struct {
	path   string
	source string
}

// interactionVoid lists the elements without a closing tag.
var interactionVoid = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

var (
	// interactionComment removes the HTML comments.
	interactionComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	// interactionAttr finds the attributes of an open tag.
	interactionAttr = regexp.MustCompile(`([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*"([^"]*)"`)
)

// interactionTagEnd returns the offset behind the ">" that ends the tag
// starting at offset. The template actions are opaque: a ">" inside an
// action does not end the tag.
func interactionTagEnd(src string, offset int) int {
	depth := 0
	for i := offset + 1; i < len(src); {
		switch {
		case strings.HasPrefix(src[i:], "{{"):
			depth++
			i += 2
		case strings.HasPrefix(src[i:], "}}"):
			if depth > 0 {
				depth--
			}
			i += 2
		case src[i] == '>' && depth == 0:
			return i + 1
		default:
			i++
		}
	}
	return -1
}

// interactionParseTag reads the name and the attributes of a tag.
func interactionParseTag(raw string) (string, map[string]string) {
	attrs := map[string]string{}
	for _, m := range interactionAttr.FindAllStringSubmatch(raw, -1) {
		attrs[strings.ToLower(m[1])] = m[2]
	}
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(raw, "<"), ">"))
	inner = strings.TrimSuffix(inner, "/")
	name := ""
	if fields := strings.Fields(inner); len(fields) > 0 {
		name = strings.ToLower(fields[0])
	}
	return name, attrs
}

// interactionIsClose reports whether the tag closes an element.
func interactionIsClose(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw[1:]), "/")
}

// interactionIsSelfClosing reports whether the tag closes itself.
func interactionIsSelfClosing(raw string) bool {
	return strings.HasSuffix(strings.TrimSpace(raw[:len(raw)-1]), "/")
}

// interactionContent returns the content of an element and the offset
// behind its closing tag.
func interactionContent(src string, from int, name string) (string, int) {
	depth := 1
	for i := from; i < len(src); {
		j := strings.IndexByte(src[i:], '<')
		if j < 0 {
			return src[from:], len(src)
		}
		start := i + j
		end := interactionTagEnd(src, start)
		if end < 0 {
			return src[from:], len(src)
		}
		tagName, _ := interactionParseTag(src[start:end])
		if tagName == name {
			if interactionIsClose(src[start:end]) {
				depth--
				if depth == 0 {
					return src[from:start], end
				}
			} else if !interactionIsSelfClosing(src[start:end]) {
				depth++
			}
		}
		i = end
	}
	return src[from:], len(src)
}

// interactionElements returns every element of the source — the nested
// ones included.
func interactionElements(src string) []interactionElement {
	src = interactionComment.ReplaceAllString(src, "")
	var out []interactionElement
	for i := 0; i < len(src); {
		j := strings.IndexByte(src[i:], '<')
		if j < 0 {
			break
		}
		start := i + j
		end := interactionTagEnd(src, start)
		if end < 0 {
			break
		}
		raw := src[start:end]
		name, attrs := interactionParseTag(raw)
		if name == "" || strings.HasPrefix(name, "!") || strings.HasPrefix(name, "?") {
			i = end
			continue
		}
		if !interactionIsClose(raw) && !interactionIsSelfClosing(raw) && !interactionVoid[name] {
			inner, _ := interactionContent(src, end, name)
			out = append(out, interactionElement{name: name, attrs: attrs, inner: inner})
		}
		i = end
	}
	return out
}

// interactionHasClass reports whether the element carries the class.
func interactionHasClass(el interactionElement, class string) bool {
	for _, c := range strings.Fields(el.attrs["class"]) {
		if c == class {
			return true
		}
	}
	return false
}

// interactionTemplates reads every template of the dashboard.
func interactionTemplates(t *testing.T) []interactionTemplate {
	t.Helper()
	var out []interactionTemplate
	err := fs.WalkDir(templatesFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		raw, err := fs.ReadFile(templatesFS, p)
		if err != nil {
			return err
		}
		out = append(out, interactionTemplate{path: p, source: string(raw)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// --- Test 1: the script ------------------------------------------------------

// TestInteractionsScriptModules: app.js carries the four modules of the
// redesign (and the two it had), marks the document as scripted and writes
// text only — never markup.
func TestInteractionsScriptModules(t *testing.T) {
	raw, err := fs.ReadFile(assetsFS, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)

	// The four new modules and the two old ones.
	for _, want := range []string{
		"setupDropdowns", "setupDialogs", "setupTabs", "setupToasts",
		"setupMenu", "setupScrollRegions",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js misses the module %s", want)
		}
	}

	// Text only: no markup is ever written into the page.
	for _, bad := range []string{"innerHTML", "document.write"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js contains %s — the script writes text only", bad)
		}
	}
	if !strings.Contains(js, "textContent") {
		t.Error("app.js does not write textContent")
	}

	// The script marks the document as scripted — the stylesheets hide the
	// inactive tab panels only then.
	if !strings.Contains(js, `document.documentElement.classList.add("js")`) {
		t.Error(`app.js does not set the class "js" on the document element`)
	}

	// The polling contract stays as it is.
	for _, want := range []string{"data-poll", "data-poll-text", "3000"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js misses %s", want)
		}
	}

	// The scroll regions stay as they are.
	for _, want := range []string{"scrollWidth", `".table-scroll, .log-scroll"`, "data-scroll-region"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js misses %s", want)
		}
	}

	// The drawer of the narrow viewport: the button toggles the class of
	// the shell, the navigation is never hidden with the hidden attribute.
	for _, want := range []string{"aside.sidebar", "sidebar-open", "aria-expanded"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js misses %s", want)
		}
	}
	if strings.Contains(js, `nav.setAttribute("hidden"`) {
		t.Error("app.js hides the navigation — the drawer is CSS-driven")
	}

	// The drawer needs a way out: a phone has no Escape key. The script
	// therefore puts a backdrop behind the open drawer (a tap beside it
	// closes it) and the sidebar carries a close button.
	for _, want := range []string{"sidebar-close", "sidebar-backdrop"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js misses %s — the drawer has no way out on a phone", want)
		}
	}
	if !strings.Contains(js, `document.querySelector(".sidebar-close")`) {
		t.Error("app.js does not find the close button of the drawer")
	}
}

// --- Test 2: the markup contract --------------------------------------------

// TestInteractionsMarkupContract: the markup the modules need — the
// dropdown of the details element, the dialog with its class, the tabs
// that point at each other and the opener that points at its dialog.
func TestInteractionsMarkupContract(t *testing.T) {
	tpls := interactionTemplates(t)

	// The drawer of the narrow viewport carries a close button: without
	// JavaScript there is no drawer, so the button stays hidden (the
	// stylesheet shows it only with html.js).
	closeButtons := 0
	for _, tp := range tpls {
		for _, el := range interactionElements(tp.source) {
			if el.name == "button" && el.attrs["class"] == "sidebar-close" {
				closeButtons++
				if el.attrs["type"] != "button" {
					t.Errorf("%s: der Schliess-Knopf des Drawers muss type=button sein", tp.path)
				}
			}
		}
	}
	if closeButtons != 1 {
		t.Errorf("%d Schliess-Knopf fuer den Drawer, want 1", closeButtons)
	}

	// The inventory of all templates: a target may live in another file
	// (a partial).
	dialogIDs := map[string]bool{}
	tabIDs := map[string]bool{}
	panelIDs := map[string]bool{}
	for _, tp := range tpls {
		for _, el := range interactionElements(tp.source) {
			id := el.attrs["id"]
			if id == "" {
				continue
			}
			switch el.attrs["role"] {
			case "tab":
				tabIDs[id] = true
			case "tabpanel":
				panelIDs[id] = true
			}
			if el.name == "dialog" {
				dialogIDs[id] = true
			}
		}
	}

	for _, tp := range tpls {
		for _, el := range interactionElements(tp.source) {
			// 1. The dropdown: <details class="menu"> with a
			//    <summary class="menu-trigger"> and a .menu-items panel.
			if el.name == "details" && interactionHasClass(el, "menu") {
				trigger, panel := false, false
				for _, sub := range interactionElements(el.inner) {
					if sub.name == "summary" && interactionHasClass(sub, "menu-trigger") {
						trigger = true
					}
					if sub.name == "div" && interactionHasClass(sub, "menu-items") {
						panel = true
					}
				}
				if !trigger {
					t.Errorf("%s: a <details class=menu> without a <summary class=menu-trigger>", tp.path)
				}
				if !panel {
					t.Errorf("%s: a <details class=menu> without a .menu-items panel", tp.path)
				}
			}

			// 2. The dialog: a native <dialog class="dialog">.
			if el.name == "dialog" && !interactionHasClass(el, "dialog") {
				t.Errorf("%s: a <dialog> without the class dialog", tp.path)
			}

			// 3. The opener of a dialog points at an existing dialog.
			if target := el.attrs["data-dialog-open"]; target != "" && !dialogIDs[target] {
				t.Errorf("%s: data-dialog-open=%q points at no <dialog>", tp.path, target)
			}

			// 4. The tablist with its tabs.
			if interactionHasClass(el, "tablist") {
				if el.attrs["role"] != "tablist" {
					t.Errorf("%s: a .tablist without role=tablist", tp.path)
				}
				tabs := 0
				for _, sub := range interactionElements(el.inner) {
					if sub.attrs["role"] != "tab" {
						continue
					}
					tabs++
					if sub.attrs["aria-selected"] == "" {
						t.Errorf("%s: a tab without aria-selected", tp.path)
					}
					ctrl := sub.attrs["aria-controls"]
					if ctrl == "" {
						t.Errorf("%s: a tab without aria-controls", tp.path)
						continue
					}
					if !panelIDs[ctrl] {
						t.Errorf("%s: aria-controls=%q points at no tabpanel", tp.path, ctrl)
					}
				}
				if tabs == 0 {
					t.Errorf("%s: a .tablist without a tab", tp.path)
				}
			}

			// 5. The panel points at its tab.
			if el.attrs["role"] == "tabpanel" {
				labelled := el.attrs["aria-labelledby"]
				if labelled == "" {
					t.Errorf("%s: a tabpanel without aria-labelledby", tp.path)
					continue
				}
				if !tabIDs[labelled] {
					t.Errorf("%s: aria-labelledby=%q points at no tab", tp.path, labelled)
				}
			}
		}
	}
}

// --- Test 3: the no-JavaScript fallback --------------------------------------

// TestInteractionsNoJavaScriptFallback: the page works without JavaScript —
// a menu is a details element (it opens natively) and a destructive dialog
// has a <noscript> fallback with the same form in the same template.
func TestInteractionsNoJavaScriptFallback(t *testing.T) {
	for _, tp := range interactionTemplates(t) {
		dialogs, destructive := 0, false
		for _, el := range interactionElements(tp.source) {
			// 1. Every menu is a <details> element — a JS-only widget
			//    would be unreachable without JavaScript.
			if interactionHasClass(el, "menu") && el.name != "details" {
				t.Errorf("%s: the class menu is on a <%s> — a menu is a <details>", tp.path, el.name)
			}
			// 2. A destructive dialog needs the fallback of the template.
			if el.name != "dialog" {
				continue
			}
			dialogs++
			if strings.Contains(el.inner, `class="danger"`) || strings.Contains(el.inner, `name="confirm"`) {
				destructive = true
			}
		}
		if dialogs == 0 {
			continue // a template without a dialog needs no fallback
		}
		if destructive && !strings.Contains(tp.source, "<noscript") {
			t.Errorf("%s: a destructive dialog without a <noscript> fallback", tp.path)
		}
	}
}

// --- Test 4: the stylesheet --------------------------------------------------

// TestInteractionsTabsCSS: the stylesheets hide the inactive tab panels
// only when the script marked the document with the class "js".
//
// components.css is written by the parallel CSS lane: when it is not
// embedded yet the check is skipped (the file lands with the next commit).
func TestInteractionsTabsCSS(t *testing.T) {
	raw, err := fs.ReadFile(assetsFS, "assets/components.css")
	if err != nil {
		t.Skipf("assets/components.css is not embedded yet: %v", err)
	}
	css := string(raw)
	for _, want := range []string{
		"html.js .tabpanel",
		`html.js .tabpanel[data-active="true"]`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("components.css misses %s", want)
		}
	}
}
