package dashboard

// GitHub App page (spec 07 §3, §4.8): status of the platform App
// credentials, the form for app id and private key (PUT /v1/github-app —
// the key travels only in the request body and is never rendered again),
// and removal. Local host only. The manifest registration of §4.8 is NOT
// built in this version; the page says so and points at the manual entry.

import (
	"net/http"
	"regexp"
)

// RegisterGitHubAppPages registers the GitHub App page (local host only).
func RegisterGitHubAppPages(s *Server) {
	s.Page("/hosts/local/github-app", "githubapp.html", githubAppPage)
	s.Action("/hosts/local/github-app/save", githubAppSave)
	s.Action("/hosts/local/github-app/remove", githubAppRemove)
}

// githubAppIDRE is the shape of a GitHub App id (numeric).
var githubAppIDRE = regexp.MustCompile(`^[0-9]{1,20}$`)

// githubAppPageData is the model of githubapp.html.
type githubAppPageData struct {
	Configured  bool
	AppID       string
	KeySet      bool
	Fingerprint string
	Err         string
}

// githubAppPage renders the status and the credential form.
func githubAppPage(w http.ResponseWriter, r *http.Request, cx *Context) (any, error) {
	d := githubAppPageData{}
	_, out, apiErr, err := callAPI(cx, http.MethodGet, "github-app", nil, nil)
	if err != nil {
		return nil, err
	}
	if apiErr != nil {
		d.Err = apiErrText(apiErr)
		return d, nil
	}
	var res struct {
		GitHubApp struct {
			AppID          any    `json:"app_id"`
			KeySet         bool   `json:"key_set"`
			KeyFingerprint string `json:"key_fingerprint"`
		} `json:"github_app"`
	}
	if !decodeJSON(out, &res) {
		d.Err = "Die Antwort der API konnte nicht gelesen werden."
		return d, nil
	}
	d.KeySet = res.GitHubApp.KeySet
	d.Fingerprint = res.GitHubApp.KeyFingerprint
	if s, ok := res.GitHubApp.AppID.(string); ok {
		d.AppID = s
	}
	d.Configured = d.AppID != "" && d.KeySet
	return d, nil
}

// githubAppSave answers the credential form (PUT /v1/github-app). The
// private key exists only in the request body: it is never echoed, never
// rendered after saving (spec 07 §7.1).
func githubAppSave(cx *Context) (string, error) {
	back := "/hosts/local/github-app"
	appID := formValue(cx, "app_id")
	key := cx.R.PostForm.Get("private_key")
	if !githubAppIDRE.MatchString(appID) {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Die App-ID muss die numerische ID der GitHub-App sein.", "")
	}
	if key == "" {
		return back, cx.Fail(http.StatusBadRequest, "invalid_request", "Der Private Key ist erforderlich (PEM, PKCS#1 oder PKCS#8).", "")
	}
	st, out, apiErr, err := callAPI(cx, http.MethodPut, "github-app", nil,
		[]byte(`{"app_id":`+jsonString(appID)+`,"private_key":`+jsonString(key)+`}`))
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	if !decodeJSON(out, &map[string]any{}) {
		return back, cx.Fail(http.StatusInternalServerError, "internal", "Die Antwort der API konnte nicht gelesen werden.", "")
	}
	cx.Flash("ok", "GitHub-App gespeichert. Installieren Sie die App auf allen Repositories („All repositories“) — neue github.com-Projekte lösen ihre Installation automatisch auf.")
	return back, nil
}

// githubAppRemove answers the removal confirmation (DELETE
// /v1/github-app). The key material never appears anywhere.
func githubAppRemove(cx *Context) (string, error) {
	back := "/hosts/local/github-app"
	st, _, apiErr, err := callAPI(cx, http.MethodDelete, "github-app", nil, nil)
	if err != nil {
		return back, err
	}
	if apiErr != nil {
		return back, cx.Fail(st, apiErr.Code, apiErrText(apiErr), "")
	}
	cx.Flash("ok", "GitHub-App-Zugangsdaten entfernt. Projekte fallen auf den Deploy-Key-Pfad zurück.")
	return back, nil
}
