package pull

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	githubShorthandRe = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)
	httpsURLRe        = regexp.MustCompile(`^https://[^\s/]+/\S+$`)
)

// ResolveRepoURL converte "owner/repo" em URL do GitHub e aceita URLs https válidas.
func ResolveRepoURL(repoRef *string) (string, bool) {
	if repoRef == nil {
		return "", false
	}
	ref := strings.TrimSpace(*repoRef)
	if ref == "" {
		return "", false
	}
	if githubShorthandRe.MatchString(ref) {
		return "https://github.com/" + ref, true
	}
	if httpsURLRe.MatchString(ref) {
		return ref, true
	}
	return "", false
}

// githubTokenForURL só libera o GITHUB_TOKEN para github.com, evitando vazamento para outros hosts.
func githubTokenForURL(rawURL, token string) string {
	if token == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if u.Hostname() == "github.com" {
		return token
	}
	return ""
}
