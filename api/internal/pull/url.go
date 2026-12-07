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

// ResolveRepoURL turns "owner/repo" into a GitHub URL and accepts valid https URLs.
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

// githubTokenForURL only releases GITHUB_TOKEN for github.com so it never leaks to other hosts.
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

// githubRepoName returns the repository name of a github.com URL, which is how installation
// tokens are scoped to a single repository.
func githubRepoName(rawURL string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() != "github.com" {
		return "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || parts[1] == "" {
		return "", false
	}
	return strings.TrimSuffix(parts[1], ".git"), true
}
