package main

import (
	"encoding/json"
	"strings"
)

// scanRange is the commit range to scan. An empty base means the whole history.
type scanRange struct {
	base   string
	head   string
	branch string
	reason string
}

type gitRepo interface {
	commitExists(rev string) bool
	mergeBase(a, b string) (string, bool)
}

type ciEnv struct {
	getenv   func(string) string
	readFile func(string) ([]byte, error)
	git      gitRepo
}

// detectRange limits the scan to the commits a CI event introduced. The first
// push of a branch, force pushes and unknown events fall back to the commits
// not yet on the default branch, or to the whole history.
func detectRange(env ciEnv, full bool) scanRange {
	var r scanRange
	var defaultBranch string

	switch {
	case env.getenv("GITHUB_ACTIONS") == "true":
		r, defaultBranch = githubRange(env)
	case env.getenv("GITLAB_CI") == "true":
		r, defaultBranch = gitlabRange(env)
	default:
		r.reason = "CI não reconhecido"
	}
	if r.head == "" {
		r.head = "HEAD"
	}

	if full {
		return scanRange{head: r.head, branch: r.branch, reason: "varredura completa solicitada"}
	}
	if r.base != "" && !isZeroSHA(r.base) && env.git.commitExists(r.base) && env.git.commitExists(r.head) {
		return r
	}
	if defaultBranch != "" && r.branch != defaultBranch {
		if base, ok := env.git.mergeBase("origin/"+defaultBranch, r.head); ok {
			return scanRange{base: base, head: r.head, branch: r.branch, reason: "commits fora de " + defaultBranch}
		}
	}
	reason := "histórico completo"
	if r.reason != "" {
		reason += " (" + r.reason + ")"
	}
	return scanRange{head: r.head, branch: r.branch, reason: reason}
}

func githubRange(env ciEnv) (scanRange, string) {
	var event struct {
		Before     string `json:"before"`
		After      string `json:"after"`
		Repository struct {
			DefaultBranch string `json:"default_branch"`
		} `json:"repository"`
		PullRequest *struct {
			Base struct {
				SHA string `json:"sha"`
			} `json:"base"`
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	if path := env.getenv("GITHUB_EVENT_PATH"); path != "" {
		if raw, err := env.readFile(path); err == nil {
			_ = json.Unmarshal(raw, &event)
		}
	}

	r := scanRange{head: env.getenv("GITHUB_SHA"), branch: env.getenv("GITHUB_HEAD_REF")}
	if r.branch == "" {
		r.branch = env.getenv("GITHUB_REF_NAME")
	}
	switch name := env.getenv("GITHUB_EVENT_NAME"); name {
	case "push":
		r.base = event.Before
		if event.After != "" {
			r.head = event.After
		}
	case "pull_request", "pull_request_target":
		if event.PullRequest != nil {
			r.base = event.PullRequest.Base.SHA
			r.head = event.PullRequest.Head.SHA
		}
	default:
		r.reason = "evento " + name
	}
	return r, event.Repository.DefaultBranch
}

func gitlabRange(env ciEnv) (scanRange, string) {
	r := scanRange{head: env.getenv("CI_COMMIT_SHA"), branch: env.getenv("CI_COMMIT_REF_NAME")}
	switch source := env.getenv("CI_PIPELINE_SOURCE"); source {
	case "push":
		r.base = env.getenv("CI_COMMIT_BEFORE_SHA")
	case "merge_request_event":
		r.base = env.getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA")
		r.branch = env.getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")
	default:
		r.reason = "pipeline " + source
	}
	return r, env.getenv("CI_DEFAULT_BRANCH")
}

func isZeroSHA(sha string) bool {
	return strings.Trim(sha, "0") == ""
}
