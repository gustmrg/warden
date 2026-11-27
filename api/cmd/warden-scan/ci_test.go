package main

import (
	"errors"
	"testing"
)

type fakeGit struct {
	commits    map[string]bool
	mergeBases map[string]string
}

func (g fakeGit) commitExists(rev string) bool { return g.commits[rev] }

func (g fakeGit) mergeBase(a, b string) (string, bool) {
	sha, ok := g.mergeBases[a+" "+b]
	return sha, ok
}

func TestDetectRange(t *testing.T) {
	const zero = "0000000000000000000000000000000000000000"
	git := fakeGit{
		commits:    map[string]bool{"before": true, "after": true, "base": true, "head": true, "HEAD": true},
		mergeBases: map[string]string{"origin/main after": "fork", "origin/main head": "fork", "origin/main HEAD": "fork"},
	}

	githubPush := func(before string) map[string]string {
		return map[string]string{
			"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": "event.json",
			"GITHUB_REF_NAME": "feat/x", "GITHUB_SHA": "after",
			"event": `{"before":"` + before + `","after":"after","repository":{"default_branch":"main"}}`,
		}
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		full bool
		want scanRange
	}{
		{
			name: "github push",
			env:  githubPush("before"),
			want: scanRange{base: "before", head: "after", branch: "feat/x"},
		},
		{
			name: "github first push of a branch",
			env:  githubPush(zero),
			want: scanRange{base: "fork", head: "after", branch: "feat/x"},
		},
		{
			name: "github force push",
			env:  githubPush("rewritten"),
			want: scanRange{base: "fork", head: "after", branch: "feat/x"},
		},
		{
			name: "github force push on the default branch",
			env: map[string]string{
				"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": "event.json",
				"GITHUB_REF_NAME": "main", "GITHUB_SHA": "after",
				"event": `{"before":"rewritten","after":"after","repository":{"default_branch":"main"}}`,
			},
			want: scanRange{head: "after", branch: "main"},
		},
		{
			name: "github pull request",
			env: map[string]string{
				"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": "event.json",
				"GITHUB_HEAD_REF": "feat/x", "GITHUB_REF_NAME": "12/merge", "GITHUB_SHA": "merge",
				"event": `{"pull_request":{"base":{"sha":"base"},"head":{"sha":"head"}},"repository":{"default_branch":"main"}}`,
			},
			want: scanRange{base: "base", head: "head", branch: "feat/x"},
		},
		{
			name: "github onboarding run",
			env: map[string]string{
				"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_EVENT_PATH": "event.json",
				"GITHUB_REF_NAME": "main", "GITHUB_SHA": "after", "event": `{"repository":{"default_branch":"main"}}`,
			},
			want: scanRange{head: "after", branch: "main"},
		},
		{
			name: "full flag wins",
			env:  githubPush("before"),
			full: true,
			want: scanRange{head: "after", branch: "feat/x"},
		},
		{
			name: "gitlab push",
			env: map[string]string{
				"GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BEFORE_SHA": "before",
				"CI_COMMIT_SHA": "after", "CI_COMMIT_REF_NAME": "feat/x", "CI_DEFAULT_BRANCH": "main",
			},
			want: scanRange{base: "before", head: "after", branch: "feat/x"},
		},
		{
			name: "gitlab merge request pipeline",
			env: map[string]string{
				"GITLAB_CI": "true", "CI_PIPELINE_SOURCE": "merge_request_event", "CI_MERGE_REQUEST_DIFF_BASE_SHA": "base",
				"CI_COMMIT_SHA": "head", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feat/x", "CI_DEFAULT_BRANCH": "main",
			},
			want: scanRange{base: "base", head: "head", branch: "feat/x"},
		},
		{
			name: "unknown CI",
			env:  map[string]string{},
			want: scanRange{head: "HEAD"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := ciEnv{
				getenv: func(k string) string { return tc.env[k] },
				readFile: func(path string) ([]byte, error) {
					if path != "event.json" {
						return nil, errors.New("not found")
					}
					return []byte(tc.env["event"]), nil
				},
				git: git,
			}
			got := detectRange(env, tc.full)
			got.reason = ""
			if got != tc.want {
				t.Fatalf("detectRange = %+v, want %+v", got, tc.want)
			}
		})
	}
}
