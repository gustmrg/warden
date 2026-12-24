package issuetracker

import "testing"

func TestExtractIssueKey(t *testing.T) {
	cases := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"ASZ-123", "ASZ-123", true},
		{"  swe-421  ", "SWE-421", true},
		{"https://acme.atlassian.net/browse/ASZ-98", "ASZ-98", true},
		{"https://acme.atlassian.net/browse/asf-12?focusedCommentId=5", "ASF-12", true},
		{"https://acme.atlassian.net/jira/software/projects/ASZ/boards/4?selectedIssue=ASZ-77", "ASZ-77", true},
		{"https://linear.app/gustavomrg/issue/SWE-433/w04a-conectar-jira", "SWE-433", true},
		{"https://linear.app/team/issue/eng-9", "ENG-9", true},
		{"", "", false},
		{"not a key", "", false},
		{"https://acme.atlassian.net/projects/ASZ", "", false},
		{"javascript:alert(1)", "", false},
	}
	for _, tc := range cases {
		got, ok := ExtractIssueKey(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("ExtractIssueKey(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}
