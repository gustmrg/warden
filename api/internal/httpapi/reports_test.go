package httpapi

import "testing"

func TestSlugify(t *testing.T) {
	for in, want := range map[string]string{
		"Banco Ágil":           "banco-agil",
		"Cooperativa São João": "cooperativa-sao-joao",
		"All clients":          "all-clients",
		"  --  ":               "report",
	} {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
	}
}
