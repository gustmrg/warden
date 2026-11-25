package sbom

import "testing"

func TestParsePURL(t *testing.T) {
	tests := []struct {
		raw  string
		want ParsedPURL
	}{
		{
			raw: "pkg:npm/lodash@4.17.20",
			want: ParsedPURL{
				PURL:      "pkg:npm/lodash@4.17.20",
				Ecosystem: "npm",
				Name:      "lodash",
				Version:   "4.17.20",
			},
		},
		{
			raw: "pkg:pypi/Django_Rest_Framework@3.14.0",
			want: ParsedPURL{
				PURL:      "pkg:pypi/Django_Rest_Framework@3.14.0",
				Ecosystem: "PyPI",
				Name:      "django-rest-framework",
				Version:   "3.14.0",
			},
		},
		{
			raw: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
			want: ParsedPURL{
				PURL:      "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
				Ecosystem: "Maven",
				Name:      "org.apache.logging.log4j:log4j-core",
				Version:   "2.14.1",
			},
		},
	}

	for _, tc := range tests {
		got, ok := ParsePURL(tc.raw)
		if !ok {
			t.Fatalf("ParsePURL(%q) returned false", tc.raw)
		}
		if got != tc.want {
			t.Fatalf("ParsePURL(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
}

func TestParseCycloneDXGraph(t *testing.T) {
	raw := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": { "component": { "type": "application", "bom-ref": "root", "name": "my-app" } },
		"components": [
			{
				"type": "library",
				"bom-ref": "express",
				"name": "express",
				"version": "4.18.2",
				"purl": "pkg:npm/express@4.18.2",
				"properties": [{ "name": "aquasecurity:trivy:FilePath", "value": "package-lock.json" }]
			},
			{
				"type": "library",
				"bom-ref": "qs",
				"name": "qs",
				"version": "6.11.0",
				"purl": "pkg:npm/qs@6.11.0",
				"properties": [{ "name": "aquasecurity:trivy:FilePath", "value": "package-lock.json" }]
			},
			{
				"type": "library",
				"bom-ref": "vitest",
				"name": "vitest",
				"version": "1.0.0",
				"purl": "pkg:npm/vitest@1.0.0",
				"scope": "optional",
				"properties": [{ "name": "aquasecurity:trivy:Dev", "value": "true" }]
			}
		],
		"dependencies": [
			{ "ref": "root", "dependsOn": ["express", "vitest"] },
			{ "ref": "express", "dependsOn": ["qs"] }
		]
	}`)

	format, parsed, err := ParseInventory(raw)
	if err != nil {
		t.Fatalf("ParseInventory: %v", err)
	}
	if format != FormatCycloneDX {
		t.Fatalf("format = %q, want %q", format, FormatCycloneDX)
	}
	if len(parsed) != 3 {
		t.Fatalf("len(parsed) = %d, want 3", len(parsed))
	}

	byName := make(map[string]Component)
	for _, c := range parsed {
		byName[c.Name] = c
	}

	express := byName["express"]
	if !express.IsDirect || express.IsDev || express.IntroducedBy != nil {
		t.Fatalf("unexpected express: %+v", express)
	}

	qs := byName["qs"]
	if qs.IsDirect || qs.IntroducedBy == nil || *qs.IntroducedBy != "express" {
		t.Fatalf("unexpected qs: %+v", qs)
	}

	vitest := byName["vitest"]
	if !vitest.IsDirect || !vitest.IsDev {
		t.Fatalf("unexpected vitest: %+v", vitest)
	}
}

func TestParseTrivyReport(t *testing.T) {
	raw := []byte(`{
		"SchemaVersion": 2,
		"Results": [{
			"Target": "package-lock.json",
			"Packages": [
				{ "ID": "root", "Name": "app", "Relationship": "root" },
				{ "ID": "express@4.18.2", "Name": "express", "Version": "4.18.2", "Relationship": "direct", "Identifier": { "PURL": "pkg:npm/express@4.18.2" }, "DependsOn": ["qs@6.11.0"] },
				{ "ID": "qs@6.11.0", "Name": "qs", "Version": "6.11.0", "Relationship": "indirect", "Identifier": { "PURL": "pkg:npm/qs@6.11.0" } },
				{ "ID": "vitest@1.0.0", "Name": "vitest", "Version": "1.0.0", "Dev": true, "Relationship": "direct", "Identifier": { "PURL": "pkg:npm/vitest@1.0.0" } }
			]
		}]
	}`)

	format, parsed, err := ParseInventory(raw)
	if err != nil {
		t.Fatalf("ParseInventory: %v", err)
	}
	if format != FormatTrivyJSON {
		t.Fatalf("format = %q, want %q", format, FormatTrivyJSON)
	}
	if len(parsed) != 3 {
		t.Fatalf("len(parsed) = %d, want 3", len(parsed))
	}
	byName := make(map[string]Component)
	for _, c := range parsed {
		byName[c.Name] = c
	}
	if byName["qs"].IsDirect || byName["qs"].IntroducedBy == nil || *byName["qs"].IntroducedBy != "express" {
		t.Fatalf("unexpected qs: %+v", byName["qs"])
	}
	if !byName["vitest"].IsDev || !byName["vitest"].IsDirect {
		t.Fatalf("unexpected vitest: %+v", byName["vitest"])
	}
}

func TestMatchesPrivatePattern(t *testing.T) {
	patterns := []string{"@cliente-banco/*", "Empresa.*"}
	if !MatchesPrivatePattern("@cliente-banco/auth", patterns) {
		t.Fatal("expected @cliente-banco/auth to match")
	}
	if !MatchesPrivatePattern("Empresa.Core", patterns) {
		t.Fatal("expected Empresa.Core to match")
	}
	if MatchesPrivatePattern("lodash", patterns) {
		t.Fatal("expected lodash not to match")
	}
}
