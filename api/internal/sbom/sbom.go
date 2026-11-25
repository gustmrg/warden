package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type Format string

const (
	FormatCycloneDX Format = "cyclonedx"
	FormatTrivyJSON Format = "trivy-json"
)

type Component struct {
	PURL         string
	Ecosystem    string
	Name         string
	Version      string
	IsDirect     bool
	IsDev        bool
	ManifestPath string
	IntroducedBy *string
}

type ParsedPURL struct {
	PURL      string
	Ecosystem string
	Name      string
	Version   string
}

var purlTypeToEcosystem = map[string]string{
	"npm":       "npm",
	"nuget":     "NuGet",
	"pypi":      "PyPI",
	"golang":    "Go",
	"maven":     "Maven",
	"cargo":     "crates.io",
	"composer":  "Packagist",
	"gem":       "RubyGems",
	"pub":       "Pub",
	"hex":       "Hex",
	"cocoapods": "CocoaPods",
	"swift":     "SwiftURL",
}

var pypiSepRe = regexp.MustCompile(`[-_.]+`)

// ParsePURL analisa um Package URL (pkg:type/namespace/name@version?qualifiers#subpath).
func ParsePURL(rawPURL string) (ParsedPURL, bool) {
	withoutFragment := rawPURL
	if idx := strings.IndexByte(withoutFragment, '#'); idx >= 0 {
		withoutFragment = withoutFragment[:idx]
	}
	withoutQuery := withoutFragment
	if idx := strings.IndexByte(withoutQuery, '?'); idx >= 0 {
		withoutQuery = withoutQuery[:idx]
	}
	if !strings.HasPrefix(withoutQuery, "pkg:") {
		return ParsedPURL{}, false
	}

	body := withoutQuery[4:]
	atIdx := strings.LastIndexByte(body, '@')
	if atIdx <= 0 {
		return ParsedPURL{}, false
	}

	pathPart := body[:atIdx]
	version, err := url.PathUnescape(body[atIdx+1:])
	if err != nil || version == "" {
		return ParsedPURL{}, false
	}

	slashIdx := strings.IndexByte(pathPart, '/')
	if slashIdx <= 0 {
		return ParsedPURL{}, false
	}

	pkgType := strings.ToLower(pathPart[:slashIdx])
	rawName, err := url.PathUnescape(pathPart[slashIdx+1:])
	if err != nil || rawName == "" {
		return ParsedPURL{}, false
	}

	ecosystem, ok := purlTypeToEcosystem[pkgType]
	if !ok {
		ecosystem = pkgType
	}

	name := rawName
	switch pkgType {
	case "pypi":
		name = pypiSepRe.ReplaceAllString(strings.ToLower(rawName), "-")
	case "maven":
		name = strings.Replace(rawName, "/", ":", 1)
	}

	return ParsedPURL{
		PURL:      fmt.Sprintf("pkg:%s/%s@%s", pkgType, rawName, version),
		Ecosystem: ecosystem,
		Name:      name,
		Version:   version,
	}, true
}

// MatchesPrivatePattern verifica se o pacote casa com algum glob simples (ex.: "@minha-org/*", "Empresa.*").
func MatchesPrivatePattern(packageName string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	lower := strings.ToLower(packageName)
	for _, raw := range patterns {
		pattern := strings.ToLower(strings.TrimSpace(raw))
		if pattern == "" {
			continue
		}
		escaped := regexp.QuoteMeta(pattern)
		escaped = strings.ReplaceAll(escaped, `\*`, `.*`)
		re, err := regexp.Compile("^" + escaped + "$")
		if err != nil {
			continue
		}
		if re.MatchString(lower) {
			return true
		}
	}
	return false
}

// HashComponents gera o SHA-256 canônico dos componentes normalizados para deduplicação de snapshots.
func HashComponents(components []Component) string {
	type tuple []any
	rows := make([]Component, len(components))
	copy(rows, components)
	sort.Slice(rows, func(i, j int) bool {
		ki := rows[i].PURL + "::" + rows[i].ManifestPath
		kj := rows[j].PURL + "::" + rows[j].ManifestPath
		return ki < kj
	})

	payload := make([]tuple, 0, len(rows))
	for _, c := range rows {
		var intro any
		if c.IntroducedBy != nil {
			intro = *c.IntroducedBy
		}
		payload = append(payload, tuple{c.PURL, c.ManifestPath, c.IsDirect, c.IsDev, intro})
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func addComponent(results map[string]*Component, order *[]string, comp Component) {
	dedupKey := comp.PURL + "::" + comp.ManifestPath
	existing, ok := results[dedupKey]
	if !ok {
		c := comp
		results[dedupKey] = &c
		*order = append(*order, dedupKey)
		return
	}
	// Se aparecer em prod e dev no mesmo manifest, considera produção (conservador)
	existing.IsDev = existing.IsDev && comp.IsDev
	existing.IsDirect = existing.IsDirect || comp.IsDirect
	if existing.IsDirect {
		existing.IntroducedBy = nil
	}
}

// --- CycloneDX JSON ---

type cycloneProperty struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

type cycloneComponent struct {
	Type       string            `json:"type"`
	BomRef     string            `json:"bom-ref"`
	Group      string            `json:"group"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	PURL       string            `json:"purl"`
	Scope      string            `json:"scope"`
	Properties []cycloneProperty `json:"properties"`
}

type cycloneDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type CycloneDXBOM struct {
	BomFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    *struct {
		Component *cycloneComponent `json:"component"`
	} `json:"metadata"`
	Components   []cycloneComponent  `json:"components"`
	Dependencies []cycloneDependency `json:"dependencies"`
}

func ParseCycloneDX(bom CycloneDXBOM) []Component {
	compByRef := make(map[string]cycloneComponent, len(bom.Components))
	for _, c := range bom.Components {
		if c.BomRef != "" {
			compByRef[c.BomRef] = c
		}
	}

	rootRefs := make(map[string]struct{})
	if bom.Metadata != nil && bom.Metadata.Component != nil && bom.Metadata.Component.BomRef != "" {
		rootRefs[bom.Metadata.Component.BomRef] = struct{}{}
	}
	for _, c := range bom.Components {
		if c.BomRef != "" && (c.Type == "application" || c.Type == "file") {
			rootRefs[c.BomRef] = struct{}{}
		}
	}

	childrenOf := make(map[string][]string, len(bom.Dependencies))
	for _, dep := range bom.Dependencies {
		childrenOf[dep.Ref] = dep.DependsOn
	}

	// O Trivy representa o módulo principal do Go (go.mod) como library sem versão pendurada no manifest.
	pendingRoots := make([]string, 0, len(rootRefs))
	for ref := range rootRefs {
		pendingRoots = append(pendingRoots, ref)
	}
	for len(pendingRoots) > 0 {
		root := pendingRoots[len(pendingRoots)-1]
		pendingRoots = pendingRoots[:len(pendingRoots)-1]
		for _, child := range childrenOf[root] {
			if _, isRoot := rootRefs[child]; isRoot {
				continue
			}
			if comp, ok := compByRef[child]; ok && comp.Version != "" {
				continue
			}
			rootRefs[child] = struct{}{}
			pendingRoots = append(pendingRoots, child)
		}
	}

	type queueItem struct {
		ref           string
		topDirectName string
	}
	directRefs := make(map[string]struct{})
	introducedByRef := make(map[string]string)
	queue := make([]queueItem, 0)

	// Ordena raízes para determinismo
	sortedRoots := make([]string, 0, len(rootRefs))
	for r := range rootRefs {
		sortedRoots = append(sortedRoots, r)
	}
	sort.Strings(sortedRoots)

	for _, root := range sortedRoots {
		for _, child := range childrenOf[root] {
			if _, isRoot := rootRefs[child]; isRoot {
				continue
			}
			directRefs[child] = struct{}{}
			label := child
			if comp, ok := compByRef[child]; ok {
				if comp.Group != "" {
					label = comp.Group + "/" + comp.Name
				} else {
					label = comp.Name
				}
			}
			queue = append(queue, queueItem{ref: child, topDirectName: label})
		}
	}

	visited := make(map[string]struct{}, len(directRefs))
	for ref := range directRefs {
		visited[ref] = struct{}{}
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, next := range childrenOf[current.ref] {
			if _, seen := visited[next]; seen {
				continue
			}
			if _, isRoot := rootRefs[next]; isRoot {
				continue
			}
			visited[next] = struct{}{}
			introducedByRef[next] = current.topDirectName
			queue = append(queue, queueItem{ref: next, topDirectName: current.topDirectName})
		}
	}

	hasGraph := len(directRefs) > 0
	results := make(map[string]*Component)
	order := make([]string, 0, len(bom.Components))

	for _, c := range bom.Components {
		if c.Type != "" && c.Type != "library" && c.Type != "framework" {
			continue
		}
		if c.PURL == "" {
			continue
		}
		parsed, ok := ParsePURL(c.PURL)
		if !ok {
			continue
		}

		props := make(map[string]string, len(c.Properties))
		for _, p := range c.Properties {
			if p.Value != nil {
				props[p.Name] = *p.Value
			}
		}

		isDev := c.Scope == "optional" ||
			c.Scope == "excluded" ||
			props["aquasecurity:trivy:Dev"] == "true" ||
			props["cdx:npm:package:development"] == "true"

		manifestPath := props["aquasecurity:trivy:FilePath"]
		if manifestPath == "" {
			manifestPath = props["syft:location:0:path"]
		}

		isDirect := true
		if hasGraph {
			if c.BomRef != "" {
				_, isDirect = directRefs[c.BomRef]
			} else {
				isDirect = false
			}
		}

		var introducedBy *string
		if !isDirect && c.BomRef != "" {
			if intro, ok := introducedByRef[c.BomRef]; ok {
				v := intro
				introducedBy = &v
			}
		}

		addComponent(results, &order, Component{
			PURL:         parsed.PURL,
			Ecosystem:    parsed.Ecosystem,
			Name:         parsed.Name,
			Version:      parsed.Version,
			IsDirect:     isDirect,
			IsDev:        isDev,
			ManifestPath: manifestPath,
			IntroducedBy: introducedBy,
		})
	}

	out := make([]Component, 0, len(order))
	for _, k := range order {
		out = append(out, *results[k])
	}
	return out
}

// --- Trivy JSON ---

type trivyPackage struct {
	ID         string `json:"ID"`
	Name       string `json:"Name"`
	Version    string `json:"Version"`
	Identifier *struct {
		PURL string `json:"PURL"`
	} `json:"Identifier"`
	Dev          *bool    `json:"Dev"`
	Relationship string   `json:"Relationship"`
	DependsOn    []string `json:"DependsOn"`
}

type TrivyReport struct {
	SchemaVersion *int   `json:"SchemaVersion"`
	ArtifactType  string `json:"ArtifactType"`
	Results       []struct {
		Target   string         `json:"Target"`
		Packages []trivyPackage `json:"Packages"`
	} `json:"Results"`
}

func ParseTrivyReport(report TrivyReport) []Component {
	results := make(map[string]*Component)
	order := make([]string, 0)

	for _, res := range report.Results {
		pkgs := res.Packages
		byID := make(map[string]trivyPackage, len(pkgs))
		hasRelationship := false
		for _, p := range pkgs {
			if p.ID != "" {
				byID[p.ID] = p
			}
			if p.Relationship != "" && p.Relationship != "unknown" {
				hasRelationship = true
			}
		}

		type queueItem struct {
			id            string
			topDirectName string
		}
		introducedByID := make(map[string]string)
		queue := make([]queueItem, 0)
		visited := make(map[string]struct{})
		for _, p := range pkgs {
			if p.Relationship == "direct" && p.ID != "" {
				queue = append(queue, queueItem{id: p.ID, topDirectName: p.Name})
				visited[p.ID] = struct{}{}
			}
		}
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			for _, next := range byID[current.id].DependsOn {
				if _, seen := visited[next]; seen {
					continue
				}
				visited[next] = struct{}{}
				introducedByID[next] = current.topDirectName
				queue = append(queue, queueItem{id: next, topDirectName: current.topDirectName})
			}
		}

		for _, p := range pkgs {
			if p.Relationship == "root" || p.Relationship == "workspace" {
				continue
			}
			if p.Identifier == nil || p.Identifier.PURL == "" {
				continue
			}
			parsed, ok := ParsePURL(p.Identifier.PURL)
			if !ok {
				continue
			}
			isDirect := !hasRelationship || p.Relationship == "direct"
			var introducedBy *string
			if !isDirect && p.ID != "" {
				if intro, ok := introducedByID[p.ID]; ok {
					v := intro
					introducedBy = &v
				}
			}
			addComponent(results, &order, Component{
				PURL:         parsed.PURL,
				Ecosystem:    parsed.Ecosystem,
				Name:         parsed.Name,
				Version:      parsed.Version,
				IsDirect:     isDirect,
				IsDev:        p.Dev != nil && *p.Dev,
				ManifestPath: res.Target,
				IntroducedBy: introducedBy,
			})
		}
	}

	out := make([]Component, 0, len(order))
	for _, k := range order {
		out = append(out, *results[k])
	}
	return out
}

// ParseInventory detecta automaticamente CycloneDX JSON ou Trivy JSON.
func ParseInventory(raw []byte) (Format, []Component, error) {
	var probe struct {
		BomFormat     string          `json:"bomFormat"`
		SchemaVersion json.RawMessage `json:"SchemaVersion"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return "", nil, fmt.Errorf("JSON inválido: %w", err)
	}

	if probe.BomFormat == "CycloneDX" {
		var bom CycloneDXBOM
		if err := json.Unmarshal(raw, &bom); err != nil {
			return "", nil, fmt.Errorf("SBOM CycloneDX inválido: %w", err)
		}
		return FormatCycloneDX, ParseCycloneDX(bom), nil
	}

	if len(probe.SchemaVersion) > 0 {
		var report TrivyReport
		if err := json.Unmarshal(raw, &report); err != nil || report.SchemaVersion == nil {
			return "", nil, errors.New("Relatório JSON do Trivy inválido")
		}
		return FormatTrivyJSON, ParseTrivyReport(report), nil
	}

	return "", nil, errors.New("Formato não reconhecido: envie CycloneDX JSON ou `trivy fs --format json --list-all-pkgs`")
}
