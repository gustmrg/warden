package sources

import (
	"math"
	"strings"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityUnknown  Severity = "unknown"
)

var (
	cvssAV          = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	cvssAC          = map[string]float64{"L": 0.77, "H": 0.44}
	cvssPRUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvssPRChanged   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	cvssUI          = map[string]float64{"N": 0.85, "R": 0.62}
	cvssCIA         = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

func cvssRoundup(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000
	}
	return float64(intInput/10000+1) / 10
}

// CalculateCVSSv3Score computes the CVSS v3.0 / v3.1 Base Score from the vector.
func CalculateCVSSv3Score(vector string) *float64 {
	if !strings.HasPrefix(vector, "CVSS:3.1/") && !strings.HasPrefix(vector, "CVSS:3.0/") {
		return nil
	}

	metrics := make(map[string]string, 8)
	parts := strings.Split(vector, "/")
	for _, part := range parts[1:] {
		k, v, ok := strings.Cut(part, ":")
		if ok && k != "" && v != "" {
			metrics[k] = v
		}
	}

	av, okAV := cvssAV[metrics["AV"]]
	ac, okAC := cvssAC[metrics["AC"]]
	s := metrics["S"]
	var pr float64
	var okPR bool
	if s == "C" {
		pr, okPR = cvssPRChanged[metrics["PR"]]
	} else {
		pr, okPR = cvssPRUnchanged[metrics["PR"]]
	}
	ui, okUI := cvssUI[metrics["UI"]]
	c, okC := cvssCIA[metrics["C"]]
	i, okI := cvssCIA[metrics["I"]]
	a, okA := cvssCIA[metrics["A"]]

	if !okAV || !okAC || (s != "U" && s != "C") || !okPR || !okUI || !okC || !okI || !okA {
		return nil
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if s == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}

	if impact <= 0 {
		zero := 0.0
		return &zero
	}

	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if s == "U" {
		raw = math.Min(impact+exploitability, 10)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10)
	}

	score := cvssRoundup(raw)
	return &score
}

func SeverityFromScore(score *float64) Severity {
	if score == nil {
		return SeverityUnknown
	}
	s := *score
	switch {
	case s >= 9.0:
		return SeverityCritical
	case s >= 7.0:
		return SeverityHigh
	case s >= 4.0:
		return SeverityMedium
	default:
		return SeverityLow
	}
}

func NormalizeSeverityLabel(raw string) Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityUnknown
	}
}
