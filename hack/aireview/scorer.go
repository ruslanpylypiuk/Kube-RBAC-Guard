package main

import (
	"errors"
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

// scorer is the part of an Open Factory Spec scorer file this tool uses.
type scorer struct {
	Name         string  `json:"name"`
	Labels       []label `json:"labels"`
	PassingScore float64 `json:"passingScore"`
	Rubric       string  `json:"-"`
}

type label struct {
	Value       string  `json:"value"`
	Score       float64 `json:"score"`
	Description string  `json:"description"`
}

func parseScorer(raw []byte) (scorer, error) {
	rest, ok := strings.CutPrefix(string(raw), "---\n")
	if !ok {
		return scorer{}, errors.New("no YAML frontmatter")
	}
	front, body, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return scorer{}, errors.New("frontmatter is not closed")
	}
	var s scorer
	if err := yaml.Unmarshal([]byte(front), &s); err != nil {
		return scorer{}, fmt.Errorf("frontmatter: %w", err)
	}
	s.Rubric = strings.TrimSpace(body)
	if s.Name == "" || s.Rubric == "" {
		return scorer{}, errors.New("name and rubric are required")
	}
	pass, fail := false, false
	seen := map[string]bool{}
	for _, l := range s.Labels {
		if l.Value == "" || seen[l.Value] {
			return scorer{}, fmt.Errorf("label %q is empty or repeated", l.Value)
		}
		seen[l.Value] = true
		if l.Score >= s.PassingScore {
			pass = true
		} else {
			fail = true
		}
	}
	if !pass || !fail {
		return scorer{}, errors.New("labels need at least one passing and one failing score")
	}
	return s, nil
}

func (s scorer) label(value string) (label, bool) {
	for _, l := range s.Labels {
		if l.Value == value {
			return l, true
		}
	}
	return label{}, false
}
