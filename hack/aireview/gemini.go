package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type review struct {
	Label    string    `json:"label"`
	Summary  string    `json:"summary"`
	Findings []finding `json:"findings"`
}

type finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Scenario string `json:"scenario"`
}

type gemini struct {
	base, key, model string
	// wait holds the pause before each retry.
	wait []time.Duration
}

type object = map[string]any

func reviewSchema(sc scorer) object {
	labels := make([]string, 0, len(sc.Labels))
	for _, l := range sc.Labels {
		labels = append(labels, l.Value)
	}
	str := object{"type": "string"}
	return object{
		"type":     "object",
		"required": []string{"summary", "findings", "label"},
		"properties": object{
			"summary": str,
			"findings": object{"type": "array", "items": object{
				"type":     "object",
				"required": []string{"file", "line", "severity", "title", "scenario"},
				"properties": object{
					"file":     str,
					"line":     object{"type": "integer"},
					"severity": object{"type": "string", "enum": severities},
					"title":    str,
					"scenario": str,
				},
			}},
			"label": object{"type": "string", "enum": labels},
		},
	}
}

func (g gemini) review(ctx context.Context, system, user string, sc scorer) (review, error) {
	body, err := json.Marshal(object{
		"systemInstruction": object{"parts": []object{{"text": system}}},
		"contents":          []object{{"role": "user", "parts": []object{{"text": user}}}},
		"generationConfig": object{
			"thinkingConfig": object{"thinkingLevel": "HIGH"},
			"responseFormat": object{"text": object{"mimeType": "APPLICATION_JSON", "schema": reviewSchema(sc)}},
		},
	})
	if err != nil {
		return review{}, err
	}
	for try := 0; ; try++ {
		text, retry, err := g.call(ctx, body)
		if err == nil {
			return parseReview(text, sc)
		}
		if !retry || try == len(g.wait) {
			return review{}, err
		}
		select {
		case <-ctx.Done():
			return review{}, ctx.Err()
		case <-time.After(g.wait[try]):
		}
	}
}

// call sends one request. retry is true when the same request may work later.
func (g gemini) call(ctx context.Context, body []byte) (text string, retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.base+"/v1beta/models/"+g.model+":generateContent", bytes.NewReader(body))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", g.key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", true, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return "", true, err
	}
	if res.StatusCode != http.StatusOK {
		retry = res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500
		return "", retry, fmt.Errorf("%s: %s: %.500s", g.model, res.Status, raw)
	}
	var out struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text    string `json:"text"`
					Thought bool   `json:"thought"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		PromptFeedback json.RawMessage `json:"promptFeedback"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", false, fmt.Errorf("%s: %w", g.model, err)
	}
	if len(out.Candidates) == 0 {
		return "", false, fmt.Errorf("%s returned no answer: %s", g.model, out.PromptFeedback)
	}
	c := out.Candidates[0]
	if c.FinishReason != "STOP" {
		return "", false, fmt.Errorf("%s stopped early: %s", g.model, c.FinishReason)
	}
	var b strings.Builder
	for _, p := range c.Content.Parts {
		if !p.Thought {
			b.WriteString(p.Text)
		}
	}
	return b.String(), false, nil
}

func parseReview(text string, sc scorer) (review, error) {
	var r review
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return review{}, fmt.Errorf("the model's answer is not the requested JSON: %w", err)
	}
	if _, ok := sc.label(r.Label); !ok {
		return review{}, fmt.Errorf("the model returned an unknown label %q", r.Label)
	}
	if strings.TrimSpace(r.Summary) == "" {
		return review{}, errors.New("the model returned no summary")
	}
	return r, nil
}
