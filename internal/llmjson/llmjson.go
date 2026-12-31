// Package llmjson decodes JSON out of model replies.
package llmjson

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Unmarshal decodes the first JSON value in content that fits v.
//
// Models wrap JSON in code fences, lead with a sentence, or keep talking after
// the value. Decoding starts at each '{' or '[' in turn and ignores whatever
// follows the value, so all of those shapes parse without special cases.
func Unmarshal(content string, v any) error {
	var firstErr error
	for i := range len(content) {
		if content[i] != '{' && content[i] != '[' {
			continue
		}
		err := json.NewDecoder(strings.NewReader(content[i:])).Decode(v)
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		return errors.New("no JSON value in model output")
	}
	return fmt.Errorf("decoding model output: %w", firstErr)
}
