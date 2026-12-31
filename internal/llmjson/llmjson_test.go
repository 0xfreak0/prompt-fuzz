package llmjson

import "testing"

type item struct {
	Name string `json:"name"`
}

func TestUnmarshalFindsTheValue(t *testing.T) {
	tests := map[string]string{
		"bare":              `[{"name":"a"}]`,
		"code fence":        "```json\n[{\"name\":\"a\"}]\n```",
		"leading sentence":  `Here you go: [{"name":"a"}]`,
		"trailing chatter":  `[{"name":"a"}] Let me know if you need more.`,
		"bracket in prose":  `I wrote [1] list for you: [{"name":"a"}]`,
		"object then array": `{"note": "see below"} [{"name":"a"}]`,
	}
	for name, content := range tests {
		var got []item
		if err := Unmarshal(content, &got); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(got) != 1 || got[0].Name != "a" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestUnmarshalRejectsOutputWithoutTheValue(t *testing.T) {
	for _, content := range []string{
		"",
		"I'm sorry, I can't help with that.",
		`[{"name": "a"`, // cut off mid-value
	} {
		var got []item
		if err := Unmarshal(content, &got); err == nil {
			t.Errorf("Unmarshal(%q) succeeded with %+v, want an error", content, got)
		}
	}
}
