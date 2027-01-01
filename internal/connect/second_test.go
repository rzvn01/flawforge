package connect

import (
	"encoding/json"
	"strings"
	"testing"
)

func quoted(s string) json.RawMessage { raw, _ := json.Marshal(s); return raw }

// Each password goes only where it was typed for, and neither can stand in the place of the other one.
func TestSecondPassword(t *testing.T) {
	keys, err := NewKeys("3f9a1c7be2d4508691b7ce0a5d83f62e7c14a9d05be8263f90d1c7ab4e5f8236", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Saved{ID: "1", Kind: WazuhID, Values: Values{"name": quoted("Shops"), "address": quoted("https://indexer.example.org:9200"), "username": quoted("reader"),
		"apiAddress": quoted("https://manager.example.org:55000"), "apiUsername": quoted("checks")}}
	if err := s.Seal(nil, "one", keys); err != nil {
		t.Fatal(err)
	}
	if c, reason, _, _ := Use(nil, s, keys); reason != nil || c.Waits == nil {
		t.Error("only the second part waits for its password", reason)
	}
	if err := s.SealSecond(nil, "two", keys); err != nil {
		t.Fatal(err)
	}
	read := func(s *Saved) (one, two string, waits bool) {
		t.Helper()
		c, reason, _, wrong := Use(nil, s, keys)
		if reason != nil || len(wrong) > 0 {
			return "", "", true
		}
		return c.Password.text, c.Second.Password.text, c.Waits != nil
	}
	if one, two, waits := read(s); one != "one" || two != "two" || waits {
		t.Error(one, two, waits)
	}
	again, err := s.LockAgain(keys)
	if err != nil {
		t.Fatal(err)
	}
	if one, two, waits := read(again); one != "one" || two != "two" || waits || again.Second.Secret == s.Second.Secret {
		t.Error("after another lock", one, two, waits)
	}
	moved := *s
	moved.Values = Values{}
	for id, v := range s.Values {
		moved.Values[id] = v
	}
	moved.Values["apiAddress"] = quoted("https://other.example.org:55000")
	if one, two, waits := read(&moved); one != "one" || two != "" || !waits {
		t.Error("with another API", one, two, waits)
	}
	swapped := *s
	swapped.Second = &Locked{s.Secret, s.Second.Target}
	if _, two, waits := read(&swapped); two != "" || !waits {
		t.Error("the first password was taken for the second part")
	}
}

func TestSecondPasswordOfTheConfiguration(t *testing.T) {
	env := func(name string) string { return map[string]string{"CONNECTION_A": "one", "CONNECTION_B": "two"}[name] }
	text := `{"kind":"wazuh","name":"Shops","address":"https://i.example.org:9200","username":"u","passwordEnv":"CONNECTION_A","apiAddress":"https://m.example.org:55000","apiUsername":"c"`
	list, problems := Load([]byte("["+text+`,"apiPasswordEnv":"CONNECTION_B"}]`), env)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	if c, reason, _, _ := Use(list[0], nil, nil); reason != nil || c.Waits != nil || c.Second.Password.text != "two" {
		t.Error(reason, c.Waits)
	}
	if _, shown := Shown(list[0], nil)["apiPasswordEnv"]; shown {
		t.Error("the name of a variable is shown")
	}
	if said := strings.Join(list[0].Public(), " "); strings.Contains(said, "example.org") {
		t.Error(said)
	}
	for _, rest := range []string{`}]`, `,"apiPassword":"two"}]`, `,"apiPasswordEnv":"DATABASE_URL"}]`} {
		if _, problems := Load([]byte("["+text+rest), env); len(problems) == 0 {
			t.Error("accepted: " + rest)
		}
	}
}
