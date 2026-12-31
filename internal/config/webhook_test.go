package config

import (
	"strings"
	"testing"
)

// The token of a chat is in the address, so a wrong address is named by its form and never repeated.
func TestWebhookAddressOfEveryChat(t *testing.T) {
	for _, c := range []struct {
		format, address string
		good            bool
	}{
		{"telegram", "https://api.telegram.org/bot1:hush/sendMessage?chat_id=-100", true},
		{"telegram", "https://api.telegram.org/bot1:hush/sendMessage", false},
		{"telegram", "https://api.telegram.org/bot1:hush/getMe?chat_id=1", false},
		{"gotify", "https://g.example/message?token=hush", true},
		{"gotify", "https://g.example/sub/message?token=hush", true},
		{"gotify", "https://g.example/message?hush", false},
		{"gotify", "https://g.example/hush?token=hush", false},
		{"ntfy", "https://n.example/hush", true},
		{"ntfy", "https://n.example/?auth=hush", false},
		{"ntfy", "https://n.example", false},
		{"discord", "https://d.example/api/webhooks/1/hush", true},
		{"googlechat", "https://c.example/v1/spaces/a/messages?key=k&token=hush", true},
		// The formats of before take every address, as before.
		{"slack", "https://s.example/hush", true},
		{"teams", "https://s.example/?hush", true},
		{"json", "https://s.example", true},
		{"", "https://s.example/message", true},
		{"matrix", "https://s.example/hush", false},
	} {
		env := liveWith("NOTIFY_WEBHOOK_URL", c.address)
		if c.format != "" {
			env["NOTIFY_WEBHOOK_FORMAT"] = c.format
		}
		_, problems := load(env)
		text := strings.Join(problems, " ")
		if strings.Contains(text, "NOTIFY_WEBHOOK") == c.good || strings.Contains(text, "hush") {
			t.Errorf("%s: %v", c.format, problems)
		}
	}
}
