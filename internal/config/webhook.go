package config

import "strings"

// webhookParts checks that the address has what the chosen chat needs. The address is a secret, so no message repeats it.
func (l *loader) webhookParts(w Webhook) {
	u, err := ParseURL(w.URL)
	if w.URL == "" || err != nil {
		return
	}
	switch {
	case w.Format == "telegram" && (!strings.HasSuffix(u.Path, "/sendMessage") || u.Query().Get("chat_id") == ""):
		l.fail("NOTIFY_WEBHOOK_URL must be https://api.telegram.org/bot<token>/sendMessage?chat_id=<chat> for telegram")
	case w.Format == "gotify" && (!strings.HasSuffix(u.Path, "/message") || u.Query().Get("token") == ""):
		l.fail("NOTIFY_WEBHOOK_URL must be https://<server>/message?token=<token> for gotify")
	case w.Format == "ntfy" && strings.Trim(u.Path, "/") == "":
		l.fail("NOTIFY_WEBHOOK_URL must be https://<server>/<topic> for ntfy")
	}
}
