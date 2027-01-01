package app

import (
	"os"
	"strings"
	"testing"
)

// The report calls the setting for people with own teams only as the page of the settings does.
func TestNameOfTheSettingForOwnTeams(t *testing.T) {
	page, err := os.ReadFile("../../ui/src/pages/settings/draft.ts")
	if err != nil {
		t.Fatal(err)
	}
	if want := "teamReaderNotes: tr('" + settingNames["teamReaderNotes"] + "')"; !strings.Contains(string(page), want) {
		t.Error("the page does not have", want)
	}
}
