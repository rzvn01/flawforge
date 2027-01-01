package triage

import (
	"reflect"
	"testing"
)

// Every field of an entry is either about people and their words, and hidden, or known to say nothing about them. A new
// field fails here until somebody has thought about it.
func TestHidingSaysWhatEachFieldIs(t *testing.T) {
	hidden := map[string]bool{"Reason": true, "Actor": true, "Name": true, "Maker": true, "SamePerson": true,
		// About the decision and its hosts. PartOf leaves out what is about others.
		"ID": false, "CVE": false, "Scope": false, "Value": false, "Severity": false, "MaxSeverity": false, "Unrated": false, "Half": false, "Listed": false, "WithoutFix": false, "State": false, "Justification": false, "Owner": false, "OwnerGroup": false, "Expires": false,
		"Future": false, "At": false, "FixedAt": false, "Checked": false, "Count": false, "Waiting": false, "Revokes": false, "Rejected": false, "Approves": false, "ByTeam": false, "Replaces": false, "Batch": false, "Hosts": false, "Also": false}
	var e Event
	full := reflect.ValueOf(&e).Elem()
	for i := range full.NumField() {
		switch f := full.Field(i); f.Kind() {
		case reflect.String:
			f.SetString("something")
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		case reflect.Slice:
			f.Set(reflect.MakeSlice(f.Type(), 1, 1))
		default:
			t.Fatalf("%s: say here how to fill a field of the type %s", full.Type().Field(i).Name, f.Type())
		}
	}
	shown, open := e, e
	shown.hide(false)
	open.hide(true)
	if !reflect.DeepEqual(open, e) {
		t.Errorf("something is hidden although it may be seen: %+v", open)
	}
	after := reflect.ValueOf(shown)
	for i := range full.NumField() {
		name := full.Type().Field(i).Name
		want, known := hidden[name]
		delete(hidden, name)
		if got := !reflect.DeepEqual(full.Field(i).Interface(), after.Field(i).Interface()); !known {
			t.Errorf("%s is new: say here whether it tells who decided or why, and hide it then", name)
		} else if got != want {
			t.Errorf("%s: hidden %v, want %v", name, got, want)
		}
	}
	for name := range hidden {
		t.Errorf("there is no field %s", name)
	}
}
