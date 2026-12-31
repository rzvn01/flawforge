package app

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

// kept counts the entries of everything in a world that is filled while it is in use.
func kept(w *World) map[string]int {
	out := map[string]int{}
	var look func(name string, v reflect.Value)
	look = func(name string, v reflect.Value) {
		v = reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
		switch x := v.Addr().Interface().(type) {
		case *sync.Map:
			x.Range(func(any, any) bool { out[name]++; return true })
			return
		case **sync.Map:
			(*x).Range(func(any, any) bool { out[name]++; return true })
			return
		}
		switch {
		case v.Kind() == reflect.Map:
			out[name] = v.Len()
		case v.Kind() == reflect.Struct && v.Type().PkgPath() == reflect.TypeFor[World]().PkgPath():
			for i := range v.NumField() {
				look(name+"."+v.Type().Field(i).Name, v.Field(i))
			}
		}
	}
	all := reflect.ValueOf(w).Elem()
	for i := range all.NumField() {
		look(all.Type().Field(i).Name, all.Field(i))
	}
	return out
}

// An address can say anything. What is kept for the next time must not grow with it.
func TestInventedValuesAreNotKept(t *testing.T) {
	w, u := small("off", time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)), &User{Name: "Ann", Actor: "ann"}
	names := strings.Fields("agent approve asset audit context critical days direction first fix from group host kind limit mine offset open period pkg policy q severity sort source state take team to unfixed unreported update versions why window")
	lists := strings.Fields("cves assets packages mine expiring waiting events rules changes plan openvex cyclonedx")
	ask := func(q url.Values) {
		w.List(q, u, false)
		w.Table(q, u)
		w.Plan(q)
	}
	for _, list := range lists { // what there really is
		for _, asset := range append([]string{""}, assetKinds...) {
			for _, versions := range []string{"", "newest"} {
				ask(url.Values{"kind": {list}, "asset": {asset}, "versions": {versions}})
			}
		}
	}
	before := kept(w)
	if before["parts"] == 0 || before["repairs"] == 0 || before["counted"] == 0 || before["planner.plans"] == 0 {
		t.Fatal("this test does not see what is kept:", before)
	}
	const times = 250 // more than any limit
	for _, list := range lists {
		for _, name := range names {
			for i := range times {
				q := url.Values{"kind": {list}}
				q.Set(name, fmt.Sprint("invented", i))
				ask(q)
			}
		}
	}
	limits := map[string]int{"counted": 200, "planner.plans": keptPlans}
	for name, n := range kept(w) {
		if most := max(before[name], limits[name]); n > most {
			t.Errorf("%s has %d entries after invented values, not at most %d", name, n, most)
		}
	}
	for _, asset := range []string{"invented", "Host", "host "} {
		if l, err := w.List(url.Values{"kind": {"packages"}, "asset": {asset}}, u, false); err != nil || l.Total != 0 {
			t.Errorf("packages of the kind %q: %v %v", asset, l, err)
		}
	}
}
