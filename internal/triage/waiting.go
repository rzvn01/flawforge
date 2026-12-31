package triage

import (
	"encoding/json"
	"slices"
)

// After a day of updates, a hundred findings of each host wait for a proof, and each names the programs it comes from.
// Most hosts with the same system name the same ones, so equal lists and texts are in memory once. Nobody may write into
// a list of programs that is shared.

// PendingReader reads stored findings that wait.
type PendingReader struct {
	programs map[string][]Program // by their stored form
	texts    map[string]string
}

func NewPendingReader() *PendingReader {
	return &PendingReader{map[string][]Program{}, map[string]string{}}
}

func (r *PendingReader) Read(data []byte) (Pending, error) {
	var one struct {
		Pending
		Programs json.RawMessage `json:"programs"`
		Besides  json.RawMessage `json:"besides"`
	}
	if err := json.Unmarshal(data, &one); err != nil {
		return Pending{}, err
	}
	p := one.Pending
	for _, x := range []struct {
		text json.RawMessage
		to   *[]Program
	}{{one.Programs, &p.Programs}, {one.Besides, &p.Besides}} {
		if len(x.text) == 0 {
			continue
		}
		known, ok := r.programs[string(x.text)]
		if !ok {
			if err := json.Unmarshal(x.text, &known); err != nil {
				return Pending{}, err
			}
			r.programs[string(x.text)] = known
		}
		*x.to = known
	}
	for _, text := range []*string{&p.Day, &p.CVE, &p.Host, &p.Name, &p.Group, &p.Version, &p.Program, &p.Present, &p.Family} {
		known, ok := r.texts[*text]
		if !ok {
			known = *text
			r.texts[known] = known
		}
		*text = known
	}
	return p, nil
}

// Slim leaves out what only the search for a proof needs. A host that is scanned anew can lose thousands of findings, and
// every replica has all of them in memory. Lists that were shared still are.
func Slim(all []Pending) {
	type list struct {
		first *Program
		size  int
	}
	known := map[list][]Program{}
	for i := range all {
		p := &all[i]
		p.Looked, p.Besides = nil, nil // the days change all the time
		if len(p.Programs) == 0 {
			continue
		}
		key := list{&p.Programs[0], len(p.Programs)}
		slim, ok := known[key]
		if !ok {
			slim = slices.Clone(p.Programs[:min(len(p.Programs), 20)])
			for k := range slim {
				slim[k].Versions, slim[k].Others = "", ""
			}
			known[key] = slim
		}
		p.Programs = slim
	}
}
