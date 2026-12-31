package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Refusal is why nothing of what Wazuh says is taken over, although it answered. Decisions pause then: what they are about
// may have changed in a way that nobody sees.
type Refusal interface {
	error
	Short() string // without the names of the index and of the record
}

// Unknown means that an index has records that do not say which agent they are about, or say it in a way that FlawForge
// does not know. One of them is enough to take nothing: left out in silence, it would look as if a flaw were gone.
type Unknown struct {
	Release5 bool   `json:"release5,omitempty"` // they are those of Wazuh 5
	Release4 bool   `json:"release4,omitempty"` // they are those of Wazuh 4, and the others are those of Wazuh 5
	Among    bool   `json:"among,omitempty"`    // others are there that FlawForge can read
	Count    int    `json:"count,omitempty"`
	Example  string `json:"example,omitempty"` // where one of them is
}

// Short says it without the names of the index and of the record.
func (e *Unknown) Short() string {
	switch {
	case (e.Release5 || e.Release4) && e.Among:
		return "Records of Wazuh 4 and of Wazuh 5 are in the same index, so it is not known which of them are of today."
	case e.Release5:
		return "This is Wazuh 5, and it could not be read as one."
	case e.Release4:
		return "This is Wazuh 4, and it could not be read as one."
	}
	return "Wazuh has records without the ID of an agent, so it is not known whose they are."
}

func (e *Unknown) Error() string {
	text := e.Short()
	if e.Count > 0 {
		text += fmt.Sprintf(" Records like that: %d", e.Count)
		if e.Example != "" {
			text += ", for example " + e.Example
		}
		text += "."
	}
	return text
}

// errNobody is a record without the ID of its agent. See unknown.
var errNobody = errors.New("a record without the ID of an agent")

// newField is where Wazuh 5 has the ID of an agent, by its source code.
const newField = "wazuh.agent.id"

// unknown counts the records of an index without the ID of an agent and describes one of them. It returns nil when there
// are none.
func (w *Wazuh) unknown(ctx context.Context, f *form, index string) (*Unknown, error) {
	var got page[json.RawMessage]
	var hits struct {
		Aggregations struct {
			All struct {
				Ours struct {
					Count int `json:"doc_count"`
				}
			}
		}
		Hits struct {
			Hits []struct {
				Index  string `json:"_index"`
				ID     string `json:"_id"`
				Source struct {
					Wazuh struct {
						Agent struct{ ID string }
					}
					Agent         struct{ ID string }
					Vulnerability struct{ ID string }
				} `json:"_source"`
			}
		}
	}
	var answer json.RawMessage
	other := newField
	if f.release == 5 {
		other = "agent.id"
	}
	exists := func(field string) object { return object{"exists": object{"field": field}} }
	err := w.send(ctx, http.MethodPost, "/"+index+"/_search", object{
		"size": 1, "track_total_hits": true, "_source": []string{other, "vulnerability.id"},
		"aggs": object{"all": object{"global": object{}, "aggs": object{"ours": object{"filter": exists(f.id)}}}},
		// Those of the other release come first.
		"query": object{"bool": object{"must": object{"match_all": object{}}, "must_not": exists(f.id), "should": exists(other)}},
	}, &answer, time.Minute)
	if err = cmp.Or(err, json.Unmarshal(answer, &got), json.Unmarshal(answer, &hits)); err == nil && !got.complete() {
		err = errors.New("partial index result")
	}
	if err != nil || got.Hits.Total.Value == 0 {
		return nil, err
	}
	out := &Unknown{Count: got.Hits.Total.Value, Among: hits.Aggregations.All.Ours.Count > 0}
	if list := hits.Hits.Hits; len(list) > 0 {
		out.Release5, out.Release4 = f.release == 4 && list[0].Source.Wazuh.Agent.ID != "", f.release == 5 && list[0].Source.Agent.ID != ""
		out.Example = visible(fmt.Sprintf("%q in %s", list[0].ID, list[0].Index))
		if cve := visible(list[0].Source.Vulnerability.ID); cve != "" {
			out.Example += " about " + cve
		}
	}
	return out, nil
}

// newFields tells an index without findings from one of Wazuh 5, which has other fields.
func (w *Wazuh) newFields(ctx context.Context) error {
	if w.form.release == 5 {
		return nil // see supported
	}
	if got, err := w.fieldsOf(ctx, w.form.findings, []string{"agent.id", newField}); err == nil && got[newField] != nil && got["agent.id"] == nil {
		return &Unknown{Release5: true}
	}
	return nil
}

// ofNobody says more about a record without an agent, when an error is about one.
func (w *Wazuh) ofNobody(ctx context.Context, f *form, index string, err error) error {
	if !errors.Is(err, errNobody) {
		return err
	}
	why, failed := w.unknown(ctx, f, index)
	switch {
	case why != nil:
		return why
	case failed != nil:
		return &Unknown{} // one was there, that is certain
	}
	return err // it is gone again, so the next read may work
}
