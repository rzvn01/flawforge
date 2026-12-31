package scan

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/rzvn01/flawforge/internal/support"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	fitPage = 5000
	// A site with 5,000 hosts and 500 programs on each has 500 pages.
	mostFitPages = 1000
	// fitTime is how long a look may take, with its pauses, because the round waits for it. Then it is given up and tried
	// again a day later.
	fitTime = 5 * time.Minute
)

// installedWithFindings asks which versions of the programs have findings on each host, and compares that once a day with the
// lists of programs. For the comparison the hosts have to be known, so the very first read goes without. When it fails, what was known stays: it only says something, and no read fails with it.
func (w *Wazuh) installedWithFindings(ctx context.Context, old *triage.Checks, inv *triage.Inventory) (*triage.Fit, *triage.Affected) {
	var before *triage.Fit
	var known *triage.Affected
	if old != nil {
		before, known = old.Fit, old.Affected
	}
	now := w.Now()
	compares := inv != nil && !w.alone && now.Sub(w.fitted) >= triage.FitEvery && (before == nil || before.At > now.Unix() || now.Sub(time.Unix(before.At, 0)) >= triage.FitEvery)
	if !compares && (now.Sub(w.versioned) < triage.AffectedEvery || !known.Due(now)) {
		return before, known
	}
	if w.versioned = now; compares {
		w.fitted = now // also when it fails
	}
	affected, until := triage.NewAffected(now), now.Add(fitTime)
	var fitting *triage.Fitting
	if compares {
		fitting = triage.NewFitting(inv)
	}
	finding := object{"exists": object{"field": "vulnerability.id"}}
	err := w.eachVersion(ctx, w.form.findings, object{"bool": object{"filter": []object{finding}, "must_not": object{"term": object{"vulnerability.category": "OS"}}}}, until, func(x triage.Version) {
		affected.Add(x)
		if compares {
			fitting.Reported(x)
		}
	})
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("The versions of the programs with findings could not be read. This is tried again in some hours.", "detail", err.Error())
		}
		return before, known
	}
	known = affected.Done()
	if !compares {
		return before, known
	}
	if err := w.eachVersion(ctx, w.form.programs, object{"exists": object{"field": "package.version"}}, until, fitting.Installed); err != nil {
		if ctx.Err() == nil {
			slog.Warn("What Wazuh reports could not be compared with the lists of programs. This is tried again in a day.", "detail", err.Error())
		}
		return before, known
	}
	return fitting.Result(before, now), known
}

// installedWithDates asks for the installed programs with a known end of support, as often as for those with findings.
func (w *Wazuh) installedWithDates(ctx context.Context, old *triage.Checks) *triage.Affected {
	var known *triage.Affected
	if old != nil {
		known = old.Dated
	}
	now := w.Now()
	if w.alone || now.Sub(w.dated) < triage.AffectedEvery || !known.Due(now) {
		return known
	}
	w.dated = now
	names := []object{}
	for _, start := range support.Starts() {
		names = append(names, object{"prefix": object{"package.name": object{"value": start, "case_insensitive": true}}})
	}
	query := object{"bool": object{"filter": []object{{"exists": object{"field": "package.version"}}}, "should": names, "minimum_should_match": 1}}
	found := triage.NewAffected(now)
	err := w.eachVersion(ctx, w.form.programs, query, now.Add(fitTime), func(x triage.Version) {
		if support.Named(x.Name) {
			found.Add(x)
		}
	})
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("The installed programs with a known end of support could not be read. This is tried again in some hours.", "detail", err.Error())
		}
		return known
	}
	return found.Done()
}

// eachVersion calls do for each program of each agent in each version, in pages without any records.
func (w *Wazuh) eachVersion(ctx context.Context, index string, query object, until time.Time, do func(triage.Version)) error {
	field := func(name, of string) object { return object{name: object{"terms": object{"field": of}}} }
	of := object{"size": fitPage, "sources": []object{field("agent", w.form.id), field("name", "package.name"), field("version", "package.version")}}
	for range mostFitPages {
		var got struct {
			page[struct{}]
			Aggregations struct {
				Versions struct {
					After   object `json:"after_key"`
					Buckets []struct{ Key triage.Version }
				}
			}
		}
		asked := w.Now()
		if err := w.send(ctx, http.MethodPost, "/"+index+"/_search", object{"size": 0, "query": query, "aggs": object{"versions": object{"composite": of}}}, &got, time.Minute); err != nil {
			return err
		}
		if !got.complete() {
			return errors.New("partial index result")
		}
		for _, b := range got.Aggregations.Versions.Buckets {
			b.Key.Agent, b.Key.Name, b.Key.Version = w.own(b.Key.Agent), visibleName(b.Key.Name), visible(b.Key.Version)
			do(b.Key)
		}
		if len(got.Aggregations.Versions.Buckets) < fitPage || got.Aggregations.Versions.After == nil {
			return nil
		}
		of["after"] = got.Aggregations.Versions.After
		if err := w.rest(ctx, w.Now().Sub(asked)); err != nil {
			return err
		}
		if w.Now().After(until) {
			return errors.New("it takes too long")
		}
	}
	return errors.New("too many programs")
}
