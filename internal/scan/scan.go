package scan

import (
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/seep/internal/detect"
	"github.com/fecailabs/seep/internal/httpx"
	"github.com/fecailabs/seep/internal/payload"
	"github.com/fecailabs/seep/internal/signature"
)

var errNoParam = errors.New("parameter not present")

type Finding struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Param      string `json:"param"`
	Where      string `json:"where"`
	Technique  string `json:"technique"`
	Database   string `json:"database,omitempty"`
	Payload    string `json:"payload"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
}

type Options struct {
	Method       string
	Body         string
	Only         map[string]bool
	Technique    string
	DelaySeconds int
	Concurrency  int
	Delay        time.Duration
}

type target struct {
	name  string
	where string
	value string
}

type unit struct {
	url   string
	param target
}

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	var units []unit
	for _, address := range targets {
		for _, item := range queryParams(address) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
		if options.Body != "" {
			for _, item := range bodyParams(options.Body) {
				if allowed(options.Only, item.name) {
					units = append(units, unit{address, item})
				}
			}
		}
	}

	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	semaphore := make(chan struct{}, concurrency)
	var mutex sync.Mutex
	var findings []Finding
	var waitGroup sync.WaitGroup

	for _, current := range units {
		waitGroup.Add(1)
		semaphore <- struct{}{}
		go func(item unit) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if options.Delay > 0 {
				time.Sleep(options.Delay)
			}
			if finding, ok := probe(client, options, item); ok {
				mutex.Lock()
				findings = append(findings, finding)
				mutex.Unlock()
			}
		}(current)
	}
	waitGroup.Wait()

	sort.Slice(findings, func(a, b int) bool {
		if findings[a].URL != findings[b].URL {
			return findings[a].URL < findings[b].URL
		}
		return findings[a].Param < findings[b].Param
	})
	return findings
}

func probe(client *httpx.Client, options Options, item unit) (Finding, bool) {
	baseline, err := send(client, options, item, item.param.value)
	if err != nil {
		return Finding{}, false
	}
	baselineError := signature.Match(baseline.Body)

	if strings.Contains(options.Technique, "e") {
		if finding, ok := errorBased(client, options, item, baselineError); ok {
			return finding, true
		}
	}
	if strings.Contains(options.Technique, "b") {
		if finding, ok := booleanBased(client, options, item, baseline.Body); ok {
			return finding, true
		}
	}
	if strings.Contains(options.Technique, "t") {
		if finding, ok := timeBased(client, options, item, baseline.Elapsed); ok {
			return finding, true
		}
	}
	if strings.Contains(options.Technique, "u") {
		if finding, ok := unionBased(client, options, item); ok {
			return finding, true
		}
	}
	return Finding{}, false
}

func errorBased(client *httpx.Client, options Options, item unit, baselineError string) (Finding, bool) {
	if baselineError != "" {
		return Finding{}, false
	}
	for _, breaker := range payload.Breakers() {
		response, err := send(client, options, item, item.param.value+breaker)
		if err != nil {
			continue
		}
		if database := signature.Match(response.Body); database != "" {
			return finding(item, "error", database, item.param.value+breaker,
				"database error provoked by "+quote(breaker)+" absent from the baseline"), true
		}
	}
	return Finding{}, false
}

func booleanBased(client *httpx.Client, options Options, item unit, baselineBody string) (Finding, bool) {
	for _, prefix := range payload.Prefixes() {
		if confirmBoolean(client, options, item, baselineBody, prefix) {
			pair := payload.Booleans(prefix)[0]
			return finding(item, "boolean", "", item.param.value+pair.True,
				"true and false conditions produced consistently different responses"), true
		}
	}
	return Finding{}, false
}

func confirmBoolean(client *httpx.Client, options Options, item unit, baselineBody, prefix string) bool {
	rounds := 0
	for _, pair := range append(payload.Booleans(prefix), payload.Booleans(prefix)...) {
		truthy, err := send(client, options, item, item.param.value+pair.True)
		if err != nil {
			return false
		}
		falsy, err := send(client, options, item, item.param.value+pair.False)
		if err != nil {
			return false
		}
		trueBase := detect.Similarity(truthy.Body, baselineBody)
		trueFalse := detect.Similarity(truthy.Body, falsy.Body)
		if trueBase >= 0.95 && trueFalse <= 0.90 {
			rounds++
			if rounds >= 2 {
				return true
			}
			continue
		}
		return false
	}
	return false
}

func timeBased(client *httpx.Client, options Options, item unit, baseline time.Duration) (Finding, bool) {
	threshold := time.Duration(options.DelaySeconds) * time.Second * 4 / 5
	if baseline >= threshold {
		return Finding{}, false
	}
	for _, prefix := range payload.Prefixes() {
		for _, candidate := range payload.Times(prefix, options.DelaySeconds) {
			first, err := send(client, options, item, item.param.value+candidate)
			if err != nil || first.Elapsed < threshold {
				continue
			}
			second, err := send(client, options, item, item.param.value+candidate)
			if err != nil || second.Elapsed < threshold {
				continue
			}
			return finding(item, "time", engine(candidate), item.param.value+candidate,
				"injected delay reproduced a response time at or above the threshold twice"), true
		}
	}
	return Finding{}, false
}

func unionBased(client *httpx.Client, options Options, item unit) (Finding, bool) {
	marker := payload.Marker()
	for _, prefix := range payload.Prefixes() {
		columns := columnCount(client, options, item, prefix)
		if columns < 1 {
			continue
		}
		for _, candidate := range payload.Union(prefix, columns, marker) {
			response, err := send(client, options, item, item.param.value+candidate)
			if err != nil {
				continue
			}
			if strings.Contains(response.Body, marker) {
				return finding(item, "union", "", item.param.value+candidate,
					"union injected marker reflected in the response body"), true
			}
		}
	}
	return Finding{}, false
}

func columnCount(client *httpx.Client, options Options, item unit, prefix string) int {
	last := 0
	for column := 1; column <= 12; column++ {
		errored := false
		for _, candidate := range payload.OrderBy(prefix, column) {
			response, err := send(client, options, item, item.param.value+candidate)
			if err != nil {
				continue
			}
			if signature.Match(response.Body) != "" {
				errored = true
				break
			}
		}
		if errored {
			break
		}
		last = column
	}
	return last
}

func engine(candidate string) string {
	switch {
	case strings.Contains(candidate, "SLEEP"):
		return "MySQL"
	case strings.Contains(candidate, "PG_SLEEP"):
		return "PostgreSQL"
	case strings.Contains(candidate, "WAITFOR"):
		return "Microsoft SQL Server"
	case strings.Contains(candidate, "DBMS_PIPE"):
		return "Oracle"
	default:
		return ""
	}
}

func finding(item unit, technique, database, used, detail string) Finding {
	return Finding{
		URL:        item.url,
		Param:      item.param.name,
		Where:      item.param.where,
		Technique:  technique,
		Database:   database,
		Payload:    used,
		Detail:     detail,
		Confidence: "high",
	}
}

func send(client *httpx.Client, options Options, item unit, value string) (*httpx.Response, error) {
	if item.param.where == "body" {
		body, ok := injectBody(options.Body, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.url, body)
	}
	address, ok := injectQuery(item.url, item.param.name, value)
	if !ok {
		return nil, errNoParam
	}
	return client.Send(options.Method, address, options.Body)
}

func queryParams(address string) []target {
	parsed, err := url.Parse(address)
	if err != nil {
		return nil
	}
	var out []target
	query := parsed.Query()
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, target{name: key, where: "query", value: query.Get(key)})
	}
	return out
}

func bodyParams(body string) []target {
	values, err := url.ParseQuery(body)
	if err != nil {
		return nil
	}
	var out []target
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, target{name: key, where: "body", value: values.Get(key)})
	}
	return out
}

func injectQuery(raw, param, value string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	query := parsed.Query()
	if _, ok := query[param]; !ok {
		return "", false
	}
	query.Set(param, value)
	parsed.RawQuery = query.Encode()
	return parsed.String(), true
}

func injectBody(body, param, value string) (string, bool) {
	values, err := url.ParseQuery(body)
	if err != nil {
		return "", false
	}
	if _, ok := values[param]; !ok {
		return "", false
	}
	values.Set(param, value)
	return values.Encode(), true
}

func allowed(only map[string]bool, param string) bool {
	if len(only) == 0 {
		return true
	}
	return only[param]
}

func quote(value string) string {
	return "\"" + value + "\""
}
