package scan

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/seep/internal/detect"
	"github.com/fecailabs/seep/internal/httpx"
	"github.com/fecailabs/seep/internal/payload"
	"github.com/fecailabs/seep/internal/signature"
)

var errNoParam = errors.New("parameter not present")

var headerPoints = []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host"}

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
	Cookie       string
	Only         map[string]bool
	Technique    string
	DelaySeconds int
	Concurrency  int
	Delay        time.Duration
	Tamper       func(string) string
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

func buildUnits(targets []string, options Options) []unit {
	var units []unit
	for _, address := range targets {
		for _, item := range queryParams(address) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
		for _, item := range bodyTargets(options.Body) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
		for _, name := range headerPoints {
			if allowed(options.Only, name) {
				units = append(units, unit{address, target{name: name, where: "header", value: ""}})
			}
		}
		for _, item := range cookieParams(options.Cookie) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
	}
	return units
}

type ExploitPoint struct {
	client  *httpx.Client
	options Options
	item    unit
}

func (p *ExploitPoint) Request(value string) (*httpx.Response, error) {
	return send(p.client, p.options, p.item, value)
}

func (p *ExploitPoint) Base() string {
	return p.item.param.value
}

func Locate(client *httpx.Client, targets []string, options Options) (*ExploitPoint, Finding, bool) {
	for _, item := range buildUnits(targets, options) {
		if finding, ok := probe(client, options, item); ok {
			return &ExploitPoint{client: client, options: options, item: item}, finding, true
		}
	}
	return nil, Finding{}, false
}

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	units := buildUnits(targets, options)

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
	firstBase, err := send(client, options, item, item.param.value)
	if err != nil {
		return Finding{}, false
	}
	secondBase, err := send(client, options, item, item.param.value)
	if err != nil {
		return Finding{}, false
	}
	baselineError := signature.Match(firstBase.Body)
	noise := detect.Similarity(
		detect.Normalize(firstBase.Body, item.param.value),
		detect.Normalize(secondBase.Body, item.param.value),
	)

	if strings.Contains(options.Technique, "e") {
		if finding, ok := errorBased(client, options, item, baselineError); ok {
			return finding, true
		}
	}
	if strings.Contains(options.Technique, "b") {
		if finding, ok := booleanBased(client, options, item, firstBase.Body, noise); ok {
			return finding, true
		}
	}
	if strings.Contains(options.Technique, "t") {
		if finding, ok := timeBased(client, options, item, firstBase.Elapsed); ok {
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

func errorEcho(body, marker string) bool {
	if strings.Contains(body, "~"+marker) {
		return true
	}
	return strings.Contains(body, marker) && signature.Match(body) != ""
}

func errorBased(client *httpx.Client, options Options, item unit, baselineError string) (Finding, bool) {
	for _, prefix := range payload.Prefixes() {
		marker := payload.Marker()
		for _, extractor := range payload.Extractors(prefix, marker) {
			response, err := send(client, options, item, item.param.value+extractor.Payload)
			if err != nil {
				continue
			}
			if errorEcho(response.Body, marker) {
				engineName := signature.Match(response.Body)
				if engineName == "" {
					engineName = extractor.Database
				}
				return finding(item, "error", engineName, item.param.value+extractor.Payload,
					"extraction payload echoed the injected marker inside a database error"), true
			}
		}
	}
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

func booleanBased(client *httpx.Client, options Options, item unit, baselineBody string, noise float64) (Finding, bool) {
	normalizedBase := detect.Normalize(baselineBody, item.param.value)
	for _, prefix := range payload.Prefixes() {
		first := payload.Booleans(prefix)
		second := payload.Booleans(prefix)
		for index := range first {
			if checkBoolean(client, options, item, normalizedBase, noise, first[index]) &&
				checkBoolean(client, options, item, normalizedBase, noise, second[index]) {
				return finding(item, "boolean", "", item.param.value+first[index].True,
					"true and false conditions diverged below the calibrated noise floor over two rounds"), true
			}
		}
	}
	return Finding{}, false
}

func checkBoolean(client *httpx.Client, options Options, item unit, normalizedBase string, noise float64, pair payload.Boolean) bool {
	truthy, err := send(client, options, item, item.param.value+pair.True)
	if err != nil {
		return false
	}
	falsy, err := send(client, options, item, item.param.value+pair.False)
	if err != nil {
		return false
	}
	trueBody := detect.Normalize(truthy.Body, item.param.value+pair.True)
	falseBody := detect.Normalize(falsy.Body, item.param.value+pair.False)
	trueFalse := detect.Similarity(trueBody, falseBody)
	trueBase := detect.Similarity(trueBody, normalizedBase)
	falseBase := detect.Similarity(falseBody, normalizedBase)
	return trueFalse < noise-0.04 && trueBase > falseBase
}

func timeBased(client *httpx.Client, options Options, item unit, baseline time.Duration) (Finding, bool) {
	seconds := options.DelaySeconds
	threshold := time.Duration(seconds) * time.Second * 4 / 5
	if baseline >= threshold {
		return Finding{}, false
	}
	for _, prefix := range payload.Prefixes() {
		candidates := payload.Times(prefix, seconds)
		doubles := payload.Times(prefix, seconds*2)
		for index, candidate := range candidates {
			first, err := send(client, options, item, item.param.value+candidate)
			if err != nil || first.Elapsed < threshold {
				continue
			}
			second, err := send(client, options, item, item.param.value+candidate)
			if err != nil || second.Elapsed < threshold {
				continue
			}
			if index < len(doubles) {
				scaled, scaleErr := send(client, options, item, item.param.value+doubles[index])
				if scaleErr != nil || scaled.Elapsed < time.Duration(seconds*2)*time.Second*4/5 {
					continue
				}
			}
			return finding(item, "time", engine(candidate), item.param.value+candidate,
				"injected delay reproduced above the threshold and scaled with a doubled delay"), true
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
	reference, err := firstOrderBy(client, options, item, prefix, 1)
	if err != nil || signature.Match(reference) != "" {
		return 0
	}
	for column := 2; column <= 12; column++ {
		body, err := firstOrderBy(client, options, item, prefix, column)
		if err != nil {
			return 0
		}
		if signature.Match(body) != "" || detect.Similarity(body, reference) < 0.9 {
			return column - 1
		}
	}
	return 0
}

func firstOrderBy(client *httpx.Client, options Options, item unit, prefix string, column int) (string, error) {
	candidates := payload.OrderBy(prefix, column)
	response, err := send(client, options, item, item.param.value+candidates[0])
	if err != nil {
		return "", err
	}
	return response.Body, nil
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
	if options.Tamper != nil && value != item.param.value {
		value = options.Tamper(value)
	}
	switch item.param.where {
	case "body":
		body, ok := injectBody(options.Body, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.url, body)
	case "json":
		body, ok := setJSON(options.Body, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.SendWith("POST", item.url, body, "application/json", nil)
	case "header":
		return client.SendWith(options.Method, item.url, options.Body, "", map[string]string{item.param.name: value})
	case "cookie":
		return client.SendWith(options.Method, item.url, options.Body, "", map[string]string{"Cookie": injectCookie(options.Cookie, item.param.name, value)})
	default:
		address, ok := injectQuery(item.url, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send(options.Method, address, options.Body)
	}
}

func bodyTargets(body string) []target {
	if body == "" {
		return nil
	}
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return jsonTargets(body)
	}
	return bodyParams(body)
}

func jsonTargets(body string) []target {
	var root interface{}
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return nil
	}
	var out []target
	walkJSON(root, "", &out)
	return out
}

func walkJSON(node interface{}, path string, out *[]target) {
	switch value := node.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			walkJSON(value[key], path+"/"+pointerEscape(key), out)
		}
	case []interface{}:
		for index := range value {
			walkJSON(value[index], path+"/"+strconv.Itoa(index), out)
		}
	case string:
		*out = append(*out, target{name: path, where: "json", value: value})
	}
}

func setJSON(body, pointer, value string) (string, bool) {
	var root interface{}
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return "", false
	}
	segments := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	if !assign(root, segments, value) {
		return "", false
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func assign(node interface{}, segments []string, value string) bool {
	if len(segments) == 0 {
		return false
	}
	key := pointerUnescape(segments[0])
	switch container := node.(type) {
	case map[string]interface{}:
		if len(segments) == 1 {
			container[key] = value
			return true
		}
		return assign(container[key], segments[1:], value)
	case []interface{}:
		position, err := strconv.Atoi(key)
		if err != nil || position < 0 || position >= len(container) {
			return false
		}
		if len(segments) == 1 {
			container[position] = value
			return true
		}
		return assign(container[position], segments[1:], value)
	default:
		return false
	}
}

func pointerEscape(key string) string {
	key = strings.ReplaceAll(key, "~", "~0")
	return strings.ReplaceAll(key, "/", "~1")
}

func pointerUnescape(key string) string {
	key = strings.ReplaceAll(key, "~1", "/")
	return strings.ReplaceAll(key, "~0", "~")
}

func cookieParams(cookie string) []target {
	if cookie == "" {
		return nil
	}
	var out []target
	for _, pair := range strings.Split(cookie, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if name != "" {
			out = append(out, target{name: name, where: "cookie", value: strings.TrimSpace(value)})
		}
	}
	return out
}

func injectCookie(cookie, name, value string) string {
	var parts []string
	replaced := false
	for _, pair := range strings.Split(cookie, ";") {
		trimmed := strings.TrimSpace(pair)
		if trimmed == "" {
			continue
		}
		key, _, _ := strings.Cut(trimmed, "=")
		if strings.TrimSpace(key) == name {
			parts = append(parts, name+"="+value)
			replaced = true
		} else {
			parts = append(parts, trimmed)
		}
	}
	if !replaced {
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, "; ")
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
