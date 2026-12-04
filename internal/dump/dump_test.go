package dump

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/fecailabs/seep/internal/httpx"
)

func TestHelpers(t *testing.T) {
	if got, ok := between("a<M>value<M>b", "<M>", "<M>"); !ok || got != "value" {
		t.Fatalf("between = %q %v", got, ok)
	}
	if got, ok := afterMarker(`error: "MKvalue" end`, "MK"); !ok || got != "value" {
		t.Fatalf("afterMarker = %q %v", got, ok)
	}
	if got := lines("one\r\ntwo\n\n\x00three"); len(got) != 3 || got[0] != "one" || got[2] != "three" {
		t.Fatalf("lines = %v", got)
	}
	if !looksVersion("PostgreSQL 18.6") || looksVersion("") {
		t.Fatalf("looksVersion wrong")
	}
}

func TestDialectSQL(t *testing.T) {
	my := mysql()
	if !strings.Contains(my.Tables("shop"), "'shop'") || !strings.Contains(my.Columns("shop", "users"), "'users'") {
		t.Fatalf("mysql scoping wrong")
	}
	row := my.Row("shop", "users", []string{"id", "name"}, 7)
	if !strings.Contains(row, "OFFSET 7") || !strings.Contains(row, "`users`") {
		t.Fatalf("mysql row wrong: %s", row)
	}
	if !strings.Contains(postgres().Row("public", "t", []string{"a"}, 3), "OFFSET 3") {
		t.Fatalf("postgres row wrong")
	}
	if postgres().Scope != scopePublic || oracle().Scope != scopeUser {
		t.Fatalf("scope defaults wrong")
	}
}

type scriptPoint struct {
	respond func(value string) string
}

func (p *scriptPoint) Base() string { return "1" }

func (p *scriptPoint) Request(value string) (*httpx.Response, error) {
	return &httpx.Response{Status: 200, Body: p.respond(value)}, nil
}

func TestFetchUnion(t *testing.T) {
	session := &Session{
		strategy: stratUnion,
		dialect:  mysql(),
		columns:  2,
		reflect:  1,
		mark:     "ZX",
		comment:  "-- -",
	}
	session.point = &scriptPoint{respond: func(value string) string {
		if strings.Contains(value, "ZX") {
			return "<p>ZXsecretZX</p>"
		}
		return "<p></p>"
	}}
	session.base = session.point.Base()
	if got, ok := session.Fetch("database()"); !ok || got != "secret" {
		t.Fatalf("union fetch = %q %v", got, ok)
	}
}

func TestFetchError(t *testing.T) {
	session := &Session{
		strategy: stratError,
		dialect:  postgres(),
		mark:     "ZX",
		errMark:  "QQ",
		comment:  "-- -",
	}
	session.point = &scriptPoint{respond: func(value string) string {
		return `ERROR: invalid input syntax for integer: "QQlabdb"`
	}}
	session.base = session.point.Base()
	if got, ok := session.Fetch("current_database()"); !ok || got != "labdb" {
		t.Fatalf("error fetch = %q %v", got, ok)
	}
}

var charPattern = regexp.MustCompile(`,(\d+),1\)`)
var thresholdPattern = regexp.MustCompile(`>(\d+)`)

func TestFetchBlind(t *testing.T) {
	secret := "r00t"
	session := &Session{
		strategy: stratBoolean,
		dialect:  mysql(),
		prefix:   "",
		comment:  "-- -",
		trueRef:  "TRUE",
		falseRef: "FALSE",
		workers:  4,
	}
	session.point = &scriptPoint{respond: func(value string) string {
		if blindOracle(secret, value) {
			return "TRUE"
		}
		return "FALSE"
	}}
	session.base = session.point.Base()
	if got, ok := session.Fetch("user()"); !ok || got != secret {
		t.Fatalf("blind fetch = %q %v", got, ok)
	}
}

func blindOracle(secret, value string) bool {
	threshold := lastNumber(thresholdPattern, value)
	if strings.Contains(value, "SUBSTRING") {
		positions := charPattern.FindStringSubmatch(value)
		if positions == nil {
			return false
		}
		pos, _ := strconv.Atoi(positions[1])
		if pos < 1 || pos > len(secret) {
			return false
		}
		return int(secret[pos-1]) > threshold
	}
	if strings.Contains(value, "LENGTH") {
		if strings.Contains(value, "=0") {
			return len(secret) == 0
		}
		return len(secret) > threshold
	}
	return false
}

func lastNumber(pattern *regexp.Regexp, value string) int {
	matches := pattern.FindAllStringSubmatch(value, -1)
	if len(matches) == 0 {
		return -1
	}
	number, _ := strconv.Atoi(matches[len(matches)-1][1])
	return number
}
