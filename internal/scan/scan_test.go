package scan

import "testing"

func TestJSONTargets(t *testing.T) {
	targets := jsonTargets(`{"id":"1","user":{"name":"bob"},"n":5}`)
	paths := map[string]string{}
	for _, item := range targets {
		paths[item.name] = item.value
		if item.where != "json" {
			t.Fatalf("want where json, got %s", item.where)
		}
	}
	if paths["/id"] != "1" || paths["/user/name"] != "bob" {
		t.Fatalf("unexpected targets: %#v", paths)
	}
	if _, ok := paths["/n"]; ok {
		t.Fatal("numeric leaf should not be a target")
	}
}

func TestSetJSON(t *testing.T) {
	out, ok := setJSON(`{"user":{"name":"bob"}}`, "/user/name", "bob' AND 1=1-- -")
	if !ok || out != `{"user":{"name":"bob' AND 1=1-- -"}}` {
		t.Fatalf("unexpected: %q ok=%v", out, ok)
	}
}

func TestCookieRoundTrip(t *testing.T) {
	targets := cookieParams("sid=1; role=user")
	if len(targets) != 2 {
		t.Fatalf("want 2 cookie targets, got %d", len(targets))
	}
	if injectCookie("sid=1; role=user", "sid", "1' OR '1'='1") != "sid=1' OR '1'='1; role=user" {
		t.Fatal("unexpected cookie injection")
	}
}

func TestBodyTargetsShape(t *testing.T) {
	if bodyTargets(`{"a":"1"}`)[0].where != "json" {
		t.Fatal("expected json target for JSON body")
	}
	if bodyTargets("a=1&b=2")[0].where != "body" {
		t.Fatal("expected body target for form body")
	}
}
