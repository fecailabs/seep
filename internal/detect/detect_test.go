package detect

import "testing"

func TestIdentical(t *testing.T) {
	if got := Similarity("hello world", "hello world"); got != 1 {
		t.Fatalf("want 1, got %f", got)
	}
}

func TestDisjoint(t *testing.T) {
	if got := Similarity("aaaa", "bbbb"); got != 0 {
		t.Fatalf("want 0, got %f", got)
	}
}

func TestClose(t *testing.T) {
	left := "the product is in stock and ready to ship today"
	right := "the product is in stock and ready to ship now"
	if got := Similarity(left, right); got < 0.8 {
		t.Fatalf("want >=0.8, got %f", got)
	}
}

func TestFar(t *testing.T) {
	left := "welcome back, your account balance is 1240 dollars"
	right := "error: no results were found for your query"
	if got := Similarity(left, right); got > 0.6 {
		t.Fatalf("want <=0.6, got %f", got)
	}
}

func TestWhitespaceCollapse(t *testing.T) {
	if got := Similarity("a b", "a   b"); got != 1 {
		t.Fatalf("want 1 after collapse, got %f", got)
	}
}
