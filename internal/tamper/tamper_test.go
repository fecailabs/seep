package tamper

import (
	"strings"
	"testing"
)

func TestSpace2Comment(t *testing.T) {
	chain := Chain([]string{"space2comment"})
	if got := chain("1 UNION SELECT NULL"); got != "1/**/UNION/**/SELECT/**/NULL" {
		t.Fatalf("space2comment = %q", got)
	}
}

func TestEqualToLike(t *testing.T) {
	chain := Chain([]string{"equaltolike"})
	if got := chain("1=1"); got != "1 LIKE 1" {
		t.Fatalf("equaltolike = %q", got)
	}
}

func TestVersioned(t *testing.T) {
	chain := Chain([]string{"versioned"})
	got := chain("1 UNION SELECT 1")
	if !strings.Contains(got, "/*!UNION*/") || !strings.Contains(got, "/*!SELECT*/") {
		t.Fatalf("versioned = %q", got)
	}
	if strings.Contains(chain("standalone"), "/*!") {
		t.Fatalf("versioned matched a non-keyword substring")
	}
}

func TestRandomCasePreservesLetters(t *testing.T) {
	chain := Chain([]string{"randomcase"})
	got := chain("SelectUser123")
	if strings.ToLower(got) != strings.ToLower("SelectUser123") {
		t.Fatalf("randomcase altered characters: %q", got)
	}
}

func TestUnknownIgnored(t *testing.T) {
	chain := Chain([]string{"nope"})
	if got := chain("1=1"); got != "1=1" {
		t.Fatalf("unknown transform changed value: %q", got)
	}
	if Known("nope") || !Known("randomcase") {
		t.Fatalf("Known wrong")
	}
}
