package tamper

import (
	"crypto/rand"
	"strings"
)

type Transform func(string) string

var registry = map[string]Transform{
	"space2comment": space2comment,
	"randomcase":    randomcase,
	"equaltolike":   equaltolike,
	"versioned":     versioned,
}

func Names() []string {
	return []string{"space2comment", "randomcase", "equaltolike", "versioned"}
}

func Known(name string) bool {
	_, ok := registry[strings.TrimSpace(name)]
	return ok
}

func Chain(names []string) func(string) string {
	var chosen []Transform
	for _, name := range names {
		if transform, ok := registry[strings.TrimSpace(name)]; ok {
			chosen = append(chosen, transform)
		}
	}
	if len(chosen) == 0 {
		return func(value string) string { return value }
	}
	return func(value string) string {
		for _, transform := range chosen {
			value = transform(value)
		}
		return value
	}
}

func space2comment(value string) string {
	return strings.ReplaceAll(value, " ", "/**/")
}

func equaltolike(value string) string {
	return strings.ReplaceAll(value, "=", " LIKE ")
}

func randomcase(value string) string {
	runes := []rune(value)
	flips := randomBits(len(runes))
	for index, char := range runes {
		if char >= 'a' && char <= 'z' {
			if flips[index] {
				runes[index] = char - 32
			}
		} else if char >= 'A' && char <= 'Z' {
			if !flips[index] {
				runes[index] = char + 32
			}
		}
	}
	return string(runes)
}

func versioned(value string) string {
	for _, keyword := range []string{"UNION", "SELECT", "FROM", "WHERE", "AND", "OR"} {
		value = replaceKeyword(value, keyword, "/*!"+keyword+"*/")
	}
	return value
}

func replaceKeyword(value, keyword, replacement string) string {
	upper := strings.ToUpper(value)
	var builder strings.Builder
	index := 0
	for index < len(value) {
		if strings.HasPrefix(upper[index:], keyword) && wordBoundary(upper, index, len(keyword)) {
			builder.WriteString(replacement)
			index += len(keyword)
			continue
		}
		builder.WriteByte(value[index])
		index++
	}
	return builder.String()
}

func wordBoundary(value string, start, length int) bool {
	before := start == 0 || !letter(value[start-1])
	after := start+length >= len(value) || !letter(value[start+length])
	return before && after
}

func letter(char byte) bool {
	return (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z')
}

func randomBits(size int) []bool {
	bits := make([]bool, size)
	if size == 0 {
		return bits
	}
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return bits
	}
	for index := range bits {
		bits[index] = buffer[index]&1 == 1
	}
	return bits
}
