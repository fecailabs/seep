package detect

import "strings"

func Normalize(body, strip string) string {
	if strip == "" {
		return body
	}
	return strings.ReplaceAll(body, strip, "")
}

func Similarity(left, right string) float64 {
	if left == right {
		return 1
	}
	if left == "" || right == "" {
		return 0
	}
	first := bigrams(left)
	second := bigrams(right)
	firstTotal := total(first)
	secondTotal := total(second)
	if firstTotal == 0 || secondTotal == 0 {
		return 0
	}
	intersection := 0
	for gram, count := range first {
		if other, ok := second[gram]; ok {
			if other < count {
				intersection += other
			} else {
				intersection += count
			}
		}
	}
	return float64(2*intersection) / float64(firstTotal+secondTotal)
}

func total(grams map[string]int) int {
	sum := 0
	for _, count := range grams {
		sum += count
	}
	return sum
}

func bigrams(value string) map[string]int {
	out := make(map[string]int)
	stripped := collapse(value)
	for index := 0; index+1 < len(stripped); index++ {
		out[stripped[index:index+2]]++
	}
	return out
}

func collapse(value string) string {
	var builder strings.Builder
	space := false
	for _, char := range value {
		if char == ' ' || char == '\t' || char == '\n' || char == '\r' {
			if !space {
				builder.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		builder.WriteRune(char)
	}
	return builder.String()
}
