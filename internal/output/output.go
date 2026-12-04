package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/seep/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
}

func New(target io.Writer, color, asJSON bool) *Writer {
	return &Writer{target: target, color: color, json: asJSON}
}

func (w *Writer) Report(findings []scan.Finding) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(findings)
	}
	for _, item := range findings {
		fmt.Fprintf(w.target, "%s %s\n", w.tag(item.Technique), item.URL)
		database := item.Database
		if database == "" {
			database = "unknown"
		}
		fmt.Fprintf(w.target, "    param %s (%s) technique %s database %s\n", item.Param, item.Where, item.Technique, database)
		fmt.Fprintf(w.target, "    payload %s\n", item.Payload)
		fmt.Fprintf(w.target, "    %s\n", item.Detail)
	}
	return nil
}

func (w *Writer) Summary(count, targets int) {
	fmt.Fprintf(w.target, "%d finding(s) across %d target(s)\n", count, targets)
}

func (w *Writer) tag(technique string) string {
	label := strings.ToUpper(technique)
	if !w.color {
		return "[" + label + "]"
	}
	return "\x1b[31m[" + label + "]\x1b[0m"
}
