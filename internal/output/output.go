package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/seep/internal/dump"
	"github.com/fecailabs/seep/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
	CSV    bool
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

type Exploited struct {
	Finding scan.Finding `json:"finding"`
	Result  dump.Result  `json:"result"`
}

func (w *Writer) Exploit(finding scan.Finding, result dump.Result) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(Exploited{Finding: finding, Result: result})
	}
	if w.CSV {
		return w.dumpCSV(result)
	}
	fmt.Fprintf(w.target, "%s %s\n", w.tag(finding.Technique), finding.URL)
	fmt.Fprintf(w.target, "    param %s (%s) via %s\n", finding.Param, finding.Where, finding.Technique)
	if result.Info != nil {
		info := result.Info
		fmt.Fprintf(w.target, "    engine %s, extraction %s\n", info.Engine, info.Strategy)
		w.field("version", info.Version)
		w.field("current database", info.CurrentDB)
		w.field("current user", info.CurrentUser)
		w.field("hostname", info.Hostname)
	}
	if result.DBA != "" {
		fmt.Fprintf(w.target, "    current user is DBA: %s\n", result.DBA)
	}
	if result.Databases != nil {
		fmt.Fprintf(w.target, "    databases (%d):\n", len(result.Databases))
		for _, name := range result.Databases {
			fmt.Fprintf(w.target, "      %s\n", name)
		}
	}
	if result.Users != nil {
		fmt.Fprintf(w.target, "    users (%d):\n", len(result.Users))
		for _, name := range result.Users {
			fmt.Fprintf(w.target, "      %s\n", name)
		}
	}
	if result.Passwords != nil {
		fmt.Fprintf(w.target, "    credentials (%d):\n", len(result.Passwords))
		for _, pair := range result.Passwords {
			fmt.Fprintf(w.target, "      %s\n", pair)
		}
	}
	if result.Query != "" {
		fmt.Fprintf(w.target, "    query %s\n      %s\n", result.Query, result.QueryValue)
	}
	if result.File != "" {
		fmt.Fprintf(w.target, "    file %s:\n%s\n", result.File, result.FileData)
	}
	if result.Tables != nil {
		fmt.Fprintf(w.target, "    tables in %s (%d):\n", result.Database, len(result.Tables))
		for _, name := range result.Tables {
			fmt.Fprintf(w.target, "      %s\n", name)
		}
	}
	if result.Columns != nil {
		fmt.Fprintf(w.target, "    columns (%d):\n", len(result.Columns))
		for _, column := range result.Columns {
			if column.Type != "" {
				fmt.Fprintf(w.target, "      %s (%s)\n", column.Name, column.Type)
			} else {
				fmt.Fprintf(w.target, "      %s\n", column.Name)
			}
		}
	}
	if result.Dump != nil {
		w.table(result.Dump)
	}
	for index := range result.Dumps {
		w.table(&result.Dumps[index])
	}
	for _, message := range result.Errors {
		fmt.Fprintf(w.target, "    ! %s\n", message)
	}
	return nil
}

func (w *Writer) dumpCSV(result dump.Result) error {
	tables := result.Dumps
	if result.Dump != nil {
		tables = append([]dump.Table{*result.Dump}, tables...)
	}
	writer := csv.NewWriter(w.target)
	for _, table := range tables {
		header := append([]string{"database", "table"}, table.Header...)
		if err := writer.Write(header); err != nil {
			return err
		}
		for _, row := range table.Rows {
			record := append([]string{table.Database, table.Name}, row...)
			if err := writer.Write(record); err != nil {
				return err
			}
		}
	}
	writer.Flush()
	return writer.Error()
}

func (w *Writer) field(label, value string) {
	if value != "" {
		fmt.Fprintf(w.target, "    %s: %s\n", label, value)
	}
}

func (w *Writer) table(data *dump.Table) {
	fmt.Fprintf(w.target, "    %s.%s (%d row(s)):\n", data.Database, data.Name, data.Count)
	widths := make([]int, len(data.Header))
	for index, head := range data.Header {
		widths[index] = len(head)
	}
	for _, row := range data.Rows {
		for index, cell := range row {
			if index < len(widths) && len(cell) > widths[index] {
				widths[index] = len(cell)
			}
		}
	}
	fmt.Fprintf(w.target, "      %s\n", pad(data.Header, widths))
	divider := make([]string, len(data.Header))
	for index := range divider {
		divider[index] = strings.Repeat("-", widths[index])
	}
	fmt.Fprintf(w.target, "      %s\n", strings.Join(divider, "  "))
	for _, row := range data.Rows {
		fmt.Fprintf(w.target, "      %s\n", pad(row, widths))
	}
}

func pad(cells []string, widths []int) string {
	padded := make([]string, len(cells))
	for index, cell := range cells {
		width := 0
		if index < len(widths) {
			width = widths[index]
		}
		if len(cell) < width {
			cell = cell + strings.Repeat(" ", width-len(cell))
		}
		padded[index] = cell
	}
	return strings.Join(padded, "  ")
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
