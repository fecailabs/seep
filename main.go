package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fecailabs/seep/internal/banner"
	"github.com/fecailabs/seep/internal/cli"
	"github.com/fecailabs/seep/internal/dump"
	"github.com/fecailabs/seep/internal/httpx"
	"github.com/fecailabs/seep/internal/output"
	"github.com/fecailabs/seep/internal/scan"
	"github.com/fecailabs/seep/internal/tamper"
)

const version = "0.6.0"

func main() {
	config, err := cli.Parse(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}
	if config.Version {
		fmt.Println(version)
		return
	}

	color := !config.NoColor && isTerminal(os.Stderr)
	if !config.Quiet {
		fmt.Fprint(os.Stderr, banner.Render(version, color))
	}

	if len(config.URLs) == 0 {
		fmt.Fprintln(os.Stderr, "no targets supplied")
		os.Exit(1)
	}

	timeout := config.Timeout
	if minimum := config.DelayTime + 5; timeout < minimum {
		timeout = minimum
	}

	client := httpx.New(httpx.Options{
		Timeout:  time.Duration(timeout) * time.Second,
		Insecure: config.Insecure,
		Proxy:    config.Proxy,
		Agent:    config.Agent,
		Headers:  config.Headers,
		Cookie:   config.Cookie,
	})

	options := scan.Options{
		Method:       config.Method,
		Body:         config.Data,
		Cookie:       config.Cookie,
		Only:         parseOnly(config.Params),
		Technique:    config.Technique,
		DelaySeconds: config.DelayTime,
		Concurrency:  config.Concurrency,
		Delay:        time.Duration(config.Delay) * time.Millisecond,
	}
	if names := splitColumns(config.Tamper); len(names) > 0 {
		for _, name := range names {
			if !tamper.Known(name) {
				fmt.Fprintln(os.Stderr, "unknown tamper:", name)
			}
		}
		options.Tamper = tamper.Chain(names)
	}

	sink := os.Stdout
	if config.Output != "" {
		file, createErr := os.Create(config.Output)
		if createErr != nil {
			fmt.Fprintln(os.Stderr, "output file:", createErr)
			os.Exit(1)
		}
		defer file.Close()
		sink = file
	}
	writer := output.New(sink, color && config.Output == "", config.JSON)
	writer.CSV = config.CSV

	if config.Extract() {
		exploit(client, config, options, writer)
		return
	}

	findings := scan.Run(client, config.URLs, options)
	if reportErr := writer.Report(findings); reportErr != nil {
		fmt.Fprintln(os.Stderr, "write:", reportErr)
		os.Exit(1)
	}
	if !config.JSON && !config.Quiet {
		output.New(os.Stderr, color, false).Summary(len(findings), len(config.URLs))
	}
}

func exploit(client *httpx.Client, config *cli.Config, options scan.Options, writer *output.Writer) {
	if !strings.Contains(options.Technique, "u") {
		options.Technique += "u"
	}
	point, finding, ok := scan.Locate(client, config.URLs, options)
	if !ok {
		fmt.Fprintln(os.Stderr, "no injectable parameter found")
		os.Exit(1)
	}
	session, err := dump.Setup(point, finding.Database, config.Channel, config.DelayTime, config.Concurrency)
	if err != nil {
		fmt.Fprintln(os.Stderr, "exploit:", err)
		os.Exit(1)
	}
	actions := dump.Actions{
		Banner:      config.Banner,
		CurrentDB:   config.CurrentDB,
		CurrentUser: config.CurrentUser,
		Databases:   config.Databases,
		Tables:      config.ListTables,
		Columns:     config.ListColumns,
		Dump:        config.Dump,
		DumpAll:     config.DumpAll,
		Users:       config.Users,
		Passwords:   config.Passwords,
		IsDBA:       config.IsDBA,
		System:      config.System,
		SQLQuery:    config.SQLQuery,
		FileRead:    config.FileRead,
		DB:          config.DB,
		Table:       config.Table,
		Cols:        splitColumns(config.Column),
		Start:       config.Start,
		Limit:       config.Limit,
	}
	result := session.Run(actions)
	if reportErr := writer.Exploit(finding, result); reportErr != nil {
		fmt.Fprintln(os.Stderr, "write:", reportErr)
		os.Exit(1)
	}
}

func splitColumns(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseOnly(raw string) map[string]bool {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	only := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			only[trimmed] = true
		}
	}
	return only
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
