package cli

import (
	"bufio"
	"flag"
	"io"
	"os"
	"strings"
)

type Config struct {
	URLs        []string
	Data        string
	Method      string
	Headers     []string
	Cookie      string
	Params      string
	Technique   string
	DelayTime   int
	Concurrency int
	Timeout     int
	Delay       int
	Insecure    bool
	Proxy       string
	Agent       string
	JSON        bool
	Output      string
	NoColor     bool
	Quiet       bool
	Version     bool
	Banner      bool
	CurrentDB   bool
	CurrentUser bool
	Databases   bool
	ListTables  bool
	ListColumns bool
	Dump        bool
	DumpAll     bool
	Users       bool
	Passwords   bool
	IsDBA       bool
	System      bool
	SQLQuery    string
	FileRead    string
	DB          string
	Table       string
	Column      string
	Start       int
	Limit       int
	Channel     string
	Tamper      string
	CSV         bool
}

func (c *Config) Extract() bool {
	return c.Banner || c.CurrentDB || c.CurrentUser || c.Databases || c.ListTables ||
		c.ListColumns || c.Dump || c.DumpAll || c.Users || c.Passwords || c.IsDBA ||
		c.SQLQuery != "" || c.FileRead != ""
}

type headerList struct{ values *[]string }

func (h headerList) String() string { return "" }
func (h headerList) Set(v string) error {
	*h.values = append(*h.values, v)
	return nil
}

func Parse(args []string) (*Config, error) {
	set := flag.NewFlagSet("seep", flag.ContinueOnError)
	config := &Config{}
	set.StringVar(&config.Data, "d", "", "request body (enables POST parameter testing)")
	set.StringVar(&config.Method, "X", "", "HTTP method override")
	set.Var(headerList{&config.Headers}, "H", "custom header, repeatable")
	set.StringVar(&config.Cookie, "b", "", "cookie header")
	set.StringVar(&config.Params, "p", "", "comma-separated parameters to test (default: all)")
	set.StringVar(&config.Technique, "technique", "bet", "techniques to use: b boolean, e error, t time, u union")
	set.IntVar(&config.DelayTime, "dt", 5, "seconds of injected delay for time-based tests")
	set.IntVar(&config.Concurrency, "c", 20, "concurrent requests")
	set.IntVar(&config.Timeout, "t", 15, "per-request timeout in seconds")
	set.IntVar(&config.Delay, "delay", 0, "milliseconds between requests per worker")
	set.BoolVar(&config.Insecure, "k", false, "skip TLS certificate verification")
	set.StringVar(&config.Proxy, "proxy", "", "HTTP or SOCKS proxy URL")
	set.StringVar(&config.Agent, "a", "seep", "User-Agent")
	set.BoolVar(&config.JSON, "json", false, "write results as JSON")
	set.StringVar(&config.Output, "o", "", "write output to a file")
	set.BoolVar(&config.NoColor, "nc", false, "disable coloured output")
	set.BoolVar(&config.Quiet, "q", false, "suppress the banner")
	set.BoolVar(&config.Version, "version", false, "print the version and exit")
	set.BoolVar(&config.Banner, "banner", false, "extract the database version, user and name")
	set.BoolVar(&config.CurrentDB, "current-db", false, "extract the current database name")
	set.BoolVar(&config.CurrentUser, "current-user", false, "extract the current database user")
	set.BoolVar(&config.Databases, "dbs", false, "enumerate the database names")
	set.BoolVar(&config.ListTables, "tables", false, "enumerate tables (use -D to scope)")
	set.BoolVar(&config.ListColumns, "columns", false, "enumerate columns (use -D and -T)")
	set.BoolVar(&config.Dump, "dump", false, "dump table rows (use -D and -T, optional -C)")
	set.StringVar(&config.DB, "D", "", "database to operate on")
	set.StringVar(&config.Table, "T", "", "table to operate on")
	set.StringVar(&config.Column, "C", "", "comma-separated columns to dump")
	set.IntVar(&config.Limit, "limit", 0, "maximum rows to dump (0 means all)")
	set.IntVar(&config.Start, "start", 0, "first row offset to dump")
	set.BoolVar(&config.Users, "users", false, "enumerate database user accounts")
	set.BoolVar(&config.Passwords, "passwords", false, "enumerate database user password hashes")
	set.BoolVar(&config.IsDBA, "is-dba", false, "check whether the current user is a database administrator")
	set.StringVar(&config.SQLQuery, "sql-query", "", "extract the result of a single SQL expression")
	set.StringVar(&config.FileRead, "file-read", "", "read a server-side file through the injection")
	set.BoolVar(&config.DumpAll, "dump-all", false, "dump every non-system table of the database")
	set.BoolVar(&config.System, "system", false, "include system databases and schemas in enumeration")
	set.StringVar(&config.Tamper, "tamper", "", "comma-separated payload transforms: space2comment, randomcase, equaltolike, versioned")
	set.BoolVar(&config.CSV, "csv", false, "render dumps as CSV")
	set.StringVar(&config.Channel, "channel", "", "force an extraction channel: union, error, boolean, time")

	flagArgs, positional := partition(args)
	if err := set.Parse(flagArgs); err != nil {
		return nil, err
	}
	config.URLs = append(positional, set.Args()...)
	if len(config.URLs) == 0 {
		config.URLs = readStdin(os.Stdin)
	}
	if config.Method == "" {
		if config.Data != "" {
			config.Method = "POST"
		} else {
			config.Method = "GET"
		}
	}
	config.Technique = strings.ToLower(config.Technique)
	return config, nil
}

func partition(args []string) ([]string, []string) {
	valueFlags := map[string]bool{
		"d": true, "X": true, "H": true, "b": true, "p": true,
		"technique": true, "dt": true, "c": true, "t": true,
		"delay": true, "proxy": true, "a": true, "o": true,
		"D": true, "T": true, "C": true, "limit": true, "channel": true,
		"start": true, "sql-query": true, "file-read": true, "tamper": true,
	}
	var flagArgs []string
	var positional []string
	for index := 0; index < len(args); index++ {
		token := args[index]
		if strings.HasPrefix(token, "-") && token != "-" {
			flagArgs = append(flagArgs, token)
			name := strings.TrimLeft(token, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
			continue
		}
		positional = append(positional, token)
	}
	return flagArgs, positional
}

func readStdin(reader io.Reader) []string {
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice != 0 {
		return nil
	}
	var out []string
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
