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
