package httpx

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Options struct {
	Timeout  time.Duration
	Insecure bool
	Proxy    string
	Agent    string
	Headers  []string
	Cookie   string
}

type Client struct {
	http    *http.Client
	options Options
}

func New(options Options) *Client {
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: options.Insecure},
		MaxIdleConnsPerHost: 64,
		ForceAttemptHTTP2:   true,
	}
	if options.Proxy != "" {
		if parsed, err := url.Parse(options.Proxy); err == nil {
			transport.Proxy = http.ProxyURL(parsed)
		}
	}
	return &Client{
		http: &http.Client{
			Transport: transport,
			Timeout:   options.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		options: options,
	}
}

type Response struct {
	Status  int
	Body    string
	Header  http.Header
	Elapsed time.Duration
}

func (c *Client) Send(method, target, body string) (*Response, error) {
	return c.SendWith(method, target, body, "", nil)
}

func (c *Client) SendWith(method, target, body, contentType string, extra map[string]string) (*Response, error) {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, target, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", c.options.Agent)
	if body != "" && request.Header.Get("Content-Type") == "" {
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		} else {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	for _, raw := range c.options.Headers {
		if key, value, ok := splitHeader(raw); ok {
			request.Header.Set(key, value)
		}
	}
	if c.options.Cookie != "" {
		request.Header.Set("Cookie", c.options.Cookie)
	}
	for key, value := range extra {
		request.Header.Set(key, value)
	}
	start := time.Now()
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	elapsed := time.Since(start)
	if err != nil {
		return nil, err
	}
	return &Response{Status: response.StatusCode, Body: string(data), Header: response.Header, Elapsed: elapsed}, nil
}

func splitHeader(raw string) (string, string, bool) {
	index := strings.Index(raw, ":")
	if index < 0 {
		return "", "", false
	}
	return strings.TrimSpace(raw[:index]), strings.TrimSpace(raw[index+1:]), true
}
