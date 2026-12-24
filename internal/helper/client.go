package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// Client talks to the helper socket.
type Client struct{ hc *http.Client }

// NewClient returns a client for the socket at path.
func NewClient(path string) *Client {
	return &Client{&http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		IdleConnTimeout: 30 * time.Second,
	}}}
}

// Call runs an operation. in and out may be nil.
func (c *Client) Call(ctx context.Context, op string, in, out any) error {
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://helper/op/"+op, bytes.NewReader(body))
	if err != nil {
		return err
	}
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	res, err := c.hc.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return &Error{Code: "helper_down", Detail: err.Error()}
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		e := &Error{}
		if json.Unmarshal(b, e) != nil || e.Code == "" {
			e = &Error{Code: "helper_down", Detail: res.Status}
		}
		return e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Upload stores an archive in the backup directory.
func (c *Client) Upload(ctx context.Context, r io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, "PUT", "http://helper/backup", r)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

// Download opens an archive.
func (c *Client) Download(ctx context.Context, name string) (io.ReadCloser, int64, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://helper/backup/"+name, nil)
	if err != nil {
		return nil, 0, err
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, &Error{Code: "helper_down", Detail: err.Error()}
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, 0, &Error{Code: "not_found"}
	}
	return res.Body, res.ContentLength, nil
}
