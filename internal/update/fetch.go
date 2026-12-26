package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Fetcher interface {
	Open(context.Context, Artifact) (io.ReadCloser, error)
}

// openRegular rejects symlink components and non-regular files in an immutable
// trusted tree. Update roots and package directories must be writable only by
// the account performing the update.
func openRegular(root, relative string) (*os.File, error) {
	if !validPath(relative) {
		return nil, errors.New("invalid path")
	}
	if fi, e := os.Lstat(root); e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("unsafe source directory %q", root)
	}
	p := root
	parts := strings.Split(relative, "/")
	for i, s := range parts {
		p = filepath.Join(p, s)
		fi, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		if i == len(parts)-1 {
			if !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("not a regular file %q", relative)
			}
		} else if !fi.IsDir() {
			return nil, fmt.Errorf("unsafe source parent for %q", relative)
		}
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	if fi, e := f.Stat(); e != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("source changed")
	}
	return f, nil
}

type DirectoryFetcher struct{ Directory string }

func (f DirectoryFetcher) Open(ctx context.Context, a Artifact) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return openRegular(f.Directory, a.Path)
}

// HTTPFetcher reads changed artifacts from a caller-selected HTTPS base URL.
// It never obtains the trust key or signed manifest from this URL itself.
// Redirects must remain on the configured HTTPS host unless a caller supplies
// an explicitly configured Client.
type HTTPFetcher struct {
	BaseURL string
	Client  *http.Client
}

func (f HTTPFetcher) Open(ctx context.Context, a Artifact) (io.ReadCloser, error) {
	if !validPath(a.Path) {
		return nil, errors.New("invalid artifact path")
	}
	base, e := url.Parse(f.BaseURL)
	if e != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("invalid HTTPS artifact base URL")
	}
	base.Path = strings.TrimSuffix(base.Path, "/") + "/" + a.Path
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 4 || req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, base.Host) {
				return errors.New("unsafe artifact redirect")
			}
			return nil
		}}
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if e != nil {
		return nil, e
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("artifact download HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != a.Size {
		resp.Body.Close()
		return nil, errors.New("artifact download size mismatch")
	}
	return resp.Body, nil
}
