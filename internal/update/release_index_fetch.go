package update

// Nondeploying discovery transport. Public methods never accept a base URL or
// http.Client. The internal RoundTripper seam exists only for isolated tests.

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const releaseIndexCatalogBase = releaseIndexOrigin + "onyx-native-stable-index/"
const releaseIndexCatalogJSON = releaseIndexCatalogBase + "release-index-linux-amd64.json"
const releaseIndexCatalogSIG = releaseIndexCatalogBase + "release-index-linux-amd64.sig"

var releaseAssetPathRE = regexp.MustCompile(`^/github-production-release-asset(?:-[a-f0-9]{6})?/[0-9]+/[A-Fa-f0-9-]+$`)

func releaseHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		MaxConnsPerHost:        2,
		IdleConnTimeout:        15 * time.Second,
		DisableCompression:     true,
	}
}

// redirect validation deliberately does not log the presigned response URL.
// GitHub's official release asset storage uses a signed query on the exact
// release-assets hostname and a production release asset path. Only one
// redirect is allowed; metadata origin and arbitrary hosts cannot redirect
// between each other or onward to a third location.
func releaseAssetRedirect(req *http.Request, via []*http.Request) error {
	if len(via) != 1 || req.URL == nil || req.URL.Scheme != "https" ||
		req.URL.Host != "release-assets.githubusercontent.com" || req.URL.User != nil ||
		req.URL.Fragment != "" || req.URL.RawPath != "" || req.URL.Opaque != "" ||
		len(req.URL.RawQuery) > 8192 || !releaseAssetPathRE.MatchString(req.URL.Path) {
		return errors.New("release asset redirect rejected")
	}
	if q, e := url.ParseQuery(req.URL.RawQuery); e != nil || len(q) == 0 {
		return errors.New("release asset redirect query rejected")
	}
	// The only request headers ever used are these fixed nonsecret headers.
	req.Header = releaseRequestHeaders()
	return nil
}

func releaseRequestHeaders() http.Header {
	return http.Header{
		"Accept":          {"application/octet-stream"},
		"Accept-Encoding": {"identity"},
		"Cache-Control":   {"no-cache, no-store"},
		"Pragma":          {"no-cache"},
		"User-Agent":      {"Onyx-Panel-native-release-index/1"},
	}
}

func releaseMetadataClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Transport: rt, Timeout: 30 * time.Second,
		CheckRedirect: releaseAssetRedirect,
	}
}

func readReleaseBlob(ctx context.Context, c *http.Client, expectedURL string, min, max int64) ([]byte, error) {
	// This internal helper is called only with compile-time catalog URLs or
	// verified index-derived metadata URLs, never a caller-provided endpoint.
	u, e := url.Parse(expectedURL)
	if e != nil || u.Scheme != "https" || u.Host != "github.com" ||
		u.User != nil || u.RawQuery != "" || u.RawPath != "" || u.Fragment != "" || u.Opaque != "" ||
		!strings.HasPrefix(expectedURL, releaseIndexOrigin) || min <= 0 || max < min || max > maxManifestBytes {
		return nil, errors.New("invalid release metadata request")
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, expectedURL, nil)
	if e != nil {
		return nil, errors.New("release metadata request rejected")
	}
	req.Header = releaseRequestHeaders()
	resp, e := c.Do(req)
	if e != nil {
		// http.Client errors can contain presigned redirect queries.
		return nil, errors.New("release metadata request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Uncompressed ||
		(resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") ||
		resp.ContentLength < -1 || (resp.ContentLength >= 0 && (resp.ContentLength < min || resp.ContentLength > max)) {
		return nil, errors.New("release metadata response rejected")
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if e != nil || int64(len(raw)) < min || int64(len(raw)) > max ||
		(resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength) {
		return nil, errors.New("release metadata length rejected")
	}
	return raw, nil
}

func fetchSignedReleaseIndex(ctx context.Context, c *http.Client) (SignedReleaseIndex, error) {
	raw, e := readReleaseBlob(ctx, c, releaseIndexCatalogJSON, 1, maxReleaseIndexBytes)
	if e != nil {
		return SignedReleaseIndex{}, e
	}
	sig, e := readReleaseBlob(ctx, c, releaseIndexCatalogSIG, ed25519.SignatureSize, ed25519.SignatureSize)
	if e != nil {
		return SignedReleaseIndex{}, e
	}
	return SignedReleaseIndex{Index: raw, Signature: sig}, nil
}

// FetchSignedReleaseIndex fetches bounded bytes from the fixed nonnumeric
// catalog release tag, not GitHub's mutable "latest" API. A split read across
// two catalog generations fails signature verification. The caller must
// immediately verify against trusted key/time/checkpoint; bytes alone are not
// trusted and no metadata is persisted.
func FetchSignedReleaseIndex(ctx context.Context) (SignedReleaseIndex, error) {
	rt := releaseHTTPTransport()
	defer rt.CloseIdleConnections()
	return fetchSignedReleaseIndex(ctx, releaseMetadataClient(rt))
}

// IndexedReleaseMetadata contains only verified identities and the
// independently signed qualification bytes that another verifier must check.
type IndexedReleaseMetadata struct {
	SignedManifest         SignedManifest
	Qualification          []byte
	QualificationSignature []byte
	Manifest               Manifest
	Artifacts              []ReleaseIndexAsset
}

func fetchIndexedMetadata(ctx context.Context, c *http.Client, v VerifiedReleaseIndex, key ed25519.PublicKey) (IndexedReleaseMetadata, error) {
	var out IndexedReleaseMetadata
	refs, e := v.MetadataAssets()
	if e != nil || len(refs) != 4 || len(key) != ed25519.PublicKeySize {
		return out, errors.New("unverified release metadata request")
	}
	data := make([][]byte, len(refs))
	for n, a := range refs {
		raw, e := readReleaseBlob(ctx, c, a.URL, a.Blob.Size, a.Blob.Size)
		if e != nil || !a.Blob.Match(raw) {
			return out, errors.New("release metadata hash or size mismatch")
		}
		data[n] = raw
	}
	s := SignedManifest{Manifest: data[0], Signature: data[1]}
	m, assets, e := v.BindManifest(s, key, data[2], data[3])
	if e != nil {
		return out, e
	}
	return IndexedReleaseMetadata{s, data[2], data[3], m, assets}, nil
}

// FetchIndexedMetadata retrieves the four signed-index-bound references,
// verifies exact length/hash and manifest signature. No artifact body or file
// is downloaded here. Callers must re-verify freshness/checkpoint and the
// independent qualification at any later installation/activation boundary.
func FetchIndexedMetadata(ctx context.Context, v VerifiedReleaseIndex, key ed25519.PublicKey) (IndexedReleaseMetadata, error) {
	rt := releaseHTTPTransport()
	defer rt.CloseIdleConnections()
	return fetchIndexedMetadata(ctx, releaseMetadataClient(rt), v, key)
}
