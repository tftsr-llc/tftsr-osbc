// SPDX-License-Identifier: AGPL-3.0-only

package ocitool

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

var maxBlob int64 = 2 << 30 // one layer, as sent

const (
	maxManifest = 1 << 20  // bytes
	maxUnpacked = 4 << 30  // everything written to the destination
	maxEntries  = 200000   // files and folders in an image
	maxToken    = 64 << 10 // a token reply
)

// Registry is a registry to pull from.
type Registry struct {
	Scheme string // "https" (the default); "http" only for tests on the loopback
	Host   string
	User   string
	Pass   string

	token string
}

type client struct {
	r  *Registry
	hc *http.Client
}

// get fetches a path of the registry API, answering a bearer challenge once. Credentials go to the registry's own host only.
func (c *client) get(ctx context.Context, p, accept string, limit int64) (io.ReadCloser, error) {
	scheme := c.r.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := scheme + "://" + c.r.Host + p
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if c.r.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.r.token)
		}
		resp, err := c.hc.Do(req) //nolint:gosec // the host is the configured registry
		if err != nil {
			return nil, err
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			return limited{io.LimitReader(resp.Body, limit+1), resp.Body}, nil
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			ch := resp.Header.Get("WWW-Authenticate")
			_ = resp.Body.Close()
			if err := c.authenticate(ctx, scheme, ch); err != nil {
				return nil, err
			}
		default:
			_ = resp.Body.Close()
			return nil, fmt.Errorf("GET %s: %s", p, resp.Status)
		}
	}
	return nil, errors.New("the registry refused the credentials")
}

// limited reads at most one byte more than its limit: readChecked then refuses the answer.
type limited struct {
	io.Reader
	c io.Closer
}

func (l limited) Close() error { return l.c.Close() }

func (c *client) authenticate(ctx context.Context, scheme, challenge string) error {
	if c.r.User == "" || c.r.Pass == "" {
		return errors.New("the registry wants credentials and none were given")
	}
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return errors.New("the registry asked for a kind of authentication that is not supported")
	}
	params := map[string]string{}
	for _, kv := range strings.Split(challenge[len("bearer "):], ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok {
			params[strings.ToLower(k)] = strings.Trim(v, `"`)
		}
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host != c.r.Host || realm.Scheme != scheme {
		return fmt.Errorf("the token service %q is not on the registry's host: credentials are not sent there", params["realm"])
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if s := params["scope"]; s != "" {
		q.Set("scope", s)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.r.User, c.r.Pass)
	resp, err := c.hc.Do(req) //nolint:gosec // checked above: the registry's own host
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // read only
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the token service answered %s", resp.Status)
	}
	var tok struct{ Token, AccessToken string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxToken)).Decode(&tok); err != nil {
		return err
	}
	if c.r.token = tok.Token; c.r.token == "" {
		c.r.token = tok.AccessToken
	}
	if c.r.token == "" {
		return errors.New("the token service sent no token")
	}
	return nil
}

// readAll reads a limited body completely and checks its digest.
func readChecked(rc io.ReadCloser, digest string, limit int64) ([]byte, error) {
	defer rc.Close() //nolint:errcheck // read only
	b, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("an answer is longer than its limit")
	}
	if got := sha(b); got != digest {
		return nil, fmt.Errorf("digest mismatch: asked for %s, got %s", digest, got)
	}
	return b, nil
}

const acceptManifests = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json"

// Fetch pulls repo@digest and unpacks its layers into dest, checking every digest on the way. An index is followed only when it
// names exactly one image (apart from attestation manifests); the choice is then checked by its own digest.
func (r Registry) Fetch(ctx context.Context, repo, digest, dest string) error {
	if !digestRe.MatchString(digest) {
		return errNotDigest
	}
	c := &client{r: &r, hc: &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != via[0].URL.Scheme || len(via) > 5 {
			return errors.New("a redirect to another scheme, or too many redirects, is refused")
		}
		return nil
	}}}
	var m struct {
		MediaType string `json:"mediaType"`
		Config    descriptor
		Layers    []descriptor
		Manifests []struct {
			descriptor
			Platform map[string]string `json:"platform"`
		}
	}
	cur := digest
	for depth := 0; ; depth++ {
		rc, err := c.get(ctx, "/v2/"+repo+"/manifests/"+cur, acceptManifests, maxManifest)
		if err != nil {
			return err
		}
		b, err := readChecked(rc, cur, maxManifest)
		if err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
		m.Layers, m.Manifests = nil, nil
		if err := json.Unmarshal(b, &m); err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
		if len(m.Manifests) == 0 {
			break
		}
		if depth > 0 {
			return errors.New("an index inside an index")
		}
		cur = ""
		for _, e := range m.Manifests {
			if e.Annotations["vnd.docker.reference.type"] == "attestation-manifest" || e.Platform["os"] == "unknown" {
				continue
			}
			if cur != "" {
				return errors.New("the digest is an index of several images: pin the digest of one of them")
			}
			cur = e.Digest
		}
		if !digestRe.MatchString(cur) {
			return errors.New("the index names no usable image")
		}
	}
	if len(m.Layers) == 0 {
		return errors.New("the image has no layers")
	}
	if !digestRe.MatchString(m.Config.Digest) {
		return errors.New("bad config digest")
	}
	rc, err := c.get(ctx, "/v2/"+repo+"/blobs/"+m.Config.Digest, "", maxManifest)
	if err != nil {
		return err
	}
	if _, err := readChecked(rc, m.Config.Digest, maxManifest); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := os.MkdirAll(dest, 0o750); err != nil {
		return err
	}
	u := &unpacker{dest: dest}
	for _, l := range m.Layers {
		if !digestRe.MatchString(l.Digest) {
			return errors.New("bad layer digest")
		}
		gz := strings.HasSuffix(l.MediaType, "+gzip") || strings.HasSuffix(l.MediaType, "tar.gzip")
		if !gz && !strings.HasSuffix(l.MediaType, ".tar") {
			return fmt.Errorf("layer type %q is not supported", l.MediaType)
		}
		rc, err := c.get(ctx, "/v2/"+repo+"/blobs/"+l.Digest, "", maxBlob)
		if err != nil {
			return err
		}
		// The blob is streamed to a temporary file through the hash and the size limit, never held in memory, and unpacked only after
		// its digest has been checked: a hostile blob never reaches the destination.
		tmp, err := spool(rc, l.Digest, maxBlob)
		if err != nil {
			return fmt.Errorf("layer: %w", err)
		}
		err = func() error {
			defer os.Remove(tmp.Name()) //nolint:errcheck // a temporary file
			defer tmp.Close()           //nolint:errcheck // read only
			var src io.Reader = tmp
			if gz {
				zr, err := gzip.NewReader(tmp)
				if err != nil {
					return err
				}
				defer zr.Close() //nolint:errcheck // read only
				src = zr
			}
			if err := u.unpack(src); err != nil {
				return fmt.Errorf("layer %s: %w", l.Digest, err)
			}
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// spool copies a body to a new temporary file, refusing more than limit bytes, and checks its digest; the file is positioned at its start.
func spool(rc io.ReadCloser, digest string, limit int64) (*os.File, error) {
	defer rc.Close() //nolint:errcheck // read only
	f, err := os.CreateTemp("", "osbc-ocitool-*")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(rc, limit+1))
	if err != nil {
		return fail(err)
	}
	if n > limit {
		return fail(errors.New("a layer is longer than the limit"))
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != digest {
		return fail(fmt.Errorf("digest mismatch: asked for %s, got %s", digest, got))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	return f, nil
}

type unpacker struct {
	dest    string
	total   int64
	entries int
}

func (u *unpacker) unpack(r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if u.entries++; u.entries > maxEntries {
			return errors.New("too many entries")
		}
		name := h.Name
		clean := path.Clean(strings.TrimSuffix(name, "/"))
		if name == "" || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsRune(name, 0) || strings.Contains(name, `\`) {
			return fmt.Errorf("%q: a path outside the destination", name)
		}
		if strings.HasPrefix(path.Base(clean), ".wh.") {
			return fmt.Errorf("%q: whiteouts are not supported", name)
		}
		target := filepath.Join(u.dest, filepath.FromSlash(clean))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if u.total += h.Size; u.total > maxUnpacked {
				return errors.New("the image unpacks to more than the limit")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // target is under dest: the name was checked above
			if err != nil {
				return err
			}
			_, cerr := io.Copy(f, io.LimitReader(tr, h.Size))
			if err := errors.Join(cerr, f.Close()); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%q: entry type %q is not allowed (only files and folders)", name, h.Typeflag)
		}
	}
}
