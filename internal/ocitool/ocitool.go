// SPDX-License-Identifier: AGPL-3.0-only

// Package ocitool builds a reproducible one-layer OCI image layout from a directory, and fetches an image BY DIGEST from a
// registry into a directory. It exists so that the build inputs that live in the owner's Harbor (the Go module tree and the
// CI tools) can be made and used without Docker, a shell JSON parser or a registry client on the runner: only the standard
// library. Nothing here pushes anything.
package ocitool

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	mtOCIManifest = "application/vnd.oci.image.manifest.v1+json"
	mtOCIConfig   = "application/vnd.oci.image.config.v1+json"
	mtOCILayer    = "application/vnd.oci.image.layer.v1.tar"
)

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// BuildOptions says what to put in the image and where to write the layout.
type BuildOptions struct {
	Root string // the directory whose content becomes the root of the image
	Out  string // the layout directory to create (must not exist or be empty)
	Tag  string // recorded as the ref name in index.json
	Arch string // image architecture, "amd64" by default
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

type imageConfig struct {
	Architecture string         `json:"architecture"`
	OS           string         `json:"os"`
	Config       struct{}       `json:"config"`
	RootFS       map[string]any `json:"rootfs"`
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Build writes an OCI layout whose digest depends only on the content of Root (names, file bytes and whether a file is executable:
// no times, owners or other modes), and returns the manifest digest. The layer is not compressed, so the digest does not depend on
// the compressor of the Go version that made it.
func Build(o BuildOptions) (string, error) {
	if o.Arch == "" {
		o.Arch = "amd64"
	}
	if ents, err := os.ReadDir(o.Out); err == nil && len(ents) > 0 {
		return "", fmt.Errorf("%s is not empty", o.Out)
	}
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	epoch := time.Unix(0, 0)
	err := filepath.WalkDir(o.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(o.Root, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		h := &tar.Header{Name: rel, ModTime: epoch, Format: tar.FormatPAX}
		switch {
		case d.IsDir():
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, rel+"/", 0o755
			return tw.WriteHeader(h)
		case d.Type().IsRegular():
			info, err := d.Info()
			if err != nil {
				return err
			}
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o644, info.Size()
			if info.Mode()&0o111 != 0 {
				h.Mode = 0o755
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			f, err := os.Open(p) //nolint:gosec // the caller's own build directory
			if err != nil {
				return err
			}
			defer f.Close() //nolint:errcheck // read only
			_, err = io.Copy(tw, f)
			return err
		default:
			return fmt.Errorf("%s: only directories and regular files go into an image", rel)
		}
	})
	if err != nil {
		return "", err
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	layerDigest := sha(layer.Bytes())
	cfg, err := json.Marshal(imageConfig{Architecture: o.Arch, OS: "linux", RootFS: map[string]any{"type": "layers", "diff_ids": []string{layerDigest}}})
	if err != nil {
		return "", err
	}
	man, err := json.Marshal(manifest{SchemaVersion: 2, MediaType: mtOCIManifest,
		Config: descriptor{MediaType: mtOCIConfig, Digest: sha(cfg), Size: int64(len(cfg))},
		Layers: []descriptor{{MediaType: mtOCILayer, Digest: layerDigest, Size: int64(layer.Len())}}})
	if err != nil {
		return "", err
	}
	manDigest := sha(man)
	idx := struct {
		SchemaVersion int          `json:"schemaVersion"`
		Manifests     []descriptor `json:"manifests"`
	}{2, []descriptor{{MediaType: mtOCIManifest, Digest: manDigest, Size: int64(len(man))}}}
	if o.Tag != "" {
		idx.Manifests[0].Annotations = map[string]string{"org.opencontainers.image.ref.name": o.Tag}
	}
	idxJSON, err := json.Marshal(idx)
	if err != nil {
		return "", err
	}
	blobs := filepath.Join(o.Out, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o750); err != nil {
		return "", err
	}
	for _, b := range [][]byte{layer.Bytes(), cfg, man} {
		if err := os.WriteFile(filepath.Join(blobs, sha(b)[len("sha256:"):]), b, 0o600); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(o.Out, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(o.Out, "index.json"), idxJSON, 0o600); err != nil {
		return "", err
	}
	return manDigest, nil
}

var errNotDigest = errors.New("a full sha256 digest is required: a tag can be moved")
