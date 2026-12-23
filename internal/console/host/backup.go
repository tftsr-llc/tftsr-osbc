// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A backup is the configuration and the files it names, encrypted with a passphrase: PBKDF2 with SHA-256 makes the key, AES-256-GCM seals the whole and finds any change. It has
// no users, no address of the web interface and no audit key: a system that was installed again has its own.
const (
	backupMagic  = "OSBCBAK1"
	backupRounds = 600000
	maxRounds    = 5000000
	maxBackup    = 64 << 20
	maxInBackup  = 1000
	configInside = "config.json"
)

// saved are the folders of a backup. Only plain files right in them are taken, and put back only there.
var saved = []struct {
	dir, owner string
	mode       os.FileMode
	skip       []string
}{
	{"/etc/osbc/tls", "root:kamailio", 0o640, nil},
	{"/etc/osbc-api", "root:osbc", 0o640, []string{"osbc-api.conf", "api.crt", "api.key", "audit-collector-ca.pem", "audit-collector.crt", "audit-collector.key"}},
	{"/etc/osbc-api/sso", "root:osbc", 0o640, nil},
	{"/etc/osbc-capture", "", 0o600, nil},
	{"/etc/osbc-ha", "osbc-ha:osbc-ha", 0o600, nil},
	{"/etc/osbc-logfwd", "osbc-logfwd:osbc-logfwd", 0o600, nil},
	{"/etc/osbc-license", "", 0o644, nil},
}

var savedName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,200}$`)

func backupKey(phrase string, salt []byte, rounds int) (cipher.AEAD, error) {
	k, err := pbkdf2.Key(sha256.New, phrase, salt, rounds, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func sealBackup(phrase string, plain []byte, rounds int) ([]byte, error) {
	head := make([]byte, 0, 40)
	head = append(head, backupMagic...)
	head = binary.BigEndian.AppendUint32(head, uint32(rounds)) //nolint:gosec // a small constant
	salt := make([]byte, 16+12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	head = append(head, salt...)
	a, err := backupKey(phrase, salt[:16], rounds)
	if err != nil {
		return nil, err
	}
	return a.Seal(slices.Clone(head), salt[16:], plain, head), nil
}

func openBackup(phrase string, b []byte) ([]byte, error) {
	const head = 8 + 4 + 16 + 12
	if len(b) < head || string(b[:8]) != backupMagic {
		return nil, errors.New("this is not a backup of an SBC")
	}
	rounds := int(binary.BigEndian.Uint32(b[8:]))
	if rounds < 1 || rounds > maxRounds {
		return nil, errors.New("this is not a backup of an SBC")
	}
	a, err := backupKey(phrase, b[12:28], rounds)
	if err != nil {
		return nil, err
	}
	plain, err := a.Open(nil, b[28:head], b[head:], b[:head])
	if err != nil {
		return nil, errors.New("the passphrase is wrong, or the file was changed")
	}
	return plain, nil
}

func backupCreate(ctx context.Context, j *job) error {
	if len(j.secret) < 12 {
		return errors.New("the passphrase needs at least 12 characters")
	}
	var conf bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-api", Args: []string{"config", "export"}, Out: &conf, User: "osbc", Limit: time.Minute}); err != nil {
		return errors.New("the configuration of this SBC cannot be read")
	}
	var plain bytes.Buffer
	z := gzip.NewWriter(&plain)
	t := tar.NewWriter(z)
	n, size := 0, 0
	add := func(name string, b []byte) error {
		if n, size = n+1, size+len(b); n > maxInBackup || size > maxBackup/2 {
			return errors.New("there are too many files for a backup")
		}
		if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: j.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := t.Write(b)
		return err
	}
	if err := add(configInside, conf.Bytes()); err != nil {
		return err
	}
	for _, s := range saved {
		l, err := os.ReadDir(j.path(s.dir))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, f := range l {
			if !f.Type().IsRegular() || !savedName.MatchString(f.Name()) || slices.Contains(s.skip, f.Name()) {
				continue
			}
			b, err := j.readFile(filepath.Join(s.dir, f.Name()), 16<<20)
			if err != nil {
				return err
			}
			if err := add(strings.TrimPrefix(s.dir, "/")+"/"+f.Name(), b); err != nil {
				return err
			}
		}
	}
	if err := errors.Join(t.Close(), z.Close()); err != nil {
		return err
	}
	b, err := sealBackup(j.secret, plain.Bytes(), backupRounds)
	if err != nil {
		return err
	}
	if err := j.toUSB(ctx, j.fileName("backup", ".osbc"), func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
		return err
	}
	j.say("%d files are in it. Without the passphrase nobody can read it, and nobody can find the passphrase for you.", n)
	return nil
}

type savedFile struct {
	dir  int
	name string
	body []byte
}

// readBackup checks everything that is in a backup before anything of it is written.
func readBackup(plain []byte) (conf []byte, files []savedFile, err error) {
	z, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, nil, errors.New("the backup cannot be read")
	}
	t := tar.NewReader(io.LimitReader(z, maxBackup))
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(files) > maxInBackup {
			return nil, nil, errors.New("the backup cannot be read")
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return nil, nil, errors.New("the backup cannot be read")
		}
		if h.Name == configInside && conf == nil {
			conf = b
			continue
		}
		dir, name := filepath.Split("/" + h.Name)
		i := slices.IndexFunc(saved, func(s struct {
			dir, owner string
			mode       os.FileMode
			skip       []string
		}) bool {
			return s.dir+"/" == dir
		})
		if h.Typeflag != tar.TypeReg || i < 0 || !savedName.MatchString(name) || slices.Contains(saved[i].skip, name) {
			return nil, nil, errors.New("the backup has a file that is none of a backup: nothing was changed")
		}
		files = append(files, savedFile{i, name, b})
	}
	if conf == nil {
		return nil, nil, errors.New("the backup has no configuration")
	}
	return conf, files, nil
}

func backupRestore(ctx context.Context, j *job) error {
	b, err := j.fromUSB(ctx, j.args["file"], maxBackup)
	if err != nil {
		return err
	}
	plain, err := openBackup(j.secret, b)
	if err != nil {
		return err
	}
	conf, files, err := readBackup(plain)
	if err != nil {
		return err
	}
	if !j.exists(apiConf) {
		return errors.New("this SBC is not set up yet: use setup first")
	}
	for _, f := range files {
		s := saved[f.dir]
		if err := j.writeFile(filepath.Join(s.dir, f.name), f.body, s.mode, s.owner); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	j.say("%d files are back. The configuration follows.", len(files))
	return j.importConfig(ctx, string(conf))
}
