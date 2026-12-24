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
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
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
	aboutInside  = "about.json"
	licenseDir   = "/etc/osbc-license"
	haDir        = "/etc/osbc-ha"
	pairKey      = haDir + "/key"
	minPhrase    = 12
)

// aboutBackup says where a backup was made.
type aboutBackup struct {
	Machine string `json:"machine"`
	Host    string `json:"host"`
}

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
	{"/etc/osbc-snmp-keys", "", 0o600, nil}, // the management service takes them within a minute
	{haDir, "osbc-ha:osbc-ha", 0o600, nil},
	{"/etc/osbc-logfwd", "osbc-logfwd:osbc-logfwd", 0o600, nil},
	{licenseDir, "", 0o644, nil},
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
	if len(j.secret) < minPhrase {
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
	host, _ := j.readFile("/etc/hostname", 256)
	id, err := json.Marshal(aboutBackup{j.machine(), strings.TrimSpace(string(host))})
	if err != nil {
		return err
	}
	if err := errors.Join(add(configInside, conf.Bytes()), add(aboutInside, id)); err != nil {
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
	rounds := j.rounds
	if rounds == 0 {
		rounds = backupRounds
	}
	b, err := sealBackup(j.secret, plain.Bytes(), rounds)
	if err != nil {
		return err
	}
	name := j.fileName("backup", ".osbc")
	if j.args["save"] != "" {
		if err := j.keep(spool.BackupDir, "backups", func(path string) error { return j.writeFile(filepath.Join(path, name), b, 0o640, "root:osbc") }); err != nil {
			return err
		}
		j.say("Saved as %s for a day: an administrator downloads it in the web interface, on the page Maintenance.", name)
	} else if err := j.toUSB(ctx, name, func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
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
func readBackup(plain []byte) (conf []byte, about aboutBackup, files []savedFile, err error) {
	z, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, about, nil, errors.New("the backup cannot be read")
	}
	t := tar.NewReader(io.LimitReader(z, maxBackup))
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(files) > maxInBackup {
			return nil, about, nil, errors.New("the backup cannot be read")
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return nil, about, nil, errors.New("the backup cannot be read")
		}
		if h.Name == configInside && conf == nil {
			conf = b
			continue
		}
		if h.Name == aboutInside && h.Typeflag == tar.TypeReg {
			if err := json.Unmarshal(b, &about); err != nil {
				return nil, about, nil, errors.New("the backup cannot be read")
			}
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
			return nil, about, nil, errors.New("the backup has a file that is none of a backup: nothing was changed")
		}
		files = append(files, savedFile{i, name, b})
	}
	if conf == nil {
		return nil, about, nil, errors.New("the backup has no configuration")
	}
	return conf, about, files, nil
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
	conf, about, files, err := readBackup(plain)
	if err != nil {
		return err
	}
	if !j.exists(apiConf) {
		return errors.New("this SBC is not set up yet: use setup first")
	}
	own := j.machine()
	other := own == "" || about.Machine != own
	if other && j.args["other-node"] == "" {
		return errors.New("this backup was made on another machine (" + console.CleanLine(about.Host, 64) + "): nothing was changed. With other-node it is taken, without its license and its password for the power-off of the peer")
	}
	var lic []byte
	var rest []placed
	for _, f := range files {
		p := filepath.Join(saved[f.dir].dir, f.name)
		switch {
		case p == licenseFile:
			if !other {
				lic = f.body
			}
		case other && (saved[f.dir].dir == licenseDir || saved[f.dir].dir == haDir && p != pairKey): // what is there beside the key of the pair is what the peer is powered off with
		default:
			rest = append(rest, placed{p, f.body, saved[f.dir].mode, saved[f.dir].owner})
		}
	}
	if lic != nil {
		if state, ok := j.licenseState(ctx); ok {
			lic = nil
			j.say("The license of this SBC stays, and the one of the backup is not used.")
			if state == "expired" || state == "grace" {
				j.say("THE LICENSE OF THIS SBC HAS EXPIRED: put a valid one in place with license install.")
			}
		}
	}
	args := j.importArgs()
	if err := j.configChange(ctx, change{stdin: string(conf), args: args, dry: append(slices.Clone(args), "-check"), files: rest, license: lic}); err != nil {
		return err
	}
	j.say("%d files are back.", len(rest))
	return nil
}

// licenseState is the state of the license that is there; ok says that it is one of this machine. It stays then: it is newer than a backup.
func (j *job) licenseState(ctx context.Context) (state string, ok bool) {
	if !j.exists(licenseFile) {
		return "", false
	}
	var b bytes.Buffer
	if err := j.Run(ctx, Proc{Prog: "osbc-license", Args: []string{"show", "-file", j.path(licenseFile)}, Out: &capped{w: &b, left: 64 << 10}, Limit: time.Minute}); err != nil {
		return "", false
	}
	for l := range strings.Lines(b.String()) {
		if s, is := strings.CutPrefix(l, "state:"); is {
			return strings.TrimSpace(s), true
		}
	}
	return "", true
}

// machine is the id of this machine, which stays when the system is installed again ("": it has none).
func (e *Env) machine() string {
	b, err := e.readFile("/sys/class/dmi/id/product_uuid", 256)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(b)))
}
