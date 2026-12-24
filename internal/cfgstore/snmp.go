// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// snmpMarker is where the hash of the file the agent was last set up with is kept (the state folder of the helper, which only root reads). While it is not that of the
// installed file the set-up is owed, whatever stopped it: a failure, a helper that was killed, an upgrade that wrote the files alone.
const snmpMarker = "var/lib/osbc-apply/osbc-snmp.json.sha256"

// What the note says instead of a hash: a set-up that has begun and not ended, and one with no file (the agent is stopped).
const (
	snmpOwed = "owed"
	snmpNone = "none"
)

// ApplySNMP makes the agent what the configuration and the password files say, and nothing else: only the agent's own file is rendered and installed, and only its
// service restarted, when the file is another one or the set-up is owed. It is what runs without a commit, so it must not make live whatever else would be rendered
// differently by now. The rules of the firewall are those of the configuration, which is the one that runs.
func (a *SystemApplier) ApplySNMP(c config.Config) error {
	if c.SNMP != nil {
		if a.SNMPPasswords == nil {
			return errors.New("the passwords of the SNMPv3 agent cannot be read here")
		}
		if err := a.installSNMP(c); err != nil {
			return err
		}
	}
	return a.setUpSNMP() // without the lock: it takes long, and a quiesce must not wait for it
}

// installSNMP writes the agent's file, and not while an upgrade or another change writes the files.
func (a *SystemApplier) installSNMP(c config.Config) error {
	unlock, err := deploy.LockPair(a.Root, pairLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	text, err := render.SNMPAgent(c, a.SNMPPasswords(c))
	if err != nil {
		return err
	}
	_, err = deploy.InstallOne(a.Root, render.SNMPConfigFile, text)
	return err
}

// setUpSNMP runs the set-up of the agent when the installed file is not the one it was last set up with.
func (a *SystemApplier) setUpSNMP() error {
	if a.SNMPSetup == nil {
		return nil
	}
	files, err := deploy.Installed(a.Root)
	if err != nil {
		return err
	}
	now := snmpNone
	if text, ok := files[render.SNMPConfigFile]; ok {
		sum := sha256.Sum256([]byte(text))
		now = hex.EncodeToString(sum[:])
	}
	marker := filepath.Join(a.Root, snmpMarker)
	had, noted, merr := readRuntimeFile(marker)
	if merr == nil && (string(had) == now || !noted && now == snmpNone) { // no note and no file: there never was an agent
		return nil
	}
	note := func(what string) error {
		if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
			return fmt.Errorf("the set-up of the SNMPv3 agent cannot be noted: %w", err)
		}
		if err := writeRuntimeFile(filepath.Dir(marker), marker, []byte(what)); err != nil {
			return fmt.Errorf("the set-up of the SNMPv3 agent cannot be noted: %w", err)
		}
		return nil
	}
	noteErr := note(snmpOwed) // the agent is set up all the same
	ctx, cancel := context.WithTimeout(context.Background(), snmpSetupTimeout)
	defer cancel()
	if err := a.SNMPSetup(ctx); err != nil {
		return fmt.Errorf("the SNMPv3 agent was not set up (osbc-snmp-setup.service): %w", err)
	}
	if noteErr != nil {
		return noteErr
	}
	return note(now)
}
