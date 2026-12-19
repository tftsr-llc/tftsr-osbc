// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// The lookup helper is a read-only view of the signalling service: it answers one question, the dialog data of a call by its Call-ID, on a unix socket the
// recording service may use. The recording service itself never reaches the signalling service's control socket, which could end calls.

type lookupQuestion struct {
	CallID string `json:"call_id,omitempty"`
	// Pending asks for the Call-IDs the configuration marked for recording (and no call_id).
	Pending bool `json:"pending,omitempty"`
}

type lookupAnswer struct {
	Request *Request  `json:"request,omitempty"`
	Error   string    `json:"error,omitempty"`
	NoCall  bool      `json:"no_call,omitempty"`
	Pending []Pending `json:"pending,omitempty"`
}

const (
	maxQuestion  = 1024
	lookupWindow = 5 * time.Second
	// maxLookups is how many questions are asked of the signalling service at once: its control workers are few and others need them.
	maxLookups = 8
)

// ServeLookups answers the questions that come on l until ctx ends (it then returns the context's error). Each connection holds one question.
func ServeLookups(ctx context.Context, l net.Listener, rpc binrpc.RPC) error {
	slots := make(chan struct{}, maxLookups)
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return cerr // the end that was asked for
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				answer(c, rpc)
			}()
		default:
			_ = c.Close() // all the places are taken: the asker may ask again
		}
	}
}

func answer(c net.Conn, rpc binrpc.RPC) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(lookupWindow))
	line, err := bufio.NewReaderSize(io.LimitReader(c, maxQuestion+1), maxQuestion+1).ReadBytes('\n')
	if err != nil || len(line) > maxQuestion {
		return
	}
	var q lookupQuestion
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.More() {
		return
	}
	var out lookupAnswer
	if q.Pending {
		if q.CallID != "" {
			return // one question or the other, not both
		}
		ids, err := PendingCalls(rpc)
		if err != nil {
			out = lookupAnswer{Error: err.Error()}
		} else {
			out = lookupAnswer{Pending: ids}
		}
		_ = json.NewEncoder(c).Encode(out)
		return
	}
	r, err := Lookup(rpc, q.CallID)
	switch {
	case errors.Is(err, ErrNoCall):
		out = lookupAnswer{Error: err.Error(), NoCall: true}
	case err != nil:
		out = lookupAnswer{Error: err.Error()}
	default:
		out = lookupAnswer{Request: &r}
	}
	_ = json.NewEncoder(c).Encode(out)
}

// LookupClient asks the helper.
type LookupClient struct {
	Path string
}

// Find asks for a call.
func (lc LookupClient) Find(callID string) (Request, error) {
	return lc.FindContext(context.Background(), callID)
}

// FindContext asks for a call, giving up when ctx ends.
func (lc LookupClient) FindContext(ctx context.Context, callID string) (Request, error) {
	if !callIDOK(callID) {
		return Request{}, errors.New("siprec: the Call-ID is empty, too long or has characters it cannot")
	}
	ctx, cancel := context.WithTimeout(ctx, lookupWindow)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", lc.Path)
	if err != nil {
		return Request{}, errors.New("siprec: the lookup helper cannot be reached")
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(lookupWindow))
	if err := json.NewEncoder(c).Encode(lookupQuestion{CallID: callID}); err != nil {
		return Request{}, err
	}
	var a lookupAnswer
	if err := json.NewDecoder(io.LimitReader(c, 64<<10)).Decode(&a); err != nil {
		return Request{}, errors.New("siprec: the lookup helper gave no answer")
	}
	switch {
	case a.NoCall:
		return Request{}, ErrNoCall
	case a.Error != "":
		return Request{}, errors.New(a.Error)
	case a.Request == nil:
		return Request{}, errors.New("siprec: the lookup helper gave an empty answer")
	}
	return *a.Request, nil
}

// Pending asks for the Call-IDs of the answered calls the configuration marked for recording.
func (lc LookupClient) Pending(ctx context.Context) ([]Pending, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupWindow)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", lc.Path)
	if err != nil {
		return nil, errors.New("siprec: the lookup helper cannot be reached")
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(lookupWindow))
	if err := json.NewEncoder(c).Encode(lookupQuestion{Pending: true}); err != nil {
		return nil, err
	}
	var a lookupAnswer
	if err := json.NewDecoder(io.LimitReader(c, 4<<20)).Decode(&a); err != nil {
		return nil, errors.New("siprec: the lookup helper gave no answer")
	}
	if a.Error != "" {
		return nil, errors.New(a.Error)
	}
	return a.Pending, nil
}
