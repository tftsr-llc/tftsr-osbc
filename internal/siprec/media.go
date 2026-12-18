// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// Subscriber asks the media relay (RTPEngine) for a copy of the media of a call, by its subscribe commands. The relay sends the copy to the recording
// server: nothing about the call's own media changes.
type Subscriber struct {
	Client *relay.Client
}

// Subscription is the relay's offer for a recording: the SDP to send the recording server, and the tag that names the subscription.
type Subscription struct {
	SDP string
	Tag string
}

func str(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

// Subscribe asks for the media of the given tags of a call (the caller's and the callee's, one stream each).
func (s *Subscriber) Subscribe(ctx context.Context, callID string, fromTags []string) (Subscription, error) {
	if callID == "" || len(fromTags) == 0 {
		return Subscription{}, errors.New("siprec: a subscription needs the call id and the tags to copy")
	}
	tags := make([]any, len(fromTags))
	for i, t := range fromTags {
		tags[i] = t
	}
	m, err := s.Client.Do(ctx, map[string]any{"command": "subscribe request", "call-id": callID, "from-tags": tags})
	if err != nil {
		return Subscription{}, fmt.Errorf("siprec: subscribe request: %w", err)
	}
	sub := Subscription{SDP: str(m, "sdp"), Tag: str(m, "to-tag")}
	if sub.SDP == "" || sub.Tag == "" {
		return Subscription{}, errors.New("siprec: the relay answered the subscription without an SDP or a tag")
	}
	return sub, nil
}

// Answer gives the relay the recording server's SDP, so it starts sending the media there.
func (s *Subscriber) Answer(ctx context.Context, callID, tag, sdp string) error {
	if callID == "" || tag == "" || sdp == "" {
		return errors.New("siprec: an answer needs the call id, the tag and the SDP")
	}
	_, err := s.Client.Do(ctx, map[string]any{"command": "subscribe answer", "call-id": callID, "to-tag": tag, "sdp": sdp})
	if err != nil {
		return fmt.Errorf("siprec: subscribe answer: %w", err)
	}
	return nil
}

// Unsubscribe stops the copy.
func (s *Subscriber) Unsubscribe(ctx context.Context, callID, tag string) error {
	if callID == "" || tag == "" {
		return errors.New("siprec: an unsubscribe needs the call id and the tag")
	}
	_, err := s.Client.Do(ctx, map[string]any{"command": "unsubscribe", "call-id": callID, "to-tag": tag})
	if err != nil {
		return fmt.Errorf("siprec: unsubscribe: %w", err)
	}
	return nil
}
