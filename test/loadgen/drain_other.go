// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package main

// drain does nothing here: what the reader has not taken by the deadline of close counts as lost.
func (s *stream) drain([]byte) {}
