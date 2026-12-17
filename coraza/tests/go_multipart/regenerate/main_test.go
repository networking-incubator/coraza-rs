// Copyright 2026 Coraza Rust Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"
)

func TestRawPartsOnlyRenamesHeaders(t *testing.T) {
	const name = "Content-Transfer-Encoding"
	const before = "--b\r\nX-Value: " + name + "\r\n"
	const after = ": quoted-printable\r\n\r\n" + name + ": literal\r\n--b--\r\n"
	body := []byte(before + name + after)
	if result := rawParts(body); !bytes.Equal(result, []byte(before+"Content-Transfer-Encodinx"+after)) || string(body) != before+name+after {
		t.Fatalf("renamed non-header bytes or mutated the original request %q, %q", body, result)
	}
}
