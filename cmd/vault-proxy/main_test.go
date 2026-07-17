package main

import "testing"

func TestRunMissingConfig(t *testing.T) {
	t.Parallel()

	if code := run(nil); code != 2 {
		t.Fatalf("code = %d", code)
	}
}
