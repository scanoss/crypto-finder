// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	runtimedebug "runtime/debug"
	"testing"
)

func TestBudgetBeforeProjectGraph(t *testing.T) {
	offline, deps, disabled, budget := scanOffline, scanDependencies, scanNoOfflineFallback, scanOfflineMemoryMB
	t.Cleanup(func() {
		scanOffline, scanDependencies, scanNoOfflineFallback, scanOfflineMemoryMB = offline, deps, disabled, budget
	})
	const initial = 768 << 20
	previous := runtimedebug.SetMemoryLimit(initial)
	t.Cleanup(func() { runtimedebug.SetMemoryLimit(previous) })
	for _, tc := range []struct {
		name                              string
		deps, offline, disabled, explicit bool
		mb                                int
		want                              int64
	}{
		{"default hybrid", true, false, false, false, 512, 512 << 20},
		{"offline", true, true, false, false, 512, 512 << 20},
		{"offline with redundant switch", true, true, true, false, 512, 512 << 20},
		{"service only", true, false, true, false, 512, initial},
		{"project only", false, false, false, false, 512, initial},
		{"explicit environment", true, false, false, true, 512, initial},
		{"disabled limit", true, false, false, false, 0, initial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOMEMLIMIT", "768MiB")
			if !tc.explicit {
				if err := os.Unsetenv("GOMEMLIMIT"); err != nil {
					t.Fatal(err)
				}
			}
			scanDependencies, scanOffline, scanNoOfflineFallback, scanOfflineMemoryMB = tc.deps, tc.offline, tc.disabled, tc.mb
			restore := limitDependencyScanMemory()
			got := runtimedebug.SetMemoryLimit(-1)
			restore()
			if got != tc.want {
				t.Errorf("before detection: memory limit %d, want %d", got, tc.want)
			}
			if after := runtimedebug.SetMemoryLimit(-1); after != initial {
				t.Errorf("memory limit leaked after scan: %d", after)
			}
		})
	}
}
