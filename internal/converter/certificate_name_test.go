// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or
// modify it under the terms of the GNU General Public License
// as published by the Free Software Foundation; version 2.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.

package converter

import "testing"

func TestCertificateDisplayName(t *testing.T) {
	tests := []struct {
		name     string
		metadata map[string]string
		want     string
	}{
		{"type and format", map[string]string{"certificateType": "X.509", "certificateFormat": "PEM"}, "X.509 PEM certificate"},
		{"same type and format", map[string]string{"certificateType": "X.509", "certificateFormat": "X.509"}, "X.509 certificate"},
		{"format only", map[string]string{"certificateFormat": " DER "}, "DER certificate"},
		{"nothing known", map[string]string{}, "certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := certificateDisplayName(tt.metadata); got != tt.want {
				t.Errorf("certificateDisplayName() = %q, want %q", got, tt.want)
			}
		})
	}
}
