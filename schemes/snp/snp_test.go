// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package snp

import (
	"bytes"
	"testing"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/gen-corim/scheme/schemetest"
)

const testReport = "../../data/snp/report.bin"

func Test_Generate_golden(t *testing.T) {
	schemetest.Golden(t, New, schemetest.GoldenDir, testReport, "--skip-verify")
}

func Test_environment(t *testing.T) {
	measurement := bytes.Repeat([]byte{0xc1}, 48)

	for _, tv := range []struct {
		signer abi.ReportSigner
		oid    string
		err    string
	}{
		{signer: abi.VcekReportSigner, oid: ClassIDByChip},
		{signer: abi.VlekReportSigner, oid: ClassIDByCsp},
		{signer: abi.NoneReportSigner, err: "invalid signing key: None"},
	} {
		report := &sevsnp.Report{SignerInfo: abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: tv.signer})}

		env, err := environment(report, measurement)
		if tv.err != "" {
			assert.ErrorContains(t, err, tv.err)
			continue
		}

		require.NoError(t, err)

		oid, err := env.Class.ClassID.GetOID()
		require.NoError(t, err)
		assert.Equal(t, tv.oid, oid)
		assert.Equal(t, measurement, env.Instance.Bytes())
	}
}
