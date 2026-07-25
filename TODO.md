# Known gaps and follow-ups

Things deliberately left as they are, recorded so they are not rediscovered from
scratch. Each says what it is, where it lives, and what it would take to close.

## Silent fallbacks

gen-corim tries not to paper over contradictions in its inputs: a token that
names a hash algorithm disagreeing with its own measurements is rejected rather
than reinterpreted (see `scheme/digest.go`). The case below has not had the
same treatment yet. There is also no warning channel - every situation is either
a hard error or silence - which is why "that flag had no effect" has nowhere to
go.

### Triples in `comid-template.json` are dropped

`generator/template.go`, `comidMetadata`. Reference values and attestation
verification keys always come from the evidence, so a template carrying its own
has them discarded. Documented in the README, silent at runtime.

Suggested: leave as is, or warn. Not an error - the templates shipped under
`data/templates` would be tedious to keep triple-free otherwise.

### Checked and left alone

- PSA's `GetMeasurementType`, `GetMeasurementDesc` and `GetVersion` can only
  return `ErrOptionalFieldMissing` (`psatoken/swcomponent.go`), so the
  `err == nil` guards in `schemes/psa/psa.go` cannot swallow a real error.
  psatoken offers `FilterError` for the general case; it is not needed here.
- `realm.GetPersonalizationValue` is mandatory in ccatoken, so a token without
  one never decodes and the optional-RPV branch in `schemes/cca/realm.go` is
  effectively dead. Harmless, but not the optionality the CoRIM profile
  describes.

## Deferred while implementing

Scope deliberately left out, or done the short way. Not defects, but not
finished either.

### Evidence we read and do not emit

- **PSA `certification-reference`.** Both TF-M vectors carry one
  (`0604565272829-10010`). Its home is `psa-cert-num` (measurement-values key
  100, `corim/profiles/arm-psa`, `MvalExtensions.PsaCertNum`), but not in a
  reference value: draft-fdb-rats-psa-endorsements-10, section 3.5, makes it a
  Certification Claim, a `conditional-endorsement-triple-record` whose condition
  is the implementation ID plus the software components of the certified RoT,
  and whose endorsement carries the number.

  What is settled: the number is copied from the token, as everything else
  gen-corim emits is, even though the draft has the certification body assert
  it. The condition lists every software component, binding the certificate to
  exactly the image that was measured. The token writes the number as
  `\d{13}-\d{5}` and the draft's `psa-cert-num-type` as `[0-9]{13} - [0-9]{5}`,
  so the spaces are inserted; a profile 1 token carries only the 13 digits and
  gets no certification triple.

  What blocks it: corim's PSA profile registers `MvalExtensions` only on
  reference and endorsed values, not on `comid.ExtCondEndorseValue`. No PR
  changes that as of 2026-12-25. veraison/corim#221 had psa-cert-num support,
  registered on every mval and with a format check, but was closed in favour of
  #253, now `profiles/arm-psa`, which dropped it.
- **CCA platform `extension` and `peer-signers`.** ccatoken decodes both v2
  claims; the CCA platform profile has no measurement for either.

### CCA platform software components do not match in Veraison services

A CCA token does not carry the measurement of a software component but that
measurement hash-extended from zero (draft-ffm-rats-cca-token-05, section
4.9.1.2). `schemes/cca/platform.go` copies the token value into the
`cca.software-component` digest. Veraison services expects the unextended
measurement there and extends it before comparing (veraison/services#546), so
the generated platform CoRIM provisions, the signature and the platform
configuration verify, and the software components come back as unrecognized.
The realm CoRIM is not affected.

The unextended measurement cannot be computed from a token. Closing it: take
the measurements from an event log, such as the Firmware Activity Log the draft
names, which is not read at all yet.

### SEV-SNP: the instance is the launch measurement, not the chip

`schemes/snp/report.go`, `environment`. draft-deeglaze-amd-sev-snp-corim-profile-02,
section 3.1.1, identifies the environment by the chip ID or by the cloud service
provider. Veraison services looks reference values up by class id and an
instance holding the launch measurement, so that is what is emitted. The chip
ID is still there as MKey 3328, and there is no `--csp-id`.

Closing it: once services looks up by class and matches MKey 641 as a
measurement, return to the instance of the draft.

Services also still names the profile `tag:amd.com,2024:snp-corim-profile` and
rejects the 2025 tag emitted here.

The services side of both is described in
https://github.com/veraison/docs/blob/main/musings/amd-sev-snp-attestation.md,
"Relationship to the Draft CoRIM Profile".

### go-cose's chain revocation is not exported

`scheme/verify.go` reimplements `selectVerifiedChainWithRevocation` and
`checkChainRevocationStatus` from go-cose's `x509chain.go`, which are unexported
and only reachable through `VerifyWithX5Chain` on a COSE message. The policy
semantics are copied deliberately, so that `--crl-policy` means here what it
means to `corim` for a signed CoRIM.

Two refinements of go-cose are not copied: it relies on the latest list of an
issuer only, where we take every current one, and it honours or rejects an
`issuingDistributionPoint` and other critical extensions, where we ignore them.
A list scoped to CA certificates therefore counts as covering a leaf here.

Closing it: have go-cose export a chain-level helper, then drop ours.

## Test gaps

- **Goldens cover a subset.** `data/golden` holds psa-evidence, the tf-rmm CCA
  pair and the two SNP modes. The TF-M vectors, the legacy and draft CCA
  vectors, and the JSON and signed outputs are exercised but never compared byte
  for byte.
- **SNP revocation is checked at unit level only.** `snp/vcek.der` verifies the
  report against both the built-in and file-supplied anchors, but an AMD CRL is
  current for about six weeks, after which a test checking against it would
  fail; `applyCRLs` is driven directly instead. Nothing exercises `productLine`
  on a v3 report, or the VLEK bundles, for want of such reports.

## Upstream

### corim: `Triples.AddAttestVerifKey` dereferences a nil slice

Unlike `Comid.AddAttestVerifKey`, the `Triples` method does not create the list
first. We use the `Comid` wrappers throughout, which is the right thing anyway;
noted so the reason is not mistaken for style.
