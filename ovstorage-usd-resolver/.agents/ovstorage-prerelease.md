# Qualify Against Unreleased ovstorage

Maintainer task. Read the "ovstorage version and API floor" section of
[`docs/compatibility-matrix.md`](../docs/compatibility-matrix.md) and the
"ovstorage release dependency" row of
[`docs/decisions/README.md`](../docs/decisions/README.md) first.

## When to use it

Use pre-release mode only when a resolver change needs ovstorage API newer than
the latest ovstorage release. The PR cannot otherwise get a green maintainer
`wheel-build` until ovstorage ships. Leave it as soon as a release carries the
API. Use candidate mode when qualifying a resolver RC against a tagged
ovstorage RC with published SDK packages. Other changes use the released pin.

## The pin

`.github/ovstorage-pin.json` is the one ovstorage pin for `wheel-build`;
`tools/release/ovstorage_pin.py` validates it:

- release mode, `{"mode": "release", "tag": "vX.Y.Z"}`: public source at the
  tag and providers from `pip install ovstorage==X.Y.Z`;
- candidate mode names the tagged RC in the private ovstorage development repository
  with `"mode": "candidate"`, its `tag`, the full commit `sha`, and the
  per-platform `archive_sha256` map described below. ovstorage's finalize keeps
  RC tags as candidate provenance (earlier tags,
  including `v0.5.0-rc3`, are lightweight). It qualifies a resolver
  candidate only, never a final. CI fetches `refs/tags/<tag>` with the read-only
  deploy key and compares the checked-out `git rev-parse HEAD` to `sha` before
  exporting source. `wheel-build` compiles the C API from that commit. It does
  not build ovstorage's wheel: ovstorage publishes each candidate's wheels, and
  `wheel-build` fetches them on the self-hosted pool and admits each one only
  by the SHA-256 that `tools/release/ovstage_pins.json` pins for it
  (`build_ovstorage_wheel.py check`). Their version is the release version,
  `X.Y.Z`, with no commit stamp; the pinned digest binds them to the candidate.
  Evidence binds mode, tag and SHA. Each platform's provider evidence also records
  `ovstorage.provider_wheel_sha256` from pip's installed-wheel `direct_url.json`
  receipt and requires it to equal that platform's pinned wheel digest. CI
  reinstalls the verified archive even when its release version is already
  installed; a missing installation receipt or hash fails closed. SDK provisioning
  checks the archive SHA-256 before opening its release manifest.
- pre-release mode, `{"mode": "prerelease", "sha": "<40-hex commit>"}`: one
  exact commit of the private ovstorage development repository. `wheel-build`
  compiles the C API from that commit and builds ovstorage's own wheel, with
  its bundled providers, from the same commit on Linux x86_64, Linux aarch64
  and Windows x86_64. The providers come from that wheel, not PyPI. The usual
  tests run unchanged. The installed-consumer check installs the resolver wheel
  without dependency resolution, because its declared ovstorage range names
  releases only. Evidence records `ovstorage_mode` and the commit.
  Optionally, `"sdk_package_version": "X.Y.Z-dev.<label>"` names a development version of ovstorage's platform archives built from that commit. Only `kit-dev-package.yml` reads it. ovstorage stopped publishing development builds when it retired the Kit-only `ovstorage-sdk` 7z and publishes platform archives for candidates and releases only, so build development Kit packages on a candidate or release pin; see "Development packages for Kit CI" in the maintainer release runbook. A one-run `ovstorage_sha` override drops it.

Pre-release runs need the read-only deploy key that the combined-source
workflows use. Without it, a run fails; it never falls back to release mode.
Pull requests from forks cannot use pre-release mode.

## Choose the commit

1. Take a commit on `main` of the ovstorage development repository that
   contains the needed change, normally the merge commit of the ovstorage pull
   request that added it. Never a branch, pull-request head or tag: the pin
   takes a full 40-hex SHA and rejects tags and refs, and `wheel-build`
   refuses a commit that is not on `main`, from the pin or a dispatch input.
2. Try it first. Dispatch `wheel-build` on your branch with
   `ovstorage_mode=prerelease` and `ovstorage_sha=<sha>`; the inputs override
   the pin for that run only.
3. Set the pin in the pull request that needs the API, and record why in its
   description: the ovstorage change it depends on, the chosen SHA, the release
   expected to carry it, and a link to the green pre-release run.

## Candidate pin flip

Once storage maintainers publish a candidate such as `v0.5.0-rc1` and its platform archives
(`<version>/ovstorage-vX.Y.Z-<platform>.tar.gz`, `.zip` on Windows; `<version>` is `0.5.0-rc.1` for that tag):

1. Resolve the tag's peeled commit in the private ovstorage development repository
   (use the tag's `^{}` entry for an annotated tag, not the tag-object SHA).
   Confirm all three platform archives' `release-manifest.json` `source_sha` is that same commit.
2. Open a dedicated PR changing `.github/ovstorage-pin.json` to the candidate
   shape above with the actual full SHA. From that RC's `candidate-manifest.json`,
   check `rc_tag` and `source_sha`, then copy the three `artifacts[].sha256`
   values into `archive_sha256`, keyed by `linux-x86_64`, `linux-aarch64`
   (the `linux-arm64` tarball), and `windows-x86_64` (the zip). Do not use
   the `wheels` rows or digests calculated from a fresh download as archive pins.
   Record the storage release and SDK
   evidence; do not change the release-mode contract to an RC tag.
3. Run `python3 tools/release/ovstorage_pin.py resolve --allow-candidate` and
   let CI verify the tag/SHA and provider evidence. Merge after qualification.
4. Follow Phase 2 and **Binary packages for Kit** in
   the maintainer release runbook: prepare dated release
   notes, dispatch `release-candidate` on `main` with `write_waiver` and an empty
   `write_evidence`, and retain the published lock entries. Candidates need
   no approval. Candidate mode rejects recorded write evidence; its waiver
   serves internal qualification only. `release-finalize` refuses a candidate
   pinned to an ovstorage RC, so final approval reviews the write-gate decision
   of the later release-qualified RC.

The self-hosted provisioning job runs `kit_openusd.py fetch --target <platform>
--config <configuration> --out <dir>` from `tools/release/` for each target,
writing that target's `openusd.7z`, `onetbb.7z` and `imath.7z`, and
`kit_msvc.py fetch --out <dir>` for Kit's MSVC and Windows SDK. Every archive
is checked against its SHA-256 in `tools/release/kit_pins.json`, which records
the Kit commit those inputs come from. Hosted builders receive the archives as
artifacts; Windows legs run `kit_msvc.py setup --archive-dir <dir>` to compile
with Kit's MSVC, and every leg runs `kit_openusd.py acquire --archive-dir <dir>`
with the same target/configuration. Require the archive directory to exist
before invoking acquisition so a missing artifact cannot fall back to an
internal download. Each step also runs with `--flavor rendering-ov` after the subcommand
(`kit_openusd.py fetch --flavor rendering-ov ...`) for the
Rendering OpenUSD package, `ovstorage-usd-resolver-openusd-ov-25.11` (#406),
whose archives live under `kit-openusd-archives/rendering-ov/`. Moving to a
newer Kit revision is a separate change; see
**Moving to a newer Kit revision** in the maintainer release runbook.

Do not flip the committed development pin before the tag and SDK packages
exist. Missing access, a mismatched SHA or missing package is a failure, not a
reason to bypass a gate. Candidate mode needs the same deploy key and fork
restrictions as pre-release mode. A final needs a release-mode pin and fresh
release-mode evidence; changing the JSON alone cannot promote RC evidence.

## Bump it

When the change needs a later ovstorage commit, choose it the same way, run the
dispatch, then change only `sha` and give the reason in the pull request.
Drop or replace `sdk_package_version` in the same change: it names the previous commit's archives, and provisioning refuses an archive whose `release-manifest.json` `source_sha` differs from `sha`.

A candidate pin moves to a later RC of the same release in a dedicated PR that changes `tag`, `sha`, and `archive_sha256` together, checked as in the candidate pin flip above: the tag's peeled commit, and platform archives for all three platforms whose `release-manifest.json` `source_sha` is that commit (`python3 tools/release/ovstorage_sdk_package.py fetch --version X.Y.Z-rc.N --platform <platform> --sha <sha> --out-dir <dir>` checks one). The archive version, `X.Y.Z-rc.N`, follows from the tag. The same PR updates every restatement of the pinned candidate: an `[Unreleased]` CHANGELOG entry, each doc that names the candidate's tag or archive version (`git grep` the previous tag), the ovstorage wheels in `tools/release/ovstage_pins.json`, copied from the `ovstorage` wheel rows of the candidate's `candidate-manifest.json` (`wheel-build` installs exactly these; `python3 tools/release/ovstage_pins.py fetch --distribution ovstorage --out <dir>` downloads them and checks each SHA-256; `check` only validates the pin document), and `storage_sha` in `tools/release/combined-source.json` when its `storage_version` is the candidate's release. `PinRestatementTests` in `tools/release/tests/test_ovstorage_pin.py` fails on any doc or manifest left behind; `CHANGELOG.md`, the maintainer release docs and this guide cite RCs as history or examples and are not checked.

## Leave it

At the first ovstorage release tag that contains the change, open a pull
request of its own that switches the pin back to release mode with that tag.
Moving the release also moves the release contract in
`tools/release/wheel_contract.py`; pin validation fails if the two disagree.

## Do not

- Mix revisions. The C API source and the providers always come from the same
  commit; `wheel-build` fails when they differ. Do not stage providers from
  PyPI or another build in pre-release mode.
- Weaken, skip or loosen a test to make a pre-release run pass.
- Cut a release candidate on a pre-release pin. `release-candidate` refuses it,
  and release verification refuses pre-release evidence.
- Cite a pre-release run as release qualification or as a support claim.
