---
name: ovstorage-contributor-run-integration-tests
description: Run, troubleshoot, or explain ovstorage's app-level integration suite locally. Use when choosing between hermetic and live-cloud targets, exercising the Rust/C++ or Python legs, configuring a credential mapper or pre-exported credentials, or checking that backend skips cannot produce a false-green result.
license: CC-BY-4.0
version: "0.1.0"
author: NVIDIA Omniverse
tags: [ovstorage, integration, testing, cloud, contributor]
tools: [Read, Bash]
compatibility: Requires an ovstorage checkout. Live fixtures require suitable backend credentials, and the Hugging Face write and bucket targets a Hub token that can write to a scratch repository or a scratch Storage Bucket, from the checkout's credential mapper or from the caller; the C++ leg requires Unix, CMake 3.16+, and a C++20 compiler.
---

# Run Integration Tests

## Ground the run

Read [`ovstorage-integration-tests/README.md`](../../ovstorage-integration-tests/README.md)
for the local workflow and its scenario, credential, and skip semantics.

Check `git status --short` before running anything. Do not print credentials or
copy internal fixture names into public-source files.

## Choose the target

Run both legs unless the request explicitly narrows the binding surface:

| Mode | Rust + C++ | Python |
|---|---|---|
| Local hermetic (`file`) | `make test-integration` | `make test-integration-python` |
| Emulator hermetic (`file,azure,gcs`) | start the fixtures, then `make INTEGRATION_HERMETIC_REQUIRE=file,azure,gcs test-integration` | start the fixtures, then `make INTEGRATION_HERMETIC_REQUIRE=file,azure,gcs test-integration-python` |
| Live cloud | `OVSTORAGE_HUGGINGFACE_REPO_ID=nvidia/ovstorage-cicd-public OVSTORAGE_HUGGINGFACE_REPO_TYPE=dataset OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3,huggingface make test-integration-live` | the same variables with `make test-integration-python-live` |
| Live anonymous read of the public Hugging Face dataset | `OVSTORAGE_HUGGINGFACE_REPO_ID=nvidia/ovstorage-cicd-public OVSTORAGE_HUGGINGFACE_REPO_TYPE=dataset OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface make test-integration-live` | the same variables with `make test-integration-python-live` |
| Live anonymous read of the public Hugging Face bucket | `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET=nvidia/ovstorage-cicd-public OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-public-bucket make test-integration-live` | the same variable with `make test-integration-python-live` |
| Live Hugging Face writes, credential mapper present | `OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-live` | `OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-python-live` |
| Live Hugging Face writes, own token | `OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID=<org>/<scratch-dataset> OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE=dataset OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE=<token file> OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-live` | the same variables with `make test-integration-python-live` |
| Live Hugging Face bucket writes, credential mapper present | `OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-live` | `OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-python-live` |
| Live Hugging Face bucket writes, own token | `OVSTORAGE_HUGGINGFACE_BUCKET=<org>/<scratch-bucket> OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE=<token file> OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-live` | the same variables with `make test-integration-python-live` |

The ordinary hermetic targets require `file` and forbid live
`azure,s3,gcs,huggingface,huggingface-public-bucket,huggingface-write,huggingface-bucket`.
For the emulator matrix, run `python tools/ovtasks/fake_gcs.py start` and
`python tools/ovtasks/azurite.py start`, then set
`OVSTORAGE_FAKE_GCS_ENDPOINT=http://127.0.0.1:4443` and
`OVSTORAGE_AZURITE_ENDPOINT=http://127.0.0.1:10000` on each Make invocation.
Those endpoint variables accept loopback IPs only and never consume ambient
live credentials. The live targets must carry
`OVSTORAGE_REQUIRE_LIVE_BACKENDS`; otherwise missing or rejected credentials
can turn every requested cloud backend into a skip.

## Authenticate live runs

Private staging checkouts may provide a credential mapper that is deliberately
excluded from the public source tree. When the checkout has one, it is the
default route for a local live run: the live Make targets source it in the
test shell, and it supplies the fixtures and credentials of `azure`, `s3`,
`gcs`, `huggingface-write` and `huggingface-bucket`, so naming the selectors
is enough. Set `LIVE_ENV_SCRIPT=<path>` to source another trusted mapper. If
the complete fixture and credential environment is already exported, set
`OVSTORAGE_LIVE_AUTO_ENV=0` instead. A value the caller exported wins over
the mapper's for the Hugging Face write targets, so a token of the caller's
own still works; it has to be exported, because the mapper judges a variable
as a test process gets it. The mapper is asked for the targets the run names
and no others (`OVSTORAGE_LIVE_ENV_ONLY` holds their labels for the
sourcing): `azure`, `s3` and `gcs` are narrowed as one group, and
`huggingface-write` and `huggingface-bucket` one by one, so a
run that names only `huggingface-write` or `huggingface-bucket` among the
mapped selectors needs no Azure or S3 credential, does not take those
fixtures live, and contacts no credential store when the caller supplied the
token of each target it names. The mapper can also
be sourced into an interactive shell, bash or zsh; do not run the hermetic
targets from a shell that has sourced it, because the Azure and S3
credentials it holds trip `OVSTORAGE_FORBID_LIVE_BACKENDS`.

Azure and S3 are the required CI-grade baseline. Native GCS uses an ADC file
from `gcloud auth application-default login` and remains optional unless the
request explicitly requires it. Treat a credential provider's authorization
error as an authentication failure, not evidence that a field is absent.

The two Hugging Face read targets need no credentials. The project's read
fixtures are a public dataset and a public Storage Bucket, both named
`nvidia/ovstorage-cicd-public`. Exporting
`OVSTORAGE_HUGGINGFACE_REPO_ID=nvidia/ovstorage-cicd-public` with
`OVSTORAGE_HUGGINGFACE_REPO_TYPE=dataset` opts the `huggingface` read
scenarios in; without the type the target asks for a model of that name and
its reads fail with `NotFound`. Exporting
`OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET=nvidia/ovstorage-cicd-public` opts in
`huggingface-public-bucket`, the same scenarios against the bucket. Either
fixture variable alone makes its target live, so unset both for hermetic
work. Another public repository or bucket can stand in when it holds what
the read scenarios discover: a file of 3 bytes to 4 MiB, a nested file, a
key that needs encoding and a file with a non-ASCII name below a non-ASCII
directory (README section "The read fixtures"). When the required list names only these two selectors, the
Make prelude skips the credential mapper on its own, so that run starts no
credential login; naming any `azure`, `s3`, `gcs`, `huggingface-write` or
`huggingface-bucket` selector alongside brings it back. Neither read target
reads a token variable: an ambient `HF_TOKEN` or
`OVSTORAGE_HUGGINGFACE_TOKEN`, valid or stale, is ignored, and the run stays
anonymous under the Hub's anonymous rate limits. Both connections carry
`read_only = true`. `huggingface-public-bucket` takes `:default` only and
owes no version scenario, because a bucket keeps no history.

Live Hub writes are a separate target, `huggingface-write`. It needs
`OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID` (with
`OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE` unless the repository is a model) and
a token that can write to that repository: `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`,
a file named by `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE`, or `HF_TOKEN`. The
credential mapper supplies the repository and the token unless the caller
exported them, and supplies no token beside a repository or bucket the
caller named; without a mapper the caller supplies both. If the target stops
with "is named and no Hugging Face token is set", the message says where the
mapper looked: treat it as missing access, not as a reason to skip the
target. If it stops with "holds no usable token", the token variable or token
file it names is set and holds something that is not a token; correct or
unset that one, because no other token is tried in its place. Use a scratch
repository: when the
selector is required, each live Make invocation creates a branch
`ovstorage-it/<epoch>-<label>-<nonce>` from the repository's `main`, runs on
it, and deletes it when its shell exits. The harness refuses any branch
outside `ovstorage-it/`, so the suite never commits to `main`, and the target
resolves only when repository, branch and token are all present, so the
exports alone do not trip the hermetic forbid guard. Each live Make target
prints `Hugging Face run branch: <name>` on stderr before the suite starts. If
a run is killed before its branch is deleted, take the name from that line and
remove the branch with
`python tools/ovtasks/huggingface_live_branch.py delete <name>`. Do not sweep
by a short age; other runs may be in flight. The README section "The Hugging
Face write target" has the full rules, including what the repository's `main`
must contain.

Live writes to a Storage Bucket are a third target, `huggingface-bucket`. It
needs `OVSTORAGE_HUGGINGFACE_BUCKET` (`<namespace>/<name>`) and a token that
can write to that bucket: `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN`, a file named
by `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE`, either form of the write
target's token, or `HF_TOKEN`, tried in that order. The credential mapper
supplies the bucket and, as the write target's token, the token, unless the
caller exported them. Use a scratch bucket: a bucket has no branch, so when the
selector is required each live Make invocation mints a run prefix
`ovstorage-it/<epoch>-<label>-<nonce>/`, puts every key of the run under it,
and deletes whatever is still under it when its shell exits. The harness
refuses a run prefix that is not one directory under `ovstorage-it/`, and the
target resolves only when bucket, run prefix and token are all present, so
the bucket export beside a token does not trip the hermetic forbid guard.
Each live Make target prints `Hugging Face bucket run prefix: <prefix>` on
stderr before the suite starts. If a run is killed before its prefix is
emptied, take the prefix from that line and remove what was left with
`python tools/ovtasks/huggingface_live_bucket.py delete <prefix>`. Do not
sweep by a short age; other runs may be in flight. If the target stops with
"this host's clock is ... the Hub's", correct the clock: a run prefix is
named by it and swept by the Hub's. A `warning: the suite passed and left
<n> object(s)` line after a green run means a scenario stopped deleting what
it writes; report it. The README section "The
Hugging Face bucket target" has the full rules, including the four scenarios
the target does not run.

CI runs the full emulator matrix on every PR. It also runs both live legs for
every same-repository PR targeting `main`, including drafts, gated by the
`cloud-live` environment. Those legs require both anonymous read targets on
the public fixtures, with no token, and `huggingface-write` too, with a
short-lived token the job obtains from the Hub without a stored secret. That
token may not list commits, so CI skips `list_versions` and
`hf_commit_message_lands` on that target
(`OVSTORAGE_HUGGINGFACE_WRITE_COMMIT_HISTORY=unreadable`); run the target from
a developer shell when a change touches either. The legs require
`huggingface-bucket` as well, under a second short-lived token. Fork
PRs receive only the hermetic integration job because GitHub withholds
repository secrets from them.

## Interpret and report

- Confirm every required backend connected; do not summarize required-backend
  skips as success.
- Distinguish capability skips and stated C++ ABI limitations from failures.
- Report the Rust/C++ and Python results separately.
- When source changed, finish with
  [`ovstorage-contributor-verify-before-merge`](../ovstorage-contributor-verify-before-merge/SKILL.md).
