# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Cargo's registry transport in CI: one network policy for every job that runs
cargo, and a pinned cargo that honours it.

A job that resolves or builds the workspace without a complete cargo cache
fetches the sparse index and crates from crates.io. The hosted and self-hosted
runners see transient faults on those requests (a TLS connection reset,
`[55] Failed sending data to the peer`; `[16] Error in the HTTP2 framing
layer`), and a request that fails for good fails the job, whatever the pull
request changed. Cargo retries such a "spurious" failure itself, printing
`warning: spurious network error (N tries remaining)` before each retry, so
the policy is cargo's own configuration, set through the environment:

- `CARGO_NET_RETRY=5`. Cargo sleeps 0.5-1.5 s before the first retry, then
  3.5, 6.5 and 9.5 s, and 10 s (its ceiling) from the fifth on, so 5 retries
  ride out about 30 s of outage per request, the first count whose last sleep
  reaches that ceiling; cargo's default of 3 rides out about 11 s. Each later
  retry would add 10 s to a job that fails anyway.
- `CARGO_HTTP_MULTIPLEXING=false`. HTTP/1.1 instead of multiplexed HTTP/2
  streams, which removes the HTTP/2 framing faults at their source rather
  than retrying them.

`CARGO_HTTP_TIMEOUT` keeps cargo's default (30 s): no failure so far was a
stall. A registry that stays unreachable still fails the job, with cargo's
own error after the retry warnings.

`validate` (`make lint-ci-cargo-network`) requires each workflow with a job
that runs cargo to set POLICY in its top-level `env:`, which every job of the
workflow inherits, and rejects these variables anywhere else in a workflow or
local action: a job-level override would give that job another policy, and
rust-cache hashes every `CARGO*` variable into the cache key, so jobs that
share an entry must agree.

A job runs cargo when anything it executes does (`jobs_running_cargo`): its
own commands, the Makefile rules and variables they reach and the local
actions it uses (`_ci_cache_key.build_definition` resolves those) name
`cargo`, `rustup` or `maturin`, or a repository script they run does. The
scripts are followed transitively (`ScriptScan`): a Python script runs cargo
when it or a repository module it imports holds a `cargo`/`rustup`/`maturin`
command string, a shell or PowerShell script when its text names one, and
either when a script it names runs cargo. The scan is conservative, because a
miss leaves a job on cargo's default policy while an extra match only adds two
inert variables to a workflow: an imported module counts whole, not just the
functions the script calls; a `pytest` run counts every module under the paths
it names; and a script that does not parse, or a script path that resolves to
no file in the repository, counts as running cargo.

`probe` (`make verify-cargo-retry`) checks that the pinned cargo retries at
all, by pointing it at a registry on a local port that refuses connections
with one retry allowed: a cargo that fails without a `spurious network error`
warning ignores CARGO_NET_RETRY. Cargo 1.96.0 is one (rust-lang/cargo#17131).
"""

from __future__ import annotations

import ast
import os
import re
import socket
import subprocess
import tempfile
from pathlib import Path

import _ci_cache_key
from _repo import TaskError
from _windows_test_selection import _unquoted, _without_comment

WORKFLOWS_DIR = Path(".github/workflows")
ACTIONS_DIR = Path(".github/actions")

POLICY = {
    "CARGO_NET_RETRY": "5",
    "CARGO_HTTP_MULTIPLEXING": "false",
}

_RUNS_CARGO = re.compile(r"(?<![\w./$-])(cargo|rustup|maturin)(?![\w-])")
_TOP_KEY = re.compile(r"^([\w-]+):")
_ENV_ENTRY = re.compile(r"^  ([A-Za-z_]\w*):\s*(.*)$")
_POLICY_NAME = re.compile(r"\b(" + "|".join(map(re.escape, POLICY)) + r")\b")


def top_level_env(text: str) -> tuple[dict[str, str], set[int]]:
    """A workflow's top-level `env:` mapping, and the 1-based numbers of the
    lines that hold it."""
    env: dict[str, str] = {}
    lines: set[int] = set()
    inside = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = _without_comment(raw)
        if not line.strip():
            continue
        top = _TOP_KEY.match(line)
        if top:
            inside = top.group(1) == "env"
            if inside:
                lines.add(n)
            continue
        if inside:
            entry = _ENV_ENTRY.match(line)
            if entry:
                env[entry.group(1)] = _unquoted(entry.group(2))
                lines.add(n)
    return env, lines


# A path-like word ending in a script suffix, in a command, a recipe or a
# script's own text. URLs are dropped afterwards.
_SCRIPT_TOKEN = re.compile(r"[^\s'\"`;|&()<>=,\[\]{}]*[\w-]\.(?:py|sh|bash|ps1)(?![\w.-])")
# `$(OV)`, `${VALIDATED_TOOLS}`, `./`: prefixes that name a directory this scan
# cannot evaluate; the rest of the path is then matched against the repository.
_PATH_PREFIX = re.compile(r"^(?:\$[({]\w+[)}]/|\./)+")
_PYTEST_ARGS = re.compile(r"\bpytest\b((?:[ \t]+[^\s;&|]+)*)")
_COMMAND_WORDS = ("cargo", "rustup", "maturin")
_SKIPPED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv"}


def _command_string(value: object) -> bool:
    return isinstance(value, str) and any(value == w or value.startswith(w + " ") for w in _COMMAND_WORDS)


class ScriptScan:
    """Whether the repository scripts a text names run cargo, transitively.

    One instance per repository. Each file is read once (`_node`); whether it
    runs cargo is a search over everything reachable from it (`runs_cargo`).
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self._results: dict[Path, bool] = {}
        self._nodes: dict[Path, tuple[bool, list[Path]]] = {}
        # For a file that runs cargo, the file that holds the command (itself,
        # or one it imports or runs), so a finding can name it.
        self.origin: dict[Path, Path] = {}
        self._files: list[str] | None = None

    def _repo_files(self) -> list[str]:
        if self._files is None:
            self._files = sorted(
                path.relative_to(self.root).as_posix()
                for path in self.root.rglob("*")
                if path.is_file() and not _SKIPPED_DIRS.intersection(path.relative_to(self.root).parts)
            )
        return self._files

    def resolve(self, token: str, base: Path | None = None) -> list[Path] | None:
        """The repository files a script token names; None when it names none."""
        rest = _PATH_PREFIX.sub("", token.strip("'\""))
        if not rest:
            return None
        for directory in (base, self.root):
            if directory is not None and (directory / rest).is_file():
                return [(directory / rest).resolve()]
        suffix = "/" + rest.lstrip("/")
        matches = [self.root / f for f in self._repo_files() if ("/" + f).endswith(suffix)]
        return [m.resolve() for m in matches] or None

    def names_cargo(self, text: str, base: Path | None = None) -> str | None:
        """Why `text` runs cargo through a script it names, or None."""
        for token in _SCRIPT_TOKEN.findall(text):
            if "://" in token or token.startswith("//"):
                continue
            paths = self.resolve(token, base)
            if paths is None:
                return f"runs `{token}`, which is no file in the repository"
            for path in paths:
                if self.runs_cargo(path):
                    return f"runs {self._rel(path)}{self._via(path)}"
        for match in _PYTEST_ARGS.finditer(text):
            for arg in match.group(1).split():
                if arg.startswith("-"):
                    continue
                directory = (base or self.root) / _PATH_PREFIX.sub("", arg)
                if directory.is_dir():
                    for module in sorted(directory.rglob("*.py")):
                        if self.runs_cargo(module.resolve()):
                            return f"runs pytest over {arg}, including {self._rel(module.resolve())}{self._via(module.resolve())}"
        return None

    def _rel(self, path: Path) -> str:
        try:
            return path.relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()

    def _via(self, path: Path) -> str:
        origin = self.origin.get(path, path)
        if origin == path:
            return ", which runs cargo"
        return f", which runs cargo through {self._rel(origin)}"

    def runs_cargo(self, path: Path) -> bool:
        """Whether `path` runs cargo: whether any file reachable from it through
        imports and named scripts holds a cargo command itself.

        A plain search over the whole reachable set, never a recursion that
        reads a file's answer while that answer is still being computed, so an
        import cycle cannot fix a provisional answer in the cache. A negative
        answer is cached for every file the search visited (each reaches only
        files the search also visited); a positive one only for `path`.
        """
        if path in self._results:
            return self._results[path]
        seen = {path}
        queue = [path]
        while queue:
            node = queue.pop(0)
            holds, edges = self._node(node)
            if holds:
                self._results[path] = True
                self.origin[path] = node
                return True
            for edge in edges:
                if edge not in seen:
                    seen.add(edge)
                    queue.append(edge)
        for node in seen:
            self._results[node] = False
        return False

    def _node(self, path: Path) -> tuple[bool, list[Path]]:
        """What one file says on its own: whether it holds a cargo command (or
        cannot be read, or names a script that is no file), and the repository
        files it imports or names."""
        if path not in self._nodes:
            self._nodes[path] = self._read_node(path)
        return self._nodes[path]

    def _read_node(self, path: Path) -> tuple[bool, list[Path]]:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return True, []
        if path.suffix != ".py":
            if _RUNS_CARGO.search(text):
                return True, []
            return self._named(text, path)
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError:
            return True, []
        modules: list[Path] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and _command_string(node.value):
                return True, []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules += self._module(path, alias.name, 0)
            elif isinstance(node, ast.ImportFrom):
                stem = node.module or ""
                modules += self._module(path, stem, node.level)
                for alias in node.names:
                    modules += self._module(path, f"{stem}.{alias.name}" if stem else alias.name, node.level)
        strings = "\n".join(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str))
        holds, named = self._named(strings, path)
        return holds, [*named, *modules]

    def _named(self, text: str, path: Path) -> tuple[bool, list[Path]]:
        """The scripts `text` (in the file `path`) names; True when one of its
        script paths is no file in the repository."""
        named: list[Path] = []
        for token in _SCRIPT_TOKEN.findall(text):
            if "://" in token or token.startswith("//"):
                continue
            scripts = self.resolve(token, path.parent)
            if scripts is None:
                return True, []
            named += [script for script in scripts if script != path]
        return False, named

    def _module(self, importer: Path, name: str, level: int) -> list[Path]:
        """The repository file of an imported module, searched for as Python
        does when the importer runs as a script (its own directory first) and
        from the repository root; a module found in neither is outside the
        repository."""
        if level:
            bases = [importer.parents[level - 1]]
        else:
            bases = [importer.parent, self.root]
        parts = [p for p in name.split(".") if p]
        if not parts:
            return []
        for base in bases:
            for candidate in (base.joinpath(*parts).with_suffix(".py"), base.joinpath(*parts) / "__init__.py"):
                if candidate.is_file():
                    return [candidate.resolve()]
        return []


def jobs_running_cargo(root: Path, workflow: Path, scan: ScriptScan | None = None) -> dict[str, str]:
    """The jobs of `workflow` that run cargo, each with the reason."""
    scan = scan or ScriptScan(root)
    found: dict[str, str] = {}
    for job in _ci_cache_key.job_bodies(workflow.read_text(encoding="utf-8")):
        d = _ci_cache_key.build_definition(root, f"{workflow.name}#{job}")
        text = "\n".join(
            [
                *d.job_lines,
                *(rule for _, rule in d.make_rules),
                *(value for _, value in d.make_variables),
                *(action for _, action in d.actions),
            ]
        )
        word = _RUNS_CARGO.search(text)
        reason = f"names `{word.group(1)}`" if word else scan.names_cargo(text)
        if reason:
            found[job] = reason
    return found


def validate(root: Path) -> None:
    problems: list[str] = []
    scan = ScriptScan(root)
    expected = ", ".join(f"{k}: {v!r}" for k, v in POLICY.items())
    for path in sorted((root / WORKFLOWS_DIR).glob("*.yml")):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        env, env_lines = top_level_env(text)
        cargo_jobs = jobs_running_cargo(root, path, scan)
        wrong = [
            f"{name} {'is unset' if name not in env else f'is {env[name]!r}'}"
            for name, value in POLICY.items()
            if env.get(name) != value
        ]
        if cargo_jobs and wrong:
            jobs = ", ".join(f"`{j}` ({why})" for j, why in cargo_jobs.items())
            problems.append(
                f"{rel}: {jobs} {'runs' if len(cargo_jobs) == 1 else 'run'} cargo, but the top-level `env:` "
                f"{'; '.join(wrong)}; set {expected} there"
            )
        for n, raw in enumerate(text.splitlines(), 1):
            if n not in env_lines and _POLICY_NAME.search(_without_comment(raw)):
                problems.append(
                    f"{rel}:{n} sets cargo's network policy outside the workflow's top-level `env:`; "
                    "one value per workflow keeps every job's rust-cache key in step"
                )
    for path in sorted((root / ACTIONS_DIR).glob("*/action.yml")):
        rel = path.relative_to(root).as_posix()
        for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _POLICY_NAME.search(_without_comment(raw)):
                problems.append(
                    f"{rel}:{n} sets cargo's network policy in an action; the workflows' top-level `env:` sets it"
                )
    if problems:
        raise TaskError("CI cargo network policy:\n" + "".join(f"  {p}\n" for p in problems))


# --- the probe ----------------------------------------------------------------

_SPURIOUS = "spurious network error"


def assess(returncode: int, stderr: str) -> None:
    """Judge one probe run: cargo must fail, and must have retried first."""
    if returncode == 0:
        raise TaskError(
            "cargo resolved a dependency from a registry that refuses every connection, so the probe did not "
            "reach it; check for a `[source]` replacement or `net.offline` in the cargo configuration\n" + stderr
        )
    if _SPURIOUS not in stderr:
        raise TaskError(
            "the pinned cargo failed a refused registry connection without retrying it (no "
            f"`{_SPURIOUS}` warning), so CARGO_NET_RETRY has no effect and one failed request fails a CI job. "
            "Cargo 1.96.0 behaves this way (rust-lang/cargo#17131); pin a toolchain whose cargo retries. "
            "Cargo's output:\n" + stderr
        )


def pinned_channel(root: Path) -> str | None:
    path = root / "rust-toolchain.toml"
    if not path.is_file():
        return None
    # A regex, not tomllib: the tooling runs on Python 3.10.
    channel = re.search(r'^channel\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), re.M)
    return channel.group(1) if channel else None


def probe(root: Path) -> str:
    """Run the pinned cargo against a refusing registry with one retry allowed;
    return its version line."""
    env = dict(os.environ)
    channel = pinned_channel(root)
    if channel:
        # The probe project lives outside the checkout, beyond the reach of
        # rust-toolchain.toml.
        env["RUSTUP_TOOLCHAIN"] = channel
    # Bound but not listening: a connection to it is refused.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed, tempfile.TemporaryDirectory() as tmp:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        home = Path(tmp) / "cargo-home"
        project = Path(tmp) / "probe"
        (project / "src").mkdir(parents=True)
        home.mkdir()
        (home / "config.toml").write_text(
            "[source.crates-io]\n"
            'replace-with = "refusing"\n'
            "[source.refusing]\n"
            f'registry = "sparse+http://127.0.0.1:{port}/index/"\n',
            encoding="utf-8",
        )
        (project / "Cargo.toml").write_text(
            '[package]\nname = "retry-probe"\nversion = "0.0.0"\nedition = "2021"\n\n'
            '[dependencies]\nretry-probe-dependency = "1"\n',
            encoding="utf-8",
        )
        (project / "src" / "lib.rs").write_text("", encoding="utf-8")
        env.update(
            CARGO_HOME=str(home),
            CARGO_NET_RETRY="1",
            CARGO_HTTP_TIMEOUT="10",
            CARGO_NET_OFFLINE="false",
            CARGO_TERM_COLOR="never",
        )
        version = _run_cargo(["cargo", "--version"], project, env, VERSION_TIMEOUT)
        if version.returncode != 0:
            raise TaskError(f"`cargo --version` failed:\n{version.stderr}")
        result = _run_cargo(["cargo", "generate-lockfile"], project, env, PROBE_TIMEOUT)
    assess(result.returncode, result.stderr)
    return version.stdout.strip()


# `cargo --version` is the first cargo run, during which rustup may install
# the pinned toolchain: minutes on a slow link.
VERSION_TIMEOUT = 600
# The probe makes two requests (the first and its one retry), each bounded by
# the CARGO_HTTP_TIMEOUT it sets (10 s) even when a connection is dropped
# rather than refused, with at most 1.5 s between them; the rest is headroom
# for cargo's start-up and its package-cache lock.
PROBE_TIMEOUT = 120


def _run_cargo(args: list[str], cwd: Path, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as error:
        raise TaskError("`cargo` is not on PATH; install the toolchain rust-toolchain.toml pins") from error
    except subprocess.TimeoutExpired as error:
        partial = error.stderr or b""
        if isinstance(partial, bytes):
            partial = partial.decode(errors="replace")
        raise TaskError(
            f"`{' '.join(args)}` did not finish within {timeout} s, so the probe has no verdict on whether "
            "cargo retries (a refused connection fails in milliseconds; look for a hung rustup install, a held "
            "cargo lock or a runner that drops local connections). Output so far:\n" + partial
        ) from error
