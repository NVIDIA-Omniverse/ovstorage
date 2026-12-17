# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The CI cargo cache key covers what a job builds, and every job uses that key.

`Swatinem/rust-cache` keys an entry on the toolchains, the `CARGO*`/`CC`/`CXX`/
`RUST*` environment and the Cargo manifests, and it does not save again on an
exact key hit. A job whose build grows without a manifest change (a new make
target, more staged plugins) therefore keeps restoring an entry that describes
its old build, and recompiles the difference on every run. `digest` closes that
gap: it hashes the files that define one job's build, and
`.github/actions/cargo-cache` puts the hash in the key's prefix, so a change to
any of them is a new key and `main` saves a fresh entry.

What a job builds is derived, not listed:

- the job's block in its workflow, without comments, blank lines, step and job
  names and `timeout-minutes` (none of which changes a build);
- every Makefile rule the job's `make` commands reach, through prerequisites
  and recursive `make`/`$(MAKE)` calls, with the variable assignments those
  rules reference, transitively;
- every local action under `.github/actions` the job uses, transitively (the
  macOS legs' cargo environment and the pinned compilers live there);
- every `tools/ovtasks` script those rules or the job's steps run, with the
  `tools/ovtasks` modules they import, transitively (the test-plugin list,
  `_test_plugins.py`, is reached this way).

A job that restores another job's entry without saving (release-candidate.yml's
`test` borrows verify.yml's `test`) names that job as its build definition, so
both compute the same key. `validate` (`make lint-ci-cache-keys`) keeps every
cache step on that mechanism: no workflow or action uses `Swatinem/rust-cache`
except through `.github/actions/cargo-cache`; every cache step names a build
definition whose job writes the same shared key; every job runs
`.github/actions/ensure-rustup`, which removes the runner image's own
toolchains, before its cache step, so the toolchain list rust-cache hashes is
the same on hosted runners and on the self-hosted VMs; and a job that restores
another job's entry runs on the same `runs-on` as that job. The cache service
files an entry under a version that hashes the cached paths, and rust-cache
caches `<workspace>/target`, whose absolute path differs between runner classes
(`/home/runner/work/...` on hosted runners, the runner's own `_work` directory
on the self-hosted VMs). An entry saved on one class is therefore invisible to
the other even under an identical key: the restore reports "No cache found".
A job on another runner class saves its own entry instead.

Textual, like `_windows_test_selection`: this gate reads the block style
kept by the repository's workflows.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from _repo import TaskError
from _windows_test_selection import _indent, _keys, _step_blocks, _unquoted, _without_comment, make_targets

WORKFLOWS_DIR = Path(".github/workflows")
ACTIONS_DIR = Path(".github/actions")
CACHE_ACTION = "./.github/actions/cargo-cache"
RUSTUP_ACTION = "./.github/actions/ensure-rustup"
RUST_CACHE = "Swatinem/rust-cache"
MAKEFILE = Path("Makefile")
OVTASKS = Path("tools/ovtasks")

# Hex digits of the digest that enter the key; rust-cache uses 8 for its own.
DIGEST_LENGTH = 8

# Job and step keys that never change what a job builds. Leaving them out
# keeps a rename or a timeout change from discarding every cache entry.
_IGNORED_KEYS = re.compile(r"^(\s*)(-\s+)?(name|timeout-minutes):.*$")

_JOB_HEADER = re.compile(r"^  ([\w-]+):\s*$")
_RULE_HEADER = re.compile(r"^([^\s#=:][^=:#]*?)\s*::?(?!=)(.*)$")
# Make variable names may contain `-` (`test-plugin`); a user function is
# referenced as `$(call name,...)`, so the name after `call` is the reference.
_ASSIGNMENT = re.compile(r"^(?:override\s+|export\s+)?([A-Za-z_][\w-]*)\s*(?:[:+?!]|::)?=")
_VARIABLE_REF = re.compile(r"\$[({](?:call\s+)?([A-Za-z_][\w-]*)")
_SCRIPT_REF = re.compile(r"(?:tools/ovtasks|\$[({]OV[)}])/(\w+)\.py\b")
_LOCAL_ACTION_REF = re.compile(r"uses:\s*['\"]?\./(\.github/actions/[\w.-]+)")
_RUN_PREFIX = re.compile(r"^\s*(?:-\s+)?run:\s*[|>]?[+-]?\d?\s*")


def parse_definition(definition: str) -> tuple[str, str]:
    """`verify.yml#integration` as `("verify.yml", "integration")`."""
    workflow, sep, job = definition.partition("#")
    if not sep or not workflow or not job or "/" in workflow:
        raise TaskError(f"build definition {definition!r} is not `<workflow file>#<job id>`, e.g. `verify.yml#integration`")
    return workflow, job


def job_bodies(text: str) -> dict[str, list[str]]:
    """Each job of a workflow, by id, as its raw lines after the header."""
    lines = text.splitlines()
    # Headers are matched without a trailing `# comment`, which YAML allows.
    lines = [_without_comment(line) for line in lines]
    start = next((i for i, line in enumerate(lines) if line.rstrip() == "jobs:"), None)
    if start is None:
        return {}
    jobs: dict[str, list[str]] = {}
    current = None
    for line in lines[start + 1 :]:
        header = _JOB_HEADER.match(line)
        if header:
            current = header.group(1)
            jobs[current] = []
        elif line.strip() and not line.startswith(" ") and not line.startswith("#"):
            break
        elif current is not None:
            jobs[current].append(line)
    return jobs


def _normalised_job(body: list[str]) -> list[str]:
    out = []
    for line in body:
        if not line.strip() or line.strip().startswith("#"):
            continue
        ignored = _IGNORED_KEYS.match(line)
        if ignored:
            if ignored.group(2):
                out.append(ignored.group(1) + "-")
            continue
        out.append(_without_comment(line))
    return out


@dataclass(frozen=True)
class _Makefile:
    rules: dict[str, list[str]]  # target -> the lines (header and recipe) of every rule naming it
    prerequisites: dict[str, list[str]]
    assignments: dict[str, list[str]]  # variable -> every assignment of it, continuation lines joined


def _logical_lines(text: str) -> list[str]:
    out: list[str] = []
    pending = ""
    for line in text.splitlines():
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        out.append(pending + line)
        pending = ""
    if pending:
        out.append(pending)
    return out


def _parse_makefile(text: str) -> _Makefile:
    blocks: list[list[str]] = []
    owners: dict[str, list[int]] = {}
    prerequisites: dict[str, list[str]] = {}
    assignments: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in _logical_lines(text):
        if line.startswith("\t"):
            if current is not None:
                current.append(line.strip())
            continue
        # GNU Make allows blank and comment lines inside a recipe, so they
        # do not end the rule that owns the tab-indented lines after them.
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        current = None
        assignment = _ASSIGNMENT.match(line)
        if assignment:
            assignments.setdefault(assignment.group(1), []).append(line.strip())
            continue
        rule = _RULE_HEADER.match(line)
        if rule:
            current = [line.strip()]
            blocks.append(current)
            deps = rule.group(2).split("|")[0].split(";")[0].split()
            for target in rule.group(1).split():
                owners.setdefault(target, []).append(len(blocks) - 1)
                prerequisites.setdefault(target, []).extend(deps)
    rules = {target: [line for i in indices for line in blocks[i]] for target, indices in owners.items()}
    return _Makefile(rules, prerequisites, assignments)


def _job_commands(body: list[str]) -> str:
    """The job's lines with any `run:` prefix removed, so a `make` that starts
    a step's script is the first word of its line."""
    return "\n".join(_RUN_PREFIX.sub("", line) for line in body)


def _recursive_make(recipe: str) -> set[str]:
    return make_targets(re.sub(r"\$[({]MAKE[)}]", "make", recipe))


def _module_imports(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as error:
        raise TaskError(f"{path} does not parse: {error}") from error
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


@dataclass(frozen=True)
class BuildDefinition:
    """What one job builds, as the text that defines it."""

    workflow: str
    job: str
    job_lines: tuple[str, ...]
    make_rules: tuple[tuple[str, str], ...]  # (target, rule text), sorted
    make_variables: tuple[tuple[str, str], ...]  # (variable, assignments), sorted
    actions: tuple[tuple[str, str], ...]  # (repo-relative path, content), sorted
    scripts: tuple[tuple[str, str], ...]  # (repo-relative path, content), sorted

    def digest(self) -> str:
        h = hashlib.sha256()
        for label, parts in (
            ("job", [("", "\n".join(self.job_lines))]),
            ("make", list(self.make_rules)),
            ("vars", list(self.make_variables)),
            ("actions", list(self.actions)),
            ("scripts", list(self.scripts)),
        ):
            for name, content in parts:
                h.update(f"{label}\0{name}\0{content}\0".encode())
        return h.hexdigest()[:DIGEST_LENGTH]

    def describe(self) -> str:
        return (
            f"build definition {self.workflow}#{self.job}: {len(self.job_lines)} job lines; "
            f"make targets: {', '.join(t for t, _ in self.make_rules) or '(none)'}; "
            f"variables: {', '.join(v for v, _ in self.make_variables) or '(none)'}; "
            f"actions: {', '.join(p for p, _ in self.actions) or '(none)'}; "
            f"scripts: {', '.join(p for p, _ in self.scripts) or '(none)'}"
        )


def build_definition(root: Path, definition: str) -> BuildDefinition:
    workflow, job = parse_definition(definition)
    path = root / WORKFLOWS_DIR / workflow
    if not path.is_file():
        raise TaskError(f"build definition {definition}: {WORKFLOWS_DIR / workflow} does not exist")
    bodies = job_bodies(path.read_text(encoding="utf-8"))
    if job not in bodies:
        raise TaskError(f"build definition {definition}: {WORKFLOWS_DIR / workflow} has no job `{job}`")
    job_lines = _normalised_job(bodies[job])
    commands = _job_commands(job_lines)

    makefile_path = root / MAKEFILE
    makefile = _parse_makefile(makefile_path.read_text(encoding="utf-8")) if makefile_path.is_file() else _Makefile({}, {}, {})
    rules: dict[str, str] = {}
    pending = sorted(make_targets(commands))
    while pending:
        target = pending.pop()
        if target in rules:
            continue
        lines = makefile.rules.get(target)
        if lines is None:
            # A file target or a target this Makefile does not define; the
            # manifests rust-cache hashes already cover source files.
            continue
        text = "\n".join(lines)
        rules[target] = text
        pending.extend(makefile.prerequisites.get(target, []))
        pending.extend(_recursive_make("\n".join(lines[1:])))

    variables: dict[str, str] = {}
    pending_vars = sorted({v for text in rules.values() for v in _VARIABLE_REF.findall(text)})
    while pending_vars:
        name = pending_vars.pop()
        if name in variables or name not in makefile.assignments:
            continue
        text = "\n".join(makefile.assignments[name])
        variables[name] = text
        pending_vars.extend(_VARIABLE_REF.findall(text))

    actions: dict[str, str] = {}
    pending_actions = sorted(set(_LOCAL_ACTION_REF.findall(commands)))
    while pending_actions:
        directory = pending_actions.pop()
        action = root / directory / "action.yml"
        rel = f"{directory}/action.yml"
        if rel in actions or not action.is_file():
            continue
        actions[rel] = action.read_text(encoding="utf-8")
        pending_actions.extend(sorted(set(_LOCAL_ACTION_REF.findall(actions[rel]))))

    referenced = "\n".join([commands, *rules.values(), *variables.values(), *actions.values()])
    scripts: dict[str, str] = {}
    pending_modules = sorted(set(_SCRIPT_REF.findall(referenced)))
    while pending_modules:
        name = pending_modules.pop()
        module = root / OVTASKS / f"{name}.py"
        rel = (OVTASKS / f"{name}.py").as_posix()
        if rel in scripts or not module.is_file():
            continue
        scripts[rel] = module.read_text(encoding="utf-8")
        pending_modules.extend(sorted(_module_imports(module)))

    return BuildDefinition(
        workflow,
        job,
        tuple(job_lines),
        tuple(sorted(rules.items())),
        tuple(sorted(variables.items())),
        tuple(sorted(actions.items())),
        tuple(sorted(scripts.items())),
    )


# --- the lint -----------------------------------------------------------------


@dataclass(frozen=True)
class CacheStep:
    where: str  # `verify.yml#integration` or `.github/actions/x/action.yml`
    index: int  # the step's position in its job or action
    shared_key: str
    definition: str
    save: str  # the `save` input as written; "" when absent


def _saves(value: str) -> bool:
    """Whether a `save` input can be true: anything but absent or a literal false."""
    return bool(value.strip()) and value.strip().lower() != "false"


_INPUT_REF = re.compile(r"^\$\{\{\s*inputs\.([\w-]+)\s*\}\}$")


def _with(block: list[str]) -> dict[str, str]:
    values = {}
    for entry in filter(None, _keys(block).get("with", [])):
        pair = re.match(r"([\w.-]+):\s*(.*)$", entry)
        if pair:
            values[pair.group(1)] = _unquoted(pair.group(2))
    return values


def _uses(block: list[str]) -> str:
    return _unquoted(" ".join(filter(None, _keys(block).get("uses", []))))


@dataclass(frozen=True)
class _Steps:
    where: str
    uses: tuple[str, ...]
    withs: tuple[dict[str, str], ...]
    caches: tuple[CacheStep, ...]


def _steps(where: str, lines: list[str]) -> _Steps:
    blocks = _step_blocks(lines)
    uses = tuple(_uses(block) for block in blocks)
    withs = tuple(_with(block) for block in blocks)
    caches = []
    for index, (given, used) in enumerate(zip(withs, uses)):
        if used == CACHE_ACTION:
            caches.append(
                CacheStep(where, index, given.get("shared-key", ""), given.get("definition", ""), given.get("save", ""))
            )
    return _Steps(where, uses, withs, tuple(caches))


def _runs_on(body: list[str]) -> str:
    """A job's runner selection: its `runs-on`, normalised so the inline
    (`[a, b]`) and block (`- a`) list forms of one selection compare equal.
    A `runs-on` that is an expression (`${{ fromJSON(matrix.runner) }}`)
    resolves through the job's matrix, so the matrix is part of the selection:
    two jobs compare equal only when both the expression and the matrix rows
    it reads are the same."""
    keys = _keys([line for line in body if not line.strip().startswith("#")])
    entries = [v.strip() for v in keys.get("runs-on", []) if v.strip()]
    if len(entries) == 1 and entries[0].startswith("["):
        entries = entries[0].strip("[]").split(",")
    selection = ", ".join(_unquoted(e.strip().removeprefix("-").strip()) for e in entries)
    if "${{" in selection:
        strategy = [_unquoted(v) for v in keys.get("strategy", []) if v.strip()]
        selection += " with strategy [" + "; ".join(strategy) + "]"
    return selection


def validate(root: Path) -> None:
    problems: list[str] = []
    files = sorted((root / WORKFLOWS_DIR).glob("*.yml")) + sorted((root / ACTIONS_DIR).glob("*/action.yml"))
    cache_action_file = root / ACTIONS_DIR / "cargo-cache" / "action.yml"
    for path in files:
        if path == cache_action_file:
            continue
        rel = path.relative_to(root).as_posix()
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(rf"uses:\s*['\"]?{re.escape(RUST_CACHE)}@", _without_comment(line)):
                problems.append(
                    f"{rel}:{n} uses {RUST_CACHE} directly; use {CACHE_ACTION}, which keys the entry on the "
                    "job's build definition and reports a restore that finds nothing"
                )

    # Local actions, by `uses:` path, and the cache steps each runs.
    actions: dict[str, _Steps] = {}
    for path in sorted((root / ACTIONS_DIR).glob("*/action.yml")):
        if path == cache_action_file:
            continue
        rel = path.relative_to(root).as_posix()
        actions[f"./{path.parent.relative_to(root).as_posix()}"] = _steps(rel, path.read_text(encoding="utf-8").splitlines())

    jobs: dict[str, _Steps] = {}
    runners: dict[str, str] = {}
    for path in sorted((root / WORKFLOWS_DIR).glob("*.yml")):
        for job, body in job_bodies(path.read_text(encoding="utf-8")).items():
            where = f"{path.name}#{job}"
            jobs[where] = _steps(where, body)
            runners[where] = _runs_on(body)

    def keys_written(steps: _Steps) -> set[str]:
        """The shared keys a job can save: its own cache steps whose `save` can be
        true, and those of the actions it uses, with a `save` that forwards an
        action input resolved against what the job passes."""
        written = {c.shared_key for c in steps.caches if _saves(c.save)}
        for used, given in zip(steps.uses, steps.withs):
            for c in actions[used].caches if used in actions else ():
                forwarded = _INPUT_REF.match(c.save.strip())
                if _saves(given.get(forwarded.group(1), "") if forwarded else c.save):
                    written.add(c.shared_key)
        return written

    def _action_paths(steps: _Steps) -> set[str]:
        """The files of the local actions a job uses, as `_Steps.where` names them."""
        return {actions[u].where for u in steps.uses if u in actions}

    def toolchain_ready_before(steps: _Steps, index: int) -> bool:
        return any(u == RUSTUP_ACTION or (u in actions and RUSTUP_ACTION in actions[u].uses) for u in steps.uses[:index])

    by_key: dict[str, set[str]] = {}
    for steps in [*actions.values(), *jobs.values()]:
        for cache in steps.caches:
            label = f"{cache.where} (step {cache.index + 1})"
            if not cache.shared_key or not cache.definition:
                problems.append(f"{label}: {CACHE_ACTION} needs both `shared-key` and `definition`")
                continue
            by_key.setdefault(cache.shared_key, set()).add(cache.definition)
            if not toolchain_ready_before(steps, cache.index):
                problems.append(
                    f"{label}: no {RUSTUP_ACTION} step before the cache step. It removes the runner image's own "
                    "toolchains, which rust-cache otherwise hashes into the key, so a hosted job and a VM job never "
                    "share an entry"
                )
            try:
                workflow, job = parse_definition(cache.definition)
            except TaskError as error:
                problems.append(f"{label}: {error}")
                continue
            donor = jobs.get(f"{workflow}#{job}")
            if donor is None:
                problems.append(f"{label}: build definition {cache.definition} names no job in {WORKFLOWS_DIR}")
                continue
            if cache.shared_key not in keys_written(donor):
                problems.append(
                    f"{label}: build definition {cache.definition} does not save the shared key `{cache.shared_key}`, "
                    "so no job saves the entry this step restores"
                )
            donor_runner = runners[f"{workflow}#{job}"]
            # A cache step in a local action runs on the runner of each job
            # that uses the action.
            borrowers = [cache.where] if cache.where in jobs else [w for w, j in jobs.items() if steps.where in _action_paths(j)]
            for borrower in borrowers:
                borrower_runner = runners[borrower]
                if borrower_runner != donor_runner:
                    via = "" if borrower == cache.where else f" (used by {borrower})"
                    problems.append(
                        f"{label}{via}: runs on `{borrower_runner}` but restores the entry {cache.definition} saves on "
                        f"`{donor_runner}`. The cache service versions an entry by its cached paths, and the workspace "
                        "path differs between runner classes, so this restore never hits; save this job's own entry "
                        "(`definition` naming this job, `save` on main)"
                    )
    for key, definitions in sorted(by_key.items()):
        if len(definitions) > 1:
            problems.append(
                f"shared key `{key}` is restored under different build definitions ({', '.join(sorted(definitions))}); "
                "they compute different keys, so at most one of them can hit"
            )
    if problems:
        raise TaskError("CI cargo cache keys:\n" + "".join(f"  {p}\n" for p in problems))
