# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check the built front wheel and module ownership across wheel distributions."""
import argparse
from email import policy
from email.parser import HeaderParser
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from front_support import REPO


MODULE = "ovstorage_usd_resolver"
VERSION = (REPO / "VERSION").read_text(encoding="utf-8").strip()
DIST_INFO = f"{MODULE}-{VERSION}.dist-info"
FILENAME = f"{MODULE}-{VERSION}-py3-none-any.whl"


def top_level_names(wheel):
    with ZipFile(wheel) as archive:
        roots = set()
        for name in archive.namelist():
            parts = name.split("/")
            root = parts[0]
            if root.endswith(".data"):
                if len(parts) < 3 or parts[1] not in ("purelib", "platlib"):
                    continue
                root = parts[2]
            if root and not root.endswith(".dist-info"):
                roots.add(root.removesuffix(".py"))
    return roots


def check_front_wheel(wheel):
    if Path(wheel).name != FILENAME:
        raise AssertionError(f"expected {FILENAME}, got {wheel}")
    with ZipFile(wheel) as archive:
        names = set(archive.namelist())
        required = {f"{MODULE}/__init__.py", f"{MODULE}/_build_identity.py",
                    f"{DIST_INFO}/WHEEL", f"{DIST_INFO}/METADATA"}
        if required - names:
            raise AssertionError(f"missing wheel entries: {sorted(required - names)}")
        for entry in archive.infolist():
            name = entry.filename
            if not name.startswith((MODULE + "/", DIST_INFO + "/")) or ".." in name.split("/"):
                raise AssertionError(f"unexpected wheel entry: {name}")
            with archive.open(entry) as stream:
                if stream.read(4).startswith((b"\x7fELF", b"MZ")):
                    raise AssertionError(f"native payload in {name}")
        licenses = {name.rsplit("/", 1)[-1] for name in names if name.startswith(DIST_INFO + "/")}
        for license_name in ("LICENSE", "NOTICE"):
            if license_name not in licenses:
                raise AssertionError(f"missing {license_name} in {DIST_INFO}")

        parser = HeaderParser(policy=policy.default)
        wheel_headers = parser.parsestr(archive.read(f"{DIST_INFO}/WHEEL").decode("utf-8"))
        metadata = parser.parsestr(archive.read(f"{DIST_INFO}/METADATA").decode("utf-8"))

    for headers, field, expected in (
        (wheel_headers, "Root-Is-Purelib", "true"),
        (wheel_headers, "Tag", "py3-none-any"),
        (metadata, "Name", "ovstorage-usd-resolver"),
        (metadata, "Version", VERSION),
    ):
        values = headers.get_all(field, [])
        if values != [expected]:
            raise AssertionError(f"expected {field}: {expected}, got {values}")
    extras = metadata.get_all("Provides-Extra", [])
    if extras:
        raise AssertionError(f"unexpected extras: {extras}")
    requirements = metadata.get_all("Requires-Dist", [])
    if requirements != ["ovstorage<0.6,>=0.5"]:
        raise AssertionError(f"unexpected requirements: {requirements}")


def check_module_owners(front_wheel, other_wheels):
    front_names = top_level_names(front_wheel)
    if MODULE not in front_names:
        raise AssertionError(f"{front_wheel} does not claim {MODULE}")
    owners = dict.fromkeys(front_names, Path(front_wheel).name.split("-")[0])
    for wheel in other_wheels:
        distribution = Path(wheel).name.split("-")[0]
        for name in top_level_names(wheel):
            if name == MODULE:
                raise AssertionError(f"{wheel} claims the front module {MODULE}")
            owner = owners.setdefault(name, distribution)
            if owner != distribution:
                raise AssertionError(f"{name} is claimed by both {owner} and {distribution}")


class SyntheticWheelTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.metadata = (
            f"Name: ovstorage-usd-resolver\nVersion: {VERSION}\n"
            "Requires-Dist: ovstorage<0.6,>=0.5\n"
        )
        self.entries = {
            f"{DIST_INFO}/METADATA": self.metadata,
            f"{DIST_INFO}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            f"{DIST_INFO}/licenses/LICENSE": "license",
            f"{DIST_INFO}/licenses/NOTICE": "notice",
            f"{MODULE}/__init__.py": "",
            f"{MODULE}/_build_identity.py": "",
        }

    def write_wheel(self, filename, entries):
        path = self.directory / filename
        with ZipFile(path, "w") as archive:
            for name, contents in entries.items():
                archive.writestr(name, contents)
        return path

    def test_good_front_wheel(self):
        check_front_wheel(self.write_wheel(FILENAME, self.entries))

    def test_invalid_requirements(self):
        extra = "Provides-Extra: ovstage\n"
        flavour = 'Requires-Dist: ovstorage-usd-resolver-ovstage<0.3,>=0.2; extra == "ovstage"\n'
        for metadata in (
            self.metadata + extra + flavour,
            self.metadata + extra,
            self.metadata + flavour,
            self.metadata.replace("ovstorage<0.6", "ovstorage<0.7"),
            self.metadata + "Requires-Dist: other\n",
            self.metadata.replace("Requires-Dist: ovstorage<0.6,>=0.5\n", ""),
        ):
            with self.subTest(metadata=metadata), self.assertRaises(AssertionError):
                self.entries[f"{DIST_INFO}/METADATA"] = metadata
                check_front_wheel(self.write_wheel(FILENAME, self.entries))

    def test_platform_tag(self):
        filename = FILENAME.replace("-any.whl", "-win_amd64.whl")
        with self.assertRaisesRegex(AssertionError, "expected"):
            check_front_wheel(self.write_wheel(filename, self.entries))
        self.entries[f"{DIST_INFO}/WHEEL"] += "Tag: py3-none-win_amd64\n"
        with self.assertRaisesRegex(AssertionError, "Tag"):
            check_front_wheel(self.write_wheel(FILENAME, self.entries))

    def test_native_payload_and_stray_package(self):
        for name, contents, error in (
            (f"{MODULE}/library", b"\x7fELF", "native payload"),
            (f"{DIST_INFO}/library", b"MZ", "native payload"),
            ("stray/__init__.py", "", "unexpected wheel entry"),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(AssertionError, error):
                check_front_wheel(self.write_wheel(FILENAME, {**self.entries, name: contents}))

    def test_kit_cannot_claim_front_module(self):
        front = self.write_wheel(FILENAME, self.entries)
        for entry in (f"{MODULE}/__init__.py", f"{MODULE}.py",
                      f"kit-1.data/purelib/{MODULE}/__init__.py", f"kit-1.data/platlib/{MODULE}.py"):
            with self.subTest(entry=entry):
                kit = self.write_wheel("kit-1-py3-none-win_amd64.whl", {entry: ""})
                with self.assertRaisesRegex(AssertionError, MODULE):
                    check_module_owners(front, [kit])

    def test_module_owners_across_platforms_and_distributions(self):
        front = self.write_wheel(FILENAME, self.entries)
        kit = [self.write_wheel(f"kit-1-py3-none-{platform}.whl", {"shared/__init__.py": ""})
               for platform in ("linux_x86_64", "linux_aarch64", "win_amd64")]
        check_module_owners(front, kit)
        other = self.write_wheel("other-1-py3-none-any.whl", {
            "shared.py": "", "other-1.dist-info/METADATA": "", "other-1.data/scripts/tool": ""})
        self.assertEqual(top_level_names(other), {"shared"})
        with self.assertRaisesRegex(AssertionError, "shared"):
            check_module_owners(front, [*kit, other])


@unittest.skipUnless(__name__ == "__main__", "run with --front-wheel through the wheel-build front job")
class BuiltWheelTests(unittest.TestCase):
    def test_built_wheels(self):
        check_front_wheel(args.front_wheel)
        if args.kit_wheel:
            check_module_owners(args.front_wheel, args.kit_wheel)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--front-wheel", type=Path, required=True)
    parser.add_argument("--kit-wheel", type=Path, nargs="*", default=[])
    args = parser.parse_args()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
