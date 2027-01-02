"""Repository integrity only; these checks do not establish Vita compatibility."""

import builtins
import json
import hashlib
from pathlib import Path
import re
import symtable
import unittest
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[1]
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def undefined_names(source):
    """Global names that a script reads and never defines: they fail only when their line runs."""
    tables = [symtable.symtable(source, "script", "exec")]
    known = {s.get_name() for s in tables[0].get_symbols() if s.is_assigned() or s.is_imported()}
    for table in tables:
        tables += table.get_children()
        known |= {s.get_name() for s in table.get_symbols() if s.is_declared_global() and s.is_assigned()}
    known |= set(dir(builtins)) | {"__file__"}
    return sorted({s.get_name() for table in tables for s in table.get_symbols()
                   if s.is_global() and s.is_referenced() and s.get_name() not in known})


def validate_lock(lock):
    if lock.get("schema_version") != 1:
        raise ValueError("Unsupported lock schema")
    seen = set()
    for section in ("references", "tooling", "dependencies"):
        entries = lock[section]
        if not isinstance(entries, list):
            raise ValueError(f"{section} must be a list")
        for entry in entries:
            identity = (section, entry["repository"])
            if identity in seen:
                raise ValueError("Duplicate repository in lock section")
            seen.add(identity)
            if not COMMIT.fullmatch(entry["revision"]):
                raise ValueError("References and dependencies require full commit pins")
            if section == "references":
                if not entry.get("inspected_files") or not entry.get("license_evidence"):
                    raise ValueError("Audit reference must disclose scope and license evidence")
            else:
                if not entry.get("license") or not entry.get("license_path"):
                    raise ValueError("Integrated dependency/tooling needs license provenance")
            if section == "dependencies":
                if not entry.get("approval") or not entry.get("selected_files"):
                    raise ValueError("Execution integration needs approval and selected files")
                if not SHA256.fullmatch(entry.get("license_sha256", "")):
                    raise ValueError("Integrated license must have a SHA-256")


def longest_else_chain(source):
    """Most `else` links in one brace scope. MSVC counts each `else if` of a chain as a nested block and stops at 128
    (C1061), which clang does not enforce."""
    stack, longest, i, n = [0], 0, 0, len(source)
    while i < n:
        if source.startswith("//", i):
            i = source.find("\n", i)
            i = n if i < 0 else i
            continue
        if source.startswith("/*", i):
            i = source.index("*/", i) + 2
            continue
        ch = source[i]
        if ch in "\"'":
            i += 1
            while source[i] != ch:
                i += 2 if source[i] == "\\" else 1
            i += 1
            continue
        if ch == "{":
            stack.append(0)
        elif ch == "}":
            longest = max(longest, stack.pop())
        elif source.startswith("else", i) and not (source[i - 1].isalnum() or source[i - 1] == "_") and not (source[i + 4].isalnum() or source[i + 4] == "_"):
            stack[-1] += 1
        i += 1
    return max(longest, *stack)


class RepositoryChecks(unittest.TestCase):
    def test_scripts_define_every_name_they_use(self):
        self.assertEqual(undefined_names("def f():\n    return missing\n"), ["missing"])
        for path in sorted([*(ROOT / "scripts").glob("*.py"), *(ROOT / "launcher").rglob("*.py")]):
            with self.subTest(path=path.name):
                self.assertEqual(undefined_names(path.read_text(encoding="utf-8")), [])

    def test_lock(self):
        lock = json.loads((ROOT / "deps.lock.json").read_text(encoding="utf-8"))
        validate_lock(lock)
        for dependency in lock['dependencies']:
            license_file=ROOT/dependency['license_path']
            self.assertEqual(hashlib.sha256(license_file.read_bytes()).hexdigest(),dependency['license_sha256'])
            for source in dependency['selected_files']:
                path=(ROOT/source['path']).resolve()
                self.assertTrue(path.is_relative_to(ROOT))
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),source['sha256'])
        used = {path.relative_to(ROOT).as_posix(): set(re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8")))
                for path in (ROOT / ".github/workflows").glob("*.yml")}
        pinned = {name: {f'{tool["repository"]}@{tool["revision"]}' for tool in lock["tooling"] if name in tool["workflow"]} for name in used}
        self.assertEqual(used, pinned)

    def test_release_qt_sources_match_kit(self):
        qt = json.loads((ROOT / 'deps.lock.json').read_text(encoding='utf-8'))['release']['qt']
        modules = {'qtbase', 'qtdeclarative', 'qtimageformats', 'qtsvg'}
        for group in ('windows-x64', 'sources'):
            self.assertEqual(set(qt[group]), modules)
            for module, entry in qt[group].items():
                self.assertRegex(entry['sha256'], SHA256)
                self.assertTrue(entry['url'].startswith('https://download.qt.io/'))
                filename = entry['url'].rsplit('/', 1)[-1]
                self.assertIn(qt['version'], filename)
                self.assertIn(module, filename)
                if group == 'windows-x64':
                    self.assertGreater(entry['size'], 0)

    def test_mutable_pin_rejected(self):
        lock = {"schema_version": 1, "references": [], "dependencies": [],
                "tooling": [{"repository": "example/tool", "revision": "main"}]}
        with self.assertRaisesRegex(ValueError, "full commit pins"):
            validate_lock(lock)

    def test_incomplete_dependency_rejected(self):
        lock = {"schema_version": 1, "references": [], "tooling": [],
                "dependencies": [{"repository": "example/runtime", "revision": "a" * 40}]}
        with self.assertRaisesRegex(ValueError, "license provenance"):
            validate_lock(lock)

    def test_unapproved_integration_rejected(self):
        lock = {"schema_version": 1, "references": [], "tooling": [],
                "dependencies": [{"repository": "example/runtime", "revision": "a" * 40,
                                  "license": "MIT", "license_path": "LICENSE"}]}
        with self.assertRaisesRegex(ValueError, "approval and selected files"):
            validate_lock(lock)

    def test_local_document_links(self):
        documents = list(ROOT.glob("*.md")) + list((ROOT / "docs").glob("*.md"))
        for document in documents:
            text = document.read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)]+)\)", text):
                if target.startswith(("https://", "http://", "#")):
                    continue
                target = unquote(target.split("#", 1)[0])
                with self.subTest(document=document.name, target=target):
                    path = (document.parent / target).resolve()
                    self.assertTrue(path.is_relative_to(ROOT), "Link escapes repository")
                    self.assertTrue(path.is_file(), "Local link target does not exist")

    def test_service_dispatch_stays_within_msvc_nesting(self):
        self.assertEqual(longest_else_chain("void f(){if(a){}else if(b){}else{}}"), 2)
        self.assertEqual(longest_else_chain('void f(){/* else */ s="else"; // else\n}'), 0)
        for path in sorted((ROOT / "src").glob("*.cpp")):
            with self.subTest(path=path.name):
                self.assertLess(longest_else_chain(path.read_text(encoding="utf-8")), 64)

    def test_runtime_has_no_host_network(self):
        # D36: the logical console's SceNetPs stack is internal; the runtime never opens host sockets.
        host_network = re.compile(r"winsock|ws2_32|wsock32|WSAStartup|sys/socket\.h|netinet/|arpa/inet\.h|\bgetaddrinfo\b|asio", re.I)
        sources = list((ROOT / "src").glob("*.[ch]pp")) + [ROOT / "CMakeLists.txt"]
        for source in sources:
            with self.subTest(source=source.name):
                self.assertIsNone(host_network.search(source.read_text(encoding="utf-8")), "Runtime reaches the host network")


if __name__ == "__main__":
    unittest.main()
