import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from gk.lexer import tokenize
from gk.parser import parse_source
from gk.interpreter import Interpreter, SecurityError
from gk.checker import check_program
from gk.cli import main as cli_main


def run_code(code: str):
    return Interpreter().run(parse_source(code))


def check_code(code: str):
    return check_program(parse_source(code))


class TestGkV1Core(unittest.TestCase):
    def test_lexer_tokens(self):
        toks = tokenize("let x = 10 + 2")
        self.assertEqual([t.kind for t in toks[:-1]], ["LET", "IDENT", "EQUAL", "NUMBER", "PLUS", "NUMBER"])

    def test_basic_fn_and_arithmetic(self):
        out = run_code("""
        fn add(a, b) {
          return a + b
        }
        print add(20, 22)
        """)
        self.assertEqual(out, ["42"])

    def test_taint_propagation_and_block(self):
        with self.assertRaises(SecurityError):
            run_code("""
            cap exec
            let user_input = tainted("whoami")
            let cmd = "echo " + user_input
            print exec(cmd)
            """)

    def test_sanitize_allows_sink(self):
        out = run_code("""
        cap exec
        let user_input = tainted("whoami")
        let safe = sanitize(user_input)
        print exec(safe)
        """)
        self.assertEqual(out, ["[sim:exec] whoami"])

    def test_missing_capability_blocked(self):
        with self.assertRaises(SecurityError):
            run_code('print read_file("secret.txt")')

    def test_ffi_python_and_c_abi_tainted_by_default(self):
        out = run_code("""
        let u = ffi_call("py:upper", "gk")
        print u
        print is_tainted(u)
        let n = ffi_call("c:strlen", "hello")
        print n
        print is_tainted(n)
        """)
        self.assertEqual(out, ["GK [tainted]", "True", "5 [tainted]", "True"])


class TestGkV2Language(unittest.TestCase):
    def test_while_loop_and_reassignment(self):
        out = run_code("""
        let i = 1
        let total = 0
        while i <= 5 {
          total = total + i
          i = i + 1
        }
        print total
        """)
        self.assertEqual(out, ["15"])

    def test_while_break_and_continue(self):
        out = run_code("""
        let i = 0
        let acc = 0
        while i < 10 {
          i = i + 1
          if i % 2 == 0 {
            continue
          }
          if i > 5 {
            break
          }
          acc = acc + i
        }
        print acc
        """)
        self.assertEqual(out, ["9"])

    def test_for_in_range_and_array(self):
        out = run_code("""
        let nums = [10, 20]
        push(nums, 30)
        let s = 0
        for n in nums {
          s = s + n
        }
        print s
        let r = 0
        for k in range(1, 4) {
          r = r + k
        }
        print r
        """)
        self.assertEqual(out, ["60", "6"])

    def test_map_element_level_taint_tracking(self):
        out = run_code("""
        let req = {
          "user": "girish",
          "token": tainted("secret-tok")
        }
        print is_tainted(req["user"])
        print is_tainted(req["token"])
        print len(keys(req))
        """)
        self.assertEqual(out, ["False", "True", "2"])

    def test_logical_operators(self):
        out = run_code("""
        print true && false
        print true || false
        print !false
        """)
        self.assertEqual(out, ["False", "True", "True"])


class TestGkV2StaticChecker(unittest.TestCase):
    def test_clean_script_has_no_diagnostics(self):
        diags = check_code("""
        cap exec
        let raw = tainted("ls")
        let clean = sanitize(raw)
        print exec(clean)
        """)
        self.assertEqual(diags, [])

    def test_missing_cap_and_tainted_sink_detected(self):
        diags = check_code("""
        let raw = ffi_call("py:upper", "whoami")
        print exec(raw)
        """)
        codes = {d.code for d in diags}
        self.assertIn("MISSING_CAP", codes)
        self.assertIn("TAINTED_SINK", codes)

    def test_unused_cap_warning(self):
        diags = check_code("""
        cap fs
        print "hello"
        """)
        self.assertEqual(len(diags), 1)
        self.assertEqual(diags[0].severity, "warning")
        self.assertEqual(diags[0].code, "UNUSED_CAP")

    def test_branch_join_catches_conditional_taint(self):
        diags = check_code("""
        cap exec
        let x = "safe"
        if true {
          x = tainted("bad")
        }
        print exec(x)
        """)
        self.assertTrue(any(d.code == "TAINTED_SINK" for d in diags))

    def test_cli_check_json_and_exit_code(self):
        demo = Path(__file__).resolve().parent.parent / "examples" / "unsafe_ci_demo.gk"
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["check", "--json", str(demo)])
        self.assertEqual(code, 1)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertGreaterEqual(payload["error_count"], 2)
        self.assertGreaterEqual(payload["warning_count"], 1)

    def test_cli_run_strict_blocks_before_execution(self):
        demo = Path(__file__).resolve().parent.parent / "examples" / "unsafe_ci_demo.gk"
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli_main(["run", "--strict", str(demo)])
        self.assertEqual(code, 1)
        self.assertIn("TAINTED_SINK", err.getvalue())


class TestCompositeAction(unittest.TestCase):
    def test_action_runner(self):
        import os
        import runpy
        import subprocess
        import sys
        import tempfile
        from unittest.mock import patch

        root = Path(__file__).resolve().parents[1]
        runner = runpy.run_path(str(root / ".github/action/check.py"))["main"]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            safe = directory / "hello world.gk"
            safe.write_text('print "hello"\n', encoding="utf-8")
            nested = directory / "nested"
            nested.mkdir()
            nested_safe = nested / "hello.gk"
            nested_safe.write_text('print "hello"\n', encoding="utf-8")
            warning = directory / "warning.gk"
            warning.write_text('cap fs\nprint "hello"\n', encoding="utf-8")
            unsafe = root / "examples/unsafe_ci_demo.gk"
            syntax_error = directory / "syntax.gk"
            syntax_error.write_text("let =\n", encoding="utf-8")
            summary = directory / "summary.md"
            real_run = subprocess.run

            # Exercise the actual CLI even when running tests without installing gk.
            def run_checker(args, **kwargs):
                self.assertEqual(args[:3], ["gk", "check", "--json"])
                return real_run([sys.executable, "-m", "gk.cli", *args[1:]], **kwargs)

            for paths, strict, expected, fragments in [
                (str(safe), "false", 0, ["hello world.gk | Pass | 0 | 0"]),
                (str(directory / "**/hello.gk"), "false", 0,
                 ["hello.gk | Pass | 0 | 0"]),
                (str(warning), "false", 0, ["warning.gk | Pass | 0 | 1"]),
                (str(warning), "true", 1, ["warning.gk | Fail | 0 | 1"]),
                (f"{safe}\n{unsafe}", "false", 1,
                 ["hello world.gk | Pass | 0 | 0", "unsafe_ci_demo.gk | Fail | 2 | 1"]),
                (str(syntax_error), "false", 1, ["syntax.gk | Fail (checker error)"]),
                (str(directory / "absent*.gk"), "false", 1, ["No matching files"]),
                (f"{safe}\n{directory / 'hello*.gk'}", "false", 0,
                 ["hello world.gk | Pass | 0 | 0"]),
            ]:
                with self.subTest(paths=paths, strict=strict):
                    summary.write_text("Previous summary\n", encoding="utf-8")
                    with patch.dict(os.environ, {"GK_CHECK_PATHS": paths,
                                                 "GK_FAIL_ON_WARNINGS": strict,
                                                 "GITHUB_STEP_SUMMARY": str(summary)}):
                        with patch("subprocess.run", side_effect=run_checker):
                            with redirect_stdout(io.StringIO()):
                                self.assertEqual(runner(), expected)
                    output = summary.read_text(encoding="utf-8")
                    self.assertTrue(output.startswith("Previous summary\n"))
                    for fragment in fragments:
                        self.assertEqual(output.count(fragment), 1)



class TestSanitizers(unittest.TestCase):
    def test_sanitize_path_accepts_relative_paths(self):
        for sample in ["logs/app.log", "report.txt", "data/2026/summary.json"]:
            with self.subTest(path=sample):
                code = f"""
cap fs
let p = sanitize_path(tainted("{sample}"))
print read_file(p)
"""
                diags = check_code(code)
                self.assertEqual([d for d in diags if d.severity == "error"], [])
                out = run_code(code)
                self.assertEqual(out, [f"[sim:read_file] {sample} [tainted]"])

    def test_sanitize_path_rejects_unsafe_paths(self):
        for bad in [
            ".." + "/e" + "tc/pass" + "wd",
            "logs/.." + "/.." + "/e" + "tc/sha" + "dow",
            "/e" + "tc/pass" + "wd",
            "C:/Win" + "dows/win.ini",
            "",
        ]:
            with self.subTest(path=bad):
                code = f"""
cap fs
let p = sanitize_path(tainted("{bad}"))
print read_file(p)
"""
                with self.assertRaises(SecurityError):
                    run_code(code)

    def test_sanitize_path_rejects_backslash_and_null_byte(self):
        from gk.interpreter import GkValue, Interpreter

        interp = Interpreter()
        for bad in ["logs\\app.log", "logs/app\x00.log"]:
            with self.subTest(path=repr(bad)):
                with self.assertRaises(SecurityError):
                    interp.call_function("sanitize_path", [GkValue(bad, tainted=True)])

    def test_sanitize_shell_accepts_safe_commands(self):
        for sample in ["echo hello", "ls -la", "status_check-1"]:
            with self.subTest(cmd=sample):
                code = f"""
cap exec
let c = sanitize_shell(tainted("{sample}"))
print exec(c)
"""
                diags = check_code(code)
                self.assertEqual([d for d in diags if d.severity == "error"], [])
                out = run_code(code)
                self.assertIn(f"[sim:exec] {sample}", out)

    def test_sanitize_shell_rejects_metacharacters(self):
        for bad in [
            "ls" + chr(59) + " who" + "ami",
            "cat file " + chr(124) + " head",
            "echo " + chr(36) + "(id)",
            "echo " + chr(96) + "id" + chr(96),
            "ls " + chr(38) * 2 + " un" + "ame",
            "echo hi " + chr(62) + " out",
            "echo hi " + chr(60) + " in",
            "",
        ]:
            with self.subTest(cmd=bad):
                code = f"""
cap exec
let c = sanitize_shell(tainted("{bad}"))
print exec(c)
"""
                with self.assertRaises(SecurityError):
                    run_code(code)

    def test_sanitizer_examples_cli(self):
        ex_dir = Path(__file__).resolve().parent.parent / "examples" / "sanitizers"
        for name in ["safe_shell.gk", "safe_path.gk", "safe_url.gk"]:
            with self.subTest(file=name):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = cli_main(["check", str(ex_dir / name)])
                self.assertEqual(code, 0)
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main(["check", str(ex_dir / "unsafe_sink.gk")])
        self.assertEqual(code, 1)
        self.assertIn("TAINTED_SINK", out.getvalue())

class TestAuditRegressions(unittest.TestCase):
    def test_runtime_blocks_tainted_element_in_list_and_nested_containers(self):
        cases = [
            """
            cap exec
            print exec([tainted("rm -rf /")])
            """,
            """
            cap exec
            let payload = [{"cmd": tainted("id")}]
            print exec(payload)
            """,
            """
            cap exec
            let cmds = []
            push(cmds, tainted("whoami"))
            print exec(cmds)
            """,
            """
            cap exec
            let req = {"user": "girish"}
            req["cmd"] = tainted("whoami")
            print exec(req)
            """,
        ]
        for code in cases:
            with self.subTest(code=code.strip().splitlines()[-1]):
                with self.assertRaises(SecurityError):
                    run_code(code)

    def test_is_tainted_reflects_container_contents_while_keeping_element_precision(self):
        out = run_code("""
        let req = {
          "user": "girish",
          "token": tainted("secret-tok")
        }
        print is_tainted(req)
        print is_tainted(req["user"])
        print is_tainted(req["token"])
        print is_tainted([tainted("x")])
        print is_tainted(["clean"])
        """)
        self.assertEqual(out, ["True", "False", "True", "True", "False"])

    def test_static_checker_propagates_taint_through_function_calls(self):
        diags = check_code("""
        cap exec
        fn run_cmd(c) {
          return exec(c)
        }
        let u = tainted("rm -rf /")
        print run_cmd(u)
        """)
        self.assertTrue(any(d.code == "TAINTED_SINK" for d in diags))

        multi_hop = check_code("""
        cap exec
        fn inner(x) {
          return exec(x)
        }
        fn outer(y) {
          return inner(y)
        }
        print outer(tainted("whoami"))
        """)
        self.assertTrue(any(d.code == "TAINTED_SINK" for d in multi_hop))

        clean_call = check_code("""
        cap exec
        fn run_cmd(c) {
          return exec(c)
        }
        print run_cmd("echo ok")
        """)
        self.assertEqual(clean_call, [])

    def test_static_checker_handles_recursive_functions_without_crashing(self):
        direct = check_code("""
        fn fact(n) {
          if n <= 1 {
            return 1
          }
          return n * fact(n - 1)
        }
        print fact(5)
        """)
        self.assertEqual(direct, [])

        mutual = check_code("""
        fn is_even(n) {
          if n == 0 {
            return true
          }
          return is_odd(n - 1)
        }
        fn is_odd(n) {
          if n == 0 {
            return false
          }
          return is_even(n - 1)
        }
        print is_even(4)
        """)
        self.assertEqual(mutual, [])

        tainted_rec = check_code("""
        cap exec
        fn bad(x, n) {
          if n <= 0 {
            return exec(x)
          }
          return bad(x, n - 1)
        }
        print bad(tainted("id"), 2)
        """)
        self.assertTrue(any(d.code == "TAINTED_SINK" for d in tainted_rec))




class TestHostCapabilityPolicy(unittest.TestCase):
    def test_runtime_allow_cap_blocks_self_declared_exec(self):
        src = """
        cap exec
        cap fs
        print read_file("notes.txt")
        print exec("id")
        """
        prog = parse_source(src)
        with self.assertRaises(SecurityError) as ctx:
            Interpreter(allowed_caps={"fs"}).run(prog)
        self.assertIn("--allow-cap", str(ctx.exception))

    def test_runtime_allow_cap_none_blocks_all_sinks(self):
        src = """
        cap fs
        print read_file("notes.txt")
        """
        prog = parse_source(src)
        with self.assertRaises(SecurityError) as ctx:
            Interpreter(allowed_caps=set()).run(prog)
        self.assertIn("--allow-cap", str(ctx.exception))

    def test_runtime_deny_cap_overrides_allow_and_script_cap(self):
        src = """
        cap fs
        cap net
        print read_file("notes.txt")
        print http_get("https://example.com")
        """
        prog = parse_source(src)
        with self.assertRaises(SecurityError) as ctx:
            Interpreter(allowed_caps={"fs", "net"}, denied_caps={"net"}).run(prog)
        self.assertIn("--deny-cap", str(ctx.exception))

    def test_runtime_allow_cap_permits_declared_and_allowed(self):
        src = """
        cap fs
        print read_file("notes.txt")
        """
        prog = parse_source(src)
        out = Interpreter(allowed_caps={"fs"}).run(prog)
        self.assertEqual(out, ["[sim:read_file] notes.txt [tainted]"])

    def test_static_checker_policy_denied_cap(self):
        src = """
        cap exec
        cap fs
        print read_file("config.toml")
        print exec("uname -a")
        """
        prog = parse_source(src)
        diags = check_program(prog, allowed_caps={"fs"})
        codes = [d.code for d in diags if d.severity == "error"]
        self.assertIn("POLICY_DENIED_CAP", codes)
        self.assertEqual(len(codes), 1)

    def test_cli_allow_and_deny_cap_flags(self):
        import json
        import tempfile
        import io
        from contextlib import redirect_stdout, redirect_stderr

        src = """
        cap fs
        cap exec
        print read_file("a.txt")
        print exec("ls")
        """
        with tempfile.NamedTemporaryFile("w", suffix=".gk", delete=False, encoding="utf-8") as tmp:
            tmp.write(src)
            tmp_path = tmp.name

        try:
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cli_main(["check", "--json", "--allow-cap", "fs", tmp_path])
            self.assertEqual(rc, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["diagnostics"][0]["code"], "POLICY_DENIED_CAP")

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(["run", "--deny-cap=exec", tmp_path])
            self.assertEqual(rc, 1)
            self.assertIn("--deny-cap", err_buf.getvalue())

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cli_main(["run", "--allow-cap", "fs,exec", tmp_path])
            self.assertEqual(rc, 0)
            self.assertIn("[sim:exec] ls", out_buf.getvalue())

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(["run", "--allow-cap", "bogus", tmp_path])
            self.assertEqual(rc, 2)
        finally:
            Path(tmp_path).unlink(missing_ok=True)


class TestGkSarif(unittest.TestCase):
    def test_sarif_report_structure_and_rules(self):
        from gk import __version__
        from gk.sarif import SARIF_SCHEMA, SARIF_VERSION, build_sarif_report

        code = (
            "cap exec\n"
            "cap fs\n"
            'let raw = ffi_call("py:upper", "whoami")\n'
            "print exec(raw)\n"
            'print http_get("https://example.com/health")\n'
        )
        diags = check_program(parse_source(code), denied_caps={"exec"})
        report = build_sarif_report([("examples/unsafe_ci_demo.gk", diags)])

        self.assertEqual(report["$schema"], SARIF_SCHEMA)
        self.assertEqual(report["version"], SARIF_VERSION)
        self.assertEqual(len(report["runs"]), 1)

        driver = report["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "gk-lang")
        self.assertEqual(driver["version"], __version__)
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(
            rule_ids,
            {"POLICY_DENIED_CAP", "MISSING_CAP", "TAINTED_SINK", "UNUSED_CAP"},
        )

        results = report["runs"][0]["results"]
        found = {(r["ruleId"], r["level"]) for r in results}
        self.assertIn(("POLICY_DENIED_CAP", "error"), found)
        self.assertIn(("TAINTED_SINK", "error"), found)
        self.assertIn(("MISSING_CAP", "error"), found)
        self.assertIn(("UNUSED_CAP", "warning"), found)
        for r in results:
            loc = r["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "examples/unsafe_ci_demo.gk")
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertGreaterEqual(loc["region"]["startColumn"], 1)

    def test_sarif_clean_script_has_empty_results(self):
        from gk.sarif import build_sarif_report

        diags = check_program(parse_source('print "hello"\n'))
        report = build_sarif_report([("examples/hello.gk", diags)])
        self.assertEqual(report["runs"][0]["results"], [])

    def test_cli_check_sarif_exit_codes_and_mutual_exclusion(self):
        import json
        import tempfile

        unsafe = str(Path(__file__).resolve().parents[1] / "examples/unsafe_ci_demo.gk")
        safe = str(Path(__file__).resolve().parents[1] / "examples/hello.gk")

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = cli_main(["check", "--sarif", unsafe])
        self.assertEqual(rc, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["version"], "2.1.0")
        self.assertGreater(len(payload["runs"][0]["results"]), 0)

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = cli_main(["check", "--sarif", safe])
        self.assertEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["runs"][0]["results"], [])

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = cli_main(["check", "--json", "--sarif", safe])
        self.assertEqual(rc, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

    def test_action_runner_writes_sarif_file(self):
        import json
        import os
        import runpy
        import subprocess
        import sys
        import tempfile
        from unittest.mock import patch

        root = Path(__file__).resolve().parents[1]
        runner = runpy.run_path(str(root / ".github/action/check.py"))["main"]
        unsafe = root / "examples/unsafe_ci_demo.gk"
        real_run = subprocess.run

        def run_checker(args, **kwargs):
            return real_run([sys.executable, "-m", "gk.cli", *args[1:]], **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            sarif_out = Path(tmp) / "reports" / "gk.sarif"
            summary = Path(tmp) / "summary.md"
            with patch.dict(
                os.environ,
                {
                    "GK_CHECK_PATHS": str(unsafe),
                    "GK_FAIL_ON_WARNINGS": "false",
                    "GK_SARIF_FILE": str(sarif_out),
                    "GITHUB_STEP_SUMMARY": str(summary),
                },
            ):
                with patch("subprocess.run", side_effect=run_checker):
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(runner(), 1)
            self.assertTrue(sarif_out.exists())
            data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")
            self.assertEqual(data["runs"][0]["tool"]["driver"]["name"], "gk-lang")
            self.assertGreaterEqual(len(data["runs"][0]["results"]), 3)

if __name__ == "__main__":
    unittest.main()
