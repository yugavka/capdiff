"""Interactive shell: `capdiff` with no arguments in a terminal, or `capdiff shell`.

Standard library only. Line editing, history and Tab completion come from
`readline` (GNU readline on Linux, libedit on macOS); without it (plain Windows
Python) the shell still works, just without completion.

Every command typed here runs exactly what the same `capdiff ...` command line
would run, and the shell prints that command line, so it can be pasted into CI.
"""

from __future__ import annotations

import argparse
import difflib
import glob
import os
import shlex
import subprocess
import sys
from pathlib import Path

from . import __version__

# CLI subcommands, in the order shown by /help.
RUN_COMMANDS = {
    "init": "set up capdiff.toml and a pull-request workflow in this repository",
    "inventory": "what can this agent do, with risk levels",
    "snapshot": "freeze the current state into one JSON file",
    "diff": "compare two versions and flag capability widening",
    "check": "check one version against [[rule]] entries in a policy",
    "report": "HTML report for a security reviewer",
    "usage": "granted vs. actually called tools (OpenTelemetry traces)",
    "lock": "pin tool descriptions and schemas; --verify alarms on changes (rug pull)",
    "attest": "signed in-toto attestation of the agent's capabilities",
    "verify-attestation": "check an attestation's signature and contents",
}
BUILTINS = {
    "status": "show the folder, detected configs and session settings",
    "set": "set a session default: /set config|policy|traces|format VALUE",
    "unset": "clear a session default: /unset config|policy|traces|format",
    "cd": "change the working folder",
    "history": "show recent commands",
    "clear": "clear the screen",
    "help": "show this help, or /help COMMAND for its options",
    "exit": "leave the shell (also Ctrl-D)",
}
ALIASES = {"inv": "inventory", "ls": "inventory", "snap": "snapshot", "quit": "exit", "q": "exit",
           "?": "help", "h": "help", "st": "status", "pwd": "status"}
SETTINGS = ("config", "policy", "traces", "format")
FORMATS = ("text", "md", "json", "html")

# Files an agent's tools are usually configured in, relative to the working folder.
CONFIG_CANDIDATES = (
    ".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings.json",
    ".codex/config.toml", "claude_desktop_config.json", ".gemini/settings.json",
)
POLICY_CANDIDATES = ("capdiff.toml", ".capdiff.toml", "rules.toml", ".github/capdiff.toml")
# Options whose value is a file or a version spec.
PATH_OPTIONS = {"-o", "--output", "--policy", "--traces", "--markdown-summary", "--baseline", "--pr-comment"}
GIT_OPTIONS = {"--baseline"}


class _Abort(Exception):
    """Ctrl-C or Ctrl-D inside a guided prompt."""


# --------------------------------------------------------------------------- helpers


def _subparsers() -> dict[str, argparse.ArgumentParser]:
    from .cli import build_parser
    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}  # pragma: no cover


def _option_actions(sub: argparse.ArgumentParser) -> dict[str, argparse.Action]:
    return {s: a for a in sub._actions for s in a.option_strings}


def _takes_value(action: argparse.Action) -> bool:
    return action.nargs != 0 and not isinstance(action, (argparse._HelpAction, argparse._VersionAction))


def _split_args(sub: argparse.ArgumentParser, tokens: list[str]) -> tuple[list[str], set[str]]:
    """Return (positional tokens, option strings used) for a subcommand's arguments."""
    opts = _option_actions(sub)
    positional, used, i = [], set(), 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("-") and t != "-":
            name = t.split("=", 1)[0]
            used.add(name)
            act = opts.get(name)
            if act is not None and _takes_value(act) and "=" not in t:
                i += 1
        else:
            positional.append(t)
        i += 1
    return positional, used


def detect_configs(cwd: str | os.PathLike = ".") -> list[str]:
    return [c for c in CONFIG_CANDIDATES if (Path(cwd) / c).is_file()]


def detect_policy(cwd: str | os.PathLike = ".") -> str | None:
    return next((c for c in POLICY_CANDIDATES if (Path(cwd) / c).is_file()), None)


def _git(*args: str) -> str | None:
    try:
        r = subprocess.run(["git", *args], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def in_git_repo() -> bool:
    return (_git("rev-parse", "--is-inside-work-tree") or "").strip() == "true"


def git_refs() -> list[str]:
    out = _git("for-each-ref", "--format=%(refname:short)", "refs/heads", "refs/remotes", "refs/tags")
    if out is None:
        return []
    refs = ["HEAD", "HEAD~1", "HEAD~2"]
    refs += [r for r in out.split() if r and not r.endswith("/HEAD") and r not in refs]
    return refs


def git_tracked(path: str, ref: str = "HEAD") -> bool:
    return _git("cat-file", "-e", f"{ref}:./{path}") is not None


def _complete_path(text: str) -> list[str]:
    expanded = os.path.expanduser(text)
    out = []
    for m in sorted(glob.glob(glob.escape(expanded) + "*")):
        shown = text + m[len(expanded):]
        if os.path.isdir(m):
            shown += "/"
        if os.path.basename(m).startswith(".") and not os.path.basename(expanded).startswith("."):
            continue
        out.append(shown)
    return out


def _complete_git(text: str) -> list[str]:
    rest = text[4:]
    if ":" not in rest:
        return [f"git:{r}:" for r in git_refs() if r.startswith(rest)]
    ref, path = rest.split(":", 1)
    folder = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    listing = _git("ls-tree", ref, "--", folder or ".") or ""
    out = []
    for line in listing.splitlines():
        meta, _, name = line.partition("\t")
        if name.startswith(path):
            out.append(f"git:{ref}:{name}" + ("/" if " tree " in meta else ""))
    return sorted(out)


def complete_value(text: str, allow_git: bool = True) -> list[str]:
    if allow_git and text.startswith("git:"):
        return _complete_git(text)
    out = _complete_path(text)
    if allow_git and text and "git:".startswith(text) and in_git_repo():
        out.insert(0, "git:")
    return out


def complete_line(line: str, text: str) -> list[str]:
    """Candidates for the word `text` that ends `line` (the buffer up to the cursor)."""
    before = line[: len(line) - len(text)]
    try:
        tokens = shlex.split(before)
    except ValueError:
        tokens = before.split()
    if not tokens:
        names = list(RUN_COMMANDS) + list(BUILTINS)
        if text.startswith("/"):
            return [f"/{n}" for n in names if f"/{n}".startswith(text)]
        return [n for n in names if n.startswith(text)]
    head = tokens[0].lstrip("/")
    head = ALIASES.get(head, head)
    args = tokens[1:]
    if head == "help":
        return [n for n in list(RUN_COMMANDS) + list(BUILTINS) if n.startswith(text)] if not args else []
    if head in ("set", "unset"):
        if not args:
            return [s for s in SETTINGS if s.startswith(text)]
        if head == "set" and args[0] == "format":
            return [f for f in FORMATS if f.startswith(text)] if len(args) == 1 else []
        return complete_value(text, allow_git=False) if head == "set" else []
    if head == "cd":
        return [p for p in _complete_path(text) if p.endswith("/")]
    if head not in RUN_COMMANDS:
        return []
    sub = _subparsers()[head]
    opts = _option_actions(sub)
    prev = args[-1] if args else ""
    act = opts.get(prev)
    if act is not None and _takes_value(act):
        if act.choices:
            return [str(c) for c in act.choices if str(c).startswith(text)]
        if prev in PATH_OPTIONS:
            return complete_value(text, allow_git=prev in GIT_OPTIONS)
        return []
    if text.startswith("-"):
        _, used = _split_args(sub, args)
        return sorted(s for s, a in opts.items() if s.startswith("--") and s.startswith(text)
                      and (s not in used or a.__class__.__name__ == "_AppendAction"))
    return complete_value(text)


# --------------------------------------------------------------------------- shell


class Shell:
    def __init__(self, stdin=None, stdout=None, use_readline: bool | None = None, history_file=None):
        self.stdin = stdin or sys.stdin
        self.out = stdout or sys.stdout
        tty = self.stdin.isatty() and self.out.isatty()
        self.use_readline = tty if use_readline is None else use_readline
        self.color = tty and "NO_COLOR" not in os.environ
        self.settings: dict[str, object] = {}
        self.history: list[str] = []
        self.history_file = history_file or os.environ.get("CAPDIFF_HISTORY") \
            or os.path.join(os.path.expanduser("~"), ".capdiff_history")
        self.readline = None
        self._mode: tuple[str, list[str]] | None = None  # completion mode inside a guided prompt
        self.last_code = 0

    # ---- output

    def _c(self, code: str, text: str, prompt: bool = False) -> str:
        if not self.color:
            return text
        seq, end = f"\033[{code}m", "\033[0m"
        if prompt:  # tell readline these bytes take no space
            seq, end = f"\001{seq}\002", f"\001{end}\002"
        return f"{seq}{text}{end}"

    def say(self, text: str = "", code: str | None = None):
        self.out.write((self._c(code, text) if code else text) + "\n")
        self.out.flush()

    # ---- input

    def _input(self, prompt: str) -> str:
        if self.use_readline:
            return input(prompt)
        self.out.write(prompt)
        self.out.flush()
        line = self.stdin.readline()
        if not line:
            raise EOFError
        line = line.rstrip("\n")
        if not self.stdin.isatty():  # echo, so a transcript reads like a session
            self.out.write(line + "\n")
        return line

    def ask(self, question: str, default: str | None = None, kind: str = "path",
            choices: list[str] | None = None, required: bool = True, hint: str | None = None) -> str:
        """One guided prompt. Enter takes the default; Ctrl-C / Ctrl-D cancels the whole flow."""
        if hint is None:
            hint = f" [{default}]" if default else (" (Enter to skip)" if not required else "")
        self._mode = (kind, choices or [])
        try:
            while True:
                try:
                    answer = self._input(self._c("36", "  ? ", True) + question + self._c("2", hint, True) + " ")
                except (EOFError, KeyboardInterrupt):
                    self.out.write("\n")
                    raise _Abort from None
                self._forget_last(answer)
                answer = answer.strip() or (default or "")
                if choices and answer and answer not in choices:
                    self.say(f"    choose one of: {', '.join(choices)}", "33")
                    continue
                if answer or not required:
                    return answer
                self.say("    a value is needed (Ctrl-C to cancel)", "33")
        finally:
            self._mode = None

    def _forget_last(self, answer: str):
        """Keep guided-prompt answers out of the command history."""
        rl = self.readline
        if rl is None:
            return
        try:
            n = rl.get_current_history_length()
            if answer.strip() and n and rl.get_history_item(n) == answer:
                rl.remove_history_item(n - 1)
        except (ValueError, AttributeError):
            pass

    def confirm(self, question: str, default: bool = False) -> bool:
        ans = self.ask(question, kind="none", required=False, hint=" (Y/n)" if default else " (y/N)")
        return default if not ans else ans.lower().startswith("y")

    # ---- readline

    def _setup_readline(self):
        if not self.use_readline:
            return
        try:
            import readline
        except ImportError:
            return
        self.readline = readline
        readline.set_completer_delims(" \t\n")
        readline.set_completer(self._rl_complete)
        if "libedit" in (readline.__doc__ or ""):
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")
            readline.parse_and_bind("set show-all-if-ambiguous on")
        readline.set_history_length(1000)
        try:
            readline.read_history_file(self.history_file)
        except (OSError, ValueError):
            pass

    def _save_history(self):
        if self.readline is not None:
            try:
                self.readline.write_history_file(self.history_file)
            except OSError:
                pass

    def _rl_complete(self, text: str, state: int):
        if state == 0:
            try:
                line = self.readline.get_line_buffer()[: self.readline.get_endidx()]
                if self._mode is not None:
                    kind, choices = self._mode
                    if kind == "choice":
                        matches = [c for c in choices if c.startswith(text)]
                    elif kind in ("path", "spec"):
                        matches = complete_value(text, allow_git=kind == "spec")
                    else:
                        matches = []
                else:
                    matches = complete_line(line, text)
            except Exception:  # never let completion break the prompt
                matches = []
            if len(matches) == 1 and not matches[0].endswith(("/", ":")):
                matches = [matches[0] + " "]
            self._matches = matches
        return self._matches[state] if state < len(self._matches) else None

    # ---- session defaults

    def default_paths(self) -> list[str]:
        cfg = self.settings.get("config")
        return list(cfg) if cfg else detect_configs()

    def default_policy(self) -> str | None:
        return self.settings.get("policy") or detect_policy()

    # ---- main loop

    def banner(self):
        self.say(f"capdiff {__version__}", "1")
        found = self.default_paths()
        if found:
            self.say(f"Agent config here: {', '.join(found)}")
        else:
            self.say("No agent config found in this folder. Use /set config PATH or /cd.", "33")
        self.say("Type /help for commands. Tab completes commands, options, files and git:REF:PATH. "
                 "Ctrl-D exits.", "2")

    def loop(self) -> int:
        self._setup_readline()
        if self.use_readline:
            self.banner()
        try:
            while True:
                try:
                    line = self._input(self._c("1;35", "capdiff", True) + self._c("2", " › ", True))
                except KeyboardInterrupt:
                    self.out.write("\n")
                    continue
                except EOFError:
                    self.out.write("\n")
                    break
                if self.handle(line) is False:
                    break
        finally:
            self._save_history()
        return 0

    def handle(self, line: str):
        """Run one line. Returns False when the shell should exit."""
        line = line.strip()
        if not line or line.startswith("#"):
            return True
        self.history.append(line)
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            self.say(f"Can't parse that line: {exc}", "31")
            return True
        head, args = tokens[0], tokens[1:]
        if head.startswith("/"):
            head = head[1:]
        elif head == "capdiff" and args:  # people paste whole command lines
            head, args = args[0], args[1:]
        head = ALIASES.get(head, head)
        if head == "exit":
            return False
        if head in BUILTINS:
            getattr(self, f"cmd_{head}")(args)
            return True
        if head in RUN_COMMANDS:
            try:
                argv = self.build(head, args)
            except _Abort:
                self.say("  cancelled", "2")
                return True
            if argv:
                self.run(argv)
            return True
        if head == "shell":
            self.say("You're already in the capdiff shell.")
            return True
        guess = difflib.get_close_matches(head, list(RUN_COMMANDS) + list(BUILTINS) + list(ALIASES), n=1)
        tip = f" Did you mean /{ALIASES.get(guess[0], guess[0])}?" if guess else ""
        self.say(f"Unknown command '{head}'.{tip} Type /help for the list.", "33")
        return True

    # ---- building argv

    def build(self, cmd: str, args: list[str]) -> list[str] | None:
        if not args:
            return getattr(self, f"guide_{cmd.replace('-', '_')}")()
        if "-h" in args or "--help" in args:
            return [cmd, *args]
        return self.fill_defaults(cmd, args)

    def fill_defaults(self, cmd: str, args: list[str]) -> list[str]:
        """Add session defaults the user left out: config paths, --policy, --traces, -f."""
        sub = _subparsers()[cmd]
        positional, used = _split_args(sub, args)
        argv = [cmd, *args]
        if not positional and cmd in ("inventory", "snapshot", "check", "usage", "report", "lock", "attest"):
            paths = self.default_paths()
            if cmd in ("report", "attest") and paths:
                paths = [",".join(paths)]
            argv[1:1] = paths
        if "--policy" not in used and cmd in ("diff", "check", "report", "attest"):
            pol = self.settings.get("policy") or (detect_policy() if cmd == "check" else None)
            if pol:
                argv += ["--policy", str(pol)]
        if "--traces" not in used and cmd == "usage" and self.settings.get("traces"):
            argv += ["--traces", str(self.settings["traces"])]
        fmt = self.settings.get("format")
        if fmt and not ({"-f", "--format"} & used):
            act = _option_actions(sub).get("--format")
            if act is not None and fmt in act.choices:
                argv += ["-f", str(fmt)]
        return argv

    def _ask_paths(self, question="Agent config (files, folders or snapshots)") -> list[str]:
        found = self.default_paths()
        return shlex.split(self.ask(question, " ".join(found) or None))

    def _ask_format(self, argv: list[str], choices=("text", "md", "json"), default="text"):
        fmt = self.settings.get("format") if self.settings.get("format") in choices else default
        fmt = self.ask(f"Format ({'/'.join(choices)})", fmt, kind="choice", choices=list(choices))
        if fmt != default:
            argv += ["-f", fmt]
        return fmt

    def _ask_output(self, argv: list[str], default: str | None = None, required=False):
        out = self.ask("Save to file", default, required=required)
        if out:
            argv += ["-o", out]

    def _ask_live(self, argv: list[str]):
        if self.confirm("Start the servers for their real tool lists (--live)?"):
            argv.append("--live")

    def guide_inventory(self):
        argv = ["inventory", *self._ask_paths()]
        fmt = self._ask_format(argv)
        self._ask_output(argv, "capabilities.md" if fmt == "md" else None)
        self._ask_live(argv)
        return argv

    def guide_snapshot(self):
        argv = ["snapshot", *self._ask_paths()]
        self._ask_live(argv)
        self._ask_output(argv, "agent.capdiff.json", required=True)
        return argv

    def guide_diff(self):
        new_default = ",".join(self.default_paths()) or None
        old_default = None
        if new_default and in_git_repo():
            tracked = [p for p in self.default_paths() if git_tracked(p)]
            if tracked:
                old_default = ",".join(f"git:HEAD:{p}" for p in tracked)
        if Path("agent.capdiff.json").is_file():
            old_default = "agent.capdiff.json"
        old = self.ask("Old version (file, folder, snapshot or git:REF:PATH)", old_default, kind="spec")
        new = self.ask("New version", new_default, kind="spec")
        argv = ["diff", old, new]
        fail = self.ask("Fail on (low/medium/high/critical/none)", "high", kind="choice",
                        choices=["info", "low", "medium", "high", "critical", "none"])
        if fail != "high":
            argv += ["--fail-on", fail]
        pol = self.ask("Policy file with accepted changes", self.default_policy(), required=False)
        if pol:
            argv += ["--policy", pol]
        self._ask_format(argv)
        return argv

    def guide_check(self):
        argv = ["check", *self._ask_paths()]
        argv += ["--policy", self.ask("Policy file with [[rule]] entries", self.default_policy())]
        self._ask_format(argv)
        return argv

    def guide_report(self):
        cur = self.ask("This release (file, folder, snapshot or git:REF:PATH)",
                       ",".join(self.default_paths()) or None, kind="spec")
        argv = ["report", cur]
        base = self.ask("Previous release to compare with", None, kind="spec", required=False)
        if base:
            argv += ["--baseline", base]
        pol = self.ask("Policy file (its [[accept]] entries become the approval log)",
                       self.default_policy(), required=False)
        if pol:
            argv += ["--policy", pol]
        for flag, q in (("--product", "Product name"), ("--release", "Release label")):
            v = self.ask(q, None, kind="none", required=False)
            if v:
                argv += [flag, v]
        argv += ["-o", self.ask("Save HTML to", "capdiff-report.html")]
        return argv

    def guide_usage(self):
        argv = ["usage", *self._ask_paths()]
        argv += ["--traces", self.ask("OpenTelemetry export (OTLP JSON / JSON Lines, file or folder)",
                                      self.settings.get("traces"))]
        fail = self.ask("Fail if a granted tool at or above this level was never called", None,
                        kind="choice", choices=["info", "low", "medium", "high", "critical", "none"],
                        required=False)
        if fail:
            argv += ["--fail-on-unused", fail]
        self._ask_format(argv)
        return argv

    def guide_init(self):
        argv = ["init"]
        level = self.ask("Fail pull requests on (low/medium/high/critical/none)", "high", kind="choice",
                         choices=["info", "low", "medium", "high", "critical", "none"])
        if level and level != "high":
            argv += ["--fail-on", level]
        if not self.confirm("Also write a GitHub Actions workflow?", default=True):
            argv.append("--no-ci")
        return argv

    def guide_lock(self):
        argv = ["lock", *self._ask_paths()]
        existing = "capdiff.lock" if Path("capdiff.lock").is_file() else None
        if existing and self.confirm("capdiff.lock exists: verify against it (no = write a new one)?"):
            argv += ["--verify", existing]
            self._ask_live(argv)
            self._ask_format(argv)
            return argv
        self._ask_live(argv)
        self._ask_output(argv, "capdiff.lock", required=True)
        return argv

    def guide_attest(self):
        cur = self.ask("This release (file, folder, snapshot or git:REF:PATH)",
                       ",".join(self.default_paths()) or None, kind="spec")
        argv = ["attest", cur]
        base = self.ask("Previous release to compare with", None, kind="spec", required=False)
        if base:
            argv += ["--baseline", base]
        pol = self.ask("Policy file (approvals and rules)", self.default_policy(), required=False)
        if pol:
            argv += ["--policy", pol]
        for flag, q in (("--product", "Product name"), ("--release", "Release label")):
            v = self.ask(q, None, kind="none", required=False)
            if v:
                argv += [flag, v]
        if Path("capdiff-report.html").is_file() and self.confirm("Also attest capdiff-report.html?"):
            argv += ["--subject", "capdiff-report.html"]
        key = self.ask("SSH private key to sign with (empty = unsigned)", None, required=False)
        if key:
            argv += ["--sign-key", key]
        argv += ["-o", self.ask("Save to", "capdiff.intoto.json")]
        return argv

    def guide_verify_attestation(self):
        argv = ["verify-attestation", self.ask("Attestation file", "capdiff.intoto.json")]
        argv += shlex.split(self.ask("Agent config to compare with (empty = skip)",
                                     " ".join(self.default_paths()) or None, required=False) or "")
        signers = self.ask("allowed_signers file (empty = unsigned / skip)", None, required=False)
        if signers:
            argv += ["--allowed-signers", signers, "--identity", self.ask("Signer identity", None)]
        return argv

    # ---- running

    def run(self, argv: list[str]) -> int:
        from . import cli
        self.say(f"$ capdiff {shlex.join(argv)}", "2")
        try:
            code = cli.main(argv)
        except SystemExit as exc:  # argparse errors and --help
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 2)
        except KeyboardInterrupt:
            self.say("\ninterrupted", "33")
            code = 130
        except Exception as exc:  # keep the shell alive on bugs
            self.say(f"capdiff crashed: {type(exc).__name__}: {exc}", "31")
            code = 2
        sys.stdout.flush()
        self.last_code = code
        if "-h" in argv or "--help" in argv:
            return code
        if code == 0:
            out = _value_of(argv, "-o", "--output")
            self.say(f"✓ done{f', wrote {out}' if out else ''}", "32")
            if out and argv[0] == "snapshot":
                self.say("  Commit it, then /diff it against a later version.", "2")
        elif code == 1:
            what = {"usage": "unused tools or call-rule violations at the fail level",
                    "verify-attestation": "the attestation does not verify"}.get(
                argv[0], "findings at or above the fail-on level")
            self.say(f"✗ gate failed: {what} (exit 1 in CI)", "31")
        elif code != 130:
            self.say(f"✗ error (exit {code})", "31")
        return code

    # ---- builtins

    def cmd_help(self, args):
        if args:
            name = ALIASES.get(args[0].lstrip("/"), args[0].lstrip("/"))
            if name in RUN_COMMANDS:
                self.say(_subparsers()[name].format_help().rstrip())
                self.say("\nIn the shell, type the command alone for guided prompts.", "2")
            elif name in BUILTINS:
                self.say(f"/{name}: {BUILTINS[name]}")
            else:
                self.say(f"No command '{name}'.", "33")
            return
        self.say("Run (type alone for guided prompts, or add options as on the command line):", "1")
        for n, d in RUN_COMMANDS.items():
            self.say(f"  /{n:<11} {d}")
        self.say("Shell:", "1")
        for n, d in BUILTINS.items():
            self.say(f"  /{n:<11} {d}")
        self.say("The leading / is optional. Tab completes; the first word may be a full "
                 "'capdiff ...' line.", "2")

    def cmd_status(self, args):
        self.say(f"folder:  {os.getcwd()}")
        if in_git_repo():
            branch = (_git("rev-parse", "--abbrev-ref", "HEAD") or "").strip()
            self.say(f"git:     {branch or '?'}")
        found = detect_configs()
        self.say(f"configs: {', '.join(found) if found else 'none detected'}")
        pol = detect_policy()
        if pol:
            self.say(f"policy:  {pol} (detected)")
        for k in SETTINGS:
            if k in self.settings:
                v = self.settings[k]
                self.say(f"set {k}: {' '.join(v) if isinstance(v, list) else v}")
        if self.history:
            self.say(f"last exit code: {self.last_code}")

    def cmd_set(self, args):
        if not args:
            return self.cmd_status([])
        key, vals = args[0], args[1:]
        if key not in SETTINGS:
            self.say(f"Can set: {', '.join(SETTINGS)}", "33")
            return
        if not vals:
            self.say(f"/set {key} VALUE", "33")
            return
        if key == "format" and vals[0] not in FORMATS:
            self.say(f"format is one of: {', '.join(FORMATS)}", "33")
            return
        missing = [v for v in vals if key != "format" and not v.startswith("git:") and not Path(v).exists()]
        if missing:
            self.say(f"note: not found (yet): {', '.join(missing)}", "33")
        self.settings[key] = vals if key == "config" else vals[0]
        self.say(f"{key} = {' '.join(vals)}", "32")

    def cmd_unset(self, args):
        for k in args or SETTINGS:
            self.settings.pop(k, None)
        self.say("cleared", "2")

    def cmd_cd(self, args):
        target = os.path.expanduser(args[0] if args else "~")
        try:
            os.chdir(target)
        except OSError as exc:
            self.say(f"cd: {exc}", "31")
            return
        found = detect_configs()
        self.say(f"{os.getcwd()}" + (f"  (configs: {', '.join(found)})" if found else ""))

    def cmd_history(self, args):
        if self.readline is not None:
            n = self.readline.get_current_history_length()
            items = [self.readline.get_history_item(i) for i in range(max(1, n - 19), n + 1)]
        else:
            items = self.history[-20:]
        for item in items:
            if item:
                self.say(f"  {item}")

    def cmd_clear(self, args):
        self.out.write("\033[2J\033[H")
        self.out.flush()

    def cmd_exit(self, args):  # pragma: no cover - handled in handle()
        pass


def _value_of(argv: list[str], *names: str) -> str | None:
    for i, a in enumerate(argv):
        if a in names and i + 1 < len(argv):
            return argv[i + 1]
        for n in names:
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def run_shell() -> int:
    return Shell().loop()
