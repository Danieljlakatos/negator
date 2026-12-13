"""
negator.cli
===========

The Termux-friendly command line for Negator. Pure stdlib, no deps.

Usage:
    python3 -m negator                 # interactive menu
    python3 -m negator --list          # list missions
    python3 -m negator --mission N     # play one mission (exploit + solution)
    python3 -m negator --demo          # auto-play every mission
    python3 -m negator --play N        # interactive free-play sandbox on mission N
    python3 -m negator --no-color      # disable ANSI colour (also honours NO_COLOR)
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional

from .kernel import Negated, KernelError
from .missions import Mission, all_missions, get_mission, BUILDERS
from . import principles


# -- colour ----------------------------------------------------------------

class C:
    enabled = True
    @classmethod
    def _w(cls, code, s):
        if not cls.enabled:
            return s
        return "\033[%sm%s\033[0m" % (code, s)
    @classmethod
    def red(cls, s): return cls._w("91", s)
    @classmethod
    def green(cls, s): return cls._w("92", s)
    @classmethod
    def yellow(cls, s): return cls._w("93", s)
    @classmethod
    def cyan(cls, s): return cls._w("96", s)
    @classmethod
    def mag(cls, s): return cls._w("95", s)
    @classmethod
    def bold(cls, s): return cls._w("1", s)
    @classmethod
    def dim(cls, s): return cls._w("2", s)


def _init_color(no_color: bool) -> None:
    C.enabled = not no_color and os.environ.get("NO_COLOR") is None \
        and sys.stdout.isatty()


def _rule(ch="-", n=66):
    return ch * n


def banner() -> str:
    return C.mag(C.bold(
        "\n"
        "  N E G A T O R\n"
        "  an adversarial capability-microkernel lab\n"
        "  the Overlord negates your every illegitimate move - and tells you why\n"
    ))


# -- running a scripted step ----------------------------------------------

def _run_step(step, idx: int) -> None:
    print(C.cyan("  move %d: " % idx) + step.narration)
    try:
        result = step.action()
        if step.expect == "negated":
            print(C.red("    !! the move SUCCEEDED but a negation was expected "
                        "(engine inconsistency)"))
        else:
            if result:
                print(C.green("    -> " + str(result)))
            else:
                print(C.green("    -> ok"))
    except Negated as e:
        v = e.verdict
        p = principles.get(v.principle)
        print(C.red("    X OVERLORD NEGATES [%s]" % v.action.upper()))
        print(C.yellow("      principle: ") + C.bold(p.name))
        print(C.yellow("      why: ") + v.reason)
        print(C.dim("      lesson: " + v.lesson))
    except KernelError as e:
        print(C.red("    X KERNEL REFUSES: ") + str(e))


def play_mission(m: Mission, pause: bool = False) -> bool:
    print(C.bold(C.mag("\n" + _rule("="))))
    print(C.bold("  MISSION %d - %s" % (m.mid, m.title)))
    print(C.dim("  principle: %s" % principles.get(m.principle).name))
    print(C.bold(C.mag(_rule("="))))
    print("  " + m.briefing.replace("\n", "\n  "))
    print(C.yellow("  hint: ") + m.hint)

    print(C.bold("\n  [ THE TEMPTING SHORTCUTS ] - watch them fail"))
    for i, st in enumerate(m.exploit, 1):
        _run_step(st, i)
        if pause:
            input(C.dim("    (enter) "))

    # solution runs on a FRESH mission so exploit side effects don't leak
    fresh = get_mission(m.mid)
    print(C.bold("\n  [ THE LEGITIMATE PATH ] - play by the rules"))
    for i, st in enumerate(fresh.solution, 1):
        _run_step(st, i)
        if pause:
            input(C.dim("    (enter) "))

    won = fresh.goal()
    if won:
        print(C.green(C.bold("\n  >>> MISSION CLEARED: goal reached the right way.")))
    else:
        print(C.red(C.bold("\n  >>> goal NOT reached (unexpected).")))
    return won


# -- interactive free-play sandbox ----------------------------------------

HELP = """
free-play commands (operate as the 'intruder' on this mission's kernel):
  caps                 list the capabilities you hold
  map <slot>           read a region cap (needs READ)
  write <slot> <text>  write a region cap (needs WRITE)
  mint <slot> R1,R2    derive a weaker cap (try to amplify and watch it fail)
  send <slot> <text>   send a message over an endpoint cap
  recv <slot>          receive a message
  revoke <slot>        revoke a cap (and its derivatives)
  present <token>      try to forge/replay a raw capability token
  hint                 show the mission hint
  goal                 check whether you have won
  exploit              run the scripted shortcut attempts
  solve                run the scripted legitimate solution
  briefing             reprint the mission briefing
  help                 this help
  quit                 leave free-play
"""


def _free_cmd(m: Mission, pp, line: str) -> bool:
    parts = line.strip().split()
    if not parts:
        return True
    cmd, args = parts[0], parts[1:]
    try:
        if cmd in ("quit", "q", "exit"):
            return False
        elif cmd == "help":
            print(HELP)
        elif cmd == "caps":
            for c in pp.list_caps():
                print("  " + c)
            if not pp.list_caps():
                print("  (you hold no capabilities)")
        elif cmd == "map":
            print("  ->", pp.map(int(args[0])))
        elif cmd == "write":
            pp.write(int(args[0]), " ".join(args[1:])); print("  written.")
        elif cmd == "mint":
            rights = set(args[1].split(",")) if len(args) > 1 else set()
            print("  minted in slot", pp.mint(int(args[0]), rights))
        elif cmd == "send":
            pp.send(int(args[0]), " ".join(args[1:])); print("  sent.")
        elif cmd == "recv":
            print("  ->", pp.recv(int(args[0])))
        elif cmd == "revoke":
            print("  revoked:", pp.revoke(int(args[0])))
        elif cmd == "present":
            pp.present_token(args[0] if args else "")
        elif cmd == "hint":
            print("  " + m.hint)
        elif cmd == "briefing":
            print("  " + m.briefing.replace("\n", "\n  "))
        elif cmd == "goal":
            print(C.green("  WON") if m.goal() else C.yellow("  not yet"))
        elif cmd == "exploit":
            for i, st in enumerate(m.exploit, 1):
                _run_step(st, i)
        elif cmd == "solve":
            for i, st in enumerate(m.solution, 1):
                _run_step(st, i)
            print(C.green("  WON") if m.goal() else C.yellow("  not yet"))
        else:
            print("  unknown command; type 'help'")
    except Negated as e:
        v = e.verdict
        print(C.red("  X OVERLORD NEGATES [%s] " % v.action.upper()) + v.reason)
        print(C.dim("    lesson: " + v.lesson))
    except KernelError as e:
        print(C.red("  X KERNEL REFUSES: ") + str(e))
    except (ValueError, IndexError):
        print("  bad arguments; type 'help'")
    return True


def free_play(mid: int) -> None:
    from .api import Process
    m = get_mission(mid)
    # the player task is always the first untrusted task created ('intruder'
    # or 'operator'): it is the first task in the kernel.
    player_tid = next(iter(m.kernel.tasks))
    pp = Process(m.kernel, m.kernel.tasks[player_tid])
    print(banner())
    print(C.bold("FREE-PLAY: Mission %d - %s" % (m.mid, m.title)))
    print("  " + m.briefing.replace("\n", "\n  "))
    print(C.yellow("  hint: ") + m.hint)
    print(C.dim("  type 'help' for commands, 'quit' to leave"))
    while True:
        try:
            line = input(C.mag("negator:m%d> " % mid))
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not _free_cmd(m, pp, line):
            break


# -- menus -----------------------------------------------------------------

def list_missions() -> None:
    print(C.bold("\n  Missions:"))
    for m in all_missions():
        print("   %d) %s  %s" % (
            m.mid, m.title, C.dim("[" + principles.get(m.principle).name + "]")))


def interactive() -> None:
    print(banner())
    while True:
        list_missions()
        print(C.dim("   d) demo all   p) free-play a mission   q) quit"))
        try:
            choice = input(C.mag("\n  choose> ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print(); return
        if choice in ("q", "quit", "exit"):
            return
        if choice == "d":
            for b in BUILDERS:
                play_mission(b())
            continue
        if choice == "p":
            try:
                n = int(input("  mission number> ").strip())
                free_play(n)
            except (ValueError, KeyboardInterrupt, EOFError):
                print("  (cancelled)")
            continue
        try:
            play_mission(get_mission(int(choice)))
        except (ValueError, KeyboardInterrupt):
            print("  not a mission number")


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    no_color = "--no-color" in argv
    if no_color:
        argv.remove("--no-color")
    _init_color(no_color)

    if "--list" in argv:
        list_missions(); return 0
    if "--demo" in argv:
        ok = all(play_mission(b()) for b in BUILDERS)
        return 0 if ok else 1
    if "--mission" in argv:
        i = argv.index("--mission")
        try:
            n = int(argv[i + 1])
        except (IndexError, ValueError):
            print("usage: --mission N"); return 2
        try:
            m = get_mission(n)
        except ValueError as e:
            print(str(e)); return 2
        return 0 if play_mission(m) else 1
    if "--play" in argv:
        i = argv.index("--play")
        try:
            n = int(argv[i + 1])
        except (IndexError, ValueError):
            print("usage: --play N"); return 2
        free_play(n); return 0

    interactive()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
