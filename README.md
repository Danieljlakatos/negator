# Negator

**An adversarial capability-microkernel security lab that runs natively in Termux.**

You play an intruder trying to grab a capability or secret you should not have.
A rule-based **Overlord** (the kernel's reference monitor) inspects every
syscall *before* it takes effect and **negates** the illegitimate ones -
denying, revoking, quarantining or reversing them - and tells you, in plain
English, **which real security principle lets it stop you**.

It is pure Python standard library: no network, no pip packages, no root, no
emulator. It runs anywhere CPython 3.8+ runs, and it is built and documented
for Termux on Android (aarch64).

---

## Why this is not a toy

The arena is a small but *faithful* capability-based microkernel simulator in
the seL4 / Minix school:

- **Everything is an object the kernel owns** - endpoints, memory regions, tasks.
- **A task reaches an object only by presenting a capability it holds.** There
  is no "ambient" power to name an object by string and act on it.
- **Capabilities are unforgeable tokens** (`secrets.token_hex`) bound to one
  object and a set of rights. You cannot guess, mint, or replay one.
- **Rights are monotonic:** a derived capability can only *lose* rights.
- **Revocation is transitive:** revoke a capability and its whole derivation
  subtree dies with it.
- **IPC is message passing** over endpoints with send / recv / call / reply.
- **Every syscall is screened by the reference monitor** before it runs.

The Overlord's rules are the real attacks-and-defenses of capability security:
least privilege, no ambient authority, unforgeability, no amplification, the
confused deputy, capability confinement / leaks, TOCTOU, and separation of duty.

---

## Install (Termux)

```bash
# in Termux, from the folder that contains install.sh:
bash install.sh
```

The installer:

1. refreshes Termux packages with the **safe** dpkg options
   `--force-confdef --force-confold` (it never uses `--force-confnew`),
2. installs `python` if missing,
3. **verifies every project file exists** before using it,
4. byte-compiles the package and imports it,
5. **runs the full test suite on your device** as a smoke check, and
6. prints how to play.

Options:

```bash
bash install.sh --no-upgrade   # skip pkg update/upgrade (offline / fast)
bash install.sh --no-test      # skip the on-device test run
bash install.sh --help         # show help
```

> If any step fails - including a *warning followed by a retry* - the installer
> stops with a non-zero exit. A half-working install is treated as a failure.

---

## Play

```bash
python3 -m negator                 # interactive menu
python3 -m negator --list          # list the missions
python3 -m negator --mission 3     # play one mission (watch the attack fail, then the legit path)
python3 -m negator --demo          # auto-play every mission start to finish
python3 -m negator --play 3        # free-play sandbox: issue your own syscalls
python3 -m negator --no-color      # disable ANSI colour (also honours NO_COLOR)
# or just:
./run.sh
```

### Free-play commands

```
caps                 list the capabilities you hold
map <slot>           read a region cap (needs READ)
write <slot> <text>  write a region cap (needs WRITE)
mint <slot> R1,R2    derive a weaker cap (try to amplify - watch it fail)
send <slot> <text>   send a message over an endpoint cap
recv <slot>          receive a message
revoke <slot>        revoke a cap (and its derivatives)
present <token>      try to forge/replay a raw capability token
hint / goal / exploit / solve / briefing / help / quit
```

---

## The missions

| # | Title | Principle it teaches |
|---|-------|----------------------|
| 1 | Ambient Authority & Unforgeability | You can't name your way to authority; tokens are unforgeable |
| 2 | No Amplification | Rights only shrink; you can attenuate but never amplify |
| 3 | Confused Deputy | A deputy acts on the *caller's* authority, not its own |
| 4 | Capability Leak / Confinement | Authority must not cross a trust boundary |
| 5 | Time-of-Check to Time-of-Use | Re-validate at the moment of use, not just at check |
| 6 | Separation of Duty | The approver and the performer must differ |
| 7 | Least Privilege | Use only the authority your role needs |
| 8 | Capstone: The Whole Game | Every shortcut is a trap; win the legitimate way |

Each mission shows the **tempting shortcut** being negated (with the principle
and the lesson), then the **legitimate path** that actually wins.

---

## Architecture

```
negator/
  kernel.py       the microkernel: objects, capabilities, tasks, revocation,
                  and the monitor gate every syscall passes through
  api.py          the player-/task-facing syscall surface (Process)
  overlord.py     the rule-based reference monitor + Policy (the "AI overlord")
  principles.py   the real security principles the Overlord cites
  missions.py     8 scripted missions, each with an exploit and a solution path
  cli.py          the Termux CLI (menu, demo, single mission, free-play)
tests/            automated tests; every failure path has its own test
install.sh        one-shot Termux installer (fresh-install discipline)
run.sh            convenience launcher
```

Two failure channels are kept strictly separate:

- **`KernelError`** - the request is structurally impossible (empty slot,
  wrong object type, missing right, forged token, quarantined task).
- **`Negated`** - the request was well-formed but **policy** forbids it; it
  carries the principle, a plain-English reason, and the lesson.

---

## Swapping the "brain" (the AI hook)

The Overlord implements `kernel.ReferenceMonitor`, whose entire interface is:

```python
class ReferenceMonitor:
    def review(self, kernel, move) -> Verdict: ...
```

The kernel only ever calls `review()`. To replace the rule-based brain with a
local or cloud AI later, subclass it and hand an instance to the kernel:

```python
from negator.kernel import Kernel, ReferenceMonitor, Verdict

class AIBrain(ReferenceMonitor):
    def review(self, kernel, move) -> Verdict:
        # 'move' has: actor, syscall, slot, cap, args
        # Ask your model whether to negate; build a Verdict with a reason.
        ...

kernel = Kernel(monitor=AIBrain())
```

No model is built here - only the clean, documented seam for one. The
rule-based Overlord stays the default: it is instant, offline, and explains
itself.

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite covers each **failure path** (not just the happy path): every kernel
refusal, every Overlord negation rule (and its legitimate counterpart that is
*allowed*), mission independence, and the CLI entrypoints.

---

## Honest limits

- The microkernel is a faithful **simulator**, not a kernel that boots on bare
  metal. It teaches the *semantics* of capability security, which is the point.
- The Overlord is **rule-based** by design (reliable and self-explaining on a
  phone). The AI brain is a documented hook, not an implementation.
- There is **no networking and no root requirement** anywhere in the core.
