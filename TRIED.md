# TRIED.md - Negator

A log of attempts that FAILED during the build and why, per Daniel's
dead-end-workaround discipline. Kept so the same wall is not hit twice.

## 1. `call()` was screened as `send()` -> confused-deputy / separation-of-duty rules never fired
- **What happened:** `Process.call()` originally just delegated to
  `send(..., _is_call=True)`, so the monitor saw `syscall == "send"`.
  The `rule_confused_deputy` and `rule_separation_of_duty` rules match on
  `syscall == "call"`, so the mission-3 and mission-6 exploits were
  **allowed** instead of negated. Caught by the mission validator (M3 exploit
  returned "ok" where "negated" was expected).
- **Fix:** `call()` now runs its own `_gate("call", ...)` and performs the
  IPC itself, distinct from `send`. Lesson: the monitor reasons about the
  *syscall name*, so request/response must be its own named syscall.

## 2. Mission goals dereferenced an object-id string as if it were the object
- **What happened:** `k.create_region(...)` returns an **oid string**, not the
  region object. Two mission goals did `out.data` / `lockdown.data` on that
  string and raised `AttributeError`.
- **Fix:** goals now read `k.objects[oid].data`. Lesson: constructors here
  hand back opaque ids; always resolve through `kernel.objects`.

## 3. `install.sh` shell variables came out literal (`${REQUIRED[@]}` not expanded)
- **What happened:** the script was generated from a JavaScript template. Every
  `${...}` shell expansion was escaped as `${...}` to dodge JS template
  interpolation, but inside a raw string that produced a literal backslash, so
  bash saw `${REQUIRED[@]}` and treated it as the literal text. The file
  verification loop iterated once over the literal string and reported every
  file missing.
- **Fix:** generated the script with a `DLR` placeholder for `$` and
  substituted it after the fact, so real `${...}` reached the file. Verified
  by running the installer end to end on the box. Lesson: never hand-escape
  `$` into a generated shell script; use a placeholder and substitute.

## Non-issues (checked, no change needed)
- `present_token` with the `unforgeable` rule off still fails, but as a
  `KernelError` ("token not recognised") rather than a `Negated`. Both are
  correct: forgery never works. Tests assert `(KernelError, Negated)`.
- Python version: the box is CPython 3.13; Termux currently ships 3.12-3.14.
  Code is written to CPython 3.8+ (no match-statement, no PEP 604 runtime
  unions, `from __future__ import annotations` everywhere relevant).
