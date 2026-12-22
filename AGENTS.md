# guidance

- must read (if you are GPT model): AGENTS.md.d/gpt.md
- rust style guide (must read): AGENTS.md.d/rust.md
- git usage (must read): AGENTS.md.d/git.md
- documentation writing: AGENTS.md.d/doc.md
- makefile recipe: AGENTS.md.d/make.md
- shell scripts: AGENTS.md.d/scripts.md
- tests: AGENTS.md.d/test.md

## task ownership

- compose futures in their owner by default. use `spawn` only when the work
  needs independent scheduling.
- every task must have an explicit owner. keep its handle until completion,
  cancellation or transfer to another owner.
- when a scope exits, including on error or timeout, finish or cancel its
  children. if work must continue, transfer the future or task handle to a
  longer-lived owner responsible for cancellation and shutdown.
- never detach a task or discard a handle to keep work running.

keep `Task` cancellation on drop. do not expose `Task::detach()` or an
equivalent escape hatch. dropping a pending handle requests cancellation.
when cleanup must finish before proceeding, call `abort()` and await the
task while driving its worker.
