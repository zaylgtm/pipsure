# pipsure

Checks Python packages before pip or uv installs them, and warns you about the ones that look
dangerous. It can also stop them, if you turn that on.

When a real project gets hijacked, the bad version usually does something the last good
version never did: read your passwords, start hidden programs, or run every time Python
starts. pipsure compares the two versions and tells you in plain words.

    $ pipsure run pip install example
    WARNING: example 1.4.2
      - New code runs every time Python starts, even if you never use this package.
      Older version:     example==1.4.1
      See what changed:  pipsure check example 1.4.1 1.4.2
      If you trust it:   pipsure allow example 1.4.2

It never installs or runs the package it's checking.

## Install

    pip install pipsure

It works on Windows, Linux and Mac, and you don't need Rust. If pip refuses, or your computer
can't find `pipsure` afterwards, use `pipx install pipsure` or `uv tool install pipsure` instead.

You can also download the files from the
[Releases page](https://github.com/zaylgtm/pipsure/releases), or build it yourself with
[Rust](https://rustup.rs):

    cargo install --git https://github.com/zaylgtm/pipsure --locked

## Turn it on

    pipsure on

That's it. Use `pip install` and `uv pip install` as normal, in any project. If a package
looks wrong, you get a notification. Otherwise it stays quiet.

    pipsure status    is it on, and has it found anything?
    pipsure off       stop, and put your settings back

You only do this once. It starts by itself every time you sign in, and starts again if it
crashes. It adds a few marked lines to your pip and uv settings.
**It doesn't check `uv add`, `uv sync`, `uv run`, `uv tool`, `uvx` or Poetry yet.**

To update, run `pip install --upgrade pipsure` and then `pipsure on` again. To remove it, run `pipsure off`
and then uninstall it with what you installed it with, such as `pip uninstall pipsure`.

## Warn or stop

pipsure starts by only warning you. **The package still gets installed, so if it really is bad,
its code may already have run by the time you read the warning.** To stop risky packages before
they're installed:

    pipsure block on
    pipsure block off    go back to only warnings

This only changes what happens to risky packages. You still need `pipsure on` or `pipsure run`
to check them.

pip and uv can't show the warning themselves, so when pipsure is always on it comes as a
notification. If you can't see those, such as on a server or when an AI agent installs packages
for you, turn blocking on or look at `pipsure flagged`.

## Check one install

If you don't want it always on, put `pipsure run` in front of your normal command. This also
works in automatic builds.

    pipsure run pip install flask
    pipsure run python -m pip install -r requirements.txt
    pipsure run uv pip install flask

Warnings show up in the terminal, and the exit code is the one from pip or uv. In automatic
builds, add `--block` so a risky package fails the build:

    pipsure run --block pip install -r requirements.txt

Your settings aren't changed.

## What counts as risky

- Dangerous-looking changes.
- Smaller changes, if the release is under a week old. For older ones you get a short note.
- A release under a week old with nothing to compare it with. Older ones are still checked by
  themselves, for things ordinary packages hardly ever do.
- A package where the check couldn't finish.

You're warned about these, and they're stopped if blocking is on.

This covers everything pip downloads, including the packages your package depends on.
A release is only compared with one that has been out for at least a week.

    pipsure flagged                     show what it warned about or stopped
    pipsure allow <package> <version>   you trust this one (a person has to confirm it)

## Compare versions yourself

    pipsure check <package>             latest version against the one before it
    pipsure check <package> <new>       a version against the one before it
    pipsure check <package> <old> <new> any two versions
    pipsure check --files <old> <new>   two .whl or .tar.gz files, no internet
    pipsure check --files <file>        one file by itself

    --json         output for scripts and AI agents
    --max-mb <n>   largest single file to download (default 1000)
    --no-cache     don't read or save results

Exit codes: 0 nothing suspicious, 1 look closer, 2 dangerous-looking, 3 not checked.

## Privacy

It only talks to pypi.org and files.pythonhosted.org. It downloads the two files being
compared, checks them against PyPI's fingerprints, and saves a small summary so it doesn't
need them again. PyPI sees which packages you look up, the same as with pip. Nothing else
is sent.

## Limits

"Nothing suspicious found" doesn't mean safe. Someone who knows the rules can write code
that gets around them. The [benchmark](https://github.com/zaylgtm/pipsure/tree/main/benchmark)
shows how it does on real malware, including what it missed.

What it can't see:

- What compiled files (.so, .pyd, .dll) do. It tells you when they change.
- Problems that were already in the old version. With no old version at all, it catches much less.
- Files for other platforms. It checks the one you're installing.
- Whether PyPI's build proof is signed correctly. It trusts what PyPI says.
- Code in files it doesn't read, such as templates and settings files, very large archives and AI
  models, or in a web page it downloads later.
- Code that only looks wrong when you follow it through several files or several versions.
- A new use of something the package could already do, like one more program it starts.

When it's always on:

- Installs that name another package source, a git link or a web link skip the check. So do
  virtual environments with their own pip settings. `pipsure run` refuses these.
- pip and uv keep copies of packages they've installed, and can use them again without a check,
  even after you turn blocking on. To clear them: `pip cache purge` or `uv cache clean`.
- If the background program stops, installs fail until you run `pipsure on` or `pipsure off`.
- Lock files made by `pip lock`, `pip-compile` or `uv pip compile` can end up with an address
  that only works on your computer. Add `-i https://pypi.org/simple` (`--default-index` for
  uv) when you make one.
- If uv times out on a very large package, run the install again.
- Linux needs systemd. On a server, also run `loginctl enable-linger`.
- If you use a proxy, it has to be set for your whole computer, not just in your terminal, with
  127.0.0.1 in `NO_PROXY`. Otherwise use `pipsure run`.
- Only one account on a computer can have it on at a time. Windows and WSL also count as two.
- Python from the Microsoft Store can have its own pip settings, and then its installs aren't
  checked. `pip config list` should show 127.0.0.1:38383.
- Anything already running as you could skip it or edit its files. On a computer you share,
  someone else could take its place while it isn't running.

## Problems

See [SECURITY.md](https://github.com/zaylgtm/pipsure/blob/main/SECURITY.md) for false alarms and missed attacks.

## License

MIT
