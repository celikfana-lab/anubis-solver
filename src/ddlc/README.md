# Anubis in Doki Doki Literature Club — a live debugger

`CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale` is a live memory
debugger for the 32-bit Windows release of **Doki Doki Literature Club! 1.1.1**
running under Wine. It does **not** add files to the game and does **not** edit
the RPA archives or `.rpyc` scripts. It attaches to the running `DDLC.exe` and
injects one Python payload into the game's own embedded Python 2.7 interpreter.

The payload hooks `ADVCharacter.__call__` in memory. When Sayori's
`Haaahhh...haaahhh...` line is reached, the hook replaces Sayori with the
anti-anti-ai mascot and lets Piret, the old solver's mascot name, walk the
player through the Anubis `sha256` challenge:

1. Piret introduces herself and asks for the challenge hex code.
2. DDLC's input box takes the sha256 challenge (centered, so it does not slide
   off the left side of the screen as it grows).
3. **LEFT** lowers the difficulty, **RIGHT** raises it, **ENTER** starts the
   search, **ESC** cancels.
4. While hashing, the game's pink dialogue box shows the live progress:

   ```
   [############--------]  60.0%  ETA 0m 12s
   159.2 kH/s  |  10066329 hashes  |  ESC = cancel
   ```

   plus the difficulty on the first line.
5. On a hit Piret says `done! your HEX code is <solved sha256 digest>` (the
   64-hex hash with its leading zero bits) and Sayori is restored where she
   was.

```
DDLC.exe --(live hook)--> Sayori line
                              |
                              +--> Piret + anti-anti-ai mascot
                              |
                              +--> sha256(raw challenge || u32 nonce)
                              |
                              +--> [############--------] progress + ETA
                              |
                              +--> solved digest, Sayori restored
```

## Usage

Start DDLC under Wine first, then from the repository root:

```bash
python3 src/ddlc/CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale.py
```

It prints `armed.` when the payload is installed. Play to Sayori's line and the
takeover will happen there. If the debugger is attached while that line is
already on screen, it takes over on the next Sayori line (`I overslept again!`)
instead.

The launcher finds the game by reading `/proc`, resolves the installed game
directory (and its Wine drive mapping), and runs the bundled
`lib/windows-i686/python.exe` with `inject_wine.py` under the same Wine prefix.
Useful options:

| option | effect |
|---|---|
| `--list` | list detected `DDLC.exe` processes |
| `--pid PID` | pick one when several DDLC instances are running (Linux pid) |
| `--dry-run` | print the resolved paths and payload, do not inject |
| `--wine PATH` | use a specific Wine binary |

There is no persistent change; the next game launch needs the command again.
`python3 src/ddlc/test_solver.py` runs the solver known-answer tests on Linux,
and the same file can be run with the game's Python 2.7 under Wine.

## What is in here

| file | what |
|---|---|
| `CartmanKidnapsAllNonGingerKidsBecuaseTheyPaintedMySkinPale.py` | Linux-side launcher: finds DDLC, the Wine prefix, `python27.dll` and injects the payload |
| `inject_wine.py` | Python 2.7/Win32 injector run by the game's `python.exe` under Wine: `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`; the stub takes the GIL with `PyGILState_Ensure`, calls `PyRun_SimpleString`, releases the GIL |
| `ddlc_payload.py` | the payload that runs inside DDLC: pure-Python Anubis sha256 solver (final code = solved digest), live `ADVCharacter` hook, runtime-defined screens via `renpy.define_screen` + `ui`, dialogue and input |
| `anti-anti-ai.png` | the mascot sprite, resized from `../../mascot/anti-anti-ai.png` |
| `test_solver.py` | known-answer checks (same vectors as `tests/test_solve_bits.py`) |
| `.gitignore` | keeps Python 2/3 bytecode created by the tests out of git |

## The solver

The payload uses only `hashlib.sha256`, matching anubis-solver's `sha256`
(WebAssembly) tier:

```
hash = sha256(raw_challenge || uint32_nonce)
```

The nonce is little-endian when the last challenge byte is `>= 0x80` and
big-endian otherwise (the same rule as `anubis_solve_bits` in the C core). A
solution needs `difficulty` leading zero bits. The progress bar and ETA are
based on the expected work `2^difficulty`. The final code shown in-game is the
solved digest itself (`sha256(raw_challenge || nonce_bytes)` as 64 hex digits);
the challenge+nonce concatenation is still kept internally as
`search.challenge_nonce`.

`test_solver.py` checks the fixed vector `0123456789abcdef` repeated four
times: difficulty 8 finds nonce 802, difficulty 12 finds nonce 1206, difficulty
16 finds nonce 88446, with the same digests as `tests/test_solve_bits.py`.

## How the live part works

* No game files are modified. The launcher injects a Python string into the
  running process; the string imports `ddlc_payload` from this directory and
  calls `install()`.
* `install()` appends this directory to `renpy.config.searchpath` so the game's
  own image loader can find `anti-anti-ai.png`, creates Piret as a Ren'Py
  `Character`, registers two screens (`anubis_ddlc_difficulty`,
  `anubis_ddlc_progress`) and wraps `ADVCharacter.__call__`. The wrapper keeps
  the original method on `_anubis_original`, so reloading the payload replaces
  the hook instead of nesting it.
* The difficulty and progress screens are plain `renpy.define_screen`
  functions built with the legacy `ui` API. The progress screen uses the game's
  `say_window`, `say_vbox`, `say_label` and `say_dialogue` styles, so it looks
  like Piret is still speaking in the normal dialogue box. Its text is created
  with `substitute=False`, because the `[####...]` bar would otherwise be read
  as Ren'Py `[variable]` interpolation.
* A `ui.timer` ticks the search for 25 ms between redraws and returns `"done"`
  when a nonce is found; `ui.key` maps LEFT/RIGHT/ENTER and ESC.

## Limits

* Only the 32-bit Windows `DDLC 1.1.1-pc` build under Wine is supported. It
  needs `lib/windows-i686/python27.dll`, `python.exe` and
  `lib/pythonlib2.7` in the installation (the standard release has all three).
* Injection is per process. Close extra DDLC windows if the injector reports
  several `DDLC.exe` processes; `--list` and `--pid` help choose one.
* A hard split of the search across threads is not done in the game: the
  payload hashes in Python on the game's main thread in 25 ms slices, so the UI
  stays responsive but the rate is roughly a few hundred kH/s. Use the C
  solver for serious challenges; this is the game doing it through Piret.
