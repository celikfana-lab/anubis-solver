#!/usr/bin/env python3
"""Convert a Standard MIDI File to a Mega Drive VGM for SGDK's XGM2 driver.

The Anubis-on-a-Mega-Drive port wants background music that the Z80 plays
while the 68000 scans nonces. XGM2 is a Z80-only FM/PSG player, and its input
is VGM, so this script does the missing MIDI -> VGM step:

  * the first track (normally the melody/piano) goes to FM channels 0-4,
    with up to five voices and oldest-note stealing;
  * the remaining tracks go to the three PSG square channels;
  * the piano uses one fixed four-operator FM patch (algorithm 4, two
    2-operator stacks), which is plenty for a chiptune background;
  * no PCM, no samples, so the file stays small and the Z80 does all of it.

Run from the repository root:

    python3 tools/midi2vgm_md.py "Tobu - Candyland.mid" \
        src/md/res/music/candyland.vgm

Then `make` converts the VGM to XGM2 through rescomp / xgm2tool.

The output is deterministic and the VGM is checked in, so a build does not
need the original MIDI. The song itself is not covered by this project's
license; see src/md/README.md.

Part of anubis-solver; MIT + attribution, see LICENSE.
"""
from __future__ import annotations

import argparse
import math
import struct
from dataclasses import dataclass, field
from pathlib import Path

# YM2612 and SN76489 clocks on a PAL/NTSC Mega Drive.
YM2612_CLOCK = 7670453
PSG_CLOCK = 3579545
SAMPLE_RATE = 44100

# The first track is the piano. The rest are intro guitars/synth and go to
# the PSG. This matches the supplied Candyland MIDI (5 tracks, no drums).
FM_TRACKS = 5          # FM channels 0..4 (channel 6 is the DAC on XGM2)
PSG_CHANNELS = 3


@dataclass
class Note:
    tick: int
    track: int
    channel: int
    note: int
    velocity: int
    kind: str           # "on" or "off"
    order: int = 0


@dataclass
class Tempo:
    tick: int
    usec_per_quarter: int


@dataclass
class MidiFile:
    division: int
    notes: list[Note] = field(default_factory=list)
    tempos: list[Tempo] = field(default_factory=list)


def read_vlq(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    while True:
        b = data[pos]
        pos += 1
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            return value, pos


def parse_midi(path: Path) -> MidiFile:
    data = path.read_bytes()
    if data[:4] != b"MThd":
        raise ValueError("not a Standard MIDI File")
    _fmt, ntracks, division = struct.unpack(">HHH", data[8:14])
    if division & 0x8000:
        raise ValueError("SMPTE time division is not supported")
    pos = 14
    out = MidiFile(division=division)
    order = 0

    for track in range(ntracks):
        if data[pos:pos + 4] != b"MTrk":
            raise ValueError(f"missing MTrk at track {track}")
        length = struct.unpack(">I", data[pos + 4:pos + 8])[0]
        body = data[pos + 8:pos + 8 + length]
        pos += 8 + length

        tick = 0
        p = 0
        running = None
        while p < len(body):
            delta, p = read_vlq(body, p)
            tick += delta
            status = body[p]

            if status == 0xFF:
                p += 1
                kind = body[p]
                p += 1
                ln, p = read_vlq(body, p)
                payload = body[p:p + ln]
                p += ln
                if kind == 0x51 and ln == 3:
                    out.tempos.append(Tempo(tick, int.from_bytes(payload, "big")))
                continue

            if status in (0xF0, 0xF7):
                p += 1
                ln, p = read_vlq(body, p)
                p += ln
                continue

            if status & 0x80:
                running = status
                p += 1
            else:
                status = running
            if status is None:
                raise ValueError("running status with no status byte")

            hi = status & 0xF0
            ch = status & 0x0F
            if hi in (0x80, 0x90, 0xA0, 0xB0, 0xE0):
                a = body[p]
                b = body[p + 1]
                p += 2
                if hi == 0x90 and b > 0:
                    out.notes.append(Note(tick, track, ch, a, b, "on", order))
                elif hi == 0x80 or (hi == 0x90 and b == 0):
                    out.notes.append(Note(tick, track, ch, a, 0, "off", order))
                order += 1
            elif hi in (0xC0, 0xD0):
                p += 1
                order += 1
            else:
                raise ValueError(f"unsupported status 0x{status:02x}")

    out.tempos.sort(key=lambda t: t.tick)
    if not out.tempos:
        out.tempos = [Tempo(0, 500000)]
    return out


def make_tick_to_sample(midi: MidiFile) -> callable:
    """Piecewise-linear tick -> sample map, honouring every tempo change."""
    tempos = midi.tempos
    # Cumulative seconds at each tempo change.
    seg = []
    sec = 0.0
    for i, t in enumerate(tempos):
        seg.append((t.tick, sec, t.usec_per_quarter / 1_000_000.0))
        if i + 1 < len(tempos):
            dt = tempos[i + 1].tick - t.tick
            sec += dt / midi.division * (t.usec_per_quarter / 1_000_000.0)

    def tick_to_sample(tick: int) -> int:
        lo, hi = 0, len(seg) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if seg[mid][0] <= tick:
                lo = mid
            else:
                hi = mid - 1
        start_tick, start_sec, spq = seg[lo]
        seconds = start_sec + (tick - start_tick) / midi.division * spq
        return int(round(seconds * SAMPLE_RATE))

    return tick_to_sample


def fm_fnum(note: int) -> tuple[int, int]:
    freq = 440.0 * (2.0 ** ((note - 69) / 12.0))
    block = 4 + (note - 69) // 12
    block = max(0, min(7, block))
    fnum = int(round(freq * 144.0 * (2.0 ** (20 - block)) / YM2612_CLOCK))
    if fnum < 0:
        fnum = 0
    if fnum > 2047:
        fnum = 2047
    return block, fnum


def psg_period(note: int) -> int:
    freq = 440.0 * (2.0 ** ((note - 69) / 12.0))
    n = int(round(PSG_CLOCK / (32.0 * freq)))
    return max(1, min(1023, n))


class Vgm:
    def __init__(self) -> None:
        self.cmds: list[bytes] = []
        self.time = 0

    def wait(self, samples: int) -> None:
        while samples > 0:
            n = min(samples, 0xFFFF)
            self.cmds.append(b"\x61" + struct.pack("<H", n))
            self.time += n
            samples -= n

    def ym(self, port: int, reg: int, value: int) -> None:
        self.cmds.append(bytes((0x52 if port == 0 else 0x53, reg & 0xFF,
                               value & 0xFF)))

    def psg(self, value: int) -> None:
        self.cmds.append(bytes((0x50, value & 0xFF)))

    def end(self) -> None:
        self.cmds.append(b"\x66")


# A bright electric-piano / grand-piano approximation. Algorithm 4 is two
# 2-operator stacks (OP1 <- OP2, OP3 <- OP4), which has enough harmonics for a
# piano without spending channels on a sixth operator.
FM_PATCH = {
    # DT/MUL for OP1..OP4
    "mul": (0x01, 0x02, 0x21, 0x03),
    # TL: carriers loud, modulators moderate
    "tl": (0x00, 0x14, 0x00, 0x18),
    "ar": (0x1F, 0x1F, 0x1F, 0x1F),
    "dr": (0x0A, 0x0C, 0x0A, 0x0C),
    "sr": (0x00, 0x00, 0x00, 0x00),
    # SL=0, RR=8
    "slrr": (0x08, 0x08, 0x08, 0x08),
    "ssg": (0x00, 0x00, 0x00, 0x00),
}


def program_fm(vgm: Vgm, ch: int) -> None:
    slot = ch % 3
    port = 0 if ch < 3 else 1

    # LFO off, timer off, channel 3 normal mode.
    vgm.ym(0, 0x22, 0x00)
    vgm.ym(0, 0x27, 0x00)

    for op in range(4):
        base = op * 4 + slot
        vgm.ym(port, 0x30 + base, FM_PATCH["mul"][op])
        vgm.ym(port, 0x40 + base, FM_PATCH["tl"][op])
        vgm.ym(port, 0x50 + base, FM_PATCH["ar"][op])
        vgm.ym(port, 0x60 + base, FM_PATCH["dr"][op])
        vgm.ym(port, 0x70 + base, FM_PATCH["sr"][op])
        vgm.ym(port, 0x80 + base, FM_PATCH["slrr"][op])
        vgm.ym(port, 0x90 + base, FM_PATCH["ssg"][op])
    vgm.ym(port, 0xB0 + slot, 0x06)   # algorithm 4, feedback 2
    vgm.ym(port, 0xB4 + slot, 0xC0)   # centre pan, no AMS/PMS


def play_fm(vgm: Vgm, ch: int, note: int) -> None:
    slot = ch % 3
    port = 0 if ch < 3 else 1
    block, fnum = fm_fnum(note)
    vgm.ym(port, 0xA4 + slot, (block << 3) | ((fnum >> 8) & 7))
    vgm.ym(port, 0xA0 + slot, fnum & 0xFF)
    vgm.ym(0, 0x28, 0xF0 | ch)


def stop_fm(vgm: Vgm, ch: int) -> None:
    vgm.ym(0, 0x28, ch)


def play_psg(vgm: Vgm, ch: int, note: int, attenuation: int) -> None:
    n = psg_period(note)
    vgm.psg(0x80 | (ch << 5) | (n & 0x0F))
    vgm.psg((n >> 4) & 0x3F)
    vgm.psg(0x80 | (ch << 5) | 0x10 | (attenuation & 0x0F))


def stop_psg(vgm: Vgm, ch: int) -> None:
    vgm.psg(0x80 | (ch << 5) | 0x10 | 0x0F)


def write_vgm(path: Path, cmds: list[bytes], total_samples: int) -> None:
    data = b"".join(cmds)
    header = bytearray(0x40)
    header[0:4] = b"Vgm "
    header[8:12] = struct.pack("<I", 0x150)
    header[0x0C:0x10] = struct.pack("<I", PSG_CLOCK)
    header[0x18:0x1C] = struct.pack("<I", total_samples)
    header[0x24:0x28] = struct.pack("<I", 60)
    header[0x28] = 0x09      # SN76489 feedback
    header[0x29] = 0x10      # SN76489 shift width
    header[0x2A] = 0x00
    header[0x2B:0x2F] = struct.pack("<I", YM2612_CLOCK)
    header[0x34:0x38] = struct.pack("<I", 0x0C)  # data starts at 0x40
    header[0x04:0x08] = struct.pack("<I", 0x40 + len(data) - 4)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(header) + data)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("midi", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--tail", type=float, default=2.0,
                    help="seconds of silence after the last event (default 2)")
    args = ap.parse_args()

    midi = parse_midi(args.midi)
    tick_to_sample = make_tick_to_sample(midi)

    # Note-offs before note-ons at the same tick, then source order.
    notes = sorted(midi.notes,
                   key=lambda n: (n.tick, 0 if n.kind == "off" else 1, n.order))
    last_tick = max((n.tick for n in notes), default=0)
    end_sample = tick_to_sample(last_tick) + int(args.tail * SAMPLE_RATE)

    vgm = Vgm()
    # Silence everything, then program the five FM voices once.
    for ch in range(6):
        vgm.ym(0, 0x28, ch)
    for ch in range(4):
        vgm.psg(0x80 | (ch << 5) | 0x10 | 0x0F)
    for ch in range(FM_TRACKS):
        program_fm(vgm, ch)

    fm_active: list[dict | None] = [None] * FM_TRACKS
    psg_active: list[dict | None] = [None] * PSG_CHANNELS

    for note in notes:
        sample = tick_to_sample(note.tick)
        vgm.wait(max(0, sample - vgm.time))

        if note.track == 0:
            if note.kind == "on":
                free = next((i for i, n in enumerate(fm_active) if n is None),
                            None)
                if free is None:
                    # Steal the oldest voice. A piano solo never reaches this
                    # (max polyphony 5), but a different MIDI might.
                    oldest = min(range(FM_TRACKS),
                                 key=lambda i: fm_active[i]["sample"]
                                 if fm_active[i] else 1 << 62)
                    stop_fm(vgm, oldest)
                    fm_active[oldest] = None
                    free = oldest
                fm_active[free] = {"track": note.track, "note": note.note,
                                   "channel": free, "sample": sample}
                play_fm(vgm, free, note.note)
            else:
                for i, active in enumerate(fm_active):
                    if (active and active["track"] == note.track and
                            active["note"] == note.note):
                        stop_fm(vgm, active["channel"])
                        fm_active[i] = None
                        break
        else:
            if note.kind == "on":
                free = next((i for i, n in enumerate(psg_active) if n is None),
                            None)
                if free is None:
                    oldest = min(range(PSG_CHANNELS),
                                 key=lambda i: psg_active[i]["sample"]
                                 if psg_active[i] else 1 << 62)
                    stop_psg(vgm, oldest)
                    psg_active[oldest] = None
                    free = oldest
                # Guitars sit back; the low synth bass is a little louder.
                atten = 0x0A if note.note < 50 else 0x08
                psg_active[free] = {"track": note.track, "note": note.note,
                                    "channel": free, "sample": sample}
                play_psg(vgm, free, note.note, atten)
            else:
                for i, active in enumerate(psg_active):
                    if (active and active["track"] == note.track and
                            active["note"] == note.note):
                        stop_psg(vgm, active["channel"])
                        psg_active[i] = None
                        break

    vgm.wait(max(0, end_sample - vgm.time))
    vgm.end()
    write_vgm(args.out, vgm.cmds, end_sample)
    print(f"wrote {args.out} ({args.out.stat().st_size} bytes, "
          f"{end_sample / SAMPLE_RATE:.1f} s, {len(notes)} note events)")


if __name__ == "__main__":
    main()
