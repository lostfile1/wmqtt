#!/usr/bin/env python3
"""Makes WMQtt's sound effects: short 8-bit style bleeps, 22050 Hz mono WAV.

    python3 tools/make-sounds.py      (writes sounds/*.wav)

Each sound is a list of notes: (frequency Hz or 0 for a rest, seconds, wave).
Replace any file with your own, or put same-named files in
~/GNUstep/Library/WMQtt/sounds to override them for one user.
"""
import math, os, struct, wave

RATE = 22050

def tone(freq, secs, kind="square", vol=0.32):
    n = int(RATE * secs)
    out = []
    for i in range(n):
        t = i / RATE
        env = min(1.0, i / (RATE * 0.004)) * min(1.0, (n - i) / (RATE * 0.03))  # click-free edges
        if freq == 0:
            v = 0.0
        elif kind == "square":
            v = 1.0 if math.sin(2 * math.pi * freq * t) >= 0 else -1.0
        elif kind == "triangle":
            ph = (freq * t) % 1.0
            v = 4 * ph - 1 if ph < 0.5 else 3 - 4 * ph
        elif kind == "noise":
            v = ((hash((i // max(1, int(RATE / freq))) * 2654435761) & 0xffff) / 32768.0) - 1.0
        else:
            v = math.sin(2 * math.pi * freq * t)
        out.append(v * env * vol)
    return out

def sweep(f0, f1, secs, kind="square", vol=0.3):
    n = int(RATE * secs)
    out, ph = [], 0.0
    for i in range(n):
        f = f0 + (f1 - f0) * i / n
        ph = (ph + f / RATE) % 1.0
        v = (1.0 if ph < 0.5 else -1.0) if kind == "square" else (4 * ph - 1 if ph < 0.5 else 3 - 4 * ph)
        env = min(1.0, i / (RATE * 0.004)) * min(1.0, (n - i) / (RATE * 0.03))
        out.append(v * env * vol)
    return out

def song(notes):
    s = []
    for n in notes:
        s += tone(*n) if len(n) <= 4 else []
    return s

SOUNDS = {
    # a room message: one soft blip
    "message": song([(880, 0.05, "triangle", 0.35), (1318, 0.07, "triangle", 0.3)]),
    # a direct message: a brighter three-note chirp
    "direct": song([(988, 0.06), (1318, 0.06), (1976, 0.11)]),
    # someone said your name: two quick high pings
    "mention": song([(1568, 0.06), (0, 0.04), (1568, 0.06), (2093, 0.12)]),
    # someone came online: a rising sweep
    "online": sweep(330, 990, 0.18, "triangle", 0.35),
    # someone went offline: a falling sweep
    "offline": sweep(660, 220, 0.18, "triangle", 0.3),
    # a file arrived: a little arpeggio
    "file": song([(523, 0.05), (659, 0.05), (784, 0.05), (1047, 0.12)]),
    # your message left: a tiny tick
    "sent": song([(1760, 0.025, "square", 0.18)]),
    # a warning (key changed, refused): a low double buzz
    "warning": song([(196, 0.09), (0, 0.04), (196, 0.12)]),
}

here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sounds")
os.makedirs(here, exist_ok=True)
for name, samples in SOUNDS.items():
    with wave.open(os.path.join(here, name + ".wav"), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(1)
        w.setframerate(RATE)
        w.writeframes(bytes(max(0, min(255, int(128 + s * 127))) for s in samples))
    print("sounds/%s.wav  %.2f s" % (name, len(samples) / RATE))
