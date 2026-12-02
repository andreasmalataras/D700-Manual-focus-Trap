#!/usr/bin/env python3
"""Build a patched Nikon D700 firmware package from Nikon's stock D700_0104.bin (A 1.04 / B 1.03).

  python3 tools/patch_d700.py --stock stock/D700_0104.bin --out build --mode trap --version 1.14

  --mode trap     trap focus (focus selector M + a2 = Focus: fire only when the focus dot lights)
  --mode probe    test build: refuse every release in M while a2 = Focus (a2 = Release escapes)
  --mode version  test build: change only the reported A version

Output: OUT/D700_0104.bin (copy it to the root of the CF card) and OUT/ad700_A.bin (plain A image).
Only the A (sub-CPU) firmware is patched; B is copied unchanged.
"""
import argparse
import hashlib
import os
import sys

STOCK_PKG_SHA = '03fccd5a4d1e3e4c04803c3deca29af8f407944294544b3eca398b5bad95bdc6'
A_LEN = 0x80002                     # A image incl. 2-byte CRC; B image (0x700000 B) follows directly

# A firmware: Renesas H8SX, big-endian, file offset = address
HOOK, HOOK_ORIG = 0x1da68, bytes.fromhex('6a0988ec')   # mov.b @0x88ec:16,r1l  (focus mode, 0 = M)
CONT = 0x1da70                      # stock code after `and.b #0xf,r1l ; beq 0x1dac4`
SKIP = 0x1dac4                      # stock: focus priority not applicable
HOLD = 0x1dc88                      # stock focus-priority hold: reason 0x16, returns 1 (hold this tick)
FOCUS_MODE = 0x88ec                 # bits 3:0: 0 M, 1 AF-S, 2 AF-C
AF_PRIO = 0x8ac5                    # bit 5 = a2: 0 Focus, 1 Release (bits 7:6 = a1)
IN_FOCUS = 0xacea                   # bit 5 = AF sensor in-focus judgement (drives the focus dot)
CAVE, CAVE_END = 0x7f000, 0x7fff8   # unused 0xff area; 0x7fff8 holds a copy of the version header
HEADERS = (0x400, 0x5000, 0x7fff8)  # version header 01 04 00 00 13 04 19 13, kept identical in all three


def crc16(data):
    """CRC16-CCITT/XMODEM (poly 0x1021, init 0)."""
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xffff if crc & 0x8000 else (crc << 1) & 0xffff
    return crc


def jmp(target):
    return bytes([0x5a, target >> 16, (target >> 8) & 0xff, target & 0xff])   # jmp @aa:24


def bne(pc, target):
    d = target - (pc + 2)
    assert -128 <= d < 128 and d % 2 == 0
    return bytes([0x46, d & 0xff])


def cave(mode):
    c = bytearray()
    c += bytes([0x6a, 0x09]) + FOCUS_MODE.to_bytes(2, 'big')     # mov.b @FOCUS_MODE:16,r1l (displaced)
    c += bytes.fromhex('e90f')                                    # and.b #0xf,r1l
    fix = [(len(c), 'notM')]
    c += b'..'                                                    # bne notM
    c += bytes([0x6a, 0x00]) + AF_PRIO.to_bytes(2, 'big')         # mov.b @AF_PRIO:16,r0h
    c += bytes.fromhex('7350')                                    # btst #5,r0h
    fix.append((len(c), 'skip'))
    c += b'..'                                                    # bne skip   (a2 = Release)
    if mode == 'trap':
        c += bytes([0x6a, 0x00]) + IN_FOCUS.to_bytes(2, 'big')    # mov.b @IN_FOCUS:16,r0h
        c += bytes.fromhex('7350')                                # btst #5,r0h
        fix.append((len(c), 'skip'))
        c += b'..'                                                # bne skip   (in focus: fire)
    c += jmp(HOLD)                                                # hold this tick
    lbl = {'skip': CAVE + len(c)}
    c += jmp(SKIP)
    lbl['notM'] = CAVE + len(c)
    c += jmp(CONT)
    for off, name in fix:
        c[off:off + 2] = bne(CAVE + off, lbl[name])
    return bytes(c)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--stock', required=True, help="Nikon's D700_0104.bin")
    ap.add_argument('--out', required=True, help='output directory')
    ap.add_argument('--mode', required=True, choices=('version', 'probe', 'trap'))
    ap.add_argument('--version', required=True, help='A version to report, e.g. 1.14')
    args = ap.parse_args()

    major, minor = args.version.split('.')
    assert major == '1' and len(minor) == 2 and minor.isdigit(), 'version must look like 1.xx'
    vbyte = int(minor, 16)                                        # BCD: "1.14" -> 0x14

    pkg = open(args.stock, 'rb').read()
    if hashlib.sha256(pkg).hexdigest() != STOCK_PKG_SHA:
        sys.exit("input is not Nikon's stock D700_0104.bin (A 1.04 / B 1.03)")
    a, b = bytearray(pkg[:A_LEN]), pkg[A_LEN:]
    assert crc16(a[:-2]) == int.from_bytes(a[-2:], 'big'), 'A CRC'
    assert crc16(b[:-2]) == int.from_bytes(b[-2:], 'big'), 'B CRC'

    for h in HEADERS:
        assert a[h:h + 8] == bytes.fromhex('0104000013041913')
        a[h + 1] = vbyte
    if args.mode != 'version':
        code = cave(args.mode)
        assert CAVE + len(code) <= CAVE_END and a[CAVE:CAVE + len(code)] == b'\xff' * len(code)
        a[CAVE:CAVE + len(code)] = code
        assert a[HOOK:HOOK + 4] == HOOK_ORIG
        a[HOOK:HOOK + 4] = jmp(CAVE)
    a[-2:] = crc16(a[:-2]).to_bytes(2, 'big')

    os.makedirs(args.out, exist_ok=True)
    out = os.path.join(args.out, 'D700_0104.bin')
    with open(out, 'wb') as f:
        f.write(bytes(a) + b)
    with open(os.path.join(args.out, 'ad700_A.bin'), 'wb') as f:
        f.write(a)
    print(f'{args.mode}: A {args.version} / B 1.03 -> {out}')
    print(f'sha256 {hashlib.sha256(bytes(a) + b).hexdigest()}')


if __name__ == '__main__':
    main()
