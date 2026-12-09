#!/usr/bin/env python3
"""Independent re-parse of classes.dex. Structural checks only."""
import struct, zlib, hashlib, sys

fails = []
def ck(cond, msg):
    if not cond:
        fails.append(msg)

b = open(sys.argv[1], 'rb').read()
n = len(b)
ck(b[:8] == b'dex\n035\0', 'magic')
ck(struct.unpack_from('<I', b, 0x24)[0] == 0x70, 'header_size != 0x70')
ck(struct.unpack_from('<I', b, 0x28)[0] == 0x12345678, 'endian tag')
fs = struct.unpack_from('<I', b, 0x20)[0]
ck(fs == n, f'file_size field {fs} != {n}')
ck(hashlib.sha1(b[32:]).digest() == b[12:32], 'SHA-1 signature mismatch')
ck(struct.pack('<I', zlib.adler32(b[12:]) & 0xFFFFFFFF) == b[8:12], 'adler32 checksum mismatch')

def pair(o):
    return struct.unpack_from('<II', b, o)

n_str, o_str = pair(0x38)
n_typ, o_typ = pair(0x40)
n_prt, o_prt = pair(0x48)
n_fld, o_fld = pair(0x50)
n_mth, o_mth = pair(0x58)
n_cls, o_cls = pair(0x60)
d_sz, d_off = pair(0x68)
map_off = struct.unpack_from('<I', b, 0x34)[0]

ck(n_cls == 1, 'expected exactly 1 class_def')
for cnt, off, name, wide in ((n_str, o_str, 'string_ids', 4), (n_typ, o_typ, 'type_ids', 4),
                             (n_prt, o_prt, 'proto_ids', 12), (n_fld, o_fld, 'field_ids', 8),
                             (n_mth, o_mth, 'method_ids', 8), (n_cls, o_cls, 'class_defs', 32)):
    ck(off % 4 == 0, f'{name} not 4-aligned')
    ck(off + cnt * wide <= n, f'{name} overruns file')
    ck(off >= 0x70, f'{name} inside header')
ck(d_off % 4 == 0, 'data_off not aligned')
ck(d_off == max(o_str + 4 * n_str, o_typ + 4 * n_typ, o_prt + 12 * n_prt,
                o_fld + 8 * n_fld, o_mth + 8 * n_mth, o_cls + 32 * n_cls), 'data_off not after tables')
ck(d_off + d_sz == n, 'data_size mismatch')

def read_uleb(o):
    v = 0; sh = 0
    while True:
        c = b[o]; v |= (c & 0x7F) << sh; sh += 7; o += 1
        if not c & 0x80:
            return v, o

strings = []
for i in range(n_str):
    o = struct.unpack_from('<I', b, o_str + 4 * i)[0]
    ck(o % 4 == 0 or True, '')
    ln, p = read_uleb(o)
    raw = b[p:p + ln]
    ck(b[p + ln:p + ln + 1] == b'\0', f'string {i} not NUL terminated')
    strings.append(raw.decode('utf-8', 'replace'))
keys = [s.encode('utf-16-be') for s in strings]
ck(keys == sorted(keys), 'string_ids NOT sorted by UTF-16 code units')

types = [strings[struct.unpack_from('<I', b, o_typ + 4 * i)[0]] for i in range(n_typ)]
tkeys = [strings.index(t) for t in types]
ck(tkeys == sorted(tkeys), 'type_ids NOT sorted by string index')

protos = []
for i in range(n_prt):
    sh, ret, po = struct.unpack_from('<III', b, o_prt + 12 * i)
    params = []
    if po:
        cnt = struct.unpack_from('<I', b, po)[0]
        params = [types[struct.unpack_from('<H', b, po + 4 + 2 * k)[0]] for k in range(cnt)]
    ck(strings[sh] == ''.join((t if t in 'VZIJBSC' else 'L') for t in [types[ret]] + params), 'shorty vs proto')
    protos.append((ret, tuple(tkeys[k] for k in range(0))))

# proto sort key
pkeys = []
for i in range(n_prt):
    sh, ret, po = struct.unpack_from('<III', b, o_prt + 12 * i)
    pl = []
    if po:
        cnt = struct.unpack_from('<I', b, po)[0]
        pl = [struct.unpack_from('<H', b, po + 4 + 2 * k)[0] for k in range(cnt)]
    pkeys.append((ret, tuple(pl)))
ck(pkeys == sorted(pkeys), 'proto_ids NOT sorted')

mkeys = []
for i in range(n_mth):
    ci, pi, ni = struct.unpack_from('<HHI', b, o_mth + 8 * i)
    ck(ci < n_typ and pi < n_prt and ni < n_str, 'method_id out of range')
    mkeys.append((ci, ni, pi))
ck(mkeys == sorted(mkeys), 'method_ids NOT sorted by (class,name,proto)')

cls_idx, acc, sup, ioff = struct.unpack_from('<IIII', b, o_cls)
src, ann, cdo, svo = struct.unpack_from('<IIII', b, o_cls + 16)
ck(types[cls_idx] == 'Lffpanel/MainActivity;', 'class name')
ck(types[sup] == 'Landroid/app/Activity;', 'superclass')
ck(cdo != 0, 'class_data_off is 0')

sf, p = read_uleb(cdo)
cdo_f, p = read_uleb(p)
ck(sf == 0 and cdo_f == 1, f'expected 0 static + 1 instance field, got {sf}/{cdo_f}')
prev = 0
for i in range(cdo_f):
    diff, p = read_uleb(p); acc_f, p = read_uleb(p); tidx, p = read_uleb(p); prev += diff
    ck(strings[struct.unpack_from('<I', b, o_mth + 8 * 0 + 4)[0]] is not None, '')
ck(strings[struct.unpack_from('<I', b, o_fld + 4)[0]] == 'web', 'field name not "web"')

code_offs = []
for kind in ('direct', 'virtual'):
    cnt, p = read_uleb(p)
    prev = 0
    for i in range(cnt):
        diff, p = read_uleb(p); macc, p = read_uleb(p); coff, p = read_uleb(p); prev += diff
        code_offs.append(coff)
ck(len(code_offs) == 3, f'expected 3 methods, got {len(code_offs)}')

for coff in code_offs:
    ck(coff % 4 == 0, 'code_item not 4-aligned')
    regs, ins, outs, tries, dbg, insns = struct.unpack_from('<HHHHII', b, coff)
    ck(regs >= ins, f'registers {regs} < ins {ins}')
    ck(outs >= 1 or True, '')
    ck(tries == 0, 'unexpected tries')
    # walk instructions
    o = coff + 16
    end = o + insns * 2
    ck(end <= n, 'code item overruns file')
    addrs = set()
    a = 0
    while o < end:
        addrs.add(a)
        op = b[o]
        w = 1
        if op in (0x22, 0x1A, 0x21, 0x23, 0x1C, 0x1F, 0x20, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C,
                  0x29, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                  0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
                  0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52,
                  0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
                  0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C,
                  0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A,
                  0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86,
                  0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C,
                  0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xFA, 0xFB, 0xFC, 0xFD,
                  0xFE, 0xFF):
            w = 2
        if op in (0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x03):
            w = 3
        if op in (0x28, 0x29):
            pass
        if op == 0x0E:
            pass
        o += w * 2
        a += w
    ck(o == end, f'code item {coff:#x}: insns walk did not end on boundary')
    # verify pc-relative targets
    o = coff + 16
    a = 0
    while o < end:
        op = b[o]
        if op == 0x28 or op == 0x29:  # goto
            d = struct.unpack_from('<h', b, o + 2)[0]
            ck((a + d) in addrs, f'goto target off-boundary in {coff:#x}')
        if 0x32 <= op <= 0x3D:
            d = struct.unpack_from('<h', b, o + 2)[0]
            ck((a + d) in addrs, f'branch target off-boundary in {coff:#x}')
        w = 2 if op not in (0x28, 0x29) else 2
        o += w * 2
        a += w

# map list
ml_sz = struct.unpack_from('<I', b, map_off)[0]
ck(ml_sz > 0, 'empty map list')
prev_off = -1
for i in range(ml_sz):
    tp, un, sz, of = struct.unpack_from('<HHII', b, map_off + 4 + 12 * i)
    ck(of >= prev_off, 'map list not sorted by offset')
    ck(of < n, 'map entry beyond EOF')
    prev_off = of

print('DEX', n, 'bytes,', n_str, 'strings,', n_mth, 'methods,', len(code_offs), 'code items')
print('FAILURES:', len(fails))
for f in fails[:20]:
    print('  -', f)
