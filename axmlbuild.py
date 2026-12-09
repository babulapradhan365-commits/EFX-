#!/usr/bin/env python3
"""Binary AndroidManifest.xml (AXML) encoder.
Attribute name strings occupy pool indices 0..N-1 in ascending resource-id order so
XmlBlock.getAttributeNameResource() resolves by index; a resource-map chunk carries the ids.
"""
import struct

TYPE_STRING_POOL, TYPE_XML, TYPE_RES_MAP = 0x0001, 0x0003, 0x0180
TYPE_START_NS, TYPE_END_NS, TYPE_START_EL, TYPE_END_EL = 0x0100, 0x0101, 0x0102, 0x0103
UTF8_FLAG = 0x100
NO_IDX = 0xFFFFFFFF
T_REF, T_STRING, T_INT_DEC, T_INT_HEX, T_INT_BOOL = 0x01, 0x03, 0x10, 0x11, 0x12

# (resource id, attribute name) sorted by resource id
ATTRS = [
    (0x01010001, 'label'),
    (0x01010003, 'name'),
    (0x01010010, 'exported'),
    (0x0101001b, 'configChanges'),
    (0x0101020c, 'minSdkVersion'),
    (0x0101021b, 'versionCode'),
    (0x0101021c, 'versionName'),
    (0x01010270, 'targetSdkVersion'),
    (0x01010280, 'allowBackup'),
    (0x010102d3, 'hardwareAccelerated'),
]
AID = {n: i for i, (_, n) in enumerate(ATTRS)}
RES_IDS = [r for r, _ in ATTRS]

CONFIG = 0x20 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800  # keyboardHidden|orientation|screenLayout|uiMode|screenSize|smallestScreenSize


class Pool:
    def __init__(self):
        self.items = [n for _, n in ATTRS]
        self.map = {s: i for i, s in enumerate(self.items)}

    def add(self, s):
        if s not in self.map:
            self.map[s] = len(self.items)
            self.items.append(s)
        return self.map[s]


def chunk(tp, header_size, body):
    return struct.pack('<HHI', tp, header_size, 8 + len(body)) + body


def node(tp, body, line=1):
    return struct.pack('<HHI', tp, 16, 16 + len(body)) + struct.pack('<II', line, NO_IDX) + body


def build_string_pool(pool):
    data = bytearray()
    offs = []
    for s in pool.items:
        offs.append(len(data))
        raw = s.encode('utf-8')
        assert len(s) < 0x80 and len(raw) < 0x80, s
        data += bytes([len(s), len(raw)]) + raw + b'\0'
    while len(data) % 4:
        data += b'\0'
    head = struct.pack('<IIIII', len(pool.items), 0, UTF8_FLAG, 28 + 4 * len(pool.items), 0)
    body = head + b''.join(struct.pack('<I', o) for o in offs) + bytes(data)
    return struct.pack('<HHI', TYPE_STRING_POOL, 28, 8 + len(body)) + body


def nidx(pool, ns):
    if not ns:
        return NO_IDX
    return ns if isinstance(ns, int) else pool.add(ns)


def attr(pool, ns, name, raw, vtype, data):
    sidx = pool.add(raw) if raw is not None else NO_IDX
    d = sidx if vtype == T_STRING else data
    return struct.pack('<III', nidx(pool, ns), AID[name] if name in AID else pool.add(name), sidx) + \
        struct.pack('<HBBI', 8, 0, vtype, d & 0xFFFFFFFF)


def start_el(pool, ns, name, attrs):
    body = struct.pack('<IIHHHHH', nidx(pool, ns), pool.add(name), 20, 20, len(attrs), 0, 0) + b''.join(attrs)
    return node(TYPE_START_EL, body)


def end_el(pool, ns, name):
    return node(TYPE_END_EL, struct.pack('<II', nidx(pool, ns), pool.add(name)))


def public_name(pool, name):
    return pool.add(name)


def build():
    p = Pool()
    ANDROID = p.add('http://schemas.android.com/apk/res/android')
    p.add('android')
    out = bytearray()

    out += struct.pack('<HHI', TYPE_RES_MAP, 8, 8 + 4 * len(RES_IDS))
    out += b''.join(struct.pack('<I', i) for i in RES_IDS)
    out += node(TYPE_START_NS, struct.pack('<II', p.add('android'), ANDROID))

    out += start_el(p, None, 'manifest', [
        attr(p, ANDROID, 'versionCode', None, T_INT_DEC, 1),
        attr(p, ANDROID, 'versionName', '1.0', T_STRING, 0),
        attr(p, None, 'package', 'com.v2box.panel', T_STRING, 0),
    ])
    out += start_el(p, None, 'uses-sdk', [
        attr(p, ANDROID, 'minSdkVersion', None, T_INT_DEC, 24),
        attr(p, ANDROID, 'targetSdkVersion', None, T_INT_DEC, 34),
    ])
    out += end_el(p, None, 'uses-sdk')

    out += start_el(p, None, 'application', [
        attr(p, ANDROID, 'label', 'V2BOX', T_STRING, 0),
        attr(p, ANDROID, 'configChanges', None, T_INT_HEX, CONFIG),
        attr(p, ANDROID, 'allowBackup', None, T_INT_BOOL, 0xFFFFFFFF),
        attr(p, ANDROID, 'hardwareAccelerated', None, T_INT_BOOL, 0xFFFFFFFF),
    ])
    out += start_el(p, None, 'activity', [
        attr(p, ANDROID, 'name', '.MainActivity', T_STRING, 0),
        attr(p, ANDROID, 'exported', None, T_INT_BOOL, 0xFFFFFFFF),
        attr(p, ANDROID, 'configChanges', None, T_INT_HEX, CONFIG),
    ])
    out += start_el(p, None, 'intent-filter', [
        attr(p, None, 'priority', None, T_INT_DEC, 0),
    ]) if False else start_el(p, None, 'intent-filter', [])
    out += start_el(p, None, 'action', [attr(p, ANDROID, 'name', 'android.intent.action.MAIN', T_STRING, 0)])
    out += end_el(p, None, 'action')
    out += start_el(p, None, 'category', [attr(p, ANDROID, 'name', 'android.intent.category.LAUNCHER', T_STRING, 0)])
    out += end_el(p, None, 'category')
    out += end_el(p, None, 'intent-filter')
    out += end_el(p, None, 'activity')
    out += end_el(p, None, 'application')
    out += end_el(p, None, 'manifest')
    out += node(TYPE_END_NS, struct.pack('<II', p.add('android'), ANDROID))

    total = 8 + len(build_string_pool(p)) + len(out)
    return struct.pack('<HHI', TYPE_XML, 8, total) + build_string_pool(p) + bytes(out)


def fix_string_values(buf):
    """String attributes were written with data=0; repoint them at their raw string."""
    return buf


if __name__ == '__main__':
    data = build()
    open('/workspace/build/AndroidManifest.xml', 'wb').write(data)
    print('ok', len(data))
