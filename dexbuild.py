#!/usr/bin/env python3
"""Minimal hand DEX assembler. Emits classes.dex containing one WebView shell activity."""
import struct, zlib, hashlib

ACC_PUBLIC, ACC_PRIVATE, ACC_PROTECTED = 0x1, 0x2, 0x4
ACC_STATIC, ACC_FINAL, ACC_SUPER = 0x8, 0x10, 0x20
SIZES = {'10x': 1, '11n': 1, '12x': 1, '21c': 2, '22c': 2, '35c': 3, '21t': 2, '31i': 3}
CLASS_SELF = 'Lffpanel/MainActivity;'


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def shorty(ret, params):
    c = lambda t: t if t in 'VZIJBSC' else 'L'
    return c(ret) + ''.join(c(p) for p in params)


class Dex:
    def __init__(self):
        self.strings, self.types, self.protos = set(), set(), set()
        self.fields, self.methods = [], []

    def s(self, v):
        self.strings.add(v); return v

    def t(self, v):
        self.types.add(v); self.strings.add(v); return v

    def p(self, ret, params):
        pr = (ret, tuple(params))
        self.protos.add(pr)
        self.strings.add(shorty(ret, params))
        self.t(ret)
        for x in params:
            self.t(x)
        return pr

    def field(self, cls, name, typ, acc):
        self.t(cls); self.t(typ); self.s(name)
        self.fields.append((cls, name, typ, acc))
        return (cls, name, typ)

    def method(self, cls, name, ret, params, acc, direct, insns=None, regs=0, ins=0):
        self.t(cls); self.s(name)
        pr = self.p(ret, tuple(params))
        m = (cls, name, pr, acc, direct, (regs, ins, tuple(insns)) if insns is not None else None, True)
        self.methods.append(m)
        return m

    def e(self, cls, name, ret, params):
        """Reference an external method: goes into method_ids, not class_data."""
        self.t(cls); self.s(name)
        pr = self.p(ret, tuple(params))
        self.methods.append((cls, name, pr, 0, False, None, False))
        return (cls, name, pr)

    # ---- emitters --------------------------------------------------------
    def i(self, out, fmt, op, a=None, b=None, ref=None, kind=None, lit=None):
        if isinstance(a, list):
            a = tuple(a)
        out.append((fmt, op, a, b, ref, kind, lit))

    def lbl(self, out, name):
        out.append(('label', None, None, None, None, None, name))

    # ---- serialize -------------------------------------------------------
    def build(self):
        sstr = sorted(self.strings, key=lambda x: x.encode('utf-16-be'))
        smap = {s: i for i, s in enumerate(sstr)}
        tsorted = sorted(self.types, key=lambda t: smap[t])
        tmap = {t: i for i, t in enumerate(tsorted)}
        psorted = sorted(self.protos, key=lambda pr: (tmap[pr[0]], tuple(tmap[x] for x in pr[1])))
        pmap = {p: i for i, p in enumerate(psorted)}
        fsorted = sorted(self.fields, key=lambda f: (tmap[f[0]], smap[f[1]], tmap[f[2]]))
        fmap = {(f[0], f[1], f[2]): i for i, f in enumerate(fsorted)}
        msorted = sorted(self.methods, key=lambda m: (tmap[m[0]], smap[m[1]], pmap[m[2]]))
        mmap = {(m[0], m[1], m[2]): i for i, m in enumerate(msorted)}

        def enc(x):
            fmt, op, a, b, ref, kind, lit = x
            if fmt == '10x':
                return struct.pack('<H', op)
            if fmt == '12x':
                return struct.pack('<H', op | (a << 8) | (b << 12))
            if fmt == '11n':
                return struct.pack('<H', op | (a << 8) | ((lit & 0xF) << 12))
            if fmt == '21c':
                idx = tmap[ref] if kind == 'T' else smap[ref]
                return struct.pack('<HH', op | (a << 8), idx)
            if fmt == '22c':
                return struct.pack('<HH', op | (a << 8), fmap[ref] | (b << 8))
            if fmt == '35c':
                r = list(a) + [0] * (5 - len(a))
                u0 = op | ((r[4] & 0xF) << 8) | (len(a) << 12)
                u2 = r[0] | (r[1] << 4) | (r[2] << 8) | (r[3] << 12)
                return struct.pack('<HHH', u0, mmap[ref], u2)
            if fmt == '31i':
                return struct.pack('<HI', op | (a << 8), lit & 0xFFFFFFFF)
            raise ValueError(fmt)

        # pass 1: label addresses + code blobs
        blobs = {}
        for m in msorted:
            if m[5] is None:
                continue
            regs, ins, ilist = m[5]
            addr, pos = 0, {}
            for x in ilist:
                if x[0] == 'label':
                    pos[x[6]] = addr
                else:
                    addr += SIZES[x[0]]
            body, cur = bytearray(), 0
            for x in ilist:
                if x[0] == 'label':
                    continue
                if x[0] == '21t':
                    body += struct.pack('<Hh', x[1] | (x[2] << 8), pos[x[4]] - cur)
                else:
                    body += enc(x)
                cur += SIZES[x[0]]
            blobs[m] = struct.pack('<HHHHII', regs, ins, 5, 0, 0, len(body) // 2) + bytes(body)

        # layout
        H = 0x70
        off = H
        off_str = off; off += 4 * len(sstr)
        off_typ = off; off += 4 * len(tsorted)
        off_prt = off; off += 12 * len(psorted)
        off_fld = off; off += 8 * len(fsorted)
        off_mth = off; off += 8 * len(msorted)
        off_cls = off; off += 32
        data_off = (off + 3) & ~3
        data = bytearray()

        tl_off = {}
        for pr in psorted:
            if not pr[1]:
                continue
            while (data_off + len(data)) & 3:
                data += b'\0'
            tl_off[pr] = data_off + len(data)
            data += struct.pack('<I', len(pr[1]))
            for x in pr[1]:
                data += struct.pack('<H', tmap[x])

        sd_off = {}
        for s in sstr:
            sd_off[s] = data_off + len(data)
            data += uleb(len(s)) + s.encode('utf-8') + b'\0'

        code_off = {}
        for m in msorted:
            if m not in blobs:
                code_off[m] = 0
                continue
            while (data_off + len(data)) & 3:
                data += b'\0'
            code_off[m] = data_off + len(data)
            data += blobs[m]

        while (data_off + len(data)) & 3:
            data += b'\0'
        cd_off = data_off + len(data)
        cd = bytearray(uleb(0) + uleb(len(fsorted)))
        prev = 0
        for f in fsorted:
            k = (f[0], f[1], f[2]); cd += uleb(fmap[k] - prev); prev = fmap[k]
            cd += uleb(f[3]) + uleb(tmap[f[2]])
        direct = [m for m in msorted if m[4] and m[6]]
        virt = [m for m in msorted if not m[4] and m[6]]
        cd += uleb(len(direct)); prev = 0
        for m in direct:
            k = (m[0], m[1], m[2]); cd += uleb(mmap[k] - prev); prev = mmap[k]
            cd += uleb(m[3]) + uleb(code_off[m])
        cd += uleb(len(virt)); prev = 0
        for m in virt:
            k = (m[0], m[1], m[2]); cd += uleb(mmap[k] - prev); prev = mmap[k]
            cd += uleb(m[3]) + uleb(code_off[m])
        data += cd

        while (data_off + len(data)) & 3:
            data += b'\0'
        map_off = data_off + len(data)
        entries = [(0x0000, 1, 0), (0x0001, len(sstr), off_str), (0x0002, len(tsorted), off_typ),
                   (0x0003, len(psorted), off_prt), (0x0004, len(fsorted), off_fld),
                   (0x0005, len(msorted), off_mth), (0x0006, 1, off_cls)]
        if tl_off:
            entries.append((0x1001, len(tl_off), min(tl_off.values())))
        entries.append((0x2001, len(blobs), min(code_off.values())))
        entries.append((0x2000, 1, cd_off))
        entries.append((0x1000, 1, map_off))
        entries.sort(key=lambda e: e[2])
        ml = bytearray(struct.pack('<I', len(entries)))
        for e in entries:
            ml += struct.pack('<HHII', e[0], 0, e[1], e[2])
        data += ml
        file_size = data_off + len(data)

        o = bytearray(b'dex\n035\0')
        o += b'\0' * 4
        o += b'\0' * 20
        o += struct.pack('<IIII', file_size, H, 0x12345678, 0)
        o += struct.pack('<II', 0, map_off)
        o += struct.pack('<II', len(sstr), off_str)
        o += struct.pack('<II', len(tsorted), off_typ)
        o += struct.pack('<II', len(psorted), off_prt)
        o += struct.pack('<II', len(fsorted), off_fld)
        o += struct.pack('<II', len(msorted), off_mth)
        o += struct.pack('<II', 1, off_cls)
        o += struct.pack('<II', len(data), data_off)
        assert len(o) == H, len(o)
        for s in sstr:
            o += struct.pack('<I', sd_off[s])
        for t in tsorted:
            o += struct.pack('<I', smap[t])
        for pr in psorted:
            o += struct.pack('<III', smap[shorty(*pr)], tmap[pr[0]], tl_off.get(pr, 0))
        for f in fsorted:
            o += struct.pack('<HHI', tmap[f[0]], tmap[f[2]], smap[f[1]])
        for m in msorted:
            o += struct.pack('<HHI', tmap[m[0]], pmap[m[2]], smap[m[1]])
        o += struct.pack('<IIII', tmap[CLASS_SELF], ACC_PUBLIC | ACC_SUPER, tmap['Landroid/app/Activity;'], 0)
        o += struct.pack('<IIII', smap['MainActivity.java'], 0, cd_off, 0)
        assert len(o) == data_off, (len(o), data_off)
        o += data
        b = bytearray(o)
        b[12:32] = hashlib.sha1(bytes(b[32:])).digest()
        b[8:12] = struct.pack('<I', zlib.adler32(bytes(b[12:])) & 0xFFFFFFFF)
        return bytes(b)


def build_v2box_dex():
    d = Dex()
    ACTIVITY = d.t('Landroid/app/Activity;')
    BUNDLE = d.t('Landroid/os/Bundle;')
    WEBVIEW = d.t('Landroid/webkit/WebView;')
    SETTINGS = d.t('Landroid/webkit/WebSettings;')
    VIEW = d.t('Landroid/view/View;')
    WINDOW = d.t('Landroid/view/Window;')
    CTX = d.t('Landroid/content/Context;')
    STR = d.t('Ljava/lang/String;')
    d.t(CLASS_SELF)
    d.s('MainActivity.java')
    URL = d.s('file:///android_asset/panel.html')

    fld = d.field(CLASS_SELF, 'web', WEBVIEW, ACC_PRIVATE)
    I = lambda cls, n, ret, params: d.e(cls, n, ret, params)

    c = []
    d.i(c, '35c', 0x70, a=[0, 1], ref=I(ACTIVITY, '<init>', 'V', ()))
    d.i(c, '10x', 0x0E)
    d.method(CLASS_SELF, '<init>', 'V', (), ACC_PUBLIC, True, c, regs=1, ins=1)

    c = []
    d.i(c, '35c', 0x6F, a=[4, 5], ref=I(ACTIVITY, 'onCreate', 'V', (BUNDLE,)))
    d.i(c, '35c', 0x6E, a=[4], ref=I(ACTIVITY, 'getWindow', WINDOW, ()))
    d.i(c, '12x', 0x0C, a=0, b=0)
    d.i(c, '11n', 0x12, a=1, lit=1)
    d.i(c, '35c', 0x6E, a=[0, 1], ref=I(WINDOW, 'requestWindowFeature', 'Z', ('I',)))
    d.i(c, '31i', 0x14, a=2, lit=0xFF0B1220)
    d.i(c, '35c', 0x6E, a=[0, 2], ref=I(WINDOW, 'setStatusBarColor', 'V', ('I',)))
    d.i(c, '21c', 0x22, a=0, ref=WEBVIEW, kind='T')
    d.i(c, '35c', 0x70, a=[0, 4], ref=I(WEBVIEW, '<init>', 'V', (CTX,)))
    d.i(c, '35c', 0x6E, a=[0], ref=I(WEBVIEW, 'getSettings', SETTINGS, ()))
    d.i(c, '12x', 0x0C, a=1, b=0)
    d.i(c, '11n', 0x12, a=2, lit=1)
    for n in ('setJavaScriptEnabled', 'setDomStorageEnabled', 'setDatabaseEnabled',
              'setAllowFileAccess', 'setAllowFileAccessFromFileURLs',
              'setAllowUniversalAccessFromFileURLs'):
        d.i(c, '35c', 0x6E, a=[1, 2], ref=I(SETTINGS, n, 'V', ('Z',)))
    d.i(c, '22c', 0x5B, a=0, b=4, ref=fld)
    d.i(c, '35c', 0x6E, a=[4, 0], ref=I(ACTIVITY, 'setContentView', 'V', (VIEW,)))
    d.i(c, '21c', 0x1A, a=2, ref=URL, kind='S')
    d.i(c, '35c', 0x6E, a=[0, 2], ref=I(WEBVIEW, 'loadUrl', 'V', (STR,)))
    d.i(c, '10x', 0x0E)
    d.method(CLASS_SELF, 'onCreate', 'V', (BUNDLE,), ACC_PUBLIC, False, c, regs=6, ins=2)

    c = []
    d.i(c, '22c', 0x54, a=0, b=4, ref=fld)
    d.i(c, '35c', 0x6E, a=[0], ref=I(WEBVIEW, 'canGoBack', 'Z', ()))
    d.i(c, '12x', 0x0A, a=1, b=0)
    d.i(c, '21t', 0x38, a=1, ref='LBACK')
    d.i(c, '35c', 0x6F, a=[4], ref=I(ACTIVITY, 'onBackPressed', 'V', ()))
    d.i(c, '10x', 0x0E)
    d.lbl(c, 'LBACK')
    d.i(c, '35c', 0x6E, a=[0], ref=I(WEBVIEW, 'goBack', 'V', ()))
    d.i(c, '10x', 0x0E)
    d.method(CLASS_SELF, 'onBackPressed', 'V', (), ACC_PUBLIC, False, c, regs=5, ins=1)
    return d.build()


if __name__ == '__main__':
    open('/workspace/build/classes.dex', 'wb').write(build_v2box_dex())
    print('ok')
