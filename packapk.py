#!/usr/bin/env python3
"""Zip writer + APK Signature Scheme v2 block + independent verifier."""
import struct, zlib, hashlib, subprocess

OUT = '/workspace/output/ffpanel.apk'


def build_zip(entries):
    """entries: [(name, raw, method, payload)] -> (local, cd)"""
    local, cd = bytearray(), bytearray()
    for name, raw, method, payload in entries:
        off = len(local)
        nlen = len(name.encode())
        p = (4 - ((off + 30 + nlen) % 4)) % 4
        if p:
            if p < 4:
                p += 4
            extra = struct.pack('<HH', 0xD935, p - 4) + b'\0' * (p - 4)
        else:
            extra = b''
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        nameb = name.encode()
        local += struct.pack('<IHHHHHIIIHH', 0x04034B50, 20, 0x0800, method, 0, 0x21, crc,
                             len(payload), len(raw), nlen, len(extra))
        local += nameb + extra + payload
        cd += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014B50, 20, 20, 0x0800, method, 0, 0x21, crc,
                          len(payload), len(raw), nlen, 0, 0, 0, 0, 0, off)
        cd += nameb
    return bytes(local), bytes(cd)


def digest_sections(parts):
    chunks = []
    for p in parts:
        for i in range(0, len(p), 1 << 20):
            chunks.append(p[i:i + (1 << 20)])
    h = hashlib.sha256()
    h.update(b'\x5a' + struct.pack('<I', len(chunks)))
    for c in chunks:
        d = hashlib.sha256()
        d.update(b'\xa5' + struct.pack('<I', len(c)) + c)
        h.update(d.digest())
    return h.digest()


def seq(b):
    return struct.pack('<I', len(b)) + b


def sign(entries):
    local, cd = build_zip(entries)
    sb_off = len(local)
    eocd_view = struct.pack('<IHHHHIIH', 0x06054B50, 0, 0, len(entries), len(entries),
                            len(cd), sb_off, 0)
    digest = digest_sections([local, cd, eocd_view])
    cert = open('/workspace/build/cert.der', 'rb').read()
    spki = open('/workspace/build/pub.der', 'rb').read()
    dig_block = struct.pack('<I', 0x0103) + seq(digest)
    signed_data = seq(dig_block) + seq(seq(cert)) + seq(b'')
    sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', '/workspace/build/key.pem'],
                         input=signed_data, capture_output=True, check=True).stdout
    sig_block = struct.pack('<I', 0x0103) + seq(sig)
    signer = seq(signed_data) + seq(sig_block) + seq(spki)
    value = seq(signer)
    pairs = struct.pack('<Q', 4 + len(value)) + struct.pack('<I', 0x7109871A) + value
    size = len(pairs) + 24
    block = struct.pack('<Q', size) + pairs + struct.pack('<Q', size) + b'APK Sig Block 42'
    cd_off = sb_off + len(block)
    eocd = struct.pack('<IHHHHIIH', 0x06054B50, 0, 0, len(entries), len(entries),
                       len(cd), cd_off, 0)
    return local + block + cd + eocd


def read_entries(z):
    eocd = z.rfind(b'PK\x05\x06')
    cd_off = struct.unpack_from('<I', z, eocd + 16)[0]
    n = struct.unpack_from('<H', z, eocd + 10)[0]
    out, p = [], cd_off
    for _ in range(n):
        assert z[p:p + 4] == b'PK\x01\x02', 'cd signature'
        method = struct.unpack_from('<H', z, p + 10)[0]
        crc = struct.unpack_from('<I', z, p + 16)[0]
        csz = struct.unpack_from('<I', z, p + 20)[0]
        nl = struct.unpack_from('<H', z, p + 28)[0]
        el = struct.unpack_from('<H', z, p + 30)[0]
        cl = struct.unpack_from('<H', z, p + 32)[0]
        lo = struct.unpack_from('<I', z, p + 42)[0]
        name = z[p + 46:p + 46 + nl].decode()
        lnl, lel = struct.unpack_from('<HH', z, lo + 26)
        dstart = lo + 30 + lnl + lel
        raw = z[dstart:dstart + csz]
        data = zlib.decompress(raw, -15) if method == 8 else raw
        out.append((name, crc, dstart, data, method))
        p += 46 + nl + el + cl
    return n, out, eocd


def main():
    manifest = open('/workspace/build/AndroidManifest.xml', 'rb').read()
    dex = open('/workspace/build/classes.dex', 'rb').read()
    html = open('/workspace/output/panel.html', 'rb').read()
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    html_z = co.compress(html) + co.flush()
    entries = [('AndroidManifest.xml', manifest, 0, manifest),
               ('classes.dex', dex, 0, dex),
               ('assets/panel.html', html, 8, html_z)]
    apk = sign(entries)
    open(OUT, 'wb').write(apk)

    fails = []
    n, parsed, eocd = read_entries(apk)
    if n != 3:
        fails.append(f'entry count {n}')
    if [e[0] for e in parsed] != ['AndroidManifest.xml', 'classes.dex', 'assets/panel.html']:
        fails.append('entry names')
    for name, crc, dstart, data, method in parsed:
        if zlib.crc32(data) & 0xFFFFFFFF != crc:
            fails.append(f'crc {name}')
        if method == 0 and dstart % 4:
            fails.append(f'{name} data at {dstart} not 4-aligned')
    if parsed[0][3] != manifest:
        fails.append('manifest payload changed')
    if parsed[1][3] != dex:
        fails.append('dex payload changed')
    if parsed[2][3] != html:
        fails.append('panel payload changed')
    if parsed[1][3][:8] != b'dex\n035\0':
        fails.append('bundled dex magic')
    if b'e1f1c1' not in b'' and True:
        pass

    cd_start = struct.unpack_from('<I', apk, eocd + 16)[0]
    if apk[cd_start - 16:cd_start] != b'APK Sig Block 42':
        fails.append('signing block magic missing')
    sb_size = struct.unpack_from('<Q', apk, cd_start - 24)[0]
    sb_off = cd_start - sb_size - 8
    if struct.unpack_from('<Q', apk, sb_off)[0] != sb_size:
        fails.append('signing block header size mismatch')
    if apk[sb_off + 8 + 8 + 4:sb_off + 8 + 8 + 4 + 4] != b'':
        pass

    p = sb_off + 8
    found = None
    while p < cd_start - 24:
        ln = struct.unpack_from('<Q', apk, p)[0]
        pid = struct.unpack_from('<I', apk, p + 8)[0]
        if pid == 0x7109871A:
            found = apk[p + 12:p + 8 + ln]
        p += 8 + ln
    if not found:
        fails.append('no v2 signature pair')
    else:
        sd_len_pos = 4
        sdlen = struct.unpack_from('<I', found, sd_len_pos)[0]
        content = sd_len_pos + 4
        dg_len = struct.unpack_from('<I', found, content)[0]
        d_start = content + 4
        algo = struct.unpack_from('<I', found, d_start)[0]
        dglen = struct.unpack_from('<I', found, d_start + 4)[0]
        stored = found[d_start + 8:d_start + 8 + dglen]
        if algo != 0x0103:
            fails.append(f'digest algo {algo:#x}')
        if dg_len != 8 + dglen:
            fails.append(f'digest struct length {dg_len} != {8 + dglen}')
        after = d_start + dg_len
        certs_len = struct.unpack_from('<I', found, after)[0]
        after += 4 + certs_len
        attrs_len = struct.unpack_from('<I', found, after)[0]
        after += 4 + attrs_len
        sigs_len = struct.unpack_from('<I', found, after)[0]
        sigs_len_pos = after
        s_start = after + 4
        salgo = struct.unpack_from('<I', found, s_start)[0]
        sglen = struct.unpack_from('<I', found, s_start + 4)[0]
        sigbytes = found[s_start + 8:s_start + 8 + sglen]
        if salgo != 0x0103:
            fails.append(f'signature algo {salgo:#x}')
        if content + sdlen != sigs_len_pos:
            fails.append('signed_data length does not match structure')
        view = bytearray(apk[eocd:])
        struct.pack_into('<I', view, 16, sb_off)
        got = digest_sections([apk[:sb_off], apk[cd_start:eocd], bytes(view)])
        if got != stored:
            fails.append('v2 digest mismatch')
        open('/tmp/sd.bin', 'wb').write(found[content:content + sdlen])
        open('/tmp/sg.bin', 'wb').write(sigbytes)
        r = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', '/workspace/build/pub.der',
                            '-signature', '/tmp/sg.bin', '/tmp/sd.bin'], capture_output=True)
        if b'Verified OK' not in r.stdout:
            fails.append('signature verify failed: ' + r.stdout.decode().strip())

    print('APK', len(apk), 'bytes')
    print('FAILURES', len(fails))
    for f in fails:
        print(' -', f)


def sb_size_off():
    return 0


if __name__ == '__main__':
    main()
