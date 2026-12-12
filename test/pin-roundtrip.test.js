import { expect, it } from 'vitest';
import { normalizePinSHA256 } from '../src/utils.js';
import { parseVmess } from '../src/parsers/protocols/vmessParser.js';

it('treats lowercase s as a Base64 digit and accepts spaced hex fingerprints', () => {
    const bytes = Array(32).fill(0xb2);
    expect(normalizePinSHA256(btoa(String.fromCharCode(...bytes)))).toBe('b2'.repeat(32));
    expect(normalizePinSHA256(Array(32).fill('B2').join(' '))).toBe('b2'.repeat(32));
});
it('preserves a VMess fingerprint and respects explicit false certificate options', () => {
    const config = { tls: 'tls', fp: 'firefox', 'skip-cert-verify': 'false', add: 'example.org', port: 443, id: 'unit' };
    const node = parseVmess('vmess://' + btoa(JSON.stringify(config)));
    expect(node.tls).toMatchObject({ enabled: true, insecure: false, utls: { enabled: true, fingerprint: 'firefox' } });
});
