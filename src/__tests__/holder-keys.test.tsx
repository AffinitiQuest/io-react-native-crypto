import { NativeModules } from 'react-native';

// The module reads NativeModules.IoReactNativeCrypto at import time, so install the mock first.
const native = {
  getHolderKeyCapabilities: jest.fn(),
  generateHolderKey: jest.fn(),
  getHolderPublicKey: jest.fn(),
  signWithHolderKey: jest.fn(),
  deleteHolderKey: jest.fn(),
};
NativeModules.IoReactNativeCrypto = native;

// eslint-disable-next-line @typescript-eslint/no-var-requires
const crypto = require('../index') as typeof import('../index');

describe('holder keys — JS wrapper', () => {
  beforeEach(() => jest.clearAllMocks());

  it('passes the data to native as standard base64 and returns the base64url signature as bytes', async () => {
    // 0xfb 0xff → base64 "+/8=", base64url "-_8"
    native.signWithHolderKey.mockResolvedValue('-_8');
    const data = new Uint8Array([0x00, 0xff, 0x10, 0xfb]);

    const signature = await crypto.signWithHolderKey('tag-1', 'ES384', data);

    expect(native.signWithHolderKey).toHaveBeenCalledWith('tag-1', 'ES384', 'AP8Q+w==');
    expect(Array.from(signature)).toEqual([0xfb, 0xff]);
  });

  it('round-trips large payloads (ML-DSA-87 signature size) without truncation', async () => {
    const big = new Uint8Array(4627).map((_, i) => i % 256);
    const b64url = Buffer.from(big).toString('base64url');
    native.signWithHolderKey.mockResolvedValue(b64url);

    const signature = await crypto.signWithHolderKey('tag-2', 'ML-DSA-87', big);

    expect(native.signWithHolderKey.mock.calls[0][2]).toBe(Buffer.from(big).toString('base64'));
    expect(Buffer.from(signature).equals(Buffer.from(big))).toBe(true);
  });

  it('forwards keyTag and algorithm to generate / getPublicKey / delete', async () => {
    const generated = { publicKey: { kty: 'AKP', alg: 'ML-DSA-65', pub: 'abc' }, hardware: 'tee' };
    native.generateHolderKey.mockResolvedValue(generated);
    native.getHolderPublicKey.mockResolvedValue(generated.publicKey);
    native.deleteHolderKey.mockResolvedValue(true);

    await expect(crypto.generateHolderKey('tag-3', 'ML-DSA-65')).resolves.toEqual(generated);
    await expect(crypto.getHolderPublicKey('tag-3', 'ML-DSA-65')).resolves.toEqual(generated.publicKey);
    await crypto.deleteHolderKey('tag-3', 'ML-DSA-65');

    expect(native.generateHolderKey).toHaveBeenCalledWith('tag-3', 'ML-DSA-65');
    expect(native.getHolderPublicKey).toHaveBeenCalledWith('tag-3', 'ML-DSA-65');
    expect(native.deleteHolderKey).toHaveBeenCalledWith('tag-3', 'ML-DSA-65');
  });
});
