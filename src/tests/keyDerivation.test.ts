/**
 * @jest-environment node
 */
// Node environment: jsdom has no crypto.subtle, which key derivation needs.
import {
  Address,
  Message,
  MessageComputer,
  Transaction,
  TransactionComputer,
  UserPublicKey
} from '@multiversx/sdk-core';
import type { PasskeyProvider as PasskeyProviderType } from '../passkeyProvider';

jest.mock('axios', () => ({
  create: () => ({
    get: jest.fn().mockResolvedValue({ data: { challenge: 'mock-challenge' } }),
    post: jest.fn().mockResolvedValue({ data: { isVerified: true } })
  })
}));

jest.mock('../lib/webauthn-prf', () => ({
  client: { register: jest.fn(), authenticate: jest.fn() }
}));

// A fixed PRF output and the wallet that versions <= 3.0.5 derived from it.
// If this test fails, existing users would get a different address.
const PRF_OUTPUT = Uint8Array.from({ length: 32 }, (_, i) => i);
const EXPECTED_ADDRESS =
  'erd1rtltdxcmtu5fvvjcd5mym3zprc7ektc8sslulh6796js2r7fk2rq4rcftt';
const EXPECTED_PRIVATE_KEY =
  'd8ddc2a2c334dab9c2b25e8f2c287ffd41b1a979dd9d242b732aff16c1c6ab71';

describe('PasskeyProvider key handling', () => {
  let PasskeyProvider: typeof PasskeyProviderType;
  let client: { register: jest.Mock; authenticate: jest.Mock };
  let provider: PasskeyProviderType;

  beforeEach(() => {
    (globalThis as any).window = globalThis;
    jest.isolateModules(() => {
      PasskeyProvider = require('../passkeyProvider').PasskeyProvider;
      client = require('../lib/webauthn-prf').client;
    });
    provider = PasskeyProvider.getInstance();
    provider.setPasskeyServiceUrl('https://passkey.example');

    client.authenticate.mockResolvedValue({
      authentication: { extensionResults: new Uint8Array(PRF_OUTPUT) },
      authenticationResponse: {}
    });
    client.register.mockResolvedValue({
      registration: { extensionResults: new Uint8Array(PRF_OUTPUT) },
      registrationResponse: {}
    });
  });

  afterEach(() => {
    delete (globalThis as any).window;
  });

  test('derives the same wallet as previous releases', async () => {
    const keyPair = await provider.getUserKeyPair(PRF_OUTPUT);

    expect(keyPair).toEqual({
      privateKey: EXPECTED_PRIVATE_KEY,
      publicKey: EXPECTED_ADDRESS
    });
  });

  test('uses only the bytes of the given view', async () => {
    const backing = new Uint8Array(64).fill(0xff);
    backing.set(PRF_OUTPUT, 16);

    const keyPair = await provider.getUserKeyPair(backing.subarray(16, 48));

    expect(keyPair.publicKey).toBe(EXPECTED_ADDRESS);
  });

  test.each([0, 16, 64])('rejects a PRF output of %i bytes', async (length) => {
    await expect(
      provider.getUserKeyPair(new Uint8Array(length))
    ).rejects.toThrow('Passkey authenticator does not support PRF.');
  });

  test('signMessage signs the raw message bytes', async () => {
    await provider.init();
    const data = new TextEncoder().encode('hello'); // plain Uint8Array, not a Buffer

    const signed = await provider.signMessage(new Message({ data }));

    const address = Address.newFromBech32(EXPECTED_ADDRESS);
    const bytes = new MessageComputer().computeBytesForVerifying(
      new Message({ address, data })
    );
    const isValid = await new UserPublicKey(address.getPublicKey()).verify(
      bytes,
      signed.signature as Uint8Array
    );
    expect(isValid).toBe(true);
  });

  test('signTransactions produces a valid signature', async () => {
    await provider.init();
    const address = Address.newFromBech32(EXPECTED_ADDRESS);
    const transaction = new Transaction({
      sender: address,
      receiver: address,
      gasLimit: 50000n,
      chainID: 'D'
    });

    const [signed] = await provider.signTransactions([transaction]);

    const isValid = await new UserPublicKey(address.getPublicKey()).verify(
      new TransactionComputer().computeBytesForVerifying(signed),
      signed.signature
    );
    expect(isValid).toBe(true);
  });

  test('every signature asks for the passkey again', async () => {
    await provider.init();
    await provider.signMessage(
      new Message({ data: new TextEncoder().encode('a') })
    );
    await provider.signMessage(
      new Message({ data: new TextEncoder().encode('b') })
    );

    expect(client.authenticate).toHaveBeenCalledTimes(2);
  });

  test('createAccount registers the passkey and logs in with one prompt', async () => {
    await provider.init();

    const result = await provider.createAccount({ walletName: 'test' });

    expect(result).toEqual({ address: EXPECTED_ADDRESS, signature: undefined });
    expect(client.register).toHaveBeenCalledTimes(1);
    expect(client.authenticate).not.toHaveBeenCalled();
    expect(provider['axiosInstance'].post).toHaveBeenCalledWith(
      'https://passkey.example/passkeys/register/verify',
      {
        registrationResponse: { clientExtensionResults: {} },
        challenge: 'mock-challenge',
        passKeyId: EXPECTED_ADDRESS
      },
      expect.anything()
    );
  });

  test('login signs the native auth token', async () => {
    await provider.init();
    const token = 'native-auth-token';

    const { address, signature } = await provider.login({ token });

    expect(address).toBe(EXPECTED_ADDRESS);
    const sender = Address.newFromBech32(EXPECTED_ADDRESS);
    const bytes = new MessageComputer().computeBytesForVerifying(
      new Message({
        address: sender,
        data: Buffer.from(`${EXPECTED_ADDRESS}${token}{}`)
      })
    );
    const isValid = await new UserPublicKey(sender.getPublicKey()).verify(
      bytes,
      Buffer.from(signature as string, 'hex')
    );
    expect(isValid).toBe(true);
  });

  test('does not keep the key after a failed account creation', async () => {
    // login() inside createAccount fails because init() was not called
    await expect(
      provider.createAccount({ walletName: 'test' })
    ).rejects.toThrow('not initialised');

    await provider.init();
    await provider.signMessage(
      new Message({ data: new TextEncoder().encode('hello') })
    );

    // The signature must come from a fresh passkey prompt, not a leftover key
    expect(client.authenticate).toHaveBeenCalledTimes(1);
  });
});
