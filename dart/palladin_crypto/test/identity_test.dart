import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';
import 'package:palladin_crypto/test_vectors.dart';

import 'vectors.dart';

void main() {
  test('identity KDF v2 framing and outputs match the protocol vector', () {
    final vector = readVector(
      'protocol/identity-kdf/v2/derivation-vectors.json',
    );
    final input = vector['input'] as Map<String, dynamic>;
    final expected = vector['expected'] as Map<String, dynamic>;
    expect(
      identityV2Prehash(
        password: hex(input['passwordUtf8Hex']),
        accountSecret: b64url(input['accountSecretBase64url']),
      ),
      b64url(expected['passwordPrehashBase64url']),
    );
    final outputs = identityV2OutputsFromRoot(
      root: b64url(input['syntheticAccountRootBase64url']),
      accountId: input['accountId'],
      salt: b64url(input['kdfSaltBase64url']),
    );
    expect(outputs.authCredential, b64url(expected['authCredentialBase64url']));
    expect(
      exportKeyBytes(key: outputs.takeMasterKey()),
      b64url(expected['masterKeyBase64url']),
    );
  });

  test('Secret Key display parses equivalents and rejects negatives', () {
    final vector =
        readVector('protocol/identity-kdf/v3/vectors.json')['secretKeyDisplay']
            as Map<String, dynamic>;
    final accountId = vector['accountId'] as String;
    final secret = b64url(vector['accountSecretBase64url']);
    expect(
      formatSecretKey(accountId: accountId, accountSecret: secret),
      vector['display'],
    );
    for (final input in [vector['display'], ...vector['equivalentInputs']]) {
      expect(parseSecretKey(accountId: accountId, display: input), secret);
    }
    for (final negative
        in (vector['negative'] as List).cast<Map<String, dynamic>>()) {
      expect(
        () => parseSecretKey(
          accountId: negative['accountId'] ?? accountId,
          display: negative['input'],
        ),
        throwsA(
          isA<PalladinCryptoException>()
              .having((error) => error.kind, 'kind', 'SecretKeyError')
              .having((error) => error.message, 'message', negative['error']),
        ),
      );
    }
  });

  test('identity KDF v2 full derivation is deterministic', () async {
    final vector = readVector(
      'protocol/identity-kdf/v2/derivation-vectors.json',
    );
    final input = vector['input'] as Map<String, dynamic>;
    Future<IdentityKeyMaterial> derive() => identityV2Derive(
      password: input['password'],
      accountSecret: b64url(input['accountSecretBase64url']),
      accountId: input['accountId'],
      kdfSalt: b64url(input['kdfSaltBase64url']),
    );
    final first = await derive();
    final second = await derive();
    final firstKey = first.takeMasterKey();
    expect(firstKey.kind, 'master-key');
    expect(exportKeyBytes(key: firstKey), hasLength(32));
    expect(
      exportKeyBytes(key: firstKey),
      exportKeyBytes(key: second.takeMasterKey()),
    );
    expect(first.authCredential, isNot(exportKeyBytes(key: firstKey)));
    // The Master Key is taken once.
    expect(first.takeMasterKey, throwsA(isA<PalladinCryptoException>()));
  });

  test('identity KDF v2 accepts lowercase UUIDv7 account IDs only', () {
    final root = List<int>.filled(32, 3);
    final salt = List<int>.filled(16, 4);
    const v7 = '01a25728-71a6-7ade-8f3b-2c4d5e6f7a8b';
    final outputs = identityV2OutputsFromRoot(
      root: root,
      accountId: v7,
      salt: salt,
    );
    expect(exportKeyBytes(key: outputs.takeMasterKey()), hasLength(32));
    expect(
      () => identityV2OutputsFromRoot(
        root: root,
        accountId: v7.toUpperCase(),
        salt: salt,
      ),
      throwsA(isA<PalladinCryptoException>()),
    );
  });
}
