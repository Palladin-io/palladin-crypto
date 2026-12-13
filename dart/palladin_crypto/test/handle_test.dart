import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';
import 'package:palladin_crypto/test_vectors.dart';

void main() {
  test('only the Master Key leaves as device-envelope bytes', () {
    final master = importKeyBytes(
      kindName: 'master-key',
      bytes: Uint8List(32)..fillRange(0, 32, 1),
    );
    final opened = SecretKeyHandle.importFromDeviceEnvelope(
      bytes: master.exportForDeviceEnvelope(),
    );
    expect(opened.kind, 'master-key');
    final vault = importKeyBytes(kindName: 'vault-key', bytes: Uint8List(32));
    expect(
      vault.exportForDeviceEnvelope,
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test('the Member private key wrapper takes and returns handles', () {
    final master = importKeyBytes(
      kindName: 'master-key',
      bytes: Uint8List(32)..fillRange(0, 32, 2),
    );
    final privateKey = importKeyBytes(
      kindName: 'member-private-key',
      bytes: Uint8List(32)..fillRange(0, 32, 3),
    );
    final sealed = sealMemberPrivateKey(
      privateKey: privateKey,
      wrappingKey: master,
    );
    expect(sealed, hasLength(72));
    final opened = openMemberPrivateKey(sealed: sealed, wrappingKey: master);
    expect(opened.kind, 'member-private-key');
    expect(exportKeyBytes(key: opened), exportKeyBytes(key: privateKey));
    // A key of the wrong kind is refused before any cryptography.
    expect(
      () => openMemberPrivateKey(sealed: sealed, wrappingKey: privateKey),
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test('recipient private keys are accepted only as Member keys', () {
    final member = importKeyBytes(
      kindName: 'member-private-key',
      bytes: Uint8List(32)..fillRange(0, 32, 4),
    );
    final master = importKeyBytes(
      kindName: 'master-key',
      bytes: Uint8List(32)..fillRange(0, 32, 4),
    );
    expect(
      keyWrapperPublicKey(suiteId: 'palladin-xwing-v1', privateKey: member),
      hasLength(1216),
    );
    expect(
      () =>
          keyWrapperPublicKey(suiteId: 'palladin-xwing-v1', privateKey: master),
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test('matches compares kind and bytes without exporting them', () {
    SecretKeyHandle key(String kind, int fill) => importKeyBytes(
      kindName: kind,
      bytes: Uint8List(32)..fillRange(0, 32, fill),
    );
    expect(key('master-key', 1).matches(other: key('master-key', 1)), isTrue);
    expect(key('master-key', 1).matches(other: key('master-key', 2)), isFalse);
    expect(key('master-key', 1).matches(other: key('vault-key', 1)), isFalse);
  });

  test('the Recovery Key is derived into a handle', () async {
    final salt = Uint8List(16)..fillRange(0, 16, 5);
    final first = await deriveRecoveryKey(
      phrase: 'abandon ability able',
      salt: salt,
    );
    final second = await deriveRecoveryKey(
      phrase: 'abandon ability able',
      salt: salt,
    );
    expect(first.kind, 'recovery-key');
    expect(first.matches(other: second), isTrue);
    await expectLater(
      deriveRecoveryKey(phrase: '', salt: salt),
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test('generated key pairs hand out the private key once as a handle', () {
    final member = generateMemberKeyPair(suiteId: 'palladin-xwing-v1');
    expect(member.publicKey, hasLength(1216));
    final memberKey = member.takePrivateKey();
    expect(memberKey.kind, 'member-private-key');
    expect(
      keyWrapperPublicKey(suiteId: 'palladin-xwing-v1', privateKey: memberKey),
      member.publicKey,
    );
    expect(member.takePrivateKey, throwsA(isA<PalladinCryptoException>()));
    final messageKey = generateAgentMessageKeyPair(
      suiteId: 'palladin-xwing-v1',
    );
    expect(
      keyWrapperPublicKey(
        suiteId: 'palladin-xwing-v1',
        privateKey: messageKey.takePrivateKey(),
      ),
      messageKey.publicKey,
    );
  });

  test('an Agent message key opens nothing but a ReasonDEK', () {
    final messageKey = importKeyBytes(
      kindName: 'vault-agent-message-private-key',
      bytes: Uint8List(32)..fillRange(0, 32, 6),
    );
    for (final (purpose, kind) in [
      (1, 'vault-key'),
      (3, 'vault-key'),
      (2, 'reason-key'),
    ]) {
      expect(
        () => keyWrapperOpen(
          descriptorJson: '{"purpose":$purpose}',
          encodedPackage: '',
          recipientJson: 'null',
          privateKey: messageKey,
          kind: kind,
        ),
        throwsA(
          isA<PalladinCryptoException>().having(
            (error) => error.message,
            'message',
            'key-kind',
          ),
        ),
      );
    }
  });

  test('only symmetric Vault kinds are generated', () {
    for (final kind in [
      'vault-key',
      'vault-discovery-key',
      'entry-key',
      'reason-key',
    ]) {
      final first = SecretKeyHandle.generate(kindName: kind);
      expect(first.kind, kind);
      expect(
        first.matches(other: SecretKeyHandle.generate(kindName: kind)),
        isFalse,
      );
    }
    for (final kind in ['master-key', 'member-private-key', 'recovery-key']) {
      expect(
        () => SecretKeyHandle.generate(kindName: kind),
        throwsA(isA<PalladinCryptoException>()),
      );
    }
  });

  test('the suite subkey is HKDF of the root and keeps its kind', () {
    final root = importKeyBytes(
      kindName: 'vault-key',
      bytes: Uint8List(32)..fillRange(0, 32, 8),
    );
    final info = Uint8List.fromList([1, 2, 3]);
    final subkey = deriveSuiteSubkey(root: root, info: info);
    expect(subkey.kind, 'vault-key');
    expect(
      exportKeyBytes(key: subkey),
      hkdfSha256(
        ikm: exportKeyBytes(key: root),
        salt: Uint8List(32),
        info: info,
        length: 32,
      ),
    );
    final aad = Uint8List.fromList([9]);
    final sealed = vaultXchachaSeal(
      plaintext: Uint8List.fromList([4, 5]),
      key: subkey,
      aad: aad,
    );
    expect(vaultXchachaOpen(payload: sealed, key: subkey, aad: aad), [4, 5]);
    expect(
      () => vaultXchachaOpen(payload: sealed, key: root, aad: aad),
      throwsA(isA<PalladinCryptoException>()),
    );
    final master = importKeyBytes(kindName: 'master-key', bytes: Uint8List(32));
    expect(
      () => deriveSuiteSubkey(root: master, info: info),
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test('a transfer key pair is a fresh X-Wing seed and its public key', () {
    final pair = generateTransferKeyPair();
    expect(pair.privateKey, hasLength(32));
    expect(xwingSeedKeypair(seed: pair.privateKey).publicKey, pair.publicKey);
    expect(generateTransferKeyPair().privateKey, isNot(pair.privateKey));
  });

  test('a key wrapper carries only the role its purpose names', () {
    Matcher wrongKind = throwsA(
      isA<PalladinCryptoException>().having(
        (error) => error.kind,
        'kind',
        'KeyHandleError',
      ),
    );
    final entryKey = importKeyBytes(
      kindName: 'entry-key',
      bytes: Uint8List(32),
    );
    final vaultKey = importKeyBytes(
      kindName: 'vault-key',
      bytes: Uint8List(32),
    );
    for (final (key, purpose) in [
      (entryKey, 4),
      (entryKey, 1),
      (vaultKey, 2),
    ]) {
      expect(
        () => keyWrapperSeal(
          descriptorJson: '{"purpose":$purpose}',
          wrappedKey: key,
          recipientJson: 'null',
        ),
        wrongKind,
      );
    }
    final memberKey = importKeyBytes(
      kindName: 'member-private-key',
      bytes: Uint8List(32),
    );
    for (final (kind, purpose) in [
      ('master-key', 1),
      ('vault-key', 2),
      ('entry-key', 4),
    ]) {
      expect(
        () => keyWrapperOpen(
          descriptorJson: '{"purpose":$purpose}',
          encodedPackage: '',
          recipientJson: 'null',
          privateKey: memberKey,
          kind: kind,
        ),
        wrongKind,
      );
    }
  });

  test('descriptor envelopes open only data purposes under their root', () {
    String descriptor(int purpose) => jsonEncode({
      'protocolVersion': 2,
      'cryptoSuiteId': 'palladin-vault-xchacha-v1',
      'purpose': purpose,
      'organizationId': '11111111-1111-4111-8111-111111111111',
      'vaultId': '22222222-2222-4222-8222-222222222222',
      'entryId': '33333333-3333-4333-8333-333333333333',
      'resourceRevision': {'__palladinBigInt': '1'},
      'keyVersion': 1,
      'memberKeyGeneration': 1,
    });
    final entryKey = SecretKeyHandle.generate(kindName: 'entry-key');
    final vaultKey = SecretKeyHandle.generate(kindName: 'vault-key');
    final sealed = sealDescriptorEnvelope(
      descriptorJson: descriptor(5),
      root: entryKey,
      plaintext: const [1, 2, 3],
    );
    expect(
      openDescriptorEnvelope(
        descriptorJson: descriptor(5),
        root: entryKey,
        payload: sealed,
      ),
      [1, 2, 3],
    );
    expect(
      () => openDescriptorEnvelope(
        descriptorJson: descriptor(5),
        root: vaultKey,
        payload: sealed,
      ),
      throwsA(isA<PalladinCryptoException>()),
    );
    expect(
      () => sealDescriptorEnvelope(
        descriptorJson: descriptor(8),
        root: vaultKey,
        plaintext: const [1],
      ),
      throwsA(isA<PalladinCryptoException>()),
    );
  });
}
