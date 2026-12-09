import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

void main() {
  test('only the Master Key leaves as device-envelope bytes', () {
    final master = SecretKeyHandle.importBytes(
      kindName: 'master-key',
      bytes: Uint8List(32)..fillRange(0, 32, 1),
    );
    final opened = SecretKeyHandle.importFromDeviceEnvelope(
      bytes: master.exportForDeviceEnvelope(),
    );
    expect(opened.kind, 'master-key');
    final vault = SecretKeyHandle.importBytes(
      kindName: 'vault-key',
      bytes: Uint8List(32),
    );
    expect(
      vault.exportForDeviceEnvelope,
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test('the account private key wrapper takes and returns handles', () {
    final master = SecretKeyHandle.importBytes(
      kindName: 'master-key',
      bytes: Uint8List(32)..fillRange(0, 32, 2),
    );
    final privateKey = SecretKeyHandle.importBytes(
      kindName: 'account-private-key',
      bytes: Uint8List(32)..fillRange(0, 32, 3),
    );
    final sealed = sealAccountPrivateKey(
      privateKey: privateKey,
      wrappingKey: master,
    );
    expect(sealed, hasLength(72));
    final opened = openAccountPrivateKey(sealed: sealed, wrappingKey: master);
    expect(opened.kind, 'account-private-key');
    expect(opened.exportBytes(), privateKey.exportBytes());
    // A key of the wrong kind is refused before any cryptography.
    expect(
      () => openAccountPrivateKey(sealed: sealed, wrappingKey: privateKey),
      throwsA(isA<PalladinCryptoException>()),
    );
  });

  test(
    'recipient private keys are accepted only as Member or account keys',
    () {
      final member = SecretKeyHandle.importBytes(
        kindName: 'member-private-key',
        bytes: Uint8List(32)..fillRange(0, 32, 4),
      );
      final master = SecretKeyHandle.importBytes(
        kindName: 'master-key',
        bytes: Uint8List(32)..fillRange(0, 32, 4),
      );
      expect(
        keyWrapperPublicKey(suiteId: 'palladin-xwing-v1', privateKey: member),
        hasLength(1216),
      );
      expect(
        () => keyWrapperPublicKey(
          suiteId: 'palladin-xwing-v1',
          privateKey: master,
        ),
        throwsA(isA<PalladinCryptoException>()),
      );
    },
  );
}
