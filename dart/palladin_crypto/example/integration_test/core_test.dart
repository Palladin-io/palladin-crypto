import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(PalladinCrypto.init);

  test('the bundled core seals, opens and derives on the device', () async {
    final key = randomBytes(length: 32);
    final nonce = randomBytes(length: 24);
    final message = utf8.encode('palladin');
    final sealed = xchachaSeal(
      plaintext: message,
      aad: const [1, 2, 3],
      nonce: nonce,
      key: key,
    );
    expect(
      xchachaOpen(
        ciphertext: sealed,
        aad: const [1, 2, 3],
        nonce: nonce,
        key: key,
      ),
      message,
    );
    final derived = await argon2Id(
      password: message,
      salt: List<int>.filled(16, 1),
      memoryKib: 32 * 1024,
      iterations: 2,
      parallelism: 1,
      outputBytes: 32,
    );
    expect(derived, hasLength(32));
  });
}
