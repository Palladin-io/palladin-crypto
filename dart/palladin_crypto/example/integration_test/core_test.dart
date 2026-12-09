import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(PalladinCrypto.init);

  test('the bundled core seals, opens and derives on the device', () async {
    final key = SecretKeyHandle.generate(kindName: 'vault-key');
    final message = utf8.encode('palladin');
    final sealed = vaultXchachaSeal(
      plaintext: message,
      key: key,
      aad: const [1, 2, 3],
    );
    expect(
      vaultXchachaOpen(payload: sealed, key: key, aad: const [1, 2, 3]),
      message,
    );
    final recoveryKey = await deriveRecoveryKey(
      phrase: 'palladin',
      salt: List<int>.filled(16, 1),
    );
    expect(recoveryKey.kind, 'recovery-key');
  });
}
