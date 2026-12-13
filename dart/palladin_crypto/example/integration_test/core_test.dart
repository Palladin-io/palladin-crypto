import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(PalladinCrypto.init);

  test('the bundled core seals, opens and derives on the device', () async {
    final key = SecretKeyHandle.generate(kindName: 'entry-key');
    final message = utf8.encode('palladin');
    final descriptor = jsonEncode({
      'protocolVersion': 2,
      'cryptoSuiteId': 'palladin-vault-xchacha-v1',
      'purpose': 5,
      'organizationId': '11111111-1111-4111-8111-111111111111',
      'vaultId': '22222222-2222-4222-8222-222222222222',
      'entryId': '33333333-3333-4333-8333-333333333333',
      'resourceRevision': {'__palladinBigInt': '1'},
      'keyVersion': 1,
      'memberKeyGeneration': 1,
    });
    final sealed = sealDescriptorEnvelope(
      descriptorJson: descriptor,
      root: key,
      plaintext: message,
    );
    expect(
      openDescriptorEnvelope(
        descriptorJson: descriptor,
        root: key,
        payload: sealed,
      ),
      message,
    );
    final recoveryKey = await deriveRecoveryKey(
      phrase: 'palladin',
      salt: List<int>.filled(16, 1),
    );
    expect(recoveryKey.kind, 'recovery-key');
  });
}
