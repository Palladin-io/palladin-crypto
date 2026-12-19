import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';
import 'package:palladin_crypto/test_vectors.dart';

import 'vectors.dart';

void main() {
  final vectors =
      readVector('local/passkey-v1/vectors.json') as Map<String, dynamic>;
  List<Map<String, dynamic>> cases(String name) =>
      (vectors[name] as List).cast<Map<String, dynamic>>();
  Matcher fails(String code) => throwsA(
    isA<PalladinCryptoException>()
        .having((error) => error.kind, 'kind', 'PasskeyError')
        .having((error) => error.message, 'message', code),
  );
  final template = cases('memberSecrets').first['memberSecret'] as Map;
  String secretWith(Object? content) =>
      jsonEncode({...template, 'content': content});

  test('seals an inject-only passkey Grant only as GrantPayload v4 or v5', () {
    final agent = generateMemberKeyPair(suiteId: 'palladin-xwing-v1');
    String build(int version, {int methods = 4}) => buildGrantEnvelope(
      inputJson: jsonEncode({
        'organizationId': '00112233-4455-6677-8899-aabbccddeeff',
        'vaultId': '11112222-3333-4444-8555-666677778888',
        'entryId': 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        'grantId': 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff',
        'agentId': 'cccccccc-dddd-4eee-8fff-000000000000',
        'entryRevision': '1',
        'memberKeyGeneration': 1,
        'agentPublicKey': base64Encode(agent.publicKey),
        'agentKeySuiteId': 'palladin-xwing-v1',
        'recipientKeyVersion': 1,
        'grantEnvelopeRevision': '1',
        'grantKeyVersion': 1,
        'approvedFieldIds': [
          'passkey.algorithm',
          'passkey.credentialId',
          'passkey.privateKey',
          'passkey.rpId',
          'passkey.userHandle',
        ],
        'approvedMethods': methods,
        'deliveryPolicy': 2,
      }),
      secretJson: jsonEncode(template),
      version: version,
      nowMs: 0,
    );
    final envelope = jsonDecode(build(4)) as Map<String, dynamic>;
    expect(envelope['fieldIds'], hasLength(5));
    expect(
      jsonEncode(envelope),
      isNot(contains((template['content'] as Map)['privateKey'])),
    );
    expect(jsonDecode(build(5))['fieldIds'], hasLength(5));
    expect(() => build(3), throwsA(isA<PalladinCryptoException>()));
    expect(() => build(4, methods: 5), throwsA(isA<PalladinCryptoException>()));
    expect(() => build(5, methods: 16), throwsA(isA<PalladinCryptoException>()));
  });

  test('selects the algorithm', () {
    for (final vector in cases('algorithmSelection')) {
      int select() => passkeySelectAlgorithm(
        algorithms: Int32List.fromList((vector['algorithms'] as List).cast()),
      );
      final error = vector['error'] as String?;
      expect(
        error == null ? select() : select,
        error == null ? vector['algorithm'] : fails(error),
      );
    }
  });

  for (final vector in cases('keys')) {
    test('imports a key: ${vector['name']}', () {
      PasskeyPrivateKey normalize() =>
          passkeyNormalizePrivateKey(pkcs8: b64url(vector['pkcs8']));
      final error = vector['error'] as String?;
      if (error != null) {
        expect(normalize, fails(error));
        return;
      }
      final key = normalize();
      expect(key.algorithm, vector['algorithm']);
      expect(key.pkcs8, b64url(vector['privateKey']));
    });
  }

  for (final vector in cases('creations')) {
    test('creates ${vector['name']}', () {
      final input = jsonEncode(vector['input']);
      expect(
        jsonDecode(
          passkeyCreateForVectors(
            inputJson: input,
            credentialId: b64url(vector['credentialId']),
            privateKey: b64url(vector['privateKey']),
          ),
        ),
        vector['expected'],
      );
      final created = jsonDecode(passkeyCreate(inputJson: input)) as Map;
      final content = created['content'] as Map;
      expect(content['credentialId'], isNot(vector['credentialId']));
      final signed = jsonDecode(
        passkeySign(
          secretJson: secretWith(content),
          expectedRpId: content['rpId'],
          clientDataHash: Uint8List(32),
        ),
      );
      expect(signed['credentialId'], content['credentialId']);
    });
  }

  test('refuses to create with invalid input', () {
    for (final vector in cases('rejectedCreations')) {
      expect(
        () => passkeyCreate(inputJson: jsonEncode(vector['input'])),
        fails(vector['error']),
        reason: vector['name'],
      );
    }
  });

  for (final vector in cases('assertions')) {
    test('signs ${vector['name']}', () {
      final secret = secretWith(vector['content']);
      final hash = b64url(vector['clientDataHash']);
      expect(
        jsonDecode(
          passkeySignForVectors(
            secretJson: secret,
            expectedRpId: vector['rpId'],
            clientDataHash: hash,
            randomness: Uint8List(32),
          ),
        ),
        vector['expected'],
      );
      String sign(String rpId, Uint8List hash) => passkeySign(
        secretJson: secret,
        expectedRpId: rpId,
        clientDataHash: hash,
      );
      final signed = jsonDecode(sign(vector['rpId'], hash)) as Map;
      if (vector['deterministic'] == false) expect(signed, vector['expected']);
      expect(() => sign('example.com', hash), fails('rp-id-mismatch'));
      expect(
        () => sign(vector['rpId'], Uint8List(31)),
        fails('invalid-client-data-hash'),
      );
    });
  }

  for (final vector in cases('memberSecrets')) {
    test('stores and projects ${vector['name']}', () {
      final secret = jsonEncode(vector['memberSecret']);
      final bytes = plaintextEncode(kind: 'memberSecret', valueJson: secret);
      expect(
        jsonDecode(plaintextParse(kind: 'memberSecret', bytes: bytes)),
        vector['stored'],
      );
      String project(String kind, [List<String> ids = const []]) =>
          plaintextProject(
            kind: kind,
            secretJson: secret,
            fieldIds: ids,
            nowMs: 0,
          );
      expect(jsonDecode(project('memberIndex')), vector['memberIndex']);
      expect(jsonDecode(project('agentDiscovery')), vector['agentDiscovery']);
      // Only the inject-only signing set of GrantPayload v4 can be offered.
      expect(
        (jsonDecode(project('grantableFieldIds')) as List).every(
          (id) =>
              (id as String).startsWith('passkey.') && id != 'passkey.username',
        ),
        isTrue,
      );
      for (final kind in [
        'grantPayload',
        'grantPayloadV2',
        'grantPayloadV3',
        'scriptReferencePayload',
      ]) {
        expect(
          () => project(kind, ['passkey.privateKey']),
          throwsA(isA<PalladinCryptoException>()),
        );
      }
    });
  }

  test('refuses invalid MemberSecrets', () {
    for (final vector in cases('rejectedMemberSecrets')) {
      final secret = jsonEncode(vector['memberSecret']);
      expect(
        () => plaintextEncode(kind: 'memberSecret', valueJson: secret),
        throwsA(isA<PalladinCryptoException>()),
        reason: vector['name'],
      );
      expect(
        () => plaintextParse(
          kind: 'memberSecret',
          bytes: Uint8List.fromList(utf8.encode(secret)),
        ),
        throwsA(isA<PalladinCryptoException>()),
        reason: vector['name'],
      );
    }
  });
}
