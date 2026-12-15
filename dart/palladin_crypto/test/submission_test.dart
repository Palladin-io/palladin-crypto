import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';
import 'package:palladin_crypto/test_vectors.dart';

import 'vectors.dart';

const legacySuite = 'palladin-x25519-sealed-box-v1';

/// libsodium `crypto_box_seed_keypair` secrets (SHA-512(seed)[..32]) of the fixture seeds; each
/// is checked against the fixture's public key before use.
final boxSecrets = {
  'member': hex(
    'd846de1f43c156d18113b0ac8f37dc55121ac5f575c998e5031f13c85fdf4a98',
  ),
  'approver1': hex(
    'c25a999cf27ed91865db781f67e404f9d541d12e3e761786c409131fe595096d',
  ),
  'approver2': hex(
    'fe62dc02cdc3774ff98e99efde86f22d71414759899e2ae1627cc8ca542f93d3',
  ),
};

Matcher throwsKind(String kind, [String? message]) => throwsA(
  isA<PalladinCryptoException>()
      .having((error) => error.kind, 'kind', kind)
      .having((error) => error.message, 'message', message ?? isNotEmpty),
);

void main() {
  for (final version in ['v1', 'v2']) {
    group('fixture $version', () {
      final fixture = readVector(
        'protocol/agent-submission/$version/fixture.json',
      );
      final context = fixture['context'] as Map<String, dynamic>;
      final organizationId = jsonEncode(context['organizationId']);
      final manifests = (fixture['approverManifests'] as List)
          .cast<Map<String, dynamic>>();
      final submissions = (fixture['submissions'] as List)
          .cast<Map<String, dynamic>>();

      test('the derived box secrets reproduce the published public keys', () {
        expect(
          scalarMultBase(privateKey: boxSecrets['member']!),
          b64url(context['memberX25519PublicKey'] as String),
        );
        for (final manifest in manifests) {
          final secret = boxSecrets['approver${manifest['keyVersion']}']!;
          expect(
            scalarMultBase(privateKey: secret),
            b64url(manifest['messagePublicKey'] as String),
          );
        }
      });

      test('verifies the manifest chain and refuses a foreign organization', () {
        for (final manifest in manifests) {
          verifyApproverManifest(
            manifestJson: jsonEncode(manifest),
            organizationIdJson: organizationId,
          );
        }
        final pin = jsonDecode(
          verifyApproverManifestChain(
            manifestsJson: jsonEncode(manifests),
            organizationIdJson: organizationId,
          ),
        );
        expect(pin['keyVersion'], manifests.last['keyVersion']);
        expect(
          pin['messageKeyFingerprint'],
          manifests.last['messageKeyFingerprint'],
        );
        // Continuing from the pin of the last manifest accepts an empty batch.
        expect(
          jsonDecode(
            verifyApproverManifestChain(
              manifestsJson: '[]',
              organizationIdJson: organizationId,
              pinJson: jsonEncode(pin),
            ),
          ),
          pin,
        );
        expect(
          () => verifyApproverManifestChain(
            manifestsJson: jsonEncode(manifests),
            organizationIdJson: jsonEncode(context['agentId']),
          ),
          throwsKind(
            'AgentSubmissionCryptoError',
            'manifest-organization-mismatch',
          ),
        );
      });

      test('opens the caller\'s approver keys as handles, each taken once', () {
        final member = importKeyBytes(
          kindName: 'member-private-key',
          bytes: boxSecrets['member']!,
        );
        String authority([Map<String, dynamic> changes = const {}]) =>
            jsonEncode({
              'organizationId': context['organizationId'],
              'memberId': context['memberId'],
              'memberKeyVersion': context['memberKeyVersion'],
              'memberKeySuiteId': legacySuite,
              ...changes,
            });
        final opened = openOwnApproverKeys(
          manifestJson: jsonEncode(manifests.first),
          wrapsJson: jsonEncode(fixture['approverKeyWraps']),
          authorityJson: authority(),
          memberPrivateKey: member,
        );
        final summary = jsonDecode(opened.summary) as Map<String, dynamic>;
        expect(summary['keyVersion'], manifests.first['keyVersion']);
        expect(
          summary['messagePublicKey'],
          manifests.first['messagePublicKey'],
        );
        final messageKey = opened.takeMessagePrivateKey();
        expect(messageKey.kind, 'approver-message-private-key');
        expect(exportKeyBytes(key: messageKey), boxSecrets['approver1']);
        expect(opened.takeSigningSecret().kind, 'signing-private-key');
        expect(opened.takeMessagePrivateKey, throwsKind('KeyHandleError'));
        expect(
          () => openOwnApproverKeys(
            manifestJson: jsonEncode(manifests.first),
            wrapsJson: jsonEncode(fixture['approverKeyWraps']),
            authorityJson: authority({'memberId': context['agentId']}),
            memberPrivateKey: member,
          ),
          throwsKind('AgentSubmissionCryptoError'),
        );
        // Only a Member private key opens the wraps.
        expect(
          () => openOwnApproverKeys(
            manifestJson: jsonEncode(manifests.first),
            wrapsJson: jsonEncode(fixture['approverKeyWraps']),
            authorityJson: authority(),
            memberPrivateKey: messageKey,
          ),
          throwsKind('KeyHandleError'),
        );
      });

      test(
        'opens every submission as the approver and refuses a moved one',
        () {
          for (final submission in submissions) {
            assertSubmissionTransportShape(
              submissionJson: jsonEncode(submission),
            );
            final keyVersion = submission['approverKeyVersion'] as int;
            final manifest = manifests.firstWhere(
              (candidate) => candidate['keyVersion'] == keyVersion,
            );
            final messageKey = importKeyBytes(
              kindName: 'approver-message-private-key',
              bytes: boxSecrets['approver$keyVersion']!,
            );
            String open(Map<String, dynamic> changes) =>
                openSubmissionAsApprover(
                  submissionJson: jsonEncode(submission),
                  authorityJson: jsonEncode({
                    'organizationId': context['organizationId'],
                    'submissionId': submission['submissionId'],
                    'agentId': context['agentId'],
                    'agentSigningKey': {
                      'signatureSuiteId': 'palladin-ed25519-v1',
                      'keyKind': 2,
                      'keyVersion': 1,
                      'publicKey': context['agentEd25519PublicKey'],
                    },
                    ...changes,
                  }),
                  approverJson: jsonEncode({
                    'keyVersion': keyVersion,
                    'messageKeyFingerprint': manifest['messageKeyFingerprint'],
                  }),
                  messagePublicKey: b64url(
                    manifest['messagePublicKey'] as String,
                  ),
                  messagePrivateKey: messageKey,
                );
            final payload = jsonDecode(open(const {})) as Map<String, dynamic>;
            expect(payload, fixture['expectedPlaintext']);
            expect(
              () => open({'submissionId': context['memberId']}),
              throwsKind('AgentSubmissionCryptoError'),
            );
          }
          expect(
            () => assertSubmissionTransportShape(
              submissionJson: jsonEncode({...submissions.first, 'extra': 1}),
            ),
            throwsKind('AgentSubmissionCryptoError', 'unknown-field'),
          );
        },
      );
    });
  }

  test('a bootstrapped key set opens Agent submissions and rotates', () {
    const organizationId = '0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a';
    const memberId = 'dddddddd-eeee-4fff-8000-111111111111';
    const suite = 'palladin-xwing-v1';
    final member = generateMemberKeyPair(suiteId: suite);
    final memberPrivateKey = member.takePrivateKey();
    final recipient = {
      'memberId': memberId,
      'memberKeyVersion': 1,
      'memberKeySuiteId': suite,
      'hasWrap': false,
      'memberPublicKey': base64Url.encode(member.publicKey).replaceAll('=', ''),
      'memberKeyFingerprint': base64Url
          .encode(
            keyWrapperFingerprint(
              suiteId: suite,
              keyKind: 5,
              publicKey: member.publicKey,
            ),
          )
          .replaceAll('=', ''),
    };
    Map<String, dynamic> input(String kind, [Map<String, dynamic>? extra]) => {
      'kind': kind,
      'organizationId': organizationId,
      'memberId': memberId,
      'memberKeySuiteId': suite,
      'challenge': {
        'issuedAt': '2026-12-11T10:00:00Z',
        'approverSetRevision': '1',
        'approvers': [recipient],
      },
      ...?extra,
    };
    final keySet =
        jsonDecode(
              buildFirstApproverKeySet(
                inputJson: jsonEncode(input('bootstrap')),
                memberPrivateKey: memberPrivateKey,
              ),
            )
            as Map<String, dynamic>;
    final manifest = keySet['manifest'] as Map<String, dynamic>;
    expect(
      computeApproverSetDigest(approversJson: jsonEncode([recipient])),
      manifest['approverSetDigest'],
    );
    final opened = openOwnApproverKeys(
      manifestJson: jsonEncode(manifest),
      wrapsJson: jsonEncode(keySet['wraps']),
      authorityJson: jsonEncode({
        'organizationId': organizationId,
        'memberId': memberId,
        'memberKeyVersion': 1,
        'memberKeySuiteId': suite,
      }),
      memberPrivateKey: memberPrivateKey,
    );
    final summary = jsonDecode(opened.summary) as Map<String, dynamic>;
    final messageKey = opened.takeMessagePrivateKey();
    final signingSecret = opened.takeSigningSecret();

    const submissionId = '0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d';
    const agentId = '0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b';
    final built =
        jsonDecode(
              buildTestAgentSubmission(
                identityJson: jsonEncode({
                  'organizationId': organizationId,
                  'submissionId': submissionId,
                  'agentId': agentId,
                  'submissionKind': 1,
                  'entryType': 1,
                  'target': {'kind': 'new'},
                }),
                approverManifestJson: jsonEncode(manifest),
                contentJson: jsonEncode({
                  'username': 'alice',
                  'password': 'synthetic-password',
                  'url': 'https://example.com',
                }),
                label: 'Synthetic',
                agentAccessEpoch: 1,
              ),
            )
            as Map<String, dynamic>;
    String open(Map<String, dynamic> submission, String expectedSubmissionId) =>
        openSubmissionAsApprover(
          submissionJson: jsonEncode(submission),
          authorityJson: jsonEncode({
            'organizationId': organizationId,
            'submissionId': expectedSubmissionId,
            'agentId': agentId,
            'agentSigningKey': built['agentSigningKey'],
          }),
          approverJson: jsonEncode({
            'keyVersion': summary['keyVersion'],
            'messageKeyFingerprint': summary['messageKeyFingerprint'],
            'messageKeySuiteId': summary['messageKeySuiteId'],
          }),
          messagePublicKey: b64url(summary['messagePublicKey'] as String),
          messagePrivateKey: messageKey,
        );
    final submission = built['submission'] as Map<String, dynamic>;
    final payload = jsonDecode(open(submission, submissionId));
    expect(payload['content']['password'], 'synthetic-password');
    expect(payload['label'], 'Synthetic');
    // A re-signed copy moved to another submission id is refused for the original binding too.
    final moved =
        jsonDecode(
              resignTestAgentSubmission(
                submissionJson: jsonEncode({
                  ...submission,
                  'submissionId': memberId,
                }),
                agentSigningSecret: b64url(
                  built['agentSigningSecret'] as String,
                ),
              ),
            )
            as Map<String, dynamic>;
    expect(
      () => open(moved, submissionId),
      throwsKind('AgentSubmissionCryptoError'),
    );
    // The approver message key must cross as its own kind.
    expect(
      () => openSubmissionAsApprover(
        submissionJson: jsonEncode(submission),
        authorityJson: '{}',
        approverJson: '{}',
        messagePublicKey: Uint8List(0),
        messagePrivateKey: signingSecret,
      ),
      throwsKind('KeyHandleError'),
    );

    final rotated =
        jsonDecode(
              buildApproverKeySetChange(
                inputJson: jsonEncode(
                  input('rotate', {
                    'currentManifest': manifest,
                    'currentKeys': {
                      'messageKeySuiteId': summary['messageKeySuiteId'],
                    },
                  }),
                ),
                memberPrivateKey: memberPrivateKey,
                currentMessageKey: messageKey,
                currentSigningSecret: signingSecret,
              ),
            )
            as Map<String, dynamic>;
    final pin = jsonDecode(
      verifyApproverManifestChain(
        manifestsJson: jsonEncode([manifest, rotated['manifest']]),
        organizationIdJson: jsonEncode(organizationId),
      ),
    );
    expect(pin['keyVersion'], manifest['keyVersion'] + 1);
    // Rotation requires the current keys of their own kinds.
    expect(
      () => buildApproverKeySetChange(
        inputJson: jsonEncode(input('rotate', {'currentManifest': manifest})),
        memberPrivateKey: memberPrivateKey,
        currentMessageKey: signingSecret,
        currentSigningSecret: messageKey,
      ),
      throwsKind('KeyHandleError'),
    );
  });
}
