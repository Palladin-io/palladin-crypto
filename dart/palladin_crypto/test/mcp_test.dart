import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';
import 'package:palladin_crypto/test_vectors.dart';

import 'vectors.dart';

Matcher throwsCrypto([String? message]) => throwsA(
  isA<PalladinCryptoException>().having(
    (error) => error.message,
    'message',
    message ?? isNotEmpty,
  ),
);

List<Map<String, dynamic>> vectors(dynamic list) =>
    (list as List).cast<Map<String, dynamic>>();

/// The core's error per vector stage. A wrong reference, a missing approval and a failed
/// decryption share one error; the Rust vector tests tell them apart.
const stageErrors = {
  'mcp-resource-mismatch': ['mcp-resource-mismatch'],
  'context': [
    'cryptographic envelope descriptor is invalid',
    'Invalid MCP input envelope',
  ],
  'size': ['cryptographic input has an invalid length'],
  'decrypt': [
    'cryptographic authentication failed',
    'cryptographic input has an invalid length',
  ],
  'reference': ['cryptographic authentication failed'],
  'approval': ['cryptographic authentication failed'],
  'payload': [
    'cryptographic input does not match its declared profile',
    'cryptographic input has an invalid encoding',
  ],
};

void main() {
  final fixture = readVector('protocol/mcp-access/v1/fixture.json');
  final ids = fixture['ids'] as Map<String, dynamic>;
  final secrets = fixture['entry']['memberSecrets'] as Map<String, dynamic>;
  final content = secrets['oauth']['content'] as Map<String, dynamic>;
  final scope = jsonEncode({
    for (final field in ['organizationId', 'vaultId', 'entryId'])
      field: ids[field],
  });
  final stateKey = mcpKeyFromValue(
    kind: 'mcp-state-key',
    value: content['stateKey']['value'] as String,
  );
  final catalogKey = mcpKeyFromValue(
    kind: 'mcp-catalog-key',
    value: content['catalogKey']['value'] as String,
  );
  final policyKey = mcpKeyFromValue(
    kind: 'mcp-policy-key',
    value: content['policyKey']['value'] as String,
  );
  final vaultKey = importKeyBytes(
    kindName: 'vault-key',
    bytes: hex(fixture['keys']['vaultKeyHex'] as String),
  );
  SecretKeyHandle keyOf(Map<String, dynamic> vector) =>
      switch (vector['purpose'] as String) {
        'mcpTokenState' => stateKey,
        'mcpToolPolicy' => policyKey,
        'mcpGrantScope' => vaultKey,
        _ => catalogKey,
      };

  /// The context fields of the facade, from the neutral fixture context.
  String contextOf(Map<String, dynamic> vector) {
    final context = vector['context'] as Map<String, dynamic>;
    final revision = context['revision'] as String;
    return jsonEncode({
      'organizationId': context['organizationId'],
      'vaultId': context['vaultId'],
      'entryId': context['entryId'],
      ...switch (vector['purpose'] as String) {
        'mcpTokenState' => {
          'stateRevision': revision,
          'stateKeyVersion': context['keyVersion'],
          'issuer': vector['issuer'] ?? content['auth']['issuer'],
          'serverOrigin':
              vector['serverOrigin'] ??
              mcpServerOrigin(url: content['server']['url'] as String),
        },
        'mcpCatalog' => {
          'catalogRevision': revision,
          if (vector['approved'] != null) ...{
            'approvedCatalogRef': vector['approved']['catalogRef'],
            'approvedToolsDigest': vector['approved']['toolsDigest'],
          },
        },
        'mcpToolPolicy' => {
          'policyRevision': revision,
          'stateKeyVersion': context['keyVersion'],
        },
        'mcpCatalogProposal' => {
          'baseCatalogRevision': '${int.parse(revision) - 1}',
        },
        _ => {
          'grantId': context['grantId'],
          'packageRevision': revision,
          'vaultKeyVersion': context['keyVersion'],
          'stateKeyVersion': vector['stateKeyVersion'],
        },
      },
    });
  }

  dynamic open(Map<String, dynamic> vector, dynamic envelope) => jsonDecode(
    vector['approved'] != null
        ? mcpOpenApprovedCatalog(
            key: keyOf(vector),
            contextJson: contextOf(vector),
            envelopeJson: jsonEncode(envelope),
          )
        : mcpOpenObject(
            kind: vector['purpose'] as String,
            key: keyOf(vector),
            contextJson: contextOf(vector),
            envelopeJson: jsonEncode(envelope),
          ),
  );

  /// A scope copy is sealed from its parts; the core computes the recipient fingerprint.
  dynamic sealInput(Map<String, dynamic> vector) {
    final document = vector['document'] as Map<String, dynamic>;
    if (vector['purpose'] != 'mcpGrantScope') return document;
    final recipient = document['recipient'] as Map<String, dynamic>;
    return {
      'scope': {
        'kind': document['kind'],
        if (document['tools'] != null) 'tools': document['tools'],
      },
      'recipient': {
        'agentId': recipient['agentId'],
        'agentAccessEpoch': recipient['agentAccessEpoch'],
        'agentKeyVersion': recipient['agentKeyVersion'],
        'keySuiteId': 'palladin-xwing-v1',
        'publicKey': fixture['keys']['agentEncryption']['publicKey'],
      },
      'expiresAt': document['expiresAt'],
      'stateKeyVersion': document['stateKeyVersion'],
    };
  }

  group('objects', () {
    for (final vector in vectors(fixture['objects']['positive'])) {
      test('opens and seals ${vector['name']}', () {
        expect(open(vector, vector['envelope']), vector['document']);
        // A copy after revision 1 comes only from the package producer.
        if (vector['purpose'] == 'mcpGrantScope' &&
            vector['context']['revision'] != '1') {
          expect(
            () => mcpSealObject(
              kind: 'mcpGrantScope',
              key: keyOf(vector),
              contextJson: contextOf(vector),
              documentJson: jsonEncode(sealInput(vector)),
            ),
            throwsCrypto('cryptographic envelope descriptor is invalid'),
          );
          return;
        }
        final sealed = jsonDecode(
          mcpSealObject(
            kind: vector['purpose'] as String,
            key: keyOf(vector),
            contextJson: contextOf(vector),
            documentJson: jsonEncode(sealInput(vector)),
          ),
        );
        expect(sealed['descriptor'], vector['envelope']['descriptor']);
        expect(open(vector, sealed), vector['document']);
      });
    }
    for (final vector in vectors(fixture['objects']['negative'])) {
      test('rejects ${vector['name']}', () {
        expect(
          () => open(vector, vector['envelope']),
          throwsA(
            isA<PalladinCryptoException>().having(
              (error) => error.message,
              'message',
              isIn(stageErrors[vector['stage']]!),
            ),
          ),
        );
      });
    }
    test('refuses a token state text with a repeated or broken field', () {
      final vector = vectors(fixture['objects']['positive'])
          .firstWhere((vector) => vector['purpose'] == 'mcpTokenState');
      final text = jsonEncode(sealInput(vector));
      for (final refused in [
        '{"schema":"repeated",${text.substring(1)}',
        text.substring(0, text.length - 1),
      ]) {
        expect(
          () => mcpSealObject(
            kind: 'mcpTokenState',
            key: stateKey,
            contextJson: contextOf(vector),
            documentJson: refused,
          ),
          throwsA(isA<PalladinCryptoException>()),
        );
      }
    });
  });

  test('opens a catalog on a worker thread with the same result', () async {
    final catalog = vectors(
      fixture['objects']['positive'],
    ).firstWhere((vector) => vector['name'] == 'approved-catalog');
    final opened = await mcpOpenObjectAsync(
      kind: 'mcpCatalog',
      key: catalogKey,
      contextJson: contextOf(catalog),
      envelopeJson: jsonEncode(catalog['envelope']),
    );
    expect(jsonDecode(opened), catalog['document']);
    final approved = await mcpOpenApprovedCatalogAsync(
      key: catalogKey,
      contextJson: contextOf(catalog),
      envelopeJson: jsonEncode(catalog['envelope']),
    );
    expect(jsonDecode(approved), catalog['document']);
    await expectLater(
      mcpOpenObjectAsync(
        kind: 'mcpCatalog',
        key: stateKey,
        contextJson: contextOf(catalog),
        envelopeJson: jsonEncode(catalog['envelope']),
      ),
      throwsA(isA<PalladinCryptoException>()),
    );
    // Only a catalog or a proposal is large enough to leave the UI isolate.
    for (final vector in vectors(fixture['objects']['positive'])) {
      if ((vector['purpose'] as String).startsWith('mcpCatalog')) continue;
      await expectLater(
        mcpOpenObjectAsync(
          kind: vector['purpose'] as String,
          key: keyOf(vector),
          contextJson: contextOf(vector),
          envelopeJson: jsonEncode(vector['envelope']),
        ),
        throwsCrypto('Invalid MCP input kind'),
        reason: vector['name'] as String,
      );
    }
  });

  test('a new revision keeps the keys or rotates the state key once', () {
    String key(int byte) =>
        base64Url.encode(List.filled(32, byte)).replaceAll('=', '');
    List<int> encoded(int version, int state, int policy, [int catalog = 7]) {
      final secret = jsonDecode(jsonEncode(secrets['oauth']));
      secret['content']['stateKey'] = {'version': version, 'value': key(state)};
      secret['content']['policyKey'] = {'value': key(policy)};
      secret['content']['catalogKey'] = {'value': key(catalog)};
      return utf8.encode(jsonEncode(secret));
    }

    final previous = encoded(2, 1, 2);
    final cases = <(String, List<int>, bool)>[
      ('unchanged keys', encoded(2, 1, 2), true),
      ('rotation to the next version', encoded(3, 3, 4), true),
      ('two versions ahead', encoded(4, 3, 4), false),
      ('same version, another state key', encoded(2, 3, 2), false),
      ('rotation with the old state key', encoded(3, 1, 4), false),
      ('rotation with the old policy key', encoded(3, 3, 2), false),
      ('another catalog key', encoded(2, 1, 2, 9), false),
      ('rotation with another catalog key', encoded(3, 3, 4, 9), false),
      ('lower version', encoded(1, 3, 4), false),
      ('another policy key without rotation', encoded(2, 1, 5), false),
      // A rotation draws two fresh keys, unlike each other and every old key.
      ('rotation to two equal new keys', encoded(3, 3, 3), false),
      ('rotation to the old policy key as state key', encoded(3, 2, 4), false),
      ('rotation to the old state key as policy key', encoded(3, 3, 1), false),
      ('rotation to the catalog key as state key', encoded(3, 7, 4), false),
      ('rotation to the catalog key as policy key', encoded(3, 3, 7), false),
    ];
    for (final (name, next, accepted) in cases) {
      void check() =>
          mcpCheckMemberSecretSuccessor(previous: previous, next: next);
      if (accepted) {
        check();
      } else {
        expect(check, throwsCrypto('mcp-keys-changed'), reason: name);
      }
    }
  });

  test('generates independent keys and refuses another key role', () {
    final generated = jsonDecode(mcpGenerateKeys());
    expect(generated['stateKey']['version'], 1);
    final values = {
      for (final name in ['stateKey', 'catalogKey', 'policyKey'])
        generated[name]['value'],
    };
    expect(values, hasLength(3));
    expect(
      () => mcpToolRef(catalogKey: stateKey, scopeJson: scope, name: 'a'),
      throwsCrypto('key-kind'),
    );
    expect(
      () => mcpKeyFromValue(
        kind: 'vault-key',
        value: generated['stateKey']['value'] as String,
      ),
      throwsCrypto('key-kind'),
    );
  });

  test('matches the references, the classification and the tool scopes', () {
    final references = fixture['references'];
    for (final vector in vectors(references['toolRefs'])) {
      expect(
        mcpToolRef(
          catalogKey: catalogKey,
          scopeJson: scope,
          name: vector['name'] as String,
        ),
        vector['toolRef'],
      );
    }
    for (final vector in vectors(references['toolDigests'])) {
      expect(
        mcpToolDigest(
          catalogKey: catalogKey,
          scopeJson: scope,
          toolJson: jsonEncode(vector['tool']),
        ),
        vector['toolDigest'],
      );
    }
    for (final vector in vectors(references['catalogRefs'])) {
      expect(
        mcpCatalogRef(
          catalogKey: catalogKey,
          scopeJson: scope,
          toolsJson: jsonEncode(vector['tools']),
        ),
        vector['catalogRef'],
      );
    }
    for (final vector in vectors(fixture['classification'])) {
      expect(
        mcpToolAccess(
          annotationsJson: jsonEncode(vector['annotations']),
          classification: vector['classification'] as String?,
        ),
        vector['access'],
      );
    }
    for (final vector in vectors(fixture['classificationNegative'])) {
      expect(
        () => mcpToolAccess(
          annotationsJson: vector['annotations'] as String,
          classification: vector['classification'] as String?,
        ),
        throwsCrypto(),
        reason: vector['name'] as String,
      );
    }
    for (final vector in vectors(fixture['changeCases'])) {
      expect(
        mcpToolChanged(
          storedJson: jsonEncode(vector['stored']),
          listedJson: jsonEncode(vector['definition']),
        ),
        vector['changed'],
        reason: vector['name'] as String,
      );
    }
    final approved = vectors(
      fixture['objects']['positive'],
    ).firstWhere((vector) => vector['name'] == 'approved-catalog');
    expect(
      mcpApprovedToolsDigest(
        toolsJson: jsonEncode(approved['document']['tools']),
      ),
      approved['approved']['toolsDigest'],
    );
    for (final vector in vectors(fixture['scopeCases'])) {
      expect(
        mcpScopeIncludes(
          scopeJson: jsonEncode(vector['scope']),
          tool: vector['tool'] as String,
          access: vector['access'] as String,
        ),
        vector['included'],
      );
    }
  });

  test('reduces a catalog exactly as every other client', () {
    String reduce(dynamic listed, int maxBytes) =>
        mcpReduceCatalog(listedJson: jsonEncode(listed), maxBytes: maxBytes);
    final reductions = fixture['reductions'];
    final inputs = reductions['inputs'] as Map<String, dynamic>;
    for (final vector in vectors(reductions['positive'])) {
      expect(
        jsonDecode(reduce(inputs[vector['input']], vector['maxBytes'] as int)),
        vector['tools'],
        reason: vector['name'] as String,
      );
    }
    for (final vector in vectors(reductions['negative'])) {
      final code = vector['code'] as String;
      expect(
        () => reduce(inputs[vector['input']], vector['maxBytes'] as int),
        throwsCrypto(code == 'payload' ? null : code),
        reason: vector['name'] as String,
      );
    }
    expect(() => reduce(inputs['empty'], -1), throwsCrypto());
  });

  final lists = readVector('protocol/mcp-access/v1/tools-list.json');
  for (final vector in vectors(lists['cases'])) {
    test('lists the tools of ${vector['name']}', () {
      final fill = vector['fill'];
      final messages = [
        for (final message in (vector['messages'] as List).cast<String>())
          if (fill == null)
            message
          else
            message.replaceAll(
              fill['marker'] as String,
              (fill['text'] as String) * (fill['count'] as int),
            ),
      ];
      String list() => mcpListTools(messages: messages);
      if (vector['error'] != null) {
        final limit = vector['error'] == 'mcp-catalog-too-large';
        expect(
          list,
          throwsCrypto(
            limit
                ? 'mcp-catalog-too-large'
                : 'cryptographic input does not match its declared profile',
          ),
        );
        return;
      }
      final listed = jsonDecode(list());
      final expected = vector['expected'];
      final tools = listed['tools'] as List;
      expect(listed['skippedToolCount'], expected['skippedToolCount']);
      if (expected['tools'] != null) expect(tools, expected['tools']);
      if (expected['toolNames'] != null) {
        expect([for (final tool in tools) tool['name']], expected['toolNames']);
      } else {
        expect(tools, hasLength(expected['toolCount'] as int));
      }
    });
  }

  test('names the origin of a server in one way', () {
    for (final vector in vectors(fixture['serverOrigins'])) {
      String origin() => mcpServerOrigin(url: vector['url'] as String);
      if (vector['origin'] == null) {
        expect(origin, throwsCrypto());
      } else {
        expect(origin(), vector['origin']);
      }
    }
  });

  group('package', () {
    final vaultSigning =
        fixture['keys']['vaultSigning'] as Map<String, dynamic>;
    final agent = fixture['keys']['agentEncryption'];
    SecretKeyHandle signingKey(String name) => importKeyBytes(
      kindName: 'signing-private-key',
      bytes: hex(vaultSigning[name]['privateKeyHex'] as String),
    );
    final input = {
      'organizationId': ids['organizationId'],
      'vaultId': ids['vaultId'],
      'entryId': ids['entryId'],
      'mcpRevision': '3',
      'packageRevision': '1',
      'keyEntry': {'entryId': ids['keyEntryId'], 'entryRevision': '5'},
      'grantId': ids['grantId'],
      'agentId': ids['agentId'],
      'agentAccessEpoch': 2,
      'recipientKeySuiteId': 'palladin-xwing-v1',
      'recipientAgentKeyVersion': 2,
      'vaultSigningPublication': vaultSigning['current']['publication'],
      'basis': {
        'kind': 'newDecision',
        'scope': {'kind': 'readWrite'},
      },
    };
    final memberSecret = utf8.encode(jsonEncode(secrets['header']));
    final keySecret = utf8.encode(jsonEncode(secrets['key']));
    final recipient = b64url(agent['publicKey'] as String);
    String seal(
      Map<String, dynamic> request, {
      bool withKey = true,
      String signer = 'current',
    }) => mcpSealAccessPackage(
      inputJson: jsonEncode(request),
      memberSecret: memberSecret,
      keyMemberSecret: withKey ? keySecret : null,
      recipientPublicKey: recipient,
      vaultSigningPrivateKey: signingKey(signer),
    );

    /// The members' copy at package revision 1, sealed with the Vault key as a member writes it.
    Map<String, dynamic> sealedCopy({
      String? agentId,
      int stateKeyVersion = 1,
      String packageRevision = '1',
    }) {
      final copy = vectors(fixture['reseals']).first['copy'];
      final recipient = copy['recipient'] as Map<String, dynamic>;
      return jsonDecode(
        mcpSealObject(
          kind: 'mcpGrantScope',
          key: vaultKey,
          contextJson: jsonEncode({
            'organizationId': ids['organizationId'],
            'vaultId': ids['vaultId'],
            'entryId': ids['entryId'],
            'grantId': ids['grantId'],
            'packageRevision': packageRevision,
            'vaultKeyVersion': fixture['keys']['vaultKeyVersion'],
          }),
          documentJson: jsonEncode({
            'scope': {'kind': copy['kind'], 'tools': copy['tools']},
            'recipient': {
              'agentId': agentId ?? recipient['agentId'],
              'agentAccessEpoch': recipient['agentAccessEpoch'],
              'agentKeyVersion': recipient['agentKeyVersion'],
              'keySuiteId': 'palladin-xwing-v1',
              'publicKey': agent['publicKey'],
            },
            'expiresAt': copy['expiresAt'],
            'stateKeyVersion': stateKeyVersion,
          }),
        ),
      );
    }

    Map<String, dynamic> basis(
      String kind,
      Map<String, dynamic> copy, {
      int? vaultKeyVersion,
    }) => {
      'kind': kind,
      'copy': copy,
      'vaultKeyVersion': vaultKeyVersion ?? fixture['keys']['vaultKeyVersion'],
      'now': '2026-12-17T12:00:00Z',
    };

    String reseal(
      Map<String, dynamic> request, {
      List<int>? member,
      List<int>? previous,
      String signer = 'current',
    }) => mcpResealAccessPackage(
      inputJson: jsonEncode(request),
      memberSecret: member ?? memberSecret,
      keyMemberSecret: keySecret,
      recipientPublicKey: recipient,
      vaultSigningPrivateKey: signingKey(signer),
      vaultKey: vaultKey,
      previousMemberSecret: previous == null
          ? null
          : Uint8List.fromList(previous),
    );

    test('lets a test open a package as its Agent', () {
      final vector = vectors(
        fixture['packages']['positive'],
      ).firstWhere((vector) => vector['name'] == 'header-read-write');
      final expected = Map<String, dynamic>.of(vector['expected']);
      expected['vaultSigningPublication'] =
          vaultSigning[expected.remove('vaultSigningKey')]['publication'];
      final opened = mcpOpenAccessPackage(
        packageJson: jsonEncode(vector['package']),
        agentPrivateKey: hex(agent['privateKeyHex'] as String),
        expectedJson: jsonEncode(expected),
      );
      expect(jsonDecode(opened), vector['payload']);
    });

    test('reseals only from an encrypted copy for the same recipient', () {
      final next = {...input, 'packageRevision': '2'};
      final copy = sealedCopy();
      final sealed = jsonDecode(
        reseal({...next, 'basis': basis('openedScope', copy)}),
      );
      expect(sealed['package']['packageRevision'], '2');
      expect(sealed['memberScope'], isNotNull);
      final edited = {
        ...copy,
        'encodedSuitePayload':
            '${(copy['encodedSuitePayload'] as String).substring(0, 40)}AAAA${(copy['encodedSuitePayload'] as String).substring(44)}',
      };
      expect(
        () => reseal({...next, 'basis': basis('openedScope', edited)}),
        throwsCrypto('cryptographic authentication failed'),
      );
      expect(
        () => reseal({
          ...next,
          'basis': basis('openedScope', sealedCopy(agentId: ids['otherId'])),
        }),
        throwsCrypto('mcp-recipient-changed'),
      );
      expect(
        () => reseal({
          ...next,
          'basis': basis('openedScope', sealedCopy(stateKeyVersion: 2)),
        }),
        throwsCrypto('cryptographic envelope descriptor is invalid'),
      );
      // The copy of one grant never reseals another grant of the same Entry and Agent.
      expect(
        () => reseal({
          ...next,
          'grantId': ids['otherId'],
          'basis': basis('openedScope', copy),
        }),
        throwsCrypto('cryptographic envelope descriptor is invalid'),
      );
      // Only a new decision writes a copy directly, at package revision 1.
      expect(
        () => sealedCopy(packageRevision: '2'),
        throwsCrypto('cryptographic envelope descriptor is invalid'),
      );
      expect(
        () => seal({...input, 'packageRevision': '2'}),
        throwsCrypto('cryptographic envelope descriptor is invalid'),
      );
    });

    test('takes a scope only with a member decision', () {
      final next = {...input, 'packageRevision': '2'};
      const scope = {'kind': 'readOnly'};
      final opened = basis('openedScope', sealedCopy());
      for (final (request, previous) in [
        ({...next, 'basis': {...opened, 'scope': scope}}, null),
        (
          {
            ...next,
            'basis': {...basis('rotatedScope', sealedCopy()), 'scope': scope},
          },
          memberSecret,
        ),
        ({...next, 'basis': opened, 'scope': scope}, null),
        ({...next, 'basis': basis('scopeChange', sealedCopy())}, null),
      ]) {
        expect(
          () => reseal(request, previous: previous),
          throwsCrypto('Invalid MCP input scope'),
        );
      }
    });

    test('reseals in a state key rotation only from the replaced revision', () {
      String key(int byte) =>
          base64Url.encode(List.filled(32, byte)).replaceAll('=', '');
      final next = jsonDecode(jsonEncode(secrets['header']));
      next['content']['stateKey'] = {'version': 2, 'value': key(3)};
      next['content']['policyKey'] = {'value': key(4)};
      final member = utf8.encode(jsonEncode(next));
      final request = {...input, 'packageRevision': '2'};
      final rotation = basis('rotatedScope', sealedCopy());
      expect(
        jsonDecode(
          reseal(
            {...request, 'basis': rotation},
            member: member,
            previous: memberSecret,
          ),
        )['package']['packageRevision'],
        '2',
      );
      expect(
        () => reseal({...request, 'basis': rotation}, member: member),
        throwsCrypto('Invalid MCP input previousMemberSecret'),
      );
      expect(
        () => reseal({
          ...request,
          'basis': basis('openedScope', sealedCopy()),
        }, member: member),
        throwsCrypto('cryptographic envelope descriptor is invalid'),
      );
    });

    test('seals a package, its next revision and one after a key rotation', () {
      final sealed = jsonDecode(seal(input))['package'];
      final vector = vectors(
        fixture['packages']['positive'],
      ).firstWhere((vector) => vector['name'] == 'header-read-write');
      const random = ['encodedPackageCiphertext', 'producerSignature'];
      Map<String, dynamic> stable(dynamic package) => {
        for (final entry in (package as Map<String, dynamic>).entries)
          if (!random.contains(entry.key)) entry.key: entry.value,
      };
      expect(stable(sealed), stable(vector['package']));

      // A plain reseal keeps the copy's scope; only a scope change names another one.
      final kept = jsonDecode(
        reseal({
          ...input,
          'packageRevision': '2',
          'basis': basis('openedScope', sealedCopy()),
        }),
      )['package'];
      expect(kept['scopeKind'], vectors(fixture['reseals']).first['copy']['kind']);
      final next = jsonDecode(
        reseal({
          ...input,
          'packageRevision': '2',
          'basis': {
            ...basis('scopeChange', sealedCopy()),
            'scope': {'kind': 'readOnly'},
          },
        }),
      )['package'];
      expect(next['packageRevision'], '2');
      expect(next['scopeKind'], 'readOnly');

      final anew = jsonDecode(
        reseal({
          ...input,
          'packageRevision': '2',
          'vaultSigningPublication': vaultSigning['rotated']['publication'],
          'basis': basis('openedScope', sealedCopy()),
        }, signer: 'rotated'),
      )['package'];
      expect(anew['vaultSigningKeyVersion'], 4);
    });

    test('refuses a missing Key Entry and names a needed migration', () {
      expect(
        () => seal({...input}..remove('keyEntry'), withKey: false),
        throwsCrypto(),
      );
      expect(
        () => seal({
          ...input,
          'vaultSigningPublication': {
            'signatureSuiteId': 'palladin-ed25519-v1',
            'keyKind': 3,
            'keyVersion': 3,
            'publicKey': 'A' * 43,
          },
        }),
        throwsCrypto('vault-signing-key-migration-required'),
      );
    });
  });

  test('opens an access reason only for the request it was signed for', () {
    const suite = 'palladin-xwing-v1';
    final vaultKey = SecretKeyHandle.generate(kindName: 'vault-key');
    final message = generateAgentMessageKeyPair(suiteId: suite);
    final vaultScope = {
      'organizationId': ids['organizationId'],
      'vaultId': ids['vaultId'],
    };
    final request = {
      ...vaultScope,
      'entryId': ids['entryId'],
      'grantId': ids['grantId'],
      'agentId': ids['agentId'],
    };
    final privateEnvelope = jsonDecode(
      sealVaultDerivedKey(
        vaultKey: vaultKey,
        descriptorJson: jsonEncode({
          'protocolVersion': 2,
          'cryptoSuiteId': 'palladin-vault-xchacha-v1',
          'purpose': 3,
          'scope': vaultScope,
          'resourceRevision': '1',
          'keyVersion': 4,
          'memberKeyGeneration': 1,
          'binding': {'wrappingVaultKeyVersion': 1},
        }),
        key: message.takePrivateKey(),
      ),
    );
    final mcpScope = {
      'kind': 'selected',
      'tools': ['delete_all', 'query-run'],
    };
    final sealed = jsonDecode(
      mcpSealAccessReason(
        reason: 'Synthetic reason',
        scopeJson: jsonEncode(mcpScope),
        contextJson: jsonEncode({
          ...request,
          'memberKeyGeneration': 1,
          'agentMessageKeyVersion': 4,
        }),
        vaultMessagePublicKey: message.publicKey,
      ),
    );
    dynamic open([
      Map<String, dynamic> expected = const {},
      Map<String, dynamic> envelope = const {},
    ]) => jsonDecode(
      mcpOpenAccessReason(
        envelopeJson: jsonEncode({...sealed['envelope'] as Map, ...envelope}),
        privateKeysJson: jsonEncode([privateEnvelope]),
        vaultKey: vaultKey,
        agentSigningJson: jsonEncode({'current': sealed['agentSigningKey']}),
        expectedJson: jsonEncode({
          ...request,
          'vaultAgentMessageKeySuiteId': suite,
          ...expected,
        }),
      ),
    );
    expect(open(), {'reason': 'Synthetic reason', 'mcpScope': mcpScope});
    for (final field in ['organizationId', 'entryId', 'grantId', 'agentId']) {
      expect(() => open({field: ids['otherId']}), throwsCrypto());
    }
    final signature = sealed['envelope']['agentSignature'] as String;
    expect(
      () => open(const {}, {
        'agentSignature':
            '${signature[0] == 'A' ? 'B' : 'A'}${signature.substring(1)}',
      }),
      throwsCrypto('verification-failed'),
    );
  });

  test('opens MCP call details only for their audit row', () {
    const suite = 'palladin-xwing-v1';
    const eventId = '0194b2c8-7a1e-7c3d-9e2f-0a1b2c3d4e5f';
    const toolRef = 'AAECAwQFBgcICQoLDA0ODw';
    final vaultKey = SecretKeyHandle.generate(kindName: 'vault-key');
    final message = generateAgentMessageKeyPair(suiteId: suite);
    final vaultScope = {
      'organizationId': ids['organizationId'],
      'vaultId': ids['vaultId'],
    };
    final row = {
      ...vaultScope,
      'entryId': ids['entryId'],
      'grantId': ids['grantId'],
      'agentId': ids['agentId'],
      'eventId': eventId,
      'toolRef': toolRef,
    };
    final privateEnvelope = jsonDecode(
      sealVaultDerivedKey(
        vaultKey: vaultKey,
        descriptorJson: jsonEncode({
          'protocolVersion': 2,
          'cryptoSuiteId': 'palladin-vault-xchacha-v1',
          'purpose': 3,
          'scope': vaultScope,
          'resourceRevision': '1',
          'keyVersion': 4,
          'memberKeyGeneration': 1,
          'binding': {'wrappingVaultKeyVersion': 1},
        }),
        key: message.takePrivateKey(),
      ),
    );
    final arguments = {'command': 'posthog query run'};
    final sealed = jsonDecode(
      mcpSealCallDetails(
        tool: 'exec',
        argumentsJson: jsonEncode(arguments),
        contextJson: jsonEncode({
          ...row,
          'memberKeyGeneration': 1,
          'agentMessageKeyVersion': 4,
        }),
        vaultMessagePublicKey: message.publicKey,
      ),
    );
    dynamic open([Map<String, dynamic> expected = const {}]) => jsonDecode(
      mcpOpenCallDetails(
        envelopeJson: jsonEncode(sealed['envelope']),
        privateKeysJson: jsonEncode([privateEnvelope]),
        vaultKey: vaultKey,
        agentSigningKeyJson: jsonEncode(sealed['agentSigningKey']),
        expectedJson: jsonEncode({
          ...row,
          'vaultAgentMessageKeySuiteId': suite,
          ...expected,
        }),
      ),
    );
    expect(open(), {'arguments': arguments, 'tool': 'exec', 'truncated': false});
    for (final field in ['entryId', 'grantId', 'agentId', 'eventId']) {
      expect(() => open({field: ids['otherId']}), throwsCrypto());
    }
    expect(() => open({'toolRef': 'DwAAAAAAAAAAAAAAAAAAAA'}), throwsCrypto());
  });

  test('opens every MCP proposal and refuses every negative one', () {
    final v3 = readVector('protocol/agent-submission/v3/fixture.json');
    final approver = v3['keys']['approverMessage'];
    final messageKey = importKeyBytes(
      kindName: 'approver-message-private-key',
      bytes: hex(approver['privateKeyHex'] as String),
    );
    String open(dynamic submission, dynamic expected) =>
        openSubmissionAsApprover(
          submissionJson: jsonEncode(submission),
          authorityJson: jsonEncode({
            'organizationId': expected['organizationId'],
            'submissionId': expected['submissionId'],
            'agentId': expected['agentId'],
            'agentSigningKey': v3['keys']['agentSigning']['publication'],
          }),
          approverJson: jsonEncode({
            'keyVersion': approver['keyVersion'],
            'messageKeyFingerprint': approver['fingerprint'],
            'messageKeySuiteId': approver['suiteId'],
          }),
          messagePublicKey: b64url(approver['publicKey'] as String),
          messagePrivateKey: messageKey,
        );
    for (final vector in vectors(v3['positive'])) {
      expect(
        jsonDecode(open(vector['submission'], vector['submission'])),
        vector['payload'],
      );
    }
    for (final vector in vectors(v3['negative'])) {
      final submission = {...vector['submission'] as Map<String, dynamic>};
      if (vector['fill'] case final Map<String, dynamic> fill) {
        submission[fill['field'] as String] =
            (fill['text'] as String) * (fill['count'] as int);
      }
      expect(
        () => open(submission, vector['expected']),
        throwsCrypto(vector['code'] as String),
        reason: vector['name'] as String,
      );
    }
  });
}
