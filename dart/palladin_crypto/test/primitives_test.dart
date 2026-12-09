import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';
import 'package:palladin_crypto/test_vectors.dart';

import 'vectors.dart';

final Map<String, dynamic> _reference = readVector(
  'primitives/javascript-reference.json',
);

List<Map<String, dynamic>> _cases(String name) =>
    (_reference[name] as List).cast<Map<String, dynamic>>();

Matcher _throwsCrypto(String kind) => throwsA(
  isA<PalladinCryptoException>().having((error) => error.kind, 'kind', kind),
);

void main() {
  test('secretbox matches libsodium and rejects tampering', () {
    for (final vector in _cases('secretbox')) {
      final key = hex(vector['key']);
      final nonce = hex(vector['nonce']);
      final ciphertext = hex(vector['ciphertext']);
      expect(
        secretboxSeal(
          plaintext: hex(vector['message']),
          nonce: nonce,
          key: key,
        ),
        ciphertext,
      );
      expect(
        secretboxOpen(ciphertext: ciphertext, nonce: nonce, key: key),
        hex(vector['message']),
      );
      expect(
        () => secretboxOpen(
          ciphertext: tampered(ciphertext),
          nonce: nonce,
          key: key,
        ),
        _throwsCrypto('Error'),
      );
    }
  });

  test('XChaCha20-Poly1305 matches libsodium and binds the AAD', () {
    for (final vector in _cases('xchacha20poly1305')) {
      final key = hex(vector['key']);
      final nonce = hex(vector['nonce']);
      final aad = hex(vector['aad']);
      final ciphertext = hex(vector['ciphertext']);
      expect(
        xchachaSeal(
          plaintext: hex(vector['message']),
          aad: aad,
          nonce: nonce,
          key: key,
        ),
        ciphertext,
      );
      expect(
        xchachaOpen(ciphertext: ciphertext, aad: aad, nonce: nonce, key: key),
        hex(vector['message']),
      );
      expect(
        () => xchachaOpen(
          ciphertext: ciphertext,
          aad: Uint8List.fromList([...aad, 0]),
          nonce: nonce,
          key: key,
        ),
        _throwsCrypto('Error'),
      );
    }
  });

  test('sealed box opens libsodium output and round-trips', () {
    for (final vector in _cases('sealedBox')) {
      final publicKey = hex(vector['publicKey']);
      final privateKey = hex(vector['privateKey']);
      expect(
        boxSealOpen(
          sealed: hex(vector['sealed']),
          publicKey: publicKey,
          privateKey: privateKey,
        ),
        hex(vector['message']),
      );
      final resealed = boxSeal(
        plaintext: hex(vector['message']),
        recipientPublicKey: publicKey,
      );
      expect(
        boxSealOpen(
          sealed: resealed,
          publicKey: publicKey,
          privateKey: privateKey,
        ),
        hex(vector['message']),
      );
      expect(
        () => boxSealOpen(
          sealed: tampered(resealed, resealed.length - 1),
          publicKey: publicKey,
          privateKey: privateKey,
        ),
        _throwsCrypto('Error'),
      );
    }
  });

  test('X25519 base point, Ed25519, HKDF, SHA-256 and HMAC vectors', () {
    for (final vector in _cases('x25519')) {
      expect(
        scalarMultBase(privateKey: hex(vector['privateKey'])),
        hex(vector['publicKey']),
      );
    }
    for (final vector in _cases('ed25519')) {
      final pair = ed25519SeedKeypair(seed: hex(vector['seed']));
      expect(pair.publicKey, hex(vector['publicKey']));
      final signature = ed25519Sign(
        seed: hex(vector['seed']),
        message: hex(vector['message']),
      );
      expect(signature, hex(vector['signature']));
      expect(
        ed25519Verify(
          publicKey: pair.publicKey,
          message: hex(vector['message']),
          signature: signature,
        ),
        isTrue,
      );
      expect(
        ed25519Verify(
          publicKey: pair.publicKey,
          message: hex(vector['message']),
          signature: tampered(signature),
        ),
        isFalse,
      );
    }
    for (final vector in _cases('hkdfSha256')) {
      expect(
        hkdfSha256(
          ikm: hex(vector['ikm']),
          salt: hex(vector['salt']),
          info: hex(vector['info']),
          length: vector['length'],
        ),
        hex(vector['okm']),
      );
    }
    for (final vector in _cases('hash')) {
      expect(sha256(input: hex(vector['input'])), hex(vector['sha256']));
    }
    for (final vector in _cases('hmac')) {
      expect(
        hmacSha256(key: hex(vector['key']), message: hex(vector['message'])),
        hex(vector['sha256']),
      );
    }
  });

  test('X-Wing matches the reference and rejects a wrong key', () {
    for (final vector in _cases('xwing')) {
      final pair = xwingSeedKeypair(seed: hex(vector['seed']));
      expect(pair.publicKey, hex(vector['publicKey']));
      final encapsulated = xwingEncapsulateForVectors(
        publicKey: pair.publicKey,
        randomness: hex(vector['randomness']),
      );
      expect(encapsulated.ciphertext, hex(vector['ciphertext']));
      expect(encapsulated.sharedSecret, hex(vector['sharedSecret']));
      expect(
        xwingDecapsulate(
          ciphertext: encapsulated.ciphertext,
          seed: hex(vector['seed']),
        ),
        hex(vector['sharedSecret']),
      );
      expect(
        xwingDecapsulate(
          ciphertext: tampered(encapsulated.ciphertext),
          seed: hex(vector['seed']),
        ),
        isNot(hex(vector['sharedSecret'])),
      );
    }
  });

  test('Argon2id matches hash-wasm', () async {
    for (final vector in _cases('argon2id')) {
      expect(
        await argon2Id(
          password: hex(vector['password']),
          salt: hex(vector['salt']),
          memoryKib: vector['memoryKib'],
          iterations: vector['iterations'],
          parallelism: vector['parallelism'],
          outputBytes: hex(vector['output']).length,
        ),
        hex(vector['output']),
      );
    }
  });

  test('ML-DSA-65 matches AWS-LC and rejects a modified message', () {
    final cases = (readVector('mldsa65-aws-lc.json')['cases'] as List)
        .cast<Map<String, dynamic>>();
    for (final vector in cases) {
      final seed = hex(vector['seed']);
      final publicKey = mldsa65PublicKey(seed: seed);
      expect(publicKey, hex(vector['publicKey']));
      final message = hex(vector['message']);
      final context = hex(vector['context']);
      final signature = hex(vector['signature']);
      expect(
        mldsa65Verify(
          publicKey: publicKey,
          message: message,
          context: context,
          signature: signature,
        ),
        isTrue,
      );
      expect(
        mldsa65Verify(
          publicKey: publicKey,
          message: Uint8List.fromList([...message, 0]),
          context: context,
          signature: signature,
        ),
        isFalse,
      );
      final hedged = mldsa65Sign(
        seed: seed,
        message: message,
        context: context,
      );
      expect(
        mldsa65Verify(
          publicKey: publicKey,
          message: message,
          context: context,
          signature: hedged,
        ),
        isTrue,
      );
    }
  });

  test('random bytes and bounded integers', () {
    expect(randomBytes(length: 32), hasLength(32));
    expect(randomBytes(length: 32), isNot(randomBytes(length: 32)));
    for (var index = 0; index < 100; index++) {
      expect(randomBelow(bound: 7), inInclusiveRange(0, 6));
    }
  });
}
