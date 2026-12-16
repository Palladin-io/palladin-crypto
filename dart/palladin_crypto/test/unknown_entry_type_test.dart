import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

import 'vectors.dart';

void main() {
  final cases =
      (readVector('local/unknown-entry-type-v1/vectors.json')['cases'] as List)
          .cast<Map<String, dynamic>>();
  final fails = throwsA(isA<PalladinCryptoException>());

  for (final vector in cases) {
    test(vector['id'], () {
      final kind = vector['kind'] as String;
      final text = vector['plaintext'] as String;
      final expected = vector['expected'];
      String parse() => plaintextParse(
        kind: kind,
        bytes: Uint8List.fromList(utf8.encode(text)),
      );
      if (expected == null) {
        expect(parse, fails);
      } else {
        expect(jsonDecode(parse()), expected);
        expect(
          () => plaintextEncode(kind: kind, valueJson: jsonEncode(expected)),
          fails,
        );
      }
      expect(() => plaintextEncode(kind: kind, valueJson: text), fails);
    });
  }
}
