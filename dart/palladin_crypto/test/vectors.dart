import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Reads a pinned vector file from the repository's `vectors/` directory.
dynamic readVector(String relativePath) =>
    jsonDecode(File('../../vectors/$relativePath').readAsStringSync());

Uint8List hex(String value) => Uint8List.fromList([
  for (var index = 0; index < value.length; index += 2)
    int.parse(value.substring(index, index + 2), radix: 16),
]);

Uint8List b64url(String value) => base64Url.decode(base64Url.normalize(value));

Uint8List tampered(Uint8List value, [int index = 0]) =>
    Uint8List.fromList(value)..[index] ^= 0x01;
