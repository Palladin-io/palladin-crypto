import 'dart:async';

import 'package:palladin_crypto/palladin_crypto.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  await PalladinCrypto.initForHostTests();
  await testMain();
}
