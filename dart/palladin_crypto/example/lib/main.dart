import 'package:flutter/widgets.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await PalladinCrypto.init();
  final publicKey = generateMemberKeyPair(
    suiteId: 'palladin-xwing-v1',
  ).publicKey;
  runApp(
    Directionality(
      textDirection: TextDirection.ltr,
      child: Center(child: Text('X-Wing public key: ${publicKey.length}')),
    ),
  );
}
