import 'package:flutter/widgets.dart';
import 'package:palladin_crypto/palladin_crypto.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await PalladinCrypto.init();
  final publicKey = mldsa65PublicKey(seed: List<int>.filled(32, 7));
  runApp(
    Directionality(
      textDirection: TextDirection.ltr,
      child: Center(child: Text('ML-DSA-65 public key: ${publicKey.length}')),
    ),
  );
}
