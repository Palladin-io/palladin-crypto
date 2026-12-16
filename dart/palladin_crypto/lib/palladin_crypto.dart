/// Palladin's zero-knowledge client crypto core (Rust), bound through
/// flutter_rust_bridge. Call [PalladinCrypto.init] once before any operation.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

import 'src/rust/frb_generated.dart';

export 'src/rust/api/account.dart';
export 'src/rust/api/asset.dart';
export 'src/rust/api/entry_share.dart';
export 'src/rust/api/error.dart';
export 'src/rust/api/handle.dart';
export 'src/rust/api/plaintext.dart';
export 'src/rust/api/identity.dart';
export 'src/rust/api/mcp.dart';
export 'src/rust/api/passkey.dart';
export 'src/rust/api/primitives.dart';
export 'src/rust/api/protocol.dart';
export 'src/rust/api/script.dart';
export 'src/rust/api/search.dart';
export 'src/rust/api/submission.dart';
export 'src/rust/api/transfer.dart';
export 'src/rust/api/vault.dart';

/// Loads the native core. Idempotent; concurrent callers share one load.
abstract final class PalladinCrypto {
  static Future<void>? _loading;

  /// Loads the library bundled with the app by cargokit.
  static Future<void> init() =>
      _loading ??= RustLib.init(externalLibrary: _bundledLibrary());

  /// On Apple platforms cargokit force-loads the static core into the pod's
  /// framework (or into the app binary when pods link statically); Android
  /// uses the default `libpalladin_crypto_frb.so`.
  static ExternalLibrary? _bundledLibrary() {
    if (!Platform.isIOS && !Platform.isMacOS) return null;
    try {
      return ExternalLibrary.open('palladin_crypto.framework/palladin_crypto');
    } on ArgumentError {
      return ExternalLibrary.process(iKnowHowToUseIt: true);
    }
  }

  /// Loads a host build of the core for `flutter test`: the path in
  /// `PALLADIN_CRYPTO_LIBRARY`, else this package's
  /// `rust/target/release` output of `cargo build --release -p palladin-crypto-frb`.
  static Future<void> initForHostTests() async {
    final configured = Platform.environment['PALLADIN_CRYPTO_LIBRARY'];
    final path = configured != null && configured.isNotEmpty
        ? configured
        : await _hostReleaseLibraryPath();
    await (_loading ??= RustLib.init(
      externalLibrary: ExternalLibrary.open(path),
    ));
  }

  /// `flutter test` runs from the consuming package root, whose
  /// `.dart_tool/package_config.json` locates this package's checkout.
  static Future<String> _hostReleaseLibraryPath() async {
    final config = File('.dart_tool/package_config.json').absolute;
    final packages =
        (jsonDecode(await config.readAsString()) as Map)['packages'] as List;
    final entry = packages.cast<Map>().firstWhere(
      (package) => package['name'] == 'palladin_crypto',
    );
    final rootUri = entry['rootUri'] as String;
    final root = config.uri.resolve(
      rootUri.endsWith('/') ? rootUri : '$rootUri/',
    );
    final name = switch (Platform.operatingSystem) {
      'macos' => 'libpalladin_crypto_frb.dylib',
      'windows' => 'palladin_crypto_frb.dll',
      _ => 'libpalladin_crypto_frb.so',
    };
    return root.resolve('../../rust/target/release/$name').toFilePath();
  }
}
