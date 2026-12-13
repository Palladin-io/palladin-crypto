# Builds rust/crates/palladin-crypto-frb with cargokit and links it into the app.
Pod::Spec.new do |s|
  s.name             = 'palladin_crypto'
  s.version          = '0.18.0-rc.5'
  s.summary          = "Palladin's zero-knowledge client crypto core (Rust)."
  s.homepage         = 'https://github.com/Palladin-io/palladin-crypto'
  s.license          = { :type => 'Apache-2.0', :file => '../../../LICENSE' }
  s.author           = 'Palladin'
  s.module_name      = 'palladin_crypto'

  s.source           = { :path => '.' }
  s.source_files = 'Classes/**/*'
  s.dependency 'Flutter'
  s.platform = :ios, '13.0'
  s.swift_version = '5.0'

  s.script_phase = {
    :name => 'Build Rust library',
    # Arguments: crate directory relative to this podspec, Rust library name.
    :script => 'sh "$PODS_TARGET_SRCROOT/../cargokit/build_pod.sh" ../../../rust/crates/palladin-crypto-frb palladin_crypto_frb',
    :execution_position => :before_compile,
    :input_files => ['${BUILT_PRODUCTS_DIR}/cargokit_phony'],
    :output_files => ["${PODS_CONFIGURATION_BUILD_DIR}/palladin_crypto/libpalladin_crypto_frb.a"],
  }
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386',
    'OTHER_LDFLAGS' => '-force_load ${PODS_CONFIGURATION_BUILD_DIR}/palladin_crypto/libpalladin_crypto_frb.a',
  }
end
