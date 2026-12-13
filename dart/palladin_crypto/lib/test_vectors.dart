/// Deterministic seals for reproducing shared vectors in tests. They work only when the host
/// test library was built with the `test-vectors` feature; production builds fail closed.
library;

export 'src/rust/api/test_vectors.dart';
