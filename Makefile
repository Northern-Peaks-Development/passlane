.PHONY: ios-framework ios-framework-tests yanked-check

# Build PasslaneCore.xcframework + the generated Swift module the iOS app
# consumes (passlane#45). Output lands in target/ios/ — see
# docs/features/ios-framework.md for prerequisites and consumer wiring.
# This is the library the app ships: the build maps the build machine's
# paths away and fails if the library still carries one, or if it holds an
# export of passlane-ffi's `computer-side` feature (passlane#212).
ios-framework:
	sh crates/passlane-ffi/build-ios.sh

# The same build with passlane-ffi's `computer-side` feature, into
# target/ios-tests/: the library the app's unit tests link, where they
# play the computer's side of a pairing. Never for an archive.
ios-framework-tests:
	sh crates/passlane-ffi/build-ios.sh --tests

# Fail on a version in Cargo.lock that crates.io has yanked (CI runs it).
yanked-check:
	python3 tests/yanked/check.py
