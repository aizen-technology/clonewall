# Android (native, React Native, Flutter)

The attacker pulls the APK over adb (REA's `pull_adb_package` takes whole split-APK sets), opens it in JADX, runs it
on a rooted device or emulator with Frida, and captures traffic with a user-installed CA. Assume all four. clonewall
can scan the APK itself: `npx -y clonewall scan app-release.apk`.

## Tier 1 — lasting

Same as backend.md: no valuable logic or secrets in the app; the server authorizes every object, trims payloads,
meters reads. An APK is a public download.

## Tier 2 — raises the cost

- **Play Integrity API**, requested for sensitive calls and **verified on your server** with `decodeIntegrityToken`.
  Never decode on the device: the credentials would ship with the app. Use standard requests with `setRequestHash`
  over the request you are protecting; without it Google says the token is "bound only to the device, but not to the
  specific request". Check `appIntegrity`, `deviceIntegrity` (since May 2025 hardware-backed; `MEETS_STRONG_INTEGRITY`
  needs a patch from the last year) and, where useful, `accountDetails` and `deviceRecall`.
- **Firebase App Check**, if you use Firebase: enforce it on the backend, use limited-use tokens for sensitive calls,
  and add `firebase-appcheck-debug` only as `debugImplementation`. A debug token in a release build passes enforcement
  from any script.
- **Trust only system CAs in release.** `<certificates src="user"/>` belongs inside `<debug-overrides>` (or
  `src/debug/`), which release builds ignore; anywhere else it lets a proxy read every call with no root.
- **Certificate pinning** for your API host: `network_security_config.xml` `<pin-set>` with at least one backup pin,
  or OkHttp `CertificatePinner`. Google warns an `expiration` lets pinning lapse after that date, so treat it as a
  tradeoff. Keep `overridePins` in debug only. Frida bypasses pinning in minutes; it stops casual capture.
- **No WebView debugging in release:** guard `setWebContentsDebuggingEnabled(true)` with `BuildConfig.DEBUG`.
- **Exported components** need `android:exported="false"` or a signature-level permission.
- **No cleartext:** remove `android:usesCleartextTraffic="true"` and `cleartextTrafficPermitted="true"`.
- **No backup of private data:** `android:allowBackup="false"` or narrow `dataExtractionRules`.

## Tier 3 — buys time

- **R8 on for release:** `isMinifyEnabled = true` (or AGP 9.3+ `optimization { enable = true }`) with resource
  shrinking. Full mode is the default since AGP 8.0; do not set `android.enableR8.fullMode=false`. Use
  `proguard-android-optimize.txt`, never `proguard-android.txt`. Keep app rules narrow: `-dontobfuscate` or
  `-keep class com.yourapp.** { *; }` undoes everything. AGP 9 ignores those globals in library consumer rules, so the
  app's own rules are the ones that count.
- **`mapping.txt` reverses obfuscation.** REA and JADX load it. Upload it to the crash reporter only; never put it in
  `assets/` or git.
- **Never ship `android:debuggable="true"`**; let the build type set it.
- **Flutter:** build release with both `--obfuscate` and `--split-debug-info=<dir>` (either alone does nothing); keep
  the `.symbols` out of `assets/` and git. It renames symbols only (enum names stay) and does not encrypt resources;
  blutter still recovers structure from `libapp.so`. Never pass secrets with `--dart-define`: they are constants in the
  binary.
- **React Native:** Hermes has been the default since 0.70 and JSC left core in 0.81, so a plain-text bundle means
  someone turned Hermes off. Hermes bytecode still decompiles (hermes-dec); keep logic on the server. `EXPO_PUBLIC_`
  values are plain text in the bundle. Ship no bundle source maps.
- **Unity:** build with IL2CPP; with Mono, `Assembly-CSharp.dll` decompiles straight to C#. Even with IL2CPP,
  `global-metadata.dat` gives Il2CppDumper and REA every type, method and string literal.
- **RASP / anti-tamper:** root, hook, emulator and repackaging detection. Open source: freeRASP (Talsec). Commercial:
  DexGuard (Guardsquare), Promon SHIELD, Appdome and others; none has published an independent evaluation against AI
  agents. Follow Quarkslab's advice: many small checks spread through the app, mixed into key material rather than
  `if` branches, and degrade quietly (wrong-but-plausible results, server flag) instead of crashing at one obvious
  spot. Report tamper signals to the server and act there.
- **Native code (NDK)** is harder to read than Kotlin, not impossible; Ghidra handles it. Use it for performance, not
  as a hiding place.

## Checks

`npx -y clonewall scan <android-project>` covers the configuration above; `npx -y clonewall scan app-release.apk`
covers what shipped (plain JS bundles, maps, mapping files, keys, models, Unity Mono code). Then open the release APK
in JADX yourself and read what an agent would see.
