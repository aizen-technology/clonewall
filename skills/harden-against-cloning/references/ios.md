# iOS (native, React Native, Flutter)

The attacker decrypts the IPA on a jailbroken device, loads the binary in Ghidra, IDA or Hopper, hooks it with Frida,
and captures traffic. App Store encryption does not survive a jailbroken device, and it never covered what ships
beside the binary: Info.plist, JS bundles, models and resources. REA itself has no FairPlay decryptor, so its reach
is concentrated there. Mac apps distributed outside the App Store have no FairPlay at all.

## Tier 1 — lasting

Same as backend.md: no valuable logic or secrets in the app; the server authorizes, trims and meters.

## Tier 2 — raises the cost

- **App Attest** (`DCAppAttestService`): generate a key, attest it once, sign assertions for sensitive requests, and
  **verify them on your server** (check the certificate chain to Apple's App Attest root, the app ID and the counter).
  Apple DTS warns a compromised app can simply skip the call, so treat a missing assertion as a risk signal. Fall back
  to DeviceCheck on old devices. Firebase App Check can wrap App Attest; never ship `AppCheckDebugProviderFactory`
  outside `#if DEBUG`.
- **No secrets in Info.plist or xcconfig.** Both end up as readable text in the bundle.
- **No inspectable WebViews in release:** set `isInspectable = true` only inside `#if DEBUG`.
- **App Transport Security on:** no `NSAllowsArbitraryLoads`; per-domain exceptions only where unavoidable.
- **Certificate pinning** for your API host (`NSPinnedDomains` in Info.plist on iOS 14+, or a URLSession delegate).
- **Keychain** for tokens, with an accessibility class like `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; never
  `UserDefaults` or plists.

## Tier 3 — buys time

- **Release builds use a distribution profile** (no `get-task-allow`), stripped symbols (`STRIP_INSTALLED_PRODUCT`,
  `DEPLOYMENT_POSTPROCESSING`), and dSYMs only in the crash reporter, never inside the `.app` or in git. Disabling Swift
  reflection metadata is a "heavy hammer" (Apple DTS) that breaks tooling; only consider it for specific modules.
- **Objective-C and Swift keep many class and selector names** in the binary. Avoid descriptive names for sensitive
  classes, or use an obfuscator (commercial: iXGuard, Appdome and others).
- **Jailbreak, debugger and hook detection** spread across the app, reporting to the server, degrading quietly.
- **Flutter:** `--obfuscate --split-debug-info`. **React Native:** keep logic and keys off the JS bundle.

## Checks

`npx -y clonewall scan <ios-project>` covers ATS, `get-task-allow`, App Attest presence and server verification,
plist and xcconfig secrets, inspectable WebViews and tokens in UserDefaults; `npx -y clonewall scan App.ipa` covers
what shipped beside the binary. Then run `strings` and
`class-dump` (or Hopper) on a release build and read what an agent would see.
