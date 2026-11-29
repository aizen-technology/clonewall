# Desktop (Electron, Tauri, .NET, native)

Desktop apps hand the attacker the whole program on disk, with no app store review in between.

## Electron

- **asar on, plus integrity.** asar is an archive, not encryption: `npx @electron/asar extract` opens it. Its value is
  integrity: with the `EnableEmbeddedAsarIntegrityValidation` and `OnlyLoadAppFromAsar` fuses, a modified archive
  won't load.
- **Flip the fuses** with `@electron/fuses` or the Forge `FusesPlugin`. Installing the plugin is not enough: Forge
  templates ship it, and every fuse you do not set stays at its default. clonewall checks each fuse in the config and,
  when you scan an installed app folder, reads the fuse wire compiled into the binary itself:
  - `RunAsNode: false`. Otherwise `ELECTRON_RUN_AS_NODE=1 ./YourApp` is a Node runtime with your app's permissions.
  - `EnableNodeOptionsEnvironmentVariable: false` and `EnableNodeCliInspectArguments: false`. Otherwise `--inspect`
    attaches a debugger to the main process.
  - `EnableEmbeddedAsarIntegrityValidation: true`, `OnlyLoadAppFromAsar: true`, `EnableCookieEncryption: true`,
    `GrantFileProtocolExtraPrivileges: false`.
  - No `app.commandLine.appendSwitch('remote-debugging-port')` or `inspect` in packaged builds: fuses cannot stop a
    debugging port your own code opens.
- **Renderer locked down:** `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`,
  no `allowRunningInsecureContent`, a narrow `contextBridge` API in the preload.
- **DevTools only in development:** guard `openDevTools()` with `!app.isPackaged`.
- **Keep valuable logic on a server.** Bytecode compilation (`bytenode`, V8 snapshots) slows reading but runs fine
  under a debugger. Code signing and notarization prove who shipped it; they do not hide it.

## Tauri

The Rust core is a native binary (Ghidra reads it); the frontend is web assets embedded in it and extractable. Keep
the capabilities minimal (no `$HOME/**` file scopes, no `shell:allow-execute` unless needed), set
`app.security.csp` (Tauri enforces a CSP only when configured), keep the `devtools` Cargo feature out of release, and
treat the frontend as web.md does.

## Single-executable bundles (Node SEA, Bun, Deno, pkg, PyInstaller)

All of them embed your code readable, and REA extracts each one. Node SEA stores the script as-is (`useCodeCache` only
speeds start-up). `bun build --compile --sourcemap` embeds the map. `deno compile --env-file` bakes the env values into
the binary in plain text. PyInstaller's `--key` encryption was removed in 6.0 and always shipped its key. Minify, ship
no maps, and keep secrets and valuable logic on a server.

## .NET

IL decompiles almost to source (ILSpy, dnSpy). Options, in order: move logic to a server; publish Native AOT (much
harder to read, still a native binary); an obfuscator (ConfuserEx forks, commercial ones). Strong-name signing is
integrity, not secrecy.

## Native (C, C++, Rust, Go, Swift)

Ghidra and IDA with an agent read stripped binaries well. Strip symbols in release, avoid descriptive exported names,
keep keys out of the binary, and use licence checks the server verifies rather than ones the binary decides alone.
Go binaries keep rich type and function metadata; `-ldflags="-s -w"` and `-trimpath` help a little (without
`-trimpath` the builder's file paths are embedded). Never ship `.pdb`, `.dSYM`, `.debug` or linker `.map` files beside
the release.

## Checks

`npx -y clonewall scan <project>` covers config; `npx -y clonewall scan <installed app folder>` or `scan app.asar`
covers what shipped, including the fuse wire, maps and secrets inside the asar and debug companions. For the rest, open your
own release build in the tools from threat-model.md and read what an agent would see.
