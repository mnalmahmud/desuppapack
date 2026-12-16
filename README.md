# desuppapack

[![Latest release](https://img.shields.io/github/v/release/mnalmahmud/desuppapack)](https://github.com/mnalmahmud/desuppapack/releases/latest)

desuppapack extracts Superpack archives from Android APKs, split APKs
and bundles on Linux. It also opens standalone Superpack archives.

Superpack is an archive format Meta uses to reduce app size. Unzipping
an APK can leave DEX files and native libraries packed inside archives
such as `assets/lib/libs.spk.xz`. desuppapack runs the app's own decoder
in a sandboxed process to recover the original files without installing
or launching the app.

## Install

On x86_64 or ARM64 Linux, download and verify the [latest release](https://github.com/mnalmahmud/desuppapack/releases/latest).

```sh
(
  set -e
  name="desuppapack-$(uname -m)-linux-musl"
  url="https://github.com/mnalmahmud/desuppapack/releases/latest/download"
  curl -fLO "$url/$name.tar.gz"
  curl -fLO "$url/$name.tar.gz.sha256"
  sha256sum -c "$name.tar.gz.sha256"
  tar -xzf "$name.tar.gz"
  install -Dm755 "$name/desuppapack" "$HOME/.local/bin/desuppapack"
)
```

Make sure `~/.local/bin` is on your `PATH`.

## Usage

```sh
desuppapack app.apk
```

desuppapack finds the decoder and Superpack archives in the APK. It
writes only decoded entries to `app/` beside the input. For example, a
Facebook Lite APK containing `assets/lib/libs.spk.xz` can yield
`app/lib/libs/libbreakpad.so`.

| Input | Command |
| --- | --- |
| Base APK and architecture split | `desuppapack base.apk config.arm64_v8a.apk` |
| Bundle (`.apkm`, `.apks`, `.xapk`) | `desuppapack app.apkm -o extracted` |
| Raw archive (`.spo`, `.spk`, `.spk.xz`) | `desuppapack libs.spk.xz -d app.apk` |

Use `-o` to choose a new output directory. For split APKs, supply the
base and architecture split from the same release together.

For WhatsApp and WhatsApp Business, use the complete XAPK or supply
the base APK and matching architecture split together. desuppapack
supports their single-file v129 `.spo` language packs.

For a raw archive, place `libsuperpack-jni.so` or `libsuperpack.so`
beside it or use `-d` to select a decoder library, APK or bundle from
the same app and release.
Different apps can use different decoders even when the archive version
matches.

### List and select files

These options are available in builds from `main` after v0.1.0.

```sh
desuppapack --list app.apk
desuppapack app.apk --include lib/libs/libbreakpad.so
```

`--list` prints one relative path per line without creating an output
directory. Use the exact path with `--include` for each file you want.
If a path is missing, the command exits with an error and keeps any
files already extracted.

## Build from source

desuppapack builds as a single static executable for Linux on x86_64
and ARM64. The x86_64 build also supports ARM64 decoders through
experimental translation.

Install Git with SHA-256 support and [mise](https://mise.jdx.dev/), then run

```sh
git clone https://github.com/mnalmahmud/desuppapack.git
cd desuppapack
mise trust
mise install
mise run build
```

The build fetches pinned native dependencies into `vendor/` and writes
a release archive and SHA-256 checksum to `target/dist/`.

Run `mise run test` to test extraction locally. The same suite runs on
x86_64 and ARM64 in CI. It checks APKPure for the latest versions of
Facebook, Facebook Lite, Instagram, Instagram Lite, Messenger, Messenger
Kids, Meta Business Suite, Meta Ads Manager, WhatsApp and WhatsApp Business.
Downloads are cached locally. Release tags skip the live app tests.

## License

[MIT](LICENSE) © Muhtasham Nawr al-Mahmud
