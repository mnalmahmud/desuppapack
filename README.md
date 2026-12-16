# desuppapack

desuppapack is a Linux command-line tool for **authorized vulnerability
research** on Meta apps and other Android apps that use Superpack.

Superpack is an archive format Meta uses to reduce app size. Unzipping
an APK can leave DEX files and native libraries packed inside archives
such as `assets/lib/libs.spk.xz`. desuppapack runs the app's own decoder
in a sandboxed process and extracts those files for analysis without
installing or launching the app.

Use desuppapack only on apps you have permission to assess and within
the scope of that authorization.

## Usage

```sh
./desuppapack app.apk
```

desuppapack finds the decoder and Superpack archives in the APK. It
writes only decoded entries to `app/` beside the input. For example, a
Facebook Lite APK containing `assets/lib/libs.spk.xz` can yield
`app/lib/libs/libbreakpad.so`.

| Input | Command |
| --- | --- |
| Base APK and architecture split | `./desuppapack base.apk config.arm64_v8a.apk` |
| Bundle (`.apkm`, `.apks`, `.xapk`) | `./desuppapack app.apkm -o extracted` |
| Raw archive (`.spo`, `.spk`, `.spk.xz`) | `./desuppapack libs.spk.xz -d app.apk` |

Use `-o` to choose a new output directory. For split APKs, supply the
base and architecture split from the same release together.

For a raw archive, place `libsuperpack-jni.so` beside it or use `-d` to
select a decoder library, APK or bundle from the same app and release.
Different apps can use different decoders even when the archive version
matches.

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

To run the test suite, use `mise run test`. It also downloads the latest
available Facebook Lite, Facebook and Instagram packages from APKPure
and runs each app's decoder. APKs and decoder libraries are excluded
from the repository and release archives.

## License

[MIT](LICENSE) © Muhtasham Nawr al-Mahmud
