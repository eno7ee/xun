# XUN · 巽

[中文](README.zh-CN.md) · [Downloads](https://github.com/eno7ee/xun/releases) · [Desktop client](https://github.com/eno7ee/xun-desktop)

XUN is a Rust proxy core and command-line tool for VLESS and REALITY. It can validate configurations, explain route selection and report the status of a local instance. The [compatibility matrix](docs/06-compatibility.md) describes the supported subset of Xray functionality.

## Get started

Download the binary for Linux (x86-64 or ARM64), Windows (x86-64) or macOS (Apple silicon) and its `.sha256` file. Follow the [platform verification instructions](INSTALL.md) before running it. Rename the verified file to `xun` or `xun.exe` and put it on your PATH.

```sh
xun --version
xun -c config.json init
xun -c config.json validate
xun -c config.json doctor
xun -c config.json run
```

`init` is interactive. Skip it if you already have a configuration. `run` stays in the foreground; press Ctrl+C to stop it. Keep the generated file private. The keys and identities in `configs/` and the test certificates are public examples. Never reuse them for a deployment.

For containers, see [Compose configuration](docs/deploy/container.md). Pin the `ghcr.io/eno7ee/xun` image by version or digest.

## Build and test

Use rustup with the [pinned toolchain](rust-toolchain.toml), a native C toolchain, Python 3.11 or later and cargo-nextest.

```sh
cargo build --locked --release -p xray-bin
scripts/verify.sh --profile=fast
```

The binary is `target/release/xun`. See [Contributing](CONTRIBUTING.md) for integration prerequisites, [Security](SECURITY.md) for private reports and [MIT](LICENSE) for licensing.
