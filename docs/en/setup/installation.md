# Installation

## Pre-built binaries

Pre-built binaries can be found attached on each release, for Linux on both `x86_64` and `aarch64` architectures.

- [`pasion-aarch64-linux.tar.gz`](https://github.com/taidge/pasion/releases/latest/download/pasion-aarch64-linux.tar.gz)
- [`pasion-x86_64-linux.tar.gz`](https://github.com/taidge/pasion/releases/latest/download/pasion-x86_64-linux.tar.gz)

Each archive contains:

- the `pasion` binary
- assets needed for running the service, including:
  - `share/assets/`: the built frontend assets
  - `share/manifest.json`: the manifest for the frontend assets
  - `share/cedar/`: the Cedar policy files
  - `share/templates/`: the default templates
  - `share/translations/`: the default translations

The location of all these assets can be overridden in the [configuration file](./configuration.md).

---

Example shell commands to download and extract the `pasion` binary:

```sh
ARCH=x86_64 # or aarch64
OS=linux
VERSION=latest # or a specific version, like "v0.1.0"

# URL to the right archive
URL="https://github.com/taidge/pasion/releases/${VERSION}/download/pasion-${ARCH}-${OS}.tar.gz"

# Create a directory and extract the archive in it
mkdir -p /path/to/mas
curl -sL "$URL" | tar xzC /path/to/mas

# This should display the help message
/path/to/mas/pasion --help
```


## Using the Docker image

Multi-architecture (`linux/amd64`, `linux/arm64`) release images are published to [Docker Hub](https://hub.docker.com/r/meldry/pasion) and GHCR (`ghcr.io/meldry-com/pasion`) whenever a `v*` Git tag is pushed or a GitHub Release is published:

```sh
docker pull docker.io/meldry/pasion:1.8.0
```

For a stable release, use its version without the leading `v` (or `:latest` for the highest stable GitHub Release). `main` branch development snapshots (`edge`, `main`, and `sha-<7-character commit SHA>`) are published to GHCR only (`ghcr.io/meldry-com/pasion:edge`) and do not update `latest`.

The image can also be built from the source:

1. Get the source
   ```sh
   git clone https://github.com/taidge/pasion.git
   cd pasion
   ```
1. Build the image
   ```sh
   docker build -t mas .
   ```

## Building from the source

Building from the source requires:

- The latest stable [Rust toolchain](https://www.rust-lang.org/learn/get-started)
- [Node.js (18 and later)](https://nodejs.org/en/) and [npm](https://www.npmjs.com/get-npm)

1. Get the source
   ```sh
   git clone https://github.com/taidge/pasion.git
   cd pasion
   ```
1. Build the frontend
   ```sh
   cd frontend
   npm ci
   npm run build
   cd ..
   ```
   This will produce a `dist` directory containing the built frontend assets.
   This folder, along with the `dist/manifest.json` file, can be relocated, as long as the configuration file is updated accordingly.
1. Compile the CLI
   ```sh
   cargo build --release
   ```
1. Grab the built binary
   ```sh
   cp ./target/release/pasion ~/.local/bin # Copy the binary somewhere in $PATH
   pasion --help # Should display the help message
   ```

## Next steps

The service needs some configuration to work.
This includes random, private keys and secrets.
Follow the [configuration guide](./general.md) to configure the service.
