# Running the pkcs11pool tests

These tests sign with a real PKCS#11 token. Two tokens are used.

## SoftHSM2

The default, and what an ordinary run uses:

```sh
sudo apt-get install -y softhsm2
make -C .. test-pkcs11pool
```

The harness creates its own token directory under `t.TempDir()`, so it
leaves nothing behind and needs no system token.

## SoftHSMv3

A second token, because SoftHSM2 answers only for itself. It parses
`CK_EDDSA_PARAMS` and refuses a wrongly sized one, which is what makes the
Ed448 parameter provable rather than guessed (#73), and it carries
`CKM_ML_DSA` with `CKA_PARAMETER_SET` (#66).

Two Ed448 tests only mean something here. `TestATokenThatReadsTheParameter-
RefusesAWrongSizedOne` skips on SoftHSM2, which accepts a parameter of any
length without reading it. And a wrong `phFlag` would make the token sign
Ed448ph, which SoftHSM2 would neither notice nor produce differently — the
signing test checks its signature with `openssl`, not with the token that
made it, so the two can be told apart.

It is [AGPL-3.0](https://github.com/pqctoday/pqctoday-hsm/blob/main/LICENSE)
and is built from source as a test fixture: it is loaded by the test
process at run time and is not part of anything this module ships.

It needs OpenSSL 3.5, which distributions do not yet carry, so that is
built first:

```sh
OPENSSL_PREFIX=/opt/openssl-3.5
curl -fsSL --proto '=https' --proto-redir '=https' -o openssl.tar.gz \
  https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
echo "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  openssl.tar.gz" | sha256sum -c -
tar xzf openssl.tar.gz && cd openssl-3.5.10
./Configure --prefix="$OPENSSL_PREFIX" --openssldir="$OPENSSL_PREFIX/ssl" shared
make -j"$(nproc)" && make install_sw
```

Then the token itself. Only the module and the token tool are built;
Classic McEliece is on by default and wants a cargo toolchain that
nothing here uses:

```sh
git clone https://github.com/pqctoday/pqctoday-hsm --recurse-submodules
cd pqctoday-hsm && git checkout e9d3398e6b93b8fc36276a0932f763d31455bd73   # v0.33.0
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF \
  -DWITH_MCELIECE_RUST=OFF -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX"
cmake --build build --target softhsmv3 softhsm2-util -j"$(nproc)"
```

Run the suite against it:

```sh
export LD_LIBRARY_PATH="$OPENSSL_PREFIX/lib64:$OPENSSL_PREFIX/lib"
export PATH="$PWD/build/src/bin/util:$PATH"
export SOFTHSM2_MODULE="$PWD/build/src/lib/libsofthsmv3.so"
export PKCS11POOL_REQUIRE_TOKEN=1
cd /path/to/go-cryptoutil/pkcs11pool && go test -race ./...
```

`SOFTHSM2_MODULE` names the module to load and the module the token tool
initialises the token with, so both halves are the same library.

## PKCS11POOL_REQUIRE_TOKEN

Set it wherever a token is known to be present. Without it, a suite that
cannot find a token skips itself and the run is green; with it, the run
fails and says why. CI sets it in both token jobs.
