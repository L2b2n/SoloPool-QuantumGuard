# Bitcoin Core adapter (EXPERIMENTAL, regtest only)

Design and rationale: [DESIGN.md](DESIGN.md).

| Path | Content |
|---|---|
| `patches/0001-sqg-p2mr-regtest.patch` | Bitcoin Core v32.1 patch: BIP-360-draft P2MR, `OP_CHECKSIGSQG`, buried deployment `sqg` (never on mainnet/testnet/signet) |
| `python/sqg_btc.py` | wallet side: P2MR / P2TR-fallback outputs, bech32m, control blocks, BIP-341/342 sighash with key_version, SQG signing via ctypes |
| `python/test_bip_vectors.py` | checks `sqg_btc.py` against the official BIP-341 and BIP-360 vectors |
| `functional/feature_sqg_p2mr.py` | Bitcoin Core functional test (real `bitcoind`, regtest) |

## Build and run

```sh
# 1. SQG shared library for the Python adapter
cmake -S . -B build -DSQG_BUILD_SHARED=ON && cmake --build build --target sqg_shared

# 2. Bitcoin Core v32.1 with the patch
git clone --depth 1 --branch v32.1 https://github.com/bitcoin/bitcoin.git
cd bitcoin
git apply ../SoloPool-QuantumGuard/adapters/bitcoin-core/patches/0001-sqg-p2mr-regtest.patch
sudo apt install libboost-dev libevent-dev libsqlite3-dev pkgconf
cmake -B build -DSQG_SOURCE_DIR=$PWD/../SoloPool-QuantumGuard -DBUILD_GUI=OFF -DENABLE_WALLET=OFF -DENABLE_IPC=OFF
cmake --build build -j$(nproc) --target bitcoind bitcoin-cli

# 3. Functional test
cp ../SoloPool-QuantumGuard/adapters/bitcoin-core/functional/feature_sqg_p2mr.py build/test/functional/
SQG_ADAPTER_PATH=$PWD/../SoloPool-QuantumGuard/adapters/bitcoin-core/python \
SQG_LIB=$PWD/../SoloPool-QuantumGuard/build/libsqg.so \
python3 build/test/functional/feature_sqg_p2mr.py

# BIP vector check for the wallet adapter (no node needed)
python3 ../SoloPool-QuantumGuard/adapters/bitcoin-core/python/test_bip_vectors.py
```

Never run the patched node on mainnet, testnet or signet. The deployment is disabled there,
but the patch has not been reviewed.
