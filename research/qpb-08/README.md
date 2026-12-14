# QPB-08 | Compact standing experiment

Read [the acceptance relation](RELATION.md) and [measurements and limitations](REPORT.md). Only synthetic signatures and disposable isolated regtest are used. No signed native spend, seed, private key or wallet state belongs in evidence. A ledger proof by itself confers no authorization.

## Pins and environment

* QPB-07 base 600325369d6a85d50b2d430b41cc81102c9ffd2a includes QPB-06 f77ecd03a6cb6e341281ed7b07d7d1b95ede109a. QPROOF-11 8ab0729e6e3c18afdcacd3554430de28864987e8 supplies components.rs (blob 25b84db2006fe226c73a1a62fcc86d0d3cdb0f8d) and Q10 native Cargo.lock SHA-256 c7abbfe6caeb550b35ff45a3908aaab66cefdc410f6d819a6c34d6f42ebd8ff9.
* timechainimmortality/q-proof a87198d203ce30a7cd6c1361e1fa200554266688 for QPB and 415fe22f85de662fc7afa2a175ae870996ee83dc for Q10. Both core/package-lock.json SHA-256 414084f82d9c026610ee7a57e94e04d549caf69b7c72e8d7102a0ee98fad4f7c. Node 22.16.0, npm 10.9.2, ci with scripts disabled. Core 31.3 and Lean 4.19.0 Linux release checksums as in the QPB-07 workflow.
* ethereum/spartan-whir 14d6da4211eda59e65cfd0af5e2dcd89d523edc3, Cargo.lock SHA-256 6ff30a3cd321b4a62fe18e76d3678078153a6c18ab2a9215a43b6f3c63fd21b8 including Client-Side-Proving/Plonky3 458ef546a251ab4d9d73c453d24a414334786ca0. Rust 1.100.1 (20ddd0171), Cargo 1.100.1 (3acc79c0c). Q11 uses release defaults, parallel, two Rayon threads. Paired runs use the same instrumented executable with LTO off and 16 codegen units. Only a disposable archive is patched.
* Windows host, WSL2 Ubuntu 24.04 kernel 6.18.58.1-microsoft-standard-WSL2, Ryzen AI 9 365, 20 logical processors, 20,479,848 KiB guest RAM, 48 GiB swap. RTX 5080 Laptop GPU 16,303 MiB WDDM, driver 621.47, nvcc 12.8.93, sm_120, g++ 13.3.0, OpenSSL 3.0.13, Python 3.12.3. Shared host, no clock or affinity controls.

## Reproduce from repository root

Use a disposable checkout and fresh absolute writable directory. These commands regenerate receipts. Fetch the Q11 branch if the object is missing. Install the exact Lean binary and Node on PATH, GNU time, CUDA 12.8 under /usr/local/cuda and OpenSSL development headers. Check the release archive before extracting Lean (SHA-256 6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe). Keep the build directory separate from Git.

```bash
set -euo pipefail
export D=$(realpath ../qpb08-build)
mkdir -p "$D"
q=research/qpb-08
git archive 8ab0729e6e3c18afdcacd3554430de28864987e8 research/qproof-10 research/qproof-11 | tar xf - -C "$D"
git clone https://github.com/ethereum/spartan-whir "$D/whir"
git -C "$D/whir" checkout 14d6da4211eda59e65cfd0af5e2dcd89d523edc3
bash "$q/prepare.sh"
bash "$q/g0.sh"
bash "$q/build.sh"
bash "$q/compile.sh"
bash "$q/slh-build.sh"
(cd "$D" && python3 "$OLDPWD/$q/host_check.py")
bash "$q/qualify.sh"
```

The host check executes transpiled kernel bodies with C++ threads and barriers. The CPU mode links the CUDA shared library but never calls spmv. Verify the retained arithmetic artifact independently with the trusted locally built example and the known public file. Real acceptance uses hybrid.ts and derives this file from the live view.

```bash
export LD_LIBRARY_PATH="$D/assisted:/usr/lib/wsl/lib"
QPB_VERIFY="$q/evidence/ledger.proof.bin" "$D/assisted/target/release/examples/qpb08" "$q/evidence/ledger.public.bin" "$D" ledger
```

Only after CPU qualification, from Windows PowerShell in the checkout with the same sibling build directory, request a scheduled lease. Do not bypass spill, power or queue checks.

```powershell
vramorama run --vram 1G --owner QPB08 --wait 900 -- wsl.exe -d Ubuntu-24.04 -- bash research/qpb-08/gpu.sh
if ($LASTEXITCODE -eq 0) { python research/qpb-08/check.py --gpu }
```

The first device pass compares all three products elementwise with CPU. The second uses only device products for the prover. CUDA receives CSR offsets, canonical coefficient/index pairs and the witness vector, one row per thread. Allocation, synchronized pageable copies, kernel and global device use are separate from packing and full proving. Device bytes are explicit live buffers. Global samples include other workloads and cannot establish process peak VRAM. The signature harness checks the exact pinned Q10 DAG frame SHA-256 before timing. It computes H_msg on host, shares one prefix midstate per signature and distributes 33 FORS trees and 35 WOTS chains across a 64-thread block, comparing the final root on device.

The lightweight workflow runs only offline receipt checks. It does not reproduce the cryptography or acquire a GPU. Run python3 research/qpb-08/check.py locally for that same consistency check.

For the binary-field screen, clone https://github.com/binius-zk/binius64 into "$D/binius", check out 487127b4af96f5d0c0bf2c960fcd0c706ef13b11 and run bash research/qpb-08/binary.sh. The checkout did not include a lockfile. Binius.lock retains the resolution from the successful build (SHA-256 9d036b7ceeacc5e3cbd9cef5f95e633e2097776ecdeac41d788fbc2cdcdf758d). Use installed stable Rust 1.100.1 in place of the repository's 1.98.1 override. Retained logs select the top-level CLI spans, size, Merkle suite, RSS and exit status.
