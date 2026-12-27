# Changelog

## 0.4.0 - 2026-12-26

### Changed
- Default fs-verity hash algorithm is now SHA-512, for `digest`, `enable`,
  and the plain `fs-verity <FILE>...` form. Pass `--alg sha256` if a script
  or deployment still needs the old default.

### Why
Checked the Linux kernel's fs-verity UAPI against the current kernel
release, 7.4 (2026-12-20), by reading `include/uapi/linux/fsverity.h` and
`fs/verity/hash_algs.c` straight from the v7.4 tag. It still defines exactly
two Merkle-tree hash algorithms: SHA-256 and SHA-512. No third option —
SHA-3, BLAKE2, BLAKE3, or anything post-quantum — has shown up, and a
userspace tool can't add one on its own; the kernel ioctl just rejects any
algorithm ID it doesn't know. SHA-512 is as strong as fs-verity gets right
now, so it's the new default instead of SHA-256.

Worth being clear that this isn't a "post-quantum fix" in the sense people
usually mean, because SHA-256 and SHA-512 were never broken by a quantum
algorithm to begin with. Shor's algorithm is what threatens RSA and ECDSA,
not hash functions. Grover's algorithm only halves the exponent of a
brute-force preimage search, leaving SHA-256 at roughly 128-bit security and
SHA-512 at roughly 256-bit against a quantum attacker — both above NIST's
own post-quantum baseline. The one place fs-verity touches asymmetric crypto
at all is the optional built-in PKCS#7 signature (`--sig`), and this crate
doesn't build or verify that signature; it just forwards whatever blob it's
given to the kernel. See the README's "HASH ALGORITHM & QUANTUM SECURITY"
section for the full writeup.

### Docs
- Added the "HASH ALGORITHM & QUANTUM SECURITY" section to the README.
- Updated the CLI `--help` text and usage examples for the new default.

### Security review
Reviewed the diff for this release against the usual trust-boundary
questions before tagging it: no unsafe code was touched, no new input
parsing was added, and the ioctl calls into the kernel are unchanged. The
only functional effect is which hash algorithm gets used when `--alg` is
left off. One thing to flag, though not a vulnerability: a script that
computed a SHA-256 digest with no `--alg` flag and compared it against a
stored value will now get a different (stronger) digest and see a mismatch.
Pin `--alg sha256` explicitly if that matters to you.

## 0.3.0 and earlier

No changelog was kept before 0.4.0 — see `git log` for that history.
