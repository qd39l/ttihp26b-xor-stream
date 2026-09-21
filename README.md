![](../../workflows/gds/badge.svg) ![](../../workflows/docs/badge.svg) ![](../../workflows/test/badge.svg) ![](../../workflows/fpga/badge.svg)

# Fixed-ROM XOR Stream Engine

This Tiny Tapeout project implements a ready/valid byte-stream XOR engine backed
by a fixed 160-byte ROM. A host supplies one external byte per ROM address; the
ASIC XORs the two values and returns the result one byte at a time.

The design targets one TTIHP26b tile. Its physical layout also includes a
passive TopMetal1 artwork macro that is electrically disconnected from the
functional design.

The key and plaintext are not part of this public repository. The ciphertext
is intentionally public; one-time-pad confidentiality depends on keeping the
uniformly random key secret, making it exactly as long as the ciphertext, and
never reusing it. This construction provides confidentiality, not
authentication.

## Verify

```sh
cd test
make
```

The RTL regression contains directed protocol tests plus a randomized
cycle-accurate reference model. Test ciphertext is read directly from the RTL,
so the repository does not contain a duplicate ciphertext data file or any key
file. The repository's GitHub Actions run the IHP hardening, precheck, and
gate-level regression.

## Tiny Tapeout resources

- [FAQ](https://tinytapeout.com/faq/)
- [Local hardening](https://www.tinytapeout.com/guides/local-hardening/)
