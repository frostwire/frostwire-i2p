# Live checks

- `make live` keeps its NetDB in `~/.cache/frostwire-i2p-live`. Reuse it: reseed hosts are run by
  volunteers.
- Random data for throughput: the protocol compresses, so patterns flatter the rate.

What the live network taught us, all with tests now:

| Symptom | Cause |
|---|---|
| First frame after a good handshake fails to decrypt | The length mask is a 16-bit integer; its bytes were swapped |
| Reseed signatures fail | PKCS#1 v1.5 without the hash prefix |
| Router panics on a lookup | 160-bit numbers do not fill the big-integer crate's 64-bit limbs |
| Pages arrive but never end | With offline keys, only the first packet carries the key that signs the last |
