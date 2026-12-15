`reseed.su3` is a small reseed file made with Python's `zipfile` and signed with OpenSSL by a
throwaway RSA-4096 key; `reseed.n` is that key's modulus. The private key was not kept.

`elligator2_direct.vec`: the direct map of Elligator2 on Curve25519, published under CC0-1.0 at
<https://elligator.org/vectors/curve25519_direct.vec>. Three little-endian numbers per case: the
representative, then the point's u and v coordinates.
