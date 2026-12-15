#!/bin/sh
# Created by Angel Leon (@gubatron)
#
# Regenerates the RSA moduli in src/certs from the reseed certificates next to them, and prints the
# SIGNERS table of src/reseed.rs. Run from the repository root after copying new certificates from
# the Java router (installer/resources/certificates/reseed).
set -eu
for crt in src/certs/*.crt; do
  base=${crt%.crt}
  openssl x509 -in "$crt" -noout -modulus | sed 's/Modulus=//' | xxd -r -p > "$base.n"
  id=$(openssl x509 -in "$crt" -noout -subject | sed 's/.*CN *= *//')
  until=$(openssl x509 -in "$crt" -noout -enddate | sed 's/notAfter=//')
  epoch=$(date -j -f '%b %e %H:%M:%S %Y %Z' "$until" +%s 2>/dev/null || date -d "$until" +%s)
  printf '    // until %s\n    ("%s", include_bytes!("certs/%s.n"), %s),\n' "$until" "$id" "$(basename "$base")" "$epoch"
done
