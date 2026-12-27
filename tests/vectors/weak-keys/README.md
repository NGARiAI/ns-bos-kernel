# Certificates under keys the kernel refuses

Self-signed X.509 certificates, valid 2026-01-01 to 2126-01-01, one under a
secp256k1 EC key and one under a 1024-bit RSA key. The kernel accepts an
operator's card key only on P-256, P-384 or P-521, or as RSA of at least
2048 bits (`operator_auth.key_problem`).

A FIPS provider will neither make nor use such a key, so a test that needs
one under it reads the certificate from here instead of making it. No
private key is kept.
