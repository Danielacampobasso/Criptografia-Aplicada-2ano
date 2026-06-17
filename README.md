# Applied Cryptography

Coursework for **Applied Cryptography** (Criptografia Aplicada) in the
Cybersecurity & Computer Networks degree (LSIRC) at ESTG / IPP.

A set of hands-on exercises working with real cryptographic primitives and PKI
services in **Java** — from breaking weak encryption to validating certificates
and applying trusted timestamps.

> ⚠️ This repository contains source code only. Private keys, keystores
> (`.p12`), build artifacts and signed documents are intentionally excluded.

---

## Components

### C1 — AES brute-force
[`c1-aes-bruteforce/`](c1-aes-bruteforce)

Recovers a PDF encrypted with **AES-128 (ECB)** whose key is derived from a
weak 7-digit numeric password. The program iterates the full numeric keyspace,
derives each candidate key via **SHA-1**, attempts decryption, and detects
success by checking for the `%PDF` magic header.

Demonstrates: symmetric encryption, key derivation from passwords, why low-entropy
passwords and ECB mode are unsafe.

### C4 — Digital signature of PDF documents
[`c4-pdf-signature/`](c4-pdf-signature)

Signs a PDF using a **PKCS#12** keystore, producing a **CMS / PKCS#7** detached
signature embedded in the document (Apache PDFBox + BouncyCastle, `SHA256withRSA`).

Demonstrates: digital signatures, certificate chains, CMS SignedData, PDF PubSec.

### C5 — OCSP validation & RFC 3161 timestamping
[`c5-ocsp-timestamp/`](c5-ocsp-timestamp)

A Maven project that:

- **C5.3** — checks a certificate's revocation status via **OCSP** (RFC 6960).
  The OCSP responder URL is extracted automatically from the certificate's
  **AIA** extension; the request carries a random **nonce** that is verified
  against the response (replay protection). Returns `GOOD` / `REVOKED` / `UNKNOWN`.
- **C5.4** — applies a trusted **timestamp** (RFC 3161) to the OCSP response,
  using a TSA service (`SHA-256` digest, `certReq=true`, nonce validation).

Certificates can be loaded from local files or fetched live from a TLS endpoint.

Demonstrates: PKI, certificate revocation, OCSP, trusted timestamping, BouncyCastle.

---

## Tech

`Java` · `BouncyCastle` · `Apache PDFBox` · `Maven` · OCSP (RFC 6960) · Timestamping (RFC 3161) · CMS / PKCS#7 · PKCS#12

## Build & run (C5 example)

```bash
cd c5-ocsp-timestamp
mvn clean package

# OCSP validation, fetching the chain over TLS
java -jar target/c5-ocsp.jar --tls www.estg.ipp.pt 443
```

---

*Academic project — ESTG / IPP, LSIRC.*
