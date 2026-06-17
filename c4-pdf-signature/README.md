# C4 — PDF digital signature

Signs a PDF with a PKCS#12 keystore, embedding a CMS / PKCS#7 detached signature
(Apache PDFBox + BouncyCastle, SHA256withRSA).

> The keystore (`.p12`) and signing JARs are not included for security reasons.
> Provide your own PKCS#12 file and the PDFBox / BouncyCastle dependencies to run it.

**Takeaway:** how digital signatures and certificate chains are applied to documents.
