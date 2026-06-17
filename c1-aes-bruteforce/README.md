# C1 — AES brute-force

Recovers a PDF encrypted with AES-128 (ECB) protected by a weak 7-digit numeric
password. Each candidate is hashed with SHA-1, the first 16 bytes are used as the
AES key, and a successful decryption is detected by the `%PDF` file header.

## Run
```bash
javac DecifrarPDF.java
java DecifrarPDF <encrypted_file> <output.pdf>
```

**Takeaway:** low-entropy passwords + ECB mode = trivially breakable.
