# Network Security: Secure Email Protocols (PGP vs S/MIME)

## Overview

This project implements and evaluates two secure email protocols: Pretty Good Privacy (PGP) and S/MIME. Traditional email systems such as SMTP do not guarantee confidentiality, integrity, authentication, or non-repudiation.

Both protocols are implemented in Python with modern cryptography and compared on security, performance, and usability.

| Part | Implemented by |
|------|----------------|
| PGP implementation | Yateeka Goyal |
| S/MIME implementation | Aditya Sharma |

---

## Features

### PGP
- Hybrid encryption using AES-GCM and RSA
- SHA-256 hashing for message integrity
- RSA-based digital signatures
- Data compression using zlib
- Performance benchmarking for AES and RSA
- Analysis of real-world attacks: EFAIL, key spoofing, replay attacks, ciphertext manipulation

### S/MIME (v4, RFC 8551)
- AES-128-GCM authenticated encryption of the message content
- RSA-2048 with OAEP to wrap the content encryption key (CEK)
- RSA-PSS digital signatures with SHA-256
- X.509v3 certificates (self-signed, for simulation)
- UUID-based replay detection added on top of the protocol

---

## Project Structure

```
Network-Security/
│
├── main.py               # PGP end-to-end workflow
├── encryption.py         # AES-GCM encryption and RSA-OAEP
├── signature.py          # RSA signature generation and verification
├── key_generation.py     # RSA and ECC key generation
├── hashing.py            # SHA-256 hashing
├── compression.py        # Data compression (zlib)
├── benchmark.py          # Performance measurement
├── encryption_2.py
├── hashing_2.py
├── compression_2.py
├── benchmark_2.py
├── S_MIME/               # S/MIME implementation
├── S_MIME_results.py     # Runs the S/MIME workflow and reports results
├── results/              # Output results
├── requirements.txt
├── Network_Security (3).pdf   # Project presentation
└── README.md
```

---

## System Workflow

### PGP

**Sender**
1. Compress the message
2. Generate a SHA-256 hash
3. Sign the hash with the sender's RSA private key
4. Encrypt the message with AES-GCM
5. Encrypt the session key with RSA

**Receiver**
1. Decrypt the session key with RSA
2. Decrypt the message with AES-GCM
3. Verify the digital signature

### S/MIME

**Sender**
1. Attach a UUID to the message (replay protection)
2. Sign with the sender's private key (RSA-PSS)
3. Encrypt with a random AES-128-GCM content encryption key (CEK)
4. Wrap the CEK with the receiver's public key (RSA-OAEP)
5. Transmit: ciphertext | nonce | wrapped CEK | signature

**Receiver**
1. Unwrap the CEK with the receiver's private key
2. Decrypt with AES-GCM (the auth tag detects tampering)
3. Check the UUID and drop the message if it was seen before
4. Verify the signature with the sender's public key
5. Deliver the authenticated plaintext

---

## Installation

```
git clone https://github.com/adibasel04/Network-Security.git
cd Network-Security
pip install -r requirements.txt
```

---

## Usage

### PGP benchmarks

```
python benchmark.py
```

### S/MIME workflow and results

```
python S_MIME_results.py
```

---

## Performance Summary

### PGP
- AES-128 and AES-256 show similar performance across message sizes
- AES-256 provides stronger long-term security
- RSA-2048 operations are the main performance bottleneck

### S/MIME
- AES-128-GCM encrypts efficiently with relatively low overhead
- RSA-2048 operations, especially key wrapping and digital signatures, take most of the processing time
- Certificate validation and signature verification add extra overhead
- Overall performance depends on message size, key size, and certificate handling

---

## Security Analysis

### PGP

**Strengths**
- Ensures confidentiality, integrity, and authenticity
- Resistant to ciphertext tampering using AES-GCM
- Mitigates EFAIL-style vulnerabilities

**Limitations**
- Vulnerable to key spoofing because of its decentralized trust model
- No built-in replay attack protection
- Complex key management for users

### S/MIME

**Strengths**
- Provides confidentiality, integrity, and sender authenticity
- AES-GCM detects unauthorized changes to encrypted messages
- RSA-PSS signatures verify message integrity and sender identity
- X.509 certificates provide a structured way to establish trust in public keys

**Attacks handled in this implementation**
- Tampered ciphertext: rejected by the AES-GCM auth tag
- Wrong sender key: RSA-PSS signature verification fails
- Replayed message: duplicate UUID detected and dropped

**Limitations**
- Relies on Certificate Authorities (CAs), so compromised or untrusted certificates create security risks
- The S/MIME standard has no built-in replay protection; this implementation adds UUID tracking to cover it
- Certificate expiration, revocation, and validation need additional management
- RSA operations can become a performance bottleneck with larger keys
- Users must manage certificates and private keys securely

---

## Comparison: PGP vs S/MIME

| Feature            | PGP (RFC 4880) | S/MIME (RFC 8551) |
|--------------------|----------------|-------------------|
| Trust Model        | Web of Trust   | PKI (CA-based)    |
| Key Distribution   | Decentralized  | Centralized       |
| Deployment         | Complex        | Moderate          |
| Enterprise Use     | Low            | High              |
| Cost               | Free           | Paid Certificates |

PGP offers stronger decentralization and privacy, while S/MIME provides easier deployment and better enterprise integration.

---

## Concepts Covered

- Hybrid encryption
- AES-GCM and symmetric cryptography
- RSA key exchange and digital signatures
- SHA-256 hashing
- Web of Trust vs PKI
- Authenticated encryption (AEAD)
- Cryptographic security models (IND-CCA2, UF-CMA)

---

## Future Improvements

- Integration of elliptic curve cryptography (ECC)
- Implementation of forward secrecy
- Improved key distribution mechanisms
- Enhanced usability for non-technical users

---

## Authors

- Yateeka Goyal (PGP)
- Aditya Sharma (S/MIME)

Department of Computer Science, Georgia State University

---

## References

- RFC 4880 (OpenPGP)
- RFC 8551 (S/MIME Version 4.0)
- RFC 5280 (X.509 Certificates)
- NIST SP 800-57
- Python Cryptography Library

---

## License

This project is intended for academic and educational use.
