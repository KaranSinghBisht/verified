# Verified Wallet Security Hackathon — Vulnerability Report

## Finding VW-02: Weak PIN-Based Key Derivation (No Key Stretching)

| Field | Value |
|-------|-------|
| **Severity** | Critical (CVSS 9.1) |
| **Category** | Cryptographic key derivation |
| **Impact** | Private key recovery via offline brute-force |
| **Package** | `@verified-network/verified-custody@0.4.9` |
| **Researcher** | KryptosK |
| **Date** | December 26, 2025 |

---

## Summary

When users choose PIN authentication (instead of passkey), the encryption key is derived using `ethers.encodeBytes32String(pin)`. This function performs no cryptographic key stretching—it merely encodes the PIN as zero-padded ASCII bytes. Once an attacker obtains the encrypted key material through any disclosure vector, the PIN protection is trivially brute-forceable offline.

---

## Test Environment

| Component | Version |
|-----------|---------|
| Node.js | v20.x |
| OS | macOS (Apple M1) |
| Package | `@verified-network/verified-custody@0.4.9` |
| Bundle SHA256 | `beautified.js` from npm package |

---

## Affected Component

| Field | Value |
|-------|-------|
| Component | PIN-based Encryption |
| File | `dist/index.mjs` (or `beautified.js`) |
| Import | Line 5645: `encodeBytes32String as He` |
| Usage | Lines 5689, 5700, 5756, 5872, 5913, 5992, 6056, 6091, 6107 |

---

## Technical Details

### Vulnerable Code Path

```javascript
// Line 5645 - Import
import { encodeBytes32String as He } from "ethers";

// Lines 5687-5690 - PIN encryption path
if (g) m = await nt(A, g, K);  // Passkey path (uses PBKDF2)
else {
    let c = He(K);             // K = PIN, He = encodeBytes32String
    m = tt(A, c)               // tt = CryptoJS.AES.encrypt
}
```

### Why This Is Weak

`encodeBytes32String` is an encoding function, not a key derivation function:

```javascript
encodeBytes32String("1234")
// 0x3132333400000000000000000000000000000000000000000000000000000000
// This is just ASCII codes ('1'=0x31, '2'=0x32, etc.) zero-padded
```

Missing protections:
- No salt
- No iteration count / stretching
- No memory hardness

### Encryption Primitive

The encryption wrapper `tt` uses CryptoJS AES in passphrase mode:

```javascript
tt = (e, t) => ln.AES.encrypt(e, t).toString()
```

When passed a string key, CryptoJS uses OpenSSL's EvpKDF with a single MD5 iteration—insufficient for low-entropy secrets.

---

## Proof of Concept

### Prerequisites

```bash
cd poc
npm install
```

### Run

```bash
node bruteforce_pin.mjs
```

The PoC imports `encodeBytes32String` from `ethers` and `crypto-js` (same dependencies used by the SDK) to replicate the vulnerable encryption path, then brute-forces a random 4-digit PIN.

### Sample Output

```
[1] WALLET CREATION
    Private Key: 0x9a7f3c2e...b84d1f92
    User PIN: 4821

[2] ENCRYPTION (vulnerable path)
    Derived key: 0x3438323100000000...

[3] BRUTE-FORCE ATTACK
    Target: 4-digit PIN (10,000 combinations)

    PIN CRACKED
    PIN Found: 4821
    Time: 0.412 seconds
    Attempts: 4,822
    Rate: 11,704 attempts/sec

[4] VERIFICATION
    Original PIN: 4821
    Cracked PIN:  4821
    Match: YES
```

### Observed Performance

Tested on Apple M1:

| PIN Length | Keyspace | Observed Time | Rate |
|------------|----------|---------------|------|
| 4 digits | 10,000 | 0.4–0.8 sec | ~12,000/sec |
| 6 digits | 1,000,000 | ~30 sec | ~33,000/sec |

---

## Attack Scenario

1. Attacker obtains encrypted key material (`myVault.pk`) via:
   - Backup/export leak
   - On-chain shard exposure (shards are public when quorum met)
   - Browser compromise or malware
   - Physical device access
   - XSS reading `localStorage`

2. Attacker runs offline brute-force (no rate limiting possible)

3. Plaintext private key recovered; funds drained

Note: Chrome extension storage is isolated per-extension; a separate malicious extension cannot directly read another extension's `chrome.storage.local`. The threat model assumes ciphertext disclosure through one of the paths above.

---

## Impact

- Complete private key recovery for PIN-based wallets once ciphertext is obtained
- Offline attack—no server-side rate limiting
- Aligns with Critical severity: "Direct loss/theft of user funds or private keys"

---

## Comparison: PIN vs Passkey Path

| Aspect | PIN Path | Passkey Path |
|--------|----------|--------------|
| Key derivation | `encodeBytes32String` | PBKDF2 (300k iterations) |
| Salt | None | Derived from rawId |
| Cipher | CryptoJS AES (EvpKDF) | AES-GCM (`@noble/ciphers`) |
| Brute-force 4-digit | ~0.5 sec | Infeasible |

---

## Recommended Fix

Use a standard KDF with parameters matching the passkey path:

```javascript
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha256 } from "@noble/hashes/sha256";
import { randomBytes } from "@noble/hashes/utils";

function deriveKeyFromPin(pin, salt = randomBytes(16)) {
    return pbkdf2(sha256, pin, salt, { c: 300000, dkLen: 32 });
}
// Store salt alongside ciphertext; use AEAD (AES-GCM).
```

---

## Repository Structure

```
verified/
├── README.md            # This report
├── LICENSE
└── poc/
    ├── package.json
    └── bruteforce_pin.mjs
```

---

## Disclosure Timeline

| Date | Action |
|------|--------|
| Dec 26, 2025 | Vulnerability identified via SDK code review |
| Dec 26, 2025 | PoC developed and validated |
| Dec 26, 2025 | Report submitted to DoraHacks |

---

## Contact

**Researcher:** KryptosK  
**Hackathon:** Verified Wallet Security Hackathon (DoraHacks)
