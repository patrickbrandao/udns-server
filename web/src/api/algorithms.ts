import { plain } from "../untrusted";
import type { AsymmetricAlgorithmInfo } from "./types";

export interface AlgorithmOption {
  algorithm: string;
  family: string;
  key_bits: number;
  can_sign: boolean;
  post_quantum: boolean;
  hybrid: boolean;
  rfc: string;
}

/** Complete asymmetric + PQC algorithm catalog (specs/025 §1, D-0074). */
export const ASYMMETRIC_ALGORITHMS: readonly AlgorithmOption[] = [
  // ML-DSA (FIPS 204, RFC 9881)
  {
    algorithm: "ml-dsa-44",
    family: "ML-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9881",
  },
  {
    algorithm: "ml-dsa-65",
    family: "ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9881",
  },
  {
    algorithm: "ml-dsa-87",
    family: "ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9881",
  },
  // SLH-DSA (FIPS 205, RFC 9909)
  {
    algorithm: "slh-dsa-sha2-128s",
    family: "SLH-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-sha2-128f",
    family: "SLH-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-sha2-192s",
    family: "SLH-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-sha2-192f",
    family: "SLH-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-sha2-256s",
    family: "SLH-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-sha2-256f",
    family: "SLH-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-shake-128s",
    family: "SLH-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-shake-128f",
    family: "SLH-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-shake-192s",
    family: "SLH-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-shake-192f",
    family: "SLH-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-shake-256s",
    family: "SLH-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  {
    algorithm: "slh-dsa-shake-256f",
    family: "SLH-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9909",
  },
  // Composite ML-DSA (RFC 10073) — all 18 official combinations
  {
    algorithm: "mldsa44-rsa2048-pss-sha256",
    family: "Composite ML-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa44-rsa2048-pkcs15-sha256",
    family: "Composite ML-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa44-ed25519-sha512",
    family: "Composite ML-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa44-ecdsa-p256-sha256",
    family: "Composite ML-DSA",
    key_bits: 128,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-rsa3072-pss-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-rsa3072-pkcs15-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-rsa4096-pss-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-rsa4096-pkcs15-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-ecdsa-p256-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-ecdsa-p384-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-ecdsa-brainpoolp256r1-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa65-ed25519-sha512",
    family: "Composite ML-DSA",
    key_bits: 192,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa87-ecdsa-p384-sha512",
    family: "Composite ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa87-ecdsa-brainpoolp384r1-sha512",
    family: "Composite ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa87-ed448-shake256",
    family: "Composite ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa87-rsa3072-pss-sha512",
    family: "Composite ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa87-rsa4096-pss-sha512",
    family: "Composite ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  {
    algorithm: "mldsa87-ecdsa-p521-sha512",
    family: "Composite ML-DSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: true,
    hybrid: true,
    rfc: "RFC 10073",
  },
  // ML-KEM & X-Wing (FIPS 203, RFC 9935)
  {
    algorithm: "ml-kem-512",
    family: "ML-KEM",
    key_bits: 128,
    can_sign: false,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9935",
  },
  {
    algorithm: "ml-kem-768",
    family: "ML-KEM",
    key_bits: 192,
    can_sign: false,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9935",
  },
  {
    algorithm: "ml-kem-1024",
    family: "ML-KEM",
    key_bits: 256,
    can_sign: false,
    post_quantum: true,
    hybrid: false,
    rfc: "RFC 9935",
  },
  {
    algorithm: "xwing",
    family: "ML-KEM",
    key_bits: 192,
    can_sign: false,
    post_quantum: true,
    hybrid: true,
    rfc: "draft-connolly-cfrg-xwing-kem",
  },
  // ECDSA NIST + Brainpool
  {
    algorithm: "ecdsa-p224",
    family: "ECDSA",
    key_bits: 224,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5480",
  },
  {
    algorithm: "ecdsa-p256",
    family: "ECDSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5480",
  },
  {
    algorithm: "ecdsa-p384",
    family: "ECDSA",
    key_bits: 384,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5480",
  },
  {
    algorithm: "ecdsa-p521",
    family: "ECDSA",
    key_bits: 521,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5480",
  },
  {
    algorithm: "brainpoolp256r1",
    family: "ECDSA",
    key_bits: 256,
    can_sign: false,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5639",
  },
  {
    algorithm: "brainpoolp384r1",
    family: "ECDSA",
    key_bits: 384,
    can_sign: false,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5639",
  },
  {
    algorithm: "brainpoolp512r1",
    family: "ECDSA",
    key_bits: 512,
    can_sign: false,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 5639",
  },
  // RSA (default 4096)
  {
    algorithm: "rsa-2048",
    family: "RSA",
    key_bits: 2048,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8017",
  },
  {
    algorithm: "rsa-3072",
    family: "RSA",
    key_bits: 3072,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8017",
  },
  {
    algorithm: "rsa-4096",
    family: "RSA",
    key_bits: 4096,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8017",
  },
  {
    algorithm: "rsa-8192",
    family: "RSA",
    key_bits: 8192,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8017",
  },
  {
    algorithm: "rsa-16384",
    family: "RSA",
    key_bits: 16384,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8017",
  },
  // EdDSA
  {
    algorithm: "ed25519",
    family: "EdDSA",
    key_bits: 256,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8032",
  },
  {
    algorithm: "ed448",
    family: "EdDSA",
    key_bits: 448,
    can_sign: true,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 8032",
  },
  // XDH
  {
    algorithm: "x25519",
    family: "XDH",
    key_bits: 256,
    can_sign: false,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 7748",
  },
  {
    algorithm: "x448",
    family: "XDH",
    key_bits: 448,
    can_sign: false,
    post_quantum: false,
    hybrid: false,
    rfc: "RFC 7748",
  },
];

/**
 * Resolves the algorithm catalog preferring the backend-advertised list from
 * `GET /keys/zone-certificates/profiles` and falling back to the static catalog.
 */
export function resolveAlgorithmCatalog(
  remote?: readonly AsymmetricAlgorithmInfo[] | null,
): readonly AlgorithmOption[] {
  if (!remote || remote.length === 0) return ASYMMETRIC_ALGORITHMS;
  return remote.map((a) => ({
    algorithm: plain(a.algorithm),
    family: plain(a.family),
    key_bits: a.key_bits,
    can_sign: a.can_sign,
    post_quantum: a.post_quantum,
    hybrid: a.hybrid,
    rfc: plain(a.rfc),
  }));
}

export function lookupAlgorithm(
  name: string | null | undefined,
  catalog: readonly AlgorithmOption[] = ASYMMETRIC_ALGORITHMS,
): AlgorithmOption | undefined {
  if (!name) return undefined;
  const norm = name.trim().toLowerCase() === "rsa" ? "rsa-4096" : name.trim().toLowerCase();
  return catalog.find((a) => a.algorithm === norm);
}

/** Whether PKCS#8 `pqc_format` (`seed` | `expanded` | `both`) applies to this algorithm. */
export function supportsPqcEncodingFormat(algorithm: string | null | undefined): boolean {
  if (!algorithm) return false;
  const lower = algorithm.toLowerCase();
  return lower.startsWith("ml-dsa-") || lower.startsWith("ml-kem-");
}

/** Whether a zone name is a reverse zone ineligible for TLS certificates. */
export function isReverseZoneName(name: string): boolean {
  const lower = name.trim().toLowerCase().replace(/\.$/, "");
  return (
    lower === "in-addr.arpa" ||
    lower.endsWith(".in-addr.arpa") ||
    lower === "ip6.arpa" ||
    lower.endsWith(".ip6.arpa")
  );
}

/** Eligible DNS RR types for per-record self-service TLS certificates (specs/025 §3.B). */
export const CERT_ELIGIBLE_RECORD_TYPES = new Set(["A", "AAAA", "CNAME", "SVCB", "HTTPS"]);
