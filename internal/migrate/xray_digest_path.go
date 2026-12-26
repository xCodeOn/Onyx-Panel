package migrate

// XrayDigestPath is the installer-owned digest of the independently verified
// Xray executable, not of its downloaded archive.
const XrayDigestPath = "/etc/onyx-panel/xray-core.sha256"

// SHA-256 of exact executable extracted from frozen and hash-verified Xray
// 26.7.28 archive, independent of the compressed ZIP digest.
const XrayVerifiedBaselineBinarySHA256 = "64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d"
