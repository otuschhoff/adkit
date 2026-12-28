package sspi

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
)

// ChannelBindings encodes RFC 5929 tls-server-end-point as SEC_CHANNEL_BINDINGS.
func ChannelBindings(state *tls.ConnectionState, host string) ([]byte, error) {
	if state == nil || !state.HandshakeComplete || state.Version < tls.VersionTLS12 ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
		len(state.VerifiedChains[0]) == 0 {
		return nil, errors.New("SSPI TLS channel binding requires the verified connection certificate")
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || state.VerifiedChains[0][0] == nil || !leaf.Equal(state.VerifiedChains[0][0]) {
		return nil, errors.New("SSPI channel binding certificate differs from the verified TLS peer")
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return nil, errors.New("SSPI channel binding requires the exact verified DC hostname")
	}
	var digest []byte
	switch leaf.SignatureAlgorithm {
	// RFC 5929 §4.1: MD5 and SHA-1 single-hash signature algorithms upgrade to SHA-256;
	// SHA-256 signature algorithms use SHA-256 directly.
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1,
		x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256:
		sum := sha256.Sum256(leaf.Raw)
		digest = sum[:]
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		sum := sha512.Sum384(leaf.Raw)
		digest = sum[:]
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		sum := sha512.Sum512(leaf.Raw)
		digest = sum[:]
	case x509.UnknownSignatureAlgorithm, x509.MD2WithRSA, x509.PureEd25519:
	}
	if digest == nil {
		return nil, errors.New("SSPI TLS channel binding certificate signature hash is unsupported")
	}
	const (
		secChannelBindingsHeaderSize = 32
		cbAppDataLengthOffset        = 24
		dwAppDataOffset              = 28
		tlsServerEndPointPrefix      = "tls-server-end-point:"
	)
	appDataLen := len(tlsServerEndPointPrefix) + len(digest)
	result := make([]byte, secChannelBindingsHeaderSize+appDataLen)
	//nolint:gosec // The fixed 21-byte prefix and hashes bound the length to 85 bytes.
	binary.LittleEndian.PutUint32(result[cbAppDataLengthOffset:], uint32(appDataLen))
	binary.LittleEndian.PutUint32(result[dwAppDataOffset:], secChannelBindingsHeaderSize)
	copy(result[secChannelBindingsHeaderSize:], tlsServerEndPointPrefix)
	copy(result[secChannelBindingsHeaderSize+len(tlsServerEndPointPrefix):], digest)
	return result, nil
}
