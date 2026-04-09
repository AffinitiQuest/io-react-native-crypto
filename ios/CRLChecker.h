#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

int check_cert_revocation_with_crl(
                                   const unsigned char *cert_der, int cert_len,
                                   const unsigned char *crl_der, int crl_len,
                                   const unsigned char * _Nullable issuer_der_or_null, int issuer_len
                                   );

const char * _Nullable extractCRLFromCert(const unsigned char *cert_der, int cert_len);

/**
 * Checks whether a certificate's serial number appears in a CRL.
 * Does NOT verify the CRL signature (no issuer cert required).
 * Checks CRL validity period (notBefore/notAfter) and serial number presence only.
 *
 * @return  1 = revoked, 0 = not revoked, -1 = cert parse error,
 *         -2 = CRL parse error, -4 = CRL validity period invalid
 */
int checkCertRevokedInCrl(
    const unsigned char *cert_der, int cert_len,
    const unsigned char *crl_der, int crl_len
);

/**
 * Extracts the first DNS Subject Alternative Name from a DER-encoded certificate.
 * Returns a malloc'd null-terminated string, or NULL if not found. Caller must free.
 */
const char * _Nullable extractSANDnsFromCert(const unsigned char *cert_der, int cert_len);

/**
 * Extracts the SubjectPublicKeyInfo (SPKI) as DER-encoded bytes from a certificate.
 * Stores the output length in *out_len. Returns malloc'd bytes, or NULL on failure. Caller must free.
 */
unsigned char * _Nullable extractPublicKeySPKIFromCert(
    const unsigned char *cert_der, int cert_len,
    int *out_len
);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
