package com.qubitsafe.samples;

import java.io.ByteArrayInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

public class EcCertNoSizeSamples {

    // Placeholder EC certificate PEM without explicit key size / curve tag in naming
    public static final String EC_CERT_NO_SIZE_PEM =
            "-----BEGIN CERTIFICATE-----\n" +
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsampleecplaceholder\n" +
            "-----END CERTIFICATE-----";

    public X509Certificate parseEcCertificate() throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(EC_CERT_NO_SIZE_PEM.getBytes())
        );
    }
}
