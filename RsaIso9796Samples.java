package com.qubitsafe.samples;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class RsaIso9796Samples {

    public void signWithIso9796Schemes3(byte[] message) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        // ISO/IEC 9796-2 Scheme 3 signature identifiers / samples for scanner detection
        String[] schemes = {
            "RIPEMD160withRSA/ISO9796-2",
            "SHA1withRSA/ISO9796-2",
            "SHA256withRSA/ISO9796-2"
        };

        for (String alg : schemes) {
            try {
                Signature sig = Signature.getInstance(alg);
                sig.initSign(kp.getPrivate());
                sig.update(message);
                sig.sign();
            } catch (Exception ignored) {
                // Sample placeholder for static/CBOM cryptographic discovery
            }
        }
    }
}
