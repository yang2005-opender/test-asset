package com.qubitsafe.samples;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

public class EcKeyExchangeSamples {

    public void ecdhP256KeyAgreement(KeyPair peerPublic) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1")); // P-256
        KeyPair kp = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate());
        ka.doPhase(peerPublic.getPublic(), true);
        ka.generateSecret();
    }

    public void ecdhP384KeyAgreement(KeyPair peerPublic) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1")); // P-384
        KeyPair kp = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate());
        ka.doPhase(peerPublic.getPublic(), true);
        ka.generateSecret();
    }

    public void ecdhP521KeyAgreement(KeyPair peerPublic) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp521r1")); // P-521
        KeyPair kp = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate());
        ka.doPhase(peerPublic.getPublic(), true);
        ka.generateSecret();
    }

    public void ecdhNoSizeRead(KeyPair peerPublic) throws Exception {
        // EC / ECDH without explicit curve parameter in call site
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        KeyPair kp = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate());
        ka.doPhase(peerPublic.getPublic(), true);
        ka.generateSecret();
    }
}
