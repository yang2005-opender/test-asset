package com.qubitsafe.samples;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

public class EcSigningSamples {

    public byte[] signEcP256(byte[] data) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return sig.sign();
    }

    public byte[] signEcP384(byte[] data) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("SHA384withECDSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return sig.sign();
    }

    public byte[] signEcP521(byte[] data) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp521r1"));
        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("SHA512withECDSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return sig.sign();
    }

    public byte[] signEcNoSizeRead(byte[] data) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        KeyPair kp = kpg.generateKeyPair();

        Signature sig = Signature.getInstance("NONEwithECDSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return sig.sign();
    }
}
