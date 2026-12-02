package com.qubitsafe.samples;

import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.KeyAgreement;

public class Sm9Samples {

    public void sm9SigningSample(byte[] data) throws Exception {
        try {
            Signature sig = Signature.getInstance("SM3withSM9");
            sig.update(data);
            sig.sign();
        } catch (Exception ignored) {
            // Sample for SM9 signing rule verification
        }
    }

    public void sm9KeyExchangeSample() throws Exception {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("SM9");
            ka.generateSecret();
        } catch (Exception ignored) {
            // Sample for SM9 key exchange rule verification
        }
    }

    public void sm9UseUnknownSample() throws Exception {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("SM9");
            kpg.generateKeyPair();
        } catch (Exception ignored) {
            // Sample for SM9 unknown usage rule verification
        }
    }
}
