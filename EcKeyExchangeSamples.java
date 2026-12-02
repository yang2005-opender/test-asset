package com.qubitsafe.samples;

import java.security.AlgorithmParameterGenerator;
import java.security.AlgorithmParameters;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import javax.crypto.KeyAgreement;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;

public class EcKeyExchangeSamples {

    // 1. P-384 (secp384r1) KeyAgreement via ECGenParameterSpec
    public byte[] ecdhP384GenSpec(KeyPair peerKeyPair) throws Exception {
        ECGenParameterSpec p384Spec = new ECGenParameterSpec("secp384r1");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(p384Spec);
        KeyPair localKeyPair = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKeyPair.getPublic(), true);
        return ka.generateSecret();
    }

    // 2. P-384 via AlgorithmParameters ("P-384" / "secp384r1")
    public byte[] ecdhP384AlgorithmParams(KeyPair peerKeyPair) throws Exception {
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("P-384"));
        ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(ecSpec);
        KeyPair localKeyPair = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKeyPair.getPublic(), true);
        return ka.generateSecret();
    }

    // 3. P-384 via Bouncy Castle ECNamedCurveTable
    public byte[] ecdhP384BouncyCastle(KeyPair peerKeyPair) throws Exception {
        ECNamedCurveParameterSpec bcSpec = ECNamedCurveTable.getParameterSpec("P-384");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");
        kpg.initialize(bcSpec);
        KeyPair localKeyPair = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH", "BC");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKeyPair.getPublic(), true);
        return ka.generateSecret();
    }

    // 4. P-521 (secp521r1) KeyAgreement via ECGenParameterSpec
    public byte[] ecdhP521GenSpec(KeyPair peerKeyPair) throws Exception {
        ECGenParameterSpec p521Spec = new ECGenParameterSpec("secp521r1");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(p521Spec);
        KeyPair localKeyPair = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKeyPair.getPublic(), true);
        return ka.generateSecret();
    }

    // 5. P-521 via AlgorithmParameterGenerator (384/521)
    public byte[] ecdhP521ParamGen(KeyPair peerKeyPair) throws Exception {
        AlgorithmParameterGenerator apg = AlgorithmParameterGenerator.getInstance("EC");
        apg.init(521);
        AlgorithmParameters params = apg.generateParameters();
        ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(ecSpec);
        KeyPair localKeyPair = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKeyPair.getPublic(), true);
        return ka.generateSecret();
    }

    // 6. P-521 via Bouncy Castle ECNamedCurveTable
    public byte[] ecdhP521BouncyCastle(KeyPair peerKeyPair) throws Exception {
        ECNamedCurveParameterSpec bcSpec = ECNamedCurveTable.getParameterSpec("secp521r1");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");
        kpg.initialize(bcSpec);
        KeyPair localKeyPair = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH", "BC");
        ka.init(localKeyPair.getPrivate());
        ka.doPhase(peerKeyPair.getPublic(), true);
        return ka.generateSecret();
    }
}
