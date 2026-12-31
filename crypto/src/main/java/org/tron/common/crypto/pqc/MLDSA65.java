package org.tron.common.crypto.pqc;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.tron.protos.Protocol.PQScheme;

/** Pure ML-DSA-65 with an empty context and expanded FIPS 204 private keys. */
public final class MLDSA65 extends MLDSA {

  public static final int PRIVATE_KEY_LENGTH = 4032;
  public static final int PUBLIC_KEY_LENGTH = 1952;
  public static final int SIGNATURE_LENGTH = 3309;
  public static final int SEED_LENGTH = MLDSA.SEED_LENGTH;

  static final SchemeSpec SPEC = new SchemeSpec(PQScheme.ML_DSA_65, MLDSAParameters.ml_dsa_65,
      PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, MLDSA65::new, MLDSA65::new);

  public MLDSA65() {
    super(SPEC);
  }

  public MLDSA65(byte[] seed) {
    super(SPEC, seed);
  }

  public MLDSA65(byte[] privateKey, byte[] publicKey) {
    super(SPEC, privateKey, publicKey);
  }

  public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
    return SPEC.verify(publicKey, message, signature);
  }

  public static byte[] sign(byte[] privateKey, byte[] message) {
    return SPEC.sign(privateKey, message);
  }

  public static byte[] derivePublicKey(byte[] privateKey) {
    return SPEC.derivePublicKey(privateKey);
  }

  public static byte[] computeAddress(byte[] publicKey) {
    return PQSchemeRegistry.computeAddress(PQScheme.ML_DSA_65, publicKey);
  }
}
