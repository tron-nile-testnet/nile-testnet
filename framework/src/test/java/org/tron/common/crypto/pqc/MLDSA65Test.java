package org.tron.common.crypto.pqc;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.PQScheme;

public class MLDSA65Test {

  private static final PQScheme SCHEME = PQScheme.ML_DSA_65;

  @Test
  public void nistKeyGenVector() throws Exception {
    // NIST ACVP-Server ML-DSA-keyGen-FIPS204, tgId 2, tcId 26, internalProjection.json
    // Git blob 9ee99da9c689eb7f8de2c68e29706251923fc93d. Pin SHA-256 of both encodings.
    byte[] seed = Hex.decode("89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7");
    PQSignature key = PQSchemeRegistry.fromSeed(SCHEME, seed);
    assertEquals(5, SCHEME.getNumber());
    assertEquals(1952, key.getPublicKeyLength());
    assertEquals(4032, key.getPrivateKeyLength());
    assertEquals(3309, key.getSignatureLength());
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    assertEquals("2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7",
        Hex.toHexString(digest.digest(key.getPublicKey())));
    assertEquals("62d32c82bfb6a82dd8f657c3436b52cdc3101fc93df813d15c3ae6fd35508ad8",
        Hex.toHexString(digest.digest(key.getPrivateKey())));
    assertArrayEquals(key.getPublicKey(), PQSchemeRegistry.derivePublicKey(
        SCHEME, key.getPrivateKey()));
  }

  @Test
  public void roundTripAndRejectMismatches() {
    MLDSA65 key = new MLDSA65();
    byte[] sk = key.getPrivateKey();
    byte[] pk = key.getPublicKey();
    PQSignature restored = PQSchemeRegistry.fromKeypair(SCHEME, sk, pk);
    byte[] message = new byte[32];
    byte[] signature = PQSchemeRegistry.sign(SCHEME, sk, message);
    assertEquals(3309, signature.length);
    assertTrue(restored.verify(message, signature));
    assertTrue(MLDSA65.verify(pk, message, key.sign(message)));
    assertArrayEquals(MLDSA65.computeAddress(pk), restored.getAddress());
    PQAuthSig auth = PQAuthSig.newBuilder().setScheme(SCHEME)
        .setPublicKey(ByteString.copyFrom(pk)).setSignature(ByteString.copyFrom(signature)).build();
    assertTrue(PQAuthSigValidator.isLengthWithinBounds(auth));
    assertFalse(PQAuthSigValidator.isLengthWithinBounds(
        auth.toBuilder().setScheme(PQScheme.ML_DSA_44).build()));
    assertThrows(IllegalArgumentException.class, () -> new MLDSA65(new byte[31]));
    assertThrows(IllegalArgumentException.class,
        () -> new MLDSA65(sk, new MLDSA65().getPublicKey()));
    assertThrows(IllegalArgumentException.class,
        () -> MLDSA65.verify(pk, message, Arrays.copyOf(signature, 3308)));
    signature[0] ^= 1;
    assertFalse(PQSchemeRegistry.verify(SCHEME, pk, message, signature));
  }
}
