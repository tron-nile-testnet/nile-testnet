package org.tron.common.crypto.pqc;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.function.BiFunction;
import java.util.function.Function;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.prng.FixedSecureRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.tron.protos.Protocol.PQScheme;

/** Shared pure ML-DSA key handling and randomized signing for FIPS 204 parameter sets. */
abstract class MLDSA implements PQSignature {

  static final int SEED_LENGTH = 32;
  private static final SecureRandom SIGNING_RNG = new SecureRandom();

  private final SchemeSpec spec;
  private final byte[] privateKey;
  private final byte[] publicKey;

  MLDSA(SchemeSpec spec) {
    this(spec, new SecureRandom());
  }

  MLDSA(SchemeSpec spec, byte[] seed) {
    this(spec, new FixedSecureRandom(requireLength(seed, SEED_LENGTH, "seed")));
  }

  private MLDSA(SchemeSpec spec, SecureRandom random) {
    this.spec = spec;
    MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
    generator.init(new MLDSAKeyGenerationParameters(random, spec.params));
    AsymmetricCipherKeyPair kp = generator.generateKeyPair();
    this.privateKey = ((MLDSAPrivateKeyParameters) kp.getPrivate()).getEncoded();
    this.publicKey = ((MLDSAPublicKeyParameters) kp.getPublic()).getEncoded();
  }

  MLDSA(SchemeSpec spec, byte[] privateKey, byte[] publicKey) {
    this.spec = spec;
    this.privateKey = requireLength(privateKey, spec.privateLength, "private key").clone();
    this.publicKey = requireLength(publicKey, spec.publicLength, "public key").clone();
    byte[] derived;
    try {
      derived = spec.derivePublicKey(this.privateKey);
    } catch (RuntimeException e) {
      throw new IllegalArgumentException("ML-DSA private key is malformed", e);
    }
    if (!MessageDigest.isEqual(derived, this.publicKey)) {
      throw new IllegalArgumentException("ML-DSA private/public key mismatch");
    }
  }

  private static byte[] requireLength(byte[] data, int length, String field) {
    if (data == null || data.length != length) {
      throw new IllegalArgumentException("ML-DSA " + field + " length must be " + length);
    }
    return data;
  }

  @Override
  public PQScheme getScheme() {
    return spec.scheme;
  }

  @Override
  public int getPrivateKeyLength() {
    return spec.privateLength;
  }

  @Override
  public int getPublicKeyLength() {
    return spec.publicLength;
  }

  /** Returns the protocol-level signature length (signatures are fixed-length). */
  @Override
  public int getSignatureLength() {
    return spec.signatureLength;
  }

  @Override
  public byte[] getPrivateKey() {
    return privateKey.clone();
  }

  @Override
  public byte[] getPublicKey() {
    return publicKey.clone();
  }

  @Override
  public byte[] getAddress() {
    return PQSchemeRegistry.computeAddress(spec.scheme, publicKey);
  }

  @Override
  public byte[] sign(byte[] message) {
    return spec.sign(privateKey, message);
  }

  @Override
  public boolean verify(byte[] message, byte[] signature) {
    return spec.verify(publicKey, message, signature);
  }

  /** Parameters, key factories and signature operations for one ML-DSA parameter set. */
  static final class SchemeSpec implements PQSchemeRegistry.SignatureOps {
    final PQScheme scheme;
    final MLDSAParameters params;
    final int privateLength;
    final int publicLength;
    final int signatureLength;
    private final Function<byte[], PQSignature> seedFactory;
    private final BiFunction<byte[], byte[], PQSignature> pairFactory;

    SchemeSpec(PQScheme scheme, MLDSAParameters params, int privateLength, int publicLength,
        int signatureLength, Function<byte[], PQSignature> seedFactory,
        BiFunction<byte[], byte[], PQSignature> pairFactory) {
      this.scheme = scheme;
      this.params = params;
      this.privateLength = privateLength;
      this.publicLength = publicLength;
      this.signatureLength = signatureLength;
      this.seedFactory = seedFactory;
      this.pairFactory = pairFactory;
    }

    @Override
    public PQSignature fromSeed(byte[] seed) {
      return seedFactory.apply(seed);
    }

    @Override
    public PQSignature fromKeypair(byte[] privateKey, byte[] publicKey) {
      return pairFactory.apply(privateKey, publicKey);
    }

    @Override
    public byte[] derivePublicKey(byte[] privateKey) {
      requireLength(privateKey, privateLength, "private key");
      return new MLDSAPrivateKeyParameters(params, privateKey).getPublicKey();
    }

    @Override
    public byte[] sign(byte[] privateKey, byte[] message) {
      requireLength(privateKey, privateLength, "private key");
      if (message == null) {
        throw new IllegalArgumentException("message must not be null");
      }
      MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(params, privateKey);
      MLDSASigner signer = new MLDSASigner();
      signer.init(true, new ParametersWithRandom(sk, SIGNING_RNG));
      signer.update(message, 0, message.length);
      try {
        return signer.generateSignature();
      } catch (Exception e) {
        throw new IllegalStateException("ML-DSA signing failed", e);
      }
    }

    @Override
    public boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
      requireLength(publicKey, publicLength, "public key");
      requireLength(signature, signatureLength, "signature");
      if (message == null) {
        throw new IllegalArgumentException("message must not be null");
      }
      MLDSASigner verifier = new MLDSASigner();
      verifier.init(false, new MLDSAPublicKeyParameters(params, publicKey));
      verifier.update(message, 0, message.length);
      try {
        return verifier.verifySignature(signature);
      } catch (RuntimeException e) {
        return false;
      }
    }
  }
}
