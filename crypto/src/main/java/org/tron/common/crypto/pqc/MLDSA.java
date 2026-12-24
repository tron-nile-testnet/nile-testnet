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

  private final Operations ops;
  private final byte[] privateKey;
  private final byte[] publicKey;

  MLDSA(Operations ops) {
    this(ops, new SecureRandom());
  }

  MLDSA(Operations ops, byte[] seed) {
    this(ops, new FixedSecureRandom(requireLength(seed, SEED_LENGTH, "seed")));
  }

  private MLDSA(Operations ops, SecureRandom random) {
    this.ops = ops;
    MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
    generator.init(new MLDSAKeyGenerationParameters(random, ops.params));
    AsymmetricCipherKeyPair kp = generator.generateKeyPair();
    this.privateKey = ((MLDSAPrivateKeyParameters) kp.getPrivate()).getEncoded();
    this.publicKey = ((MLDSAPublicKeyParameters) kp.getPublic()).getEncoded();
  }

  MLDSA(Operations ops, byte[] privateKey, byte[] publicKey) {
    this.ops = ops;
    this.privateKey = requireLength(privateKey, ops.privateLength, "private key").clone();
    this.publicKey = requireLength(publicKey, ops.publicLength, "public key").clone();
    byte[] derived;
    try {
      derived = ops.derivePublicKey(this.privateKey);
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
    return ops.scheme;
  }

  @Override
  public int getPrivateKeyLength() {
    return ops.privateLength;
  }

  @Override
  public int getPublicKeyLength() {
    return ops.publicLength;
  }

  /** Returns the protocol-level signature length (signatures are fixed-length). */
  @Override
  public int getSignatureLength() {
    return ops.signatureLength;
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
    return PQSchemeRegistry.computeAddress(ops.scheme, publicKey);
  }

  @Override
  public byte[] sign(byte[] message) {
    return ops.sign(privateKey, message);
  }

  @Override
  public boolean verify(byte[] message, byte[] signature) {
    return ops.verify(publicKey, message, signature);
  }

  /** Stateless dispatch shared by the registry and the public keypair facades. */
  static final class Operations implements PQSchemeRegistry.SignatureOps {
    final PQScheme scheme;
    final MLDSAParameters params;
    final int privateLength;
    final int publicLength;
    final int signatureLength;
    private final Function<byte[], PQSignature> seedFactory;
    private final BiFunction<byte[], byte[], PQSignature> pairFactory;

    Operations(PQScheme scheme, MLDSAParameters params, int privateLength, int publicLength,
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
