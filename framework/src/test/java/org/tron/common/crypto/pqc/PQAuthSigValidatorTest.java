package org.tron.common.crypto.pqc;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.UnknownFieldSet;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import org.junit.Test;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.admission.ProtobufAdmissionException;
import org.tron.core.admission.ProtobufAdmissionGuard;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.BlockHeader;
import org.tron.protos.Protocol.HelloMessage;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.PQScheme;
import org.tron.protos.Protocol.Transaction;

/**
 * Covers the shared size gate applied at every pq_auth_sig entry point
 * (handshake, p2p tx ingress, rpc broadcast).
 */
public class PQAuthSigValidatorTest {

  private static PQAuthSig sig(PQScheme scheme, int pkLen, int sigLen) {
    return PQAuthSig.newBuilder()
        .setScheme(scheme)
        .setPublicKey(ByteString.copyFrom(new byte[pkLen]))
        .setSignature(ByteString.copyFrom(new byte[sigLen]))
        .build();
  }

  @Test
  public void legacyFullKeyEncodingKeepsTransactionIdsAndMerkleLeaves() throws Exception {
    for (PQScheme scheme : PQSchemeRegistry.registeredSchemes()) {
      PQAuthSig witness = sig(scheme, PQSchemeRegistry.getPublicKeyLength(scheme),
          PQSchemeRegistry.getSignatureLength(scheme));
      ByteArrayOutputStream encoded = new ByteArrayOutputStream();
      CodedOutputStream out = CodedOutputStream.newInstance(encoded);
      out.writeEnum(1, scheme.getNumber());
      out.writeBytes(2, witness.getPublicKey());
      out.writeBytes(3, witness.getSignature());
      out.flush();
      Transaction.raw raw = Transaction.raw.newBuilder().setExpiration(10).build();
      byte[] legacy = messageField(Transaction.RAW_DATA_FIELD_NUMBER, raw.toByteString())
          .concat(messageField(Transaction.PQ_AUTH_SIG_FIELD_NUMBER,
              ByteString.copyFrom(encoded.toByteArray()))).toByteArray();

      PQAuthSigWire.checkTransaction(legacy);
      Transaction decoded = Transaction.parseFrom(legacy);
      assertTrue(decoded.getPqAuthSig(0).hasPublicKey());
      assertArrayEquals(legacy, decoded.toByteArray());
      assertArrayEquals(Sha256Hash.hash(legacy), Sha256Hash.hash(decoded.toByteArray()));
      assertArrayEquals(Sha256Hash.hash(raw.toByteArray()),
          Sha256Hash.hash(decoded.getRawData().toByteArray()));
    }
  }

  @Test
  public void registrationMinimumAppliesToRawKeysBeforeSchemeValidation() {
    assertFalse(PQSchemeRegistry.meetsRegistrationMinimum(32));
    assertFalse(PQSchemeRegistry.meetsRegistrationMinimum(99));
    assertTrue(PQSchemeRegistry.meetsRegistrationMinimum(100));
    assertTrue(PQSchemeRegistry.meetsRegistrationMinimum(101));
    assertFalse(PQSchemeRegistry.isRegistrablePublicKey(PQScheme.ML_DSA_44, new byte[100]));
  }

  @Test
  public void canonicalFalconKeyRequiresReducedCoefficients() {
    byte[] publicKey = new FNDSA512().getPublicKey();
    assertTrue(PQSchemeRegistry.isCanonicalPublicKey(PQScheme.FN_DSA_512, publicKey));
    publicKey[0] = (byte) 0xff;
    publicKey[1] = (byte) 0xfc;
    assertFalse(PQSchemeRegistry.isCanonicalPublicKey(PQScheme.FN_DSA_512, publicKey));
  }

  @Test
  public void wireChecksRequireOneKeySourceAndKeepAddressesOutOfWitnessMessages() throws Exception {
    ByteString publicKey = messageField(PQAuthSig.PUBLIC_KEY_FIELD_NUMBER,
        ByteString.copyFrom(new byte[FNDSA512.PUBLIC_KEY_LENGTH]));
    ByteString address = messageField(PQAuthSig.SIGNER_ADDRESS_FIELD_NUMBER,
        ByteString.copyFrom(new byte[21]));
    ByteString[] keySources = {address.concat(publicKey), publicKey.concat(address)};
    for (ByteString fields : keySources) {
      byte[] tx = messageField(Transaction.PQ_AUTH_SIG_FIELD_NUMBER, fields).toByteArray();
      assertThrows(InvalidProtocolBufferException.class, () -> PQAuthSigWire.checkTransaction(tx));
      assertThrows(ProtobufAdmissionException.class,
          () -> ProtobufAdmissionGuard.checkTransaction(tx, 100));
    }

    ByteString header = messageField(BlockHeader.PQ_AUTH_SIG_FIELD_NUMBER, address);
    byte[] block = messageField(Block.BLOCK_HEADER_FIELD_NUMBER, header).toByteArray();
    byte[] hello = messageField(HelloMessage.PQ_AUTH_SIG_FIELD_NUMBER, address).toByteArray();
    assertThrows(InvalidProtocolBufferException.class, () -> PQAuthSigWire.checkBlock(block));
    assertThrows(InvalidProtocolBufferException.class, () -> PQAuthSigWire.checkHello(hello));
  }

  private static ByteString messageField(int number, ByteString payload) throws IOException {
    ByteString.Output buffer = ByteString.newOutput();
    CodedOutputStream output = CodedOutputStream.newInstance(buffer);
    output.writeBytes(number, payload);
    output.flush();
    return buffer.toByteString();
  }

  @Test
  public void acceptsRegisteredSchemeAtMaxLengths() {
    int pk = PQSchemeRegistry.getPublicKeyLength(PQScheme.FN_DSA_512);
    int s = PQSchemeRegistry.getSignatureLength(PQScheme.FN_DSA_512);
    assertTrue(PQAuthSigValidator.isLengthWithinBounds(sig(PQScheme.FN_DSA_512, pk, s)));
  }

  @Test
  public void rejectsOversizedPublicKeyForRegisteredScheme() {
    int pk = PQSchemeRegistry.getPublicKeyLength(PQScheme.FN_DSA_512) + 1;
    int s = PQSchemeRegistry.getSignatureLength(PQScheme.FN_DSA_512);
    assertFalse(PQAuthSigValidator.isLengthWithinBounds(sig(PQScheme.FN_DSA_512, pk, s)));
  }

  @Test
  public void rejectsUndersizedPublicKeyForRegisteredScheme() {
    // Public key length must match the scheme exactly; a shorter key is rejected.
    int pk = PQSchemeRegistry.getPublicKeyLength(PQScheme.FN_DSA_512) - 1;
    int s = PQSchemeRegistry.getSignatureLength(PQScheme.FN_DSA_512);
    assertFalse(PQAuthSigValidator.isLengthWithinBounds(sig(PQScheme.FN_DSA_512, pk, s)));
  }

  @Test
  public void rejectsOversizedSignatureForRegisteredScheme() {
    int pk = PQSchemeRegistry.getPublicKeyLength(PQScheme.ML_DSA_44);
    int s = PQSchemeRegistry.getSignatureLength(PQScheme.ML_DSA_44) + 1;
    assertFalse(PQAuthSigValidator.isLengthWithinBounds(sig(PQScheme.ML_DSA_44, pk, s)));
  }

  @Test
  public void rejectsNestedUnknownFieldEvenWhenKnownFieldsAreLegal() {
    int pk = PQSchemeRegistry.getPublicKeyLength(PQScheme.FN_DSA_512);
    int s = PQSchemeRegistry.getSignatureLength(PQScheme.FN_DSA_512);
    UnknownFieldSet unknown = UnknownFieldSet.newBuilder()
        .addField(99, UnknownFieldSet.Field.newBuilder()
            .addLengthDelimited(ByteString.copyFrom(new byte[4096])).build())
        .build();
    PQAuthSig smuggled = PQAuthSig.newBuilder()
        .setScheme(PQScheme.FN_DSA_512)
        .setPublicKey(ByteString.copyFrom(new byte[pk]))
        .setSignature(ByteString.copyFrom(new byte[s]))
        .setUnknownFields(unknown)
        .build();
    assertFalse(PQAuthSigValidator.isLengthWithinBounds(smuggled));
  }

  @Test
  public void hasUnknownFieldsReflectsPresenceOfUnknownFields() {
    int pk = PQSchemeRegistry.getPublicKeyLength(PQScheme.FN_DSA_512);
    int s = PQSchemeRegistry.getSignatureLength(PQScheme.FN_DSA_512);
    assertFalse(PQAuthSigValidator.hasUnknownFields(sig(PQScheme.FN_DSA_512, pk, s)));

    PQAuthSig withUnknown = sig(PQScheme.FN_DSA_512, pk, s).toBuilder()
        .setUnknownFields(UnknownFieldSet.newBuilder()
            .addField(99, UnknownFieldSet.Field.newBuilder()
                .addLengthDelimited(ByteString.copyFrom(new byte[16])).build())
            .build())
        .build();
    assertTrue(PQAuthSigValidator.hasUnknownFields(withUnknown));
  }

  @Test
  public void rejectsUnknownScheme() {
    assertFalse(PQAuthSigValidator.isLengthWithinBounds(
        sig(PQScheme.UNKNOWN_PQ_SCHEME, 0, 0)));
  }
}
