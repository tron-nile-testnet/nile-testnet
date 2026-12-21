package org.tron.common.crypto.pqc;

import com.google.protobuf.CodedInputStream;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.WireFormat;
import java.io.IOException;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.BlockHeader;
import org.tron.protos.Protocol.HelloMessage;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transactions;

/** Checks the wire tags that a generated oneof parser would otherwise discard. */
public final class PQAuthSigWire {

  private PQAuthSigWire() {
  }

  public static void checkTransaction(byte[] data) throws IOException {
    checkFields(CodedInputStream.newInstance(data), Transaction.PQ_AUTH_SIG_FIELD_NUMBER,
        in -> checkSignature(in, true));
  }

  public static void checkTransactions(byte[] data) throws IOException {
    checkFields(CodedInputStream.newInstance(data), Transactions.TRANSACTIONS_FIELD_NUMBER,
        tx -> checkFields(tx, Transaction.PQ_AUTH_SIG_FIELD_NUMBER,
            sig -> checkSignature(sig, true)));
  }

  public static void checkBlock(byte[] data) throws IOException {
    CodedInputStream in = CodedInputStream.newInstance(data);
    int tag;
    while ((tag = in.readTag()) != 0) {
      if (tag == messageTag(Block.TRANSACTIONS_FIELD_NUMBER)) {
        checkChild(in, tx -> checkFields(tx, Transaction.PQ_AUTH_SIG_FIELD_NUMBER,
            sig -> checkSignature(sig, true)));
      } else if (tag == messageTag(Block.BLOCK_HEADER_FIELD_NUMBER)) {
        checkChild(in, header -> checkFields(header, BlockHeader.PQ_AUTH_SIG_FIELD_NUMBER,
            sig -> checkSignature(sig, false)));
      } else {
        skip(in, tag);
      }
    }
  }

  public static void checkTransactionSignature(byte[] data) throws IOException {
    checkSignature(CodedInputStream.newInstance(data), true);
  }

  public static void checkHello(byte[] data) throws IOException {
    checkFields(CodedInputStream.newInstance(data), HelloMessage.PQ_AUTH_SIG_FIELD_NUMBER,
        sig -> checkSignature(sig, false));
  }

  private static void checkSignature(CodedInputStream in, boolean allowAddress) throws IOException {
    boolean publicKey = false;
    boolean signerAddress = false;
    int tag;
    while ((tag = in.readTag()) != 0) {
      int field = WireFormat.getTagFieldNumber(tag);
      publicKey |= field == PQAuthSig.PUBLIC_KEY_FIELD_NUMBER;
      signerAddress |= field == PQAuthSig.SIGNER_ADDRESS_FIELD_NUMBER;
      if (signerAddress && (!allowAddress || publicKey
          || (field == PQAuthSig.SIGNER_ADDRESS_FIELD_NUMBER
              && tag != messageTag(PQAuthSig.SIGNER_ADDRESS_FIELD_NUMBER)))) {
        throw new InvalidProtocolBufferException("Invalid PQ signature key source");
      }
      skip(in, tag);
    }
  }

  private static void checkFields(CodedInputStream in, int field, Checker checker)
      throws IOException {
    int tag;
    while ((tag = in.readTag()) != 0) {
      if (tag == messageTag(field)) {
        checkChild(in, checker);
      } else {
        skip(in, tag);
      }
    }
  }

  private static void checkChild(CodedInputStream in, Checker checker) throws IOException {
    int limit = in.pushLimit(in.readRawVarint32());
    try {
      checker.check(in);
    } finally {
      in.popLimit(limit);
    }
  }

  private static int messageTag(int field) {
    return (field << 3) | WireFormat.WIRETYPE_LENGTH_DELIMITED;
  }

  private static void skip(CodedInputStream in, int tag) throws IOException {
    if (!in.skipField(tag)) {
      throw new InvalidProtocolBufferException("Unexpected end group");
    }
  }

  @FunctionalInterface
  private interface Checker {

    void check(CodedInputStream in) throws IOException;
  }
}
