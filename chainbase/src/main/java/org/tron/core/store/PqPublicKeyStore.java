package org.tron.core.store;

import com.google.protobuf.InvalidProtocolBufferException;
import java.util.Arrays;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.tron.common.crypto.pqc.PQSchemeRegistry;
import org.tron.core.capsule.PqPublicKeyCapsule;
import org.tron.core.db.TronStoreWithRevoking;
import org.tron.protos.Protocol.PqPublicKeyRecord;

@Component
public class PqPublicKeyStore extends TronStoreWithRevoking<PqPublicKeyCapsule> {

  @Autowired
  public PqPublicKeyStore(@Value("pq-public-key") String dbName) {
    super(dbName);
  }

  public PqPublicKeyRecord find(byte[] address) {
    byte[] data;
    try {
      data = revokingDB.getUnchecked(address);
    } catch (RuntimeException e) {
      throw new ReadException("Cannot read PQ public key registry", e);
    }
    if (data == null) {
      return null;
    }
    try {
      PqPublicKeyRecord record = PqPublicKeyRecord.parseFrom(data);
      byte[] publicKey = record.getPublicKey().toByteArray();
      if (!PQSchemeRegistry.isRegistrablePublicKey(record.getScheme(), publicKey)
          || !Arrays.equals(address, PQSchemeRegistry.computeAddress(record.getScheme(), publicKey))
          || record.getUnknownFields().getSerializedSize() != 0) {
        throw new MalformedRecordException(null);
      }
      return record;
    } catch (InvalidProtocolBufferException e) {
      throw new MalformedRecordException(e);
    }
  }

  public static class ReadException extends IllegalStateException {

    private ReadException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  public static final class MalformedRecordException extends ReadException {

    private MalformedRecordException(InvalidProtocolBufferException cause) {
      super("Cannot decode registered PQ public key", cause);
    }
  }
}
