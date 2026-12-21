package org.tron.core.capsule;

import com.google.protobuf.InvalidProtocolBufferException;
import lombok.AllArgsConstructor;
import org.tron.protos.Protocol.PqPublicKeyRecord;

@AllArgsConstructor
public final class PqPublicKeyCapsule implements ProtoCapsule<PqPublicKeyRecord> {

  private final PqPublicKeyRecord record;

  public PqPublicKeyCapsule(byte[] data) throws InvalidProtocolBufferException {
    this(PqPublicKeyRecord.parseFrom(data));
  }

  @Override
  public byte[] getData() {
    return record.toByteArray();
  }

  @Override
  public PqPublicKeyRecord getInstance() {
    return record;
  }
}
