package org.tron.core.db;

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import org.tron.common.crypto.pqc.PQAuthSigValidator;
import org.tron.common.crypto.pqc.PQSchemeRegistry;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract;
import org.tron.protos.contract.AccountContract.PqPublicKeyRegisterContract;

/** Tracks only transactions already accepted into this block. */
final class PqBlockSigners {

  private final Set<ByteString> registered = new HashSet<>();
  private final Set<ByteString> used = new HashSet<>();

  static ByteString target(Transaction tx) {
    if (tx.getRawData().getContractCount() != 1) {
      return null;
    }
    Contract contract = tx.getRawData().getContract(0);
    if (contract.getType() != Contract.ContractType.PqPublicKeyRegisterContract) {
      return null;
    }
    try {
      return contract.getParameter().unpack(PqPublicKeyRegisterContract.class).getSignerAddress();
    } catch (InvalidProtocolBufferException e) {
      // Invalid contracts cannot reserve a target. Signature validation rejects them.
      return null;
    }
  }

  static Set<ByteString> signers(Transaction tx) throws ValidateSignatureException {
    if (tx.getPqAuthSigCount() == 0) {
      return Collections.emptySet();
    }
    Set<ByteString> addresses = new HashSet<>();
    for (PQAuthSig sig : tx.getPqAuthSigList()) {
      if (!PQAuthSigValidator.isLengthWithinBounds(sig)) {
        throw new ValidateSignatureException("Invalid PQ signature format");
      }
      addresses.add(sig.hasSignerAddress() ? sig.getSignerAddress() : ByteString.copyFrom(
          PQSchemeRegistry.computeAddress(sig.getScheme(), sig.getPublicKey().toByteArray())));
    }
    return addresses;
  }

  boolean conflicts(ByteString target, Set<ByteString> signers) {
    return (target != null && used.contains(target))
        || !Collections.disjoint(registered, signers);
  }

  void add(ByteString target, Set<ByteString> signers) {
    if (target != null) {
      registered.add(target);
    }
    used.addAll(signers);
  }

  static void check(Collection<TransactionCapsule> transactions) throws ValidateSignatureException {
    PqBlockSigners block = new PqBlockSigners();
    for (TransactionCapsule capsule : transactions) {
      Transaction tx = capsule.getInstance();
      ByteString target = target(tx);
      Set<ByteString> signers = signers(tx);
      // Compare before insertion so a registration can sign for itself.
      if (block.conflicts(target, signers)) {
        throw new ValidateSignatureException("PQ registration and signer use in the same block");
      }
      block.add(target, signers);
    }
  }
}
