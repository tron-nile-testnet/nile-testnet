package org.tron.core.utils;

import com.google.protobuf.ByteString;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.store.AccountStore;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.store.WitnessStore;

public final class PqWitnessReadiness {

  public static final int MIN_PQ_WITNESSES = 19;

  private PqWitnessReadiness() {
  }

  public static int count(List<ByteString> schedule, WitnessStore witnesses, AccountStore accounts,
      DynamicPropertiesStore properties) {
    boolean multiSign = properties.getAllowMultiSign() == 1;
    Set<ByteString> signers = new HashSet<>();
    for (ByteString address : schedule) {
      byte[] key = address.toByteArray();
      WitnessCapsule witness = witnesses.get(key);
      if (witness == null || witness.getLatestPqSignerAddress().isEmpty()
          || !properties.isPqSchemeAllowed(witness.getLatestPqScheme())) {
        continue;
      }
      AccountCapsule account = accounts.get(key);
      if (multiSign && account == null) {
        continue;
      }
      ByteString expected = multiSign
          ? ByteString.copyFrom(account.getWitnessPermissionAddress()) : address;
      if (expected.equals(witness.getLatestPqSignerAddress())) {
        signers.add(expected);
      }
    }
    return signers.size();
  }
}
