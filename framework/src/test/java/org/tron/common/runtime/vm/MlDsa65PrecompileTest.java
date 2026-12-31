package org.tron.common.runtime.vm;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.Arrays;
import java.util.Collections;
import org.bouncycastle.util.encoders.Hex;
import org.junit.After;
import org.junit.Test;
import org.tron.common.crypto.pqc.MLDSA44;
import org.tron.common.crypto.pqc.MLDSA65;
import org.tron.common.utils.ByteUtil;
import org.tron.common.utils.client.utils.AbiUtil;
import org.tron.core.vm.PrecompiledContracts;
import org.tron.core.vm.PrecompiledContracts.PrecompiledContract;
import org.tron.core.vm.config.VMConfig;

public class MlDsa65PrecompileTest {
  private static final DataWord SINGLE = new DataWord(0x0200001d);
  private static final DataWord BATCH = new DataWord(0x0200001e);

  @After
  public void resetProposal() {
    VMConfig.clearLocalSnapshot();
  }

  private void setMlDsa65Enabled(boolean enabled) {
    VMConfig.Snapshot snapshot = new VMConfig.Snapshot();
    snapshot.allowMlDsa65 = enabled;
    VMConfig.setLocalSnapshot(snapshot);
  }

  @Test
  public void singleChecksProposalWireLayoutAndPrice() {
    setMlDsa65Enabled(false);
    assertNull(PrecompiledContracts.getContractForAddress(SINGLE));
    assertNull(PrecompiledContracts.getContractForAddress(BATCH));
    setMlDsa65Enabled(true);
    PrecompiledContract contract = PrecompiledContracts.getContractForAddress(SINGLE);
    MLDSA65 key = new MLDSA65();
    byte[] msg = new byte[32];
    byte[] input = ByteUtil.merge(msg, key.sign(msg), key.getPublicKey());
    assertEquals(5293, input.length);
    assertEquals(6000, contract.getEnergyForData(input));
    assertArrayEquals(DataWord.ONE().getData(), contract.execute(input).getRight());
    input[0] ^= 1;
    assertArrayEquals(DataWord.ZERO().getData(), contract.execute(input).getRight());
    assertArrayEquals(DataWord.ZERO().getData(),
        contract.execute(Arrays.copyOf(input, input.length + 1)).getRight());
  }

  @Test
  public void dedicatedPrecompilesRejectMlDsa44Signatures() {
    setMlDsa65Enabled(true);
    MLDSA44 key = new MLDSA44();
    byte[] msg = new byte[32];
    byte[] sig = key.sign(msg);
    byte[] pk = key.getPublicKey();
    assertArrayEquals(DataWord.ZERO().getData(), PrecompiledContracts.getContractForAddress(SINGLE)
        .execute(ByteUtil.merge(msg, sig, pk)).getRight());

    String address = "0x" + Hex.toHexString(new DataWord(key.getAddress()).getData());
    byte[] input = Hex.decode(AbiUtil.parseParameters("batch(bytes32,bytes[],bytes[],bytes32[])",
        Arrays.asList("0x" + Hex.toHexString(msg),
            Collections.singletonList("0x" + Hex.toHexString(sig)),
            Collections.singletonList("0x" + Hex.toHexString(pk)),
            Collections.singletonList(address))));
    PrecompiledContract batch = PrecompiledContracts.getOptimizedContractForConstant(
        PrecompiledContracts.getContractForAddress(BATCH));
    batch.setConstantCall(true);
    assertArrayEquals(DataWord.ZERO().getData(), batch.execute(input).getRight());
  }

  @Test
  public void batchVerifiesEachEntryAndChargesForBoth() {
    setMlDsa65Enabled(true);
    PrecompiledContract contract = PrecompiledContracts.getOptimizedContractForConstant(
        PrecompiledContracts.getContractForAddress(BATCH));
    MLDSA65 key = new MLDSA65();
    byte[] msg = new byte[32];
    String sig = "0x" + Hex.toHexString(key.sign(msg));
    String pk = "0x" + Hex.toHexString(key.getPublicKey());
    String address = "0x" + Hex.toHexString(new DataWord(key.getAddress()).getData());
    String zero = "0x" + Hex.toHexString(msg);
    byte[] input = Hex.decode(AbiUtil.parseParameters("batch(bytes32,bytes[],bytes[],bytes32[])",
        Arrays.asList(zero, Arrays.asList(sig, sig), Arrays.asList(pk, pk),
            Arrays.asList(address, zero))));
    byte[] expected = new byte[32];
    expected[0] = 1;
    assertEquals(9600, contract.getEnergyForData(input));
    contract.setConstantCall(true);
    assertArrayEquals(expected, contract.execute(input).getRight());
    contract.setConstantCall(false);
    contract.setVmShouldEndInUs(System.nanoTime() / 1000 + 10_000_000L);
    assertArrayEquals(expected, contract.execute(input).getRight());
  }
}
