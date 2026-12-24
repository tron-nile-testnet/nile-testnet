package org.tron.core.services;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ForkBlockVersionEnum.VERSION_4_8_2_PQ1;
import static org.tron.core.config.Parameter.ForkBlockVersionEnum.VERSION_4_8_3_PQ2;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_FN_DSA_512;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_ML_DSA_44;

import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import javax.annotation.Resource;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.tron.common.BaseTest;
import org.tron.common.TestConstants;
import org.tron.common.runtime.vm.DataWord;
import org.tron.common.utils.ForkController;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.Wallet;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.config.args.Args;
import org.tron.core.consensus.ProposalService;
import org.tron.core.db2.ISession;
import org.tron.core.exception.ContractValidateException;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.store.StoreFactory;
import org.tron.core.utils.ProposalUtil;
import org.tron.core.utils.ProposalUtil.ProposalType;
import org.tron.core.vm.PrecompiledContracts;
import org.tron.core.vm.config.ConfigLoader;
import org.tron.protos.Protocol.ChainParameters.ChainParameter;
import org.tron.protos.Protocol.PQScheme;
import org.tron.protos.Protocol.Proposal;

public class PqTvmProposalTest extends BaseTest {

  static {
    Args.setParam(new String[]{"--output-directory", dbPath()}, TestConstants.TEST_CONF);
  }

  @Resource
  private Wallet wallet;
  private DynamicPropertiesStore store;
  private ForkController fork;
  private ISession session;

  @Before
  public void setUp() {
    store = dbManager.getDynamicPropertiesStore();
    fork = chainBaseManager.getForkController();
    fork.init(chainBaseManager);
    ConfigLoader.disable = false;
    session = dbManager.getRevokingStore().buildSession();
    store.saveLatestBlockHeaderTimestamp(
        VERSION_4_8_3_PQ2.getHardForkTime() + store.getMaintenanceTimeInterval());
    byte[] stats = new byte[27];
    Arrays.fill(stats, (byte) 1);
    store.statsByVersion(VERSION_4_8_2_PQ1.getValue(), stats.clone());
    Arrays.fill(stats, 21, stats.length, (byte) 0);
    store.statsByVersion(VERSION_4_8_3_PQ2.getValue(), stats);
    List<ByteString> witnesses = new ArrayList<>();
    for (int i = 0; i < stats.length; i++) {
      byte[] address = new byte[21];
      address[20] = (byte) i;
      witnesses.add(ByteString.copyFrom(address));
    }
    chainBaseManager.getWitnessScheduleStore().saveActiveWitnesses(witnesses);
    assertFalse(fork.pass(VERSION_4_8_3_PQ2));
  }

  @After
  public void tearDown() {
    session.close();
  }

  private void vote(int witness) {
    ByteString address = chainBaseManager.getWitnessScheduleStore().getActiveWitnesses()
        .get(witness);
    dbManager.updateFork(new BlockCapsule(1L, Sha256Hash.ZERO_HASH,
        store.getLatestBlockHeaderTimestamp(), address));
  }

  private void validate(ProposalType type, long value) throws ContractValidateException {
    ProposalUtil.validator(store, fork, type.getCode(), value);
  }

  private void apply(ProposalType type, long value) throws ContractValidateException {
    validate(type, value);
    Proposal proposal = Proposal.newBuilder().putParameters(type.getCode(), value).build();
    assertTrue(ProposalService.process(dbManager, new ProposalCapsule(proposal)));
  }

  @Test
  public void proposalValidationChangesAtPq2() throws Exception {
    ProposalType[] types = {ALLOW_FN_DSA_512, ALLOW_ML_DSA_44};
    for (ProposalType type : types) {
      validate(type, 1);
      assertThrows(ContractValidateException.class, () -> validate(type, 2));
      assertThrows(ContractValidateException.class, () -> validate(type, 3));
    }

    vote(21);
    assertTrue(fork.pass(VERSION_4_8_3_PQ2));
    for (ProposalType type : types) {
      for (long invalid : new long[]{-1, 4, Long.MAX_VALUE}) {
        assertThrows(ContractValidateException.class, () -> validate(type, invalid));
      }
    }
  }

  @Test
  public void algorithmsCanChangeIndependently() throws Exception {
    vote(21);
    for (long mode : new long[]{1, 2, 3, 0}) {
      apply(ALLOW_FN_DSA_512, mode);
      assertModes(mode, 0);
      assertThrows(ContractValidateException.class, () -> validate(ALLOW_FN_DSA_512, mode));
    }
    for (long mode : new long[]{1, 2, 3, 0}) {
      apply(ALLOW_ML_DSA_44, mode);
      assertModes(0, mode);
      assertThrows(ContractValidateException.class, () -> validate(ALLOW_ML_DSA_44, mode));
    }
  }

  @Test
  public void legacyModesSurviveActivationRollbackAndReplay() throws Exception {
    apply(ALLOW_FN_DSA_512, 1);
    vote(0); // Still 21 of 27.
    assertModes(1, 0);
    try (ISession upgrade = dbManager.getRevokingStore().buildSession()) {
      vote(21);
      assertModes(1, 0);
      apply(ALLOW_FN_DSA_512, 2);
      apply(ALLOW_ML_DSA_44, 3);
      assertModes(2, 3);
    }
    assertFalse(fork.pass(VERSION_4_8_3_PQ2));
    assertModes(1, 0);
    assertThrows(ContractValidateException.class, () -> validate(ALLOW_FN_DSA_512, 2));
    vote(21);
    assertModes(1, 0);
    apply(ALLOW_FN_DSA_512, 2);
    apply(ALLOW_ML_DSA_44, 3);
    assertModes(2, 3);
  }

  @Test
  public void legacyModesSurviveUpgradeWithPersistedVotes() throws Exception {
    apply(ALLOW_FN_DSA_512, 1);
    apply(ALLOW_ML_DSA_44, 1);
    assertModes(1, 1);

    // An older node recorded enough votes without observing the PQ2 transition.
    byte[] stats = store.statsByVersion(VERSION_4_8_3_PQ2.getValue());
    stats[21] = 1;
    store.statsByVersion(VERSION_4_8_3_PQ2.getValue(), stats);
    fork.init(chainBaseManager);
    assertTrue(fork.pass(VERSION_4_8_3_PQ2));
    assertModes(1, 1);
    fork.reset();
    vote(22);
    assertModes(1, 1);
  }

  @Test
  public void legacyProposalCanTakeEffectAfterMaintenanceAndActivation() throws Exception {
    apply(ALLOW_ML_DSA_44, 1);
    assertModes(0, 1);
    validate(ALLOW_FN_DSA_512, 1);
    Proposal proposal = Proposal.newBuilder()
        .putParameters(ALLOW_FN_DSA_512.getCode(), 1).build();
    fork.reset();
    assertFalse(fork.pass(VERSION_4_8_3_PQ2));
    assertModes(0, 1);
    for (int i = 0; i < 22; i++) {
      vote(i);
    }
    assertTrue(fork.pass(VERSION_4_8_3_PQ2));
    assertModes(0, 1);
    assertTrue(ProposalService.process(dbManager, new ProposalCapsule(proposal)));
    assertModes(1, 1);
  }

  private void assertModes(long fn, long ml) {
    Map<String, Long> params = wallet.getChainParameters().getChainParameterList().stream()
        .collect(Collectors.toMap(ChainParameter::getKey, ChainParameter::getValue));
    assertFalse(params.containsKey("getAllowTvmFnDsa512"));
    assertFalse(params.containsKey("getAllowTvmMlDsa44"));
    assertEquals(fn, params.get("getAllowFnDsa512").longValue());
    assertEquals(ml, params.get("getAllowMlDsa44").longValue());

    boolean fnNative = fn == 1 || fn == 2;
    boolean mlNative = ml == 1 || ml == 2;
    assertEquals(fnNative, store.isPqSchemeAllowed(PQScheme.FN_DSA_512));
    assertEquals(mlNative, store.isPqSchemeAllowed(PQScheme.ML_DSA_44));
    assertEquals(fnNative || mlNative, store.isAnyPqSchemeAllowed());

    boolean fnTvm = fn == 1 || fn == 3;
    boolean mlTvm = ml == 1 || ml == 3;
    ConfigLoader.load(StoreFactory.getInstance(), false);
    assertPrecompile(0x02000016, fnTvm);
    assertPrecompile(0x02000017, fnTvm);
    assertPrecompile(0x02000018, mlTvm);
    assertPrecompile(0x02000019, mlTvm);
    assertPrecompile(0x0200001a, fnTvm || mlTvm);
  }

  private void assertPrecompile(int address, boolean enabled) {
    DataWord word = new DataWord(address);
    assertEquals(enabled, PrecompiledContracts.getContractForAddress(word) != null);
  }
}
