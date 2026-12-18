package org.tron.core.services;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ForkBlockVersionEnum.VERSION_4_8_2_PQ1;
import static org.tron.core.config.Parameter.ForkBlockVersionEnum.VERSION_4_8_3_PQ2;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_FN_DSA_512;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_ML_DSA_44;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_TVM_FN_DSA_512;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_TVM_ML_DSA_44;

import java.util.Arrays;
import java.util.Map;
import java.util.stream.Collectors;
import javax.annotation.Resource;
import org.junit.Before;
import org.junit.Test;
import org.tron.common.BaseTest;
import org.tron.common.TestConstants;
import org.tron.common.runtime.vm.DataWord;
import org.tron.common.utils.ForkController;
import org.tron.core.Wallet;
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

  @Before
  public void setUp() {
    store = dbManager.getDynamicPropertiesStore();
    fork = chainBaseManager.getForkController();
    fork.init(chainBaseManager);
    ConfigLoader.disable = false;
  }

  private void setVotes(int votes) {
    store.saveLatestBlockHeaderTimestamp(
        VERSION_4_8_3_PQ2.getHardForkTime() + store.getMaintenanceTimeInterval());
    byte[] stats = new byte[27];
    Arrays.fill(stats, (byte) 1);
    store.statsByVersion(VERSION_4_8_2_PQ1.getValue(), stats.clone());
    Arrays.fill(stats, votes, stats.length, (byte) 0);
    store.statsByVersion(VERSION_4_8_3_PQ2.getValue(), stats);
  }

  private void validate(ProposalType type, long value) throws ContractValidateException {
    ProposalUtil.validator(store, fork, type.getCode(), value);
  }

  private void apply(ProposalType type, long value) throws ContractValidateException {
    validate(type, value);
    assertTrue(ProposalService.process(dbManager, new ProposalCapsule(Proposal.newBuilder()
        .putParameters(type.getCode(), value).build())));
  }

  @Test
  public void tvmProposalsRequirePq2AndAChangeOfValue() throws Exception {
    assertEquals(1004L, ALLOW_TVM_FN_DSA_512.getCode());
    assertEquals(1005L, ALLOW_TVM_ML_DSA_44.getCode());
    try (ISession ignored = dbManager.getRevokingStore().buildSession()) {
      setVotes(21);
      apply(ALLOW_FN_DSA_512, 1);
      assertThrows(ContractValidateException.class, () -> validate(ALLOW_TVM_FN_DSA_512, 0));
      assertThrows(ContractValidateException.class, () -> validate(ALLOW_TVM_ML_DSA_44, 1));
      setVotes(22);
      for (ProposalType type : new ProposalType[]{ALLOW_TVM_FN_DSA_512, ALLOW_TVM_ML_DSA_44}) {
        assertThrows(ContractValidateException.class, () -> validate(type, -1));
        assertThrows(ContractValidateException.class, () -> validate(type, 2));
      }
      assertThrows(ContractValidateException.class, () -> validate(ALLOW_TVM_FN_DSA_512, 1));
      assertThrows(ContractValidateException.class, () -> validate(ALLOW_TVM_ML_DSA_44, 0));
      assertFalse(store.hasAllowTvmFnDsa512());
      apply(ALLOW_TVM_FN_DSA_512, 0);
      apply(ALLOW_TVM_ML_DSA_44, 1);
      assertState(true, false, false, true);
      apply(ALLOW_FN_DSA_512, 0);
      apply(ALLOW_FN_DSA_512, 1);
      assertState(true, false, false, true);
    }
  }

  @Test
  public void historicalFnStateFollowsNativeUntilFirstPq2ChangeAndRollsBack() throws Exception {
    try (ISession history = dbManager.getRevokingStore().buildSession()) {
      setVotes(21);
      assertState(false, false, false, false);
      apply(ALLOW_FN_DSA_512, 1);
      assertState(true, true, false, false);
      assertFalse(store.hasAllowTvmFnDsa512());
      // The native proposal was created before PQ2 and takes effect after the fork.
      validate(ALLOW_FN_DSA_512, 0);
      ProposalCapsule pending = new ProposalCapsule(Proposal.newBuilder()
          .putParameters(ALLOW_FN_DSA_512.getCode(), 0).build());
      try (ISession upgrade = dbManager.getRevokingStore().buildSession()) {
        setVotes(22);
        assertState(true, true, false, false);
        assertTrue(ProposalService.process(dbManager, pending));
        assertTrue(store.hasAllowTvmFnDsa512());
        assertState(false, true, false, false);
        apply(ALLOW_ML_DSA_44, 1);
        assertState(false, true, true, false);
        apply(ALLOW_TVM_ML_DSA_44, 1);
        assertState(false, true, true, true);
        apply(ALLOW_TVM_FN_DSA_512, 0);
        apply(ALLOW_ML_DSA_44, 0);
        assertState(false, false, false, true);
        apply(ALLOW_TVM_ML_DSA_44, 0);
        apply(ALLOW_TVM_FN_DSA_512, 1);
        assertState(false, true, false, false);
      }
      assertFalse(store.hasAllowTvmFnDsa512());
      assertState(true, true, false, false);
      apply(ALLOW_FN_DSA_512, 0);
      assertState(false, false, false, false);
    }
  }

  @Test
  public void firstNativeEnableAfterPq2PreservesDisabledTvm() throws Exception {
    try (ISession ignored = dbManager.getRevokingStore().buildSession()) {
      setVotes(22);
      apply(ALLOW_FN_DSA_512, 1);
      apply(ALLOW_ML_DSA_44, 1);
      assertTrue(store.hasAllowTvmFnDsa512());
      assertState(true, false, true, false);
      apply(ALLOW_TVM_FN_DSA_512, 1);
      apply(ALLOW_TVM_ML_DSA_44, 1);
      assertState(true, true, true, true);
    }
  }

  @Test
  public void explicitTvmValueWinsInBothParameterOrders() throws Exception {
    for (boolean nativeFirst : new boolean[]{true, false}) {
      try (ISession ignored = dbManager.getRevokingStore().buildSession()) {
        setVotes(22);
        ProposalType first = nativeFirst ? ALLOW_FN_DSA_512 : ALLOW_TVM_FN_DSA_512;
        ProposalType second = nativeFirst ? ALLOW_TVM_FN_DSA_512 : ALLOW_FN_DSA_512;
        validate(first, 1);
        validate(second, 1);
        assertTrue(ProposalService.process(dbManager, new ProposalCapsule(Proposal.newBuilder()
            .putParameters(first.getCode(), 1L).putParameters(second.getCode(), 1L).build())));
        assertState(true, true, false, false);
        apply(ALLOW_FN_DSA_512, 0);
        assertState(false, true, false, false);
      }
    }
  }

  private void assertState(boolean fnNative, boolean fnTvm, boolean mlNative, boolean mlTvm) {
    assertEquals(fnNative, store.isPqSchemeAllowed(PQScheme.FN_DSA_512));
    assertEquals(mlNative, store.isPqSchemeAllowed(PQScheme.ML_DSA_44));
    assertEquals(fnNative || mlNative, store.isAnyPqSchemeAllowed());
    ConfigLoader.load(StoreFactory.getInstance(), false);
    assertPrecompile(0x02000016, fnTvm);
    assertPrecompile(0x02000017, fnTvm);
    assertPrecompile(0x02000018, mlTvm);
    assertPrecompile(0x02000019, mlTvm);
    assertPrecompile(0x0200001a, fnTvm || mlTvm);
    Map<String, Long> params = wallet.getChainParameters().getChainParameterList().stream()
        .collect(Collectors.toMap(ChainParameter::getKey, ChainParameter::getValue));
    assertEquals(fnNative ? 1L : 0L, params.get("getAllowFnDsa512").longValue());
    assertEquals(fnTvm ? 1L : 0L, params.get("getAllowTvmFnDsa512").longValue());
    assertEquals(mlNative ? 1L : 0L, params.get("getAllowMlDsa44").longValue());
    assertEquals(mlTvm ? 1L : 0L, params.get("getAllowTvmMlDsa44").longValue());
  }

  private void assertPrecompile(int address, boolean enabled) {
    DataWord word = new DataWord(address);
    assertEquals(enabled, PrecompiledContracts.getContractForAddress(word) != null);
  }
}
