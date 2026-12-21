package org.tron.core.services;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_FN_DSA_512;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_ML_DSA_44;
import static org.tron.core.utils.ProposalUtil.ProposalType.PQ_PUBLIC_KEY_REGISTRATION_FEE;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.annotation.Resource;
import org.junit.BeforeClass;
import org.junit.Test;
import org.tron.common.BaseTest;
import org.tron.common.TestConstants;
import org.tron.core.Wallet;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.config.args.Args;
import org.tron.core.consensus.ProposalService;
import org.tron.core.db2.ISession;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.protos.Protocol.Proposal;

public class PqProposalConfigTest extends BaseTest {

  @Resource
  private Wallet wallet;

  @BeforeClass
  public static void init() throws IOException {
    Path conf = temporaryFolder.newFile("local-pq.conf").toPath();
    String config = "include classpath(\"" + TestConstants.TEST_CONF + "\")\n"
        + "committee.allowFnDsa512 = 1\n"
        + "committee.allowMlDsa44 = 1\n";
    Files.write(conf, config.getBytes(StandardCharsets.UTF_8));
    Args.setParam(new String[]{"--output-directory", dbPath()}, conf.toString());
  }

  @Test
  public void registrationFeeIsQueryableAndRevocable() {
    DynamicPropertiesStore store = dbManager.getDynamicPropertiesStore();
    assertEquals(1_000_000L, store.getPqPublicKeyRegistrationFee());
    try (ISession ignored = dbManager.getRevokingStore().buildSession(true)) {
      store.saveLatestVersion(42);
      assertTrue(ProposalService.process(dbManager, new ProposalCapsule(Proposal.newBuilder()
          .putParameters(PQ_PUBLIC_KEY_REGISTRATION_FEE.getCode(), 2_000_000L).build())));
      assertEquals(2_000_000L, store.getPqPublicKeyRegistrationFee());
      assertTrue(wallet.getChainParameters().getChainParameterList().stream()
          .anyMatch(p -> p.getKey().equals("getPqPublicKeyRegistrationFee")
              && p.getValue() == 2_000_000L));
    }
    assertEquals(1_000_000L, store.getPqPublicKeyRegistrationFee());
  }

  @Test
  public void onlyAppliedProposalsEnablePqSchemes() {
    DynamicPropertiesStore store = dbManager.getDynamicPropertiesStore();
    assertFalse(store.allowFnDsa512());
    assertFalse(store.allowMlDsa44());

    assertTrue(ProposalService.process(dbManager, new ProposalCapsule(Proposal.newBuilder()
        .putParameters(ALLOW_FN_DSA_512.getCode(), 1L).build())));
    assertTrue(store.allowFnDsa512());
    assertFalse(store.allowMlDsa44());

    assertTrue(ProposalService.process(dbManager, new ProposalCapsule(Proposal.newBuilder()
        .putParameters(ALLOW_ML_DSA_44.getCode(), 1L).build())));
    assertTrue(store.allowFnDsa512());
    assertTrue(store.allowMlDsa44());
  }
}
