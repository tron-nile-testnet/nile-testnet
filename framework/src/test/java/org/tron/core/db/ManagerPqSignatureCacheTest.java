package org.tron.core.db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import org.junit.Test;
import org.tron.common.BaseMethodTest;
import org.tron.common.crypto.ECKey;
import org.tron.common.crypto.pqc.FNDSA512;
import org.tron.common.crypto.pqc.MLDSA44;
import org.tron.common.crypto.pqc.PQSignature;
import org.tron.common.utils.ReflectUtils;
import org.tron.consensus.Consensus;
import org.tron.consensus.base.Param;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.utils.ProposalUtil.ProposalType;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.Proposal.State;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.contract.BalanceContract.TransferContract;

public class ManagerPqSignatureCacheTest extends BaseMethodTest {

  private static final ForkBlockVersionEnum PQ2 = ForkBlockVersionEnum.VERSION_4_8_3_PQ2;
  private static final long MAINTENANCE = 1650000000000L;
  private final ECKey witnessKey = ECKey.fromPrivate(BigInteger.ONE);
  private final ByteString witness = ByteString.copyFrom(witnessKey.getAddress());
  private DynamicPropertiesStore store;
  private BlockCapsule parent;

  @Override
  protected void afterInit() {
    dbManager.stopRePushThread();
    store = dbManager.getDynamicPropertiesStore();
    store.saveNextMaintenanceTime(MAINTENANCE);
    Consensus consensus = mock(Consensus.class);
    when(consensus.validBlock(any())).thenReturn(true);
    when(consensus.applyBlock(any())).thenReturn(true);
    ReflectUtils.setFieldValue(dbManager, "consensus", consensus);
    dbManager.getAccountStore().put(witness.toByteArray(),
        new AccountCapsule(Account.newBuilder().setAddress(witness).build()));
    ByteString other = ByteString.copyFrom(ECKey.fromPrivate(BigInteger.TEN).getAddress());
    for (ByteString address : Arrays.asList(witness, other)) {
      dbManager.getWitnessStore().put(address.toByteArray(), new WitnessCapsule(address));
    }
    dbManager.getWitnessScheduleStore().saveActiveWitnesses(Arrays.asList(witness, other));
  }

  @Test
  public void disableFnDsaWhileMlDsaRemainsEnabled() throws Exception {
    store.saveAllowFnDsa512(1);
    store.saveAllowMlDsa44(1);
    checkDisable(new FNDSA512(), ProposalType.ALLOW_FN_DSA_512);
    assertTrue(store.allowMlDsa44());
  }

  @Test
  public void disableLastEnabledScheme() throws Exception {
    store.saveAllowFnDsa512(0);
    store.saveAllowMlDsa44(1);
    checkDisable(new MLDSA44(), ProposalType.ALLOW_ML_DSA_44);
    assertFalse(store.isAnyPqSchemeAllowed());
  }

  private void checkDisable(PQSignature signer, ProposalType type) throws Exception {
    prepare(signer, type, 0, true);
    List<TransactionCapsule> cached = populateQueues(signer);
    TransactionCapsule inH = transfer(signer, 5);
    dbManager.pushBlock(block(MAINTENANCE, inH));
    assertTrue(dbManager.getTransactionStore().has(inH.getTransactionId().getBytes()));
    assertFalse(store.isPqSchemeAllowed(signer.getScheme()));
    for (TransactionCapsule tx : cached) {
      assertFalse(tx.isVerified());
    }

    // Re-push and block production must both exclude transactions signed before maintenance.
    dbManager.rePush(cached.get(0));
    assertTrue(dbManager.getPendingTransactions().isEmpty());
    assertTrue(dbManager.getRePushTransactions().contains(cached.get(1)));
    Param.Miner miner = Param.getInstance().new Miner(witnessKey.getPrivKeyBytes(),
        witness, witness);
    assertTrue(dbManager.generateBlock(miner, MAINTENANCE + 3000, Long.MAX_VALUE)
        .getTransactions().isEmpty());

    // A receiver with a matching pending transaction must make the same decision as a fresh one.
    dbManager.getPendingTransactions().add(cached.get(1));
    for (int i = 1; i <= 2; i++) {
      assertEquals(i == 1, dbManager.getPendingTransactions().contains(cached.get(i)));
      TransactionCapsule received = new TransactionCapsule(cached.get(i).getInstance());
      BlockCapsule next = block(MAINTENANCE + 3000, received);
      assertEquals(Collections.singletonList(received), dbManager.getVerifyTxs(next));
      assertThrows(ValidateSignatureException.class, () -> dbManager.pushBlock(next));
      assertFalse(dbManager.getTransactionStore().has(received.getTransactionId().getBytes()));
    }
  }

  @Test
  public void preservePrePq2Behavior() throws Exception {
    store.saveAllowFnDsa512(1);
    PQSignature signer = new FNDSA512();
    prepare(signer, ProposalType.ALLOW_FN_DSA_512, 0, false);
    List<TransactionCapsule> cached = populateQueues(signer);
    dbManager.pushBlock(block(MAINTENANCE));
    assertFalse(store.allowFnDsa512());
    cached.forEach(tx -> assertTrue(tx.isVerified()));
  }

  @Test
  public void noProposalPreservesVerification() throws Exception {
    List<TransactionCapsule> cached = prepareFnDsaQueues();
    assertEquals(0L, store.getLatestProposalNum());

    dbManager.pushBlock(block(MAINTENANCE));

    assertTrue(store.allowFnDsa512());
    assertFalse(store.allowMlDsa44());
    cached.forEach(tx -> assertTrue(tx.isVerified()));
  }

  @Test
  public void disapprovedProposalPreservesVerification() throws Exception {
    List<TransactionCapsule> cached = prepareFnDsaQueues();
    addProposal(ProposalType.ALLOW_FN_DSA_512, 0, false);

    dbManager.pushBlock(block(MAINTENANCE));

    assertEquals(State.DISAPPROVED,
        dbManager.getProposalStore().get(ProposalCapsule.calculateDbKey(1)).getState());
    assertTrue(store.allowFnDsa512());
    assertFalse(store.allowMlDsa44());
    cached.forEach(tx -> assertTrue(tx.isVerified()));
  }

  private List<TransactionCapsule> prepareFnDsaQueues() throws Exception {
    store.saveAllowFnDsa512(1);
    store.saveAllowMlDsa44(0);
    PQSignature signer = new FNDSA512();
    prepareMaintenance(signer, true);
    return populateQueues(signer);
  }

  @Test
  public void enablingAnotherSchemePreservesVerification() throws Exception {
    store.saveAllowFnDsa512(1);
    store.saveAllowMlDsa44(0);
    PQSignature signer = new FNDSA512();
    prepare(signer, ProposalType.ALLOW_ML_DSA_44, 1, true);
    List<TransactionCapsule> cached = populateQueues(signer);
    dbManager.pushBlock(block(MAINTENANCE));
    assertTrue(store.allowMlDsa44());
    cached.forEach(tx -> assertTrue(tx.isVerified()));
  }

  @Test
  public void rollingBackDisablementRestoresVerificationAndReapplyingInvalidatesAgain()
      throws Exception {
    store.saveAllowFnDsa512(1);
    PQSignature signer = new FNDSA512();
    prepare(signer, ProposalType.ALLOW_FN_DSA_512, 0, true);
    List<TransactionCapsule> cached = populateQueues(signer);
    dbManager.pushBlock(block(MAINTENANCE));
    dbManager.eraseBlock();
    assertTrue(store.allowFnDsa512());
    for (TransactionCapsule tx : cached) {
      assertFalse(tx.isVerified());
      assertTrue(tx.validateSignature(dbManager.getAccountStore(), store));
    }
    dbManager.pushBlock(block(MAINTENANCE));
    assertFalse(store.allowFnDsa512());
    cached.forEach(tx -> assertFalse(tx.isVerified()));
  }

  @Test
  public void rollingBackEnablementInvalidatesNewlyVerifiedTransactions() throws Exception {
    store.saveAllowFnDsa512(0);
    PQSignature signer = new FNDSA512();
    prepare(signer, ProposalType.ALLOW_FN_DSA_512, 1, true);
    dbManager.pushBlock(block(MAINTENANCE));
    assertTrue(store.allowFnDsa512());
    List<TransactionCapsule> cached = populateQueues(signer);
    dbManager.eraseBlock();
    assertFalse(store.allowFnDsa512());
    for (TransactionCapsule tx : cached) {
      assertFalse(tx.isVerified());
      assertThrows(ValidateSignatureException.class,
          () -> tx.validateSignature(dbManager.getAccountStore(), store));
    }
  }

  private void prepare(PQSignature signer, ProposalType type, long value, boolean pq2)
      throws Exception {
    prepareMaintenance(signer, pq2);
    addProposal(type, value, true);
  }

  private void prepareMaintenance(PQSignature signer, boolean pq2) throws Exception {
    ByteString owner = ByteString.copyFrom(signer.getAddress());
    dbManager.getAccountStore().put(owner.toByteArray(), new AccountCapsule(Account.newBuilder()
        .setAddress(owner).setBalance(1_000_000_000L)
        .setOwnerPermission(AccountCapsule.getDefaultPermission(owner)).build()));
    parent = block(MAINTENANCE - 3000);
    dbManager.pushBlock(parent);
    store.statsByVersion(PQ2.getValue(), pq2 ? new byte[]{1, 1} : new byte[]{1, 0});
    assertEquals(pq2, chainBaseManager.getForkController().pass(PQ2));
  }

  private void addProposal(ProposalType type, long value, boolean withApproval) {
    ProposalCapsule proposal = new ProposalCapsule(witness, 1);
    proposal.setParameters(Collections.singletonMap(type.getCode(), value));
    proposal.setExpirationTime(MAINTENANCE);
    if (withApproval) {
      proposal.addApproval(witness);
    }
    dbManager.getProposalStore().put(proposal.createDbKey(), proposal);
    store.saveLatestProposalNum(1);
  }

  @SuppressWarnings("unchecked")
  private List<TransactionCapsule> populateQueues(PQSignature signer) throws Exception {
    List<TransactionCapsule> txs = Arrays.asList(transfer(signer, 1), transfer(signer, 2),
        transfer(signer, 3), transfer(signer, 4));
    for (TransactionCapsule tx : txs) {
      assertTrue(tx.validateSignature(dbManager.getAccountStore(), store));
      assertTrue(tx.isVerified());
    }
    dbManager.getPendingTransactions().add(txs.get(0));
    dbManager.getRePushTransactions().add(txs.get(1));
    dbManager.getPoppedTransactions().add(txs.get(2));
    BlockingQueue<TransactionCapsule> queue = (BlockingQueue<TransactionCapsule>)
        ReflectUtils.getFieldObject(dbManager, "pushTransactionQueue");
    queue.add(txs.get(3));
    return txs;
  }

  private TransactionCapsule transfer(PQSignature signer, long amount) throws Exception {
    TransferContract transfer = TransferContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(signer.getAddress()))
        .setToAddress(witness).setAmount(amount).build();
    TransactionCapsule tx = new TransactionCapsule(transfer, ContractType.TransferContract);
    tx.setReference(parent.getNum(), parent.getBlockId().getBytes());
    tx.setTimestamp(MAINTENANCE - 1000);
    tx.setExpiration(MAINTENANCE + 60_000);
    PQAuthSig signature = PQAuthSig.newBuilder().setScheme(signer.getScheme())
        .setPublicKey(ByteString.copyFrom(signer.getPublicKey()))
        .setSignature(ByteString.copyFrom(signer.sign(tx.getTransactionId().getBytes()))).build();
    TransactionCapsule signed = new TransactionCapsule(
        tx.getInstance().toBuilder().addPqAuthSig(signature).build());
    signed.setTime(System.currentTimeMillis());
    return signed;
  }

  private BlockCapsule block(long time, TransactionCapsule... transactions) {
    BlockCapsule block = new BlockCapsule(store.getLatestBlockHeaderNumber() + 1,
        store.getLatestBlockHeaderHash(), time, witness);
    for (TransactionCapsule tx : transactions) {
      block.addTransaction(tx);
    }
    block.setMerkleRoot();
    block.sign(witnessKey.getPrivKeyBytes());
    return block;
  }
}
