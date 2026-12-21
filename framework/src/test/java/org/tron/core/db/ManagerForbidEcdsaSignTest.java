package org.tron.core.db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.tron.core.utils.ProposalUtil.ProposalType.FORBID_ECDSA_SIGN;

import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import org.tron.common.BaseMethodTest;
import org.tron.common.crypto.ECKey;
import org.tron.common.crypto.pqc.MLDSA44;
import org.tron.common.crypto.pqc.PQSchemeRegistry;
import org.tron.common.utils.ReflectUtils;
import org.tron.consensus.Consensus;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.utils.PqWitnessReadiness;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.PQScheme;
import org.tron.protos.Protocol.Proposal.State;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.contract.BalanceContract.TransferContract;

public class ManagerForbidEcdsaSignTest extends BaseMethodTest {

  private static final long ACTIVATION_TIME = 1533529947000L;
  private final ECKey legacyKey = new ECKey();
  private final MLDSA44 pqKey = new MLDSA44();
  private final ByteString legacyAddress = ByteString.copyFrom(legacyKey.getAddress());
  private final ByteString pqAddress = ByteString.copyFrom(
      PQSchemeRegistry.computeAddress(PQScheme.ML_DSA_44, pqKey.getPublicKey()));
  private final List<ByteString> schedule = new ArrayList<>();
  private DynamicPropertiesStore properties;
  private Consensus consensus;

  @Override
  protected void afterInit() {
    dbManager.stopRePushThread();
    properties = dbManager.getDynamicPropertiesStore();
    properties.saveAllowMultiSign(0);
    properties.saveAllowMlDsa44(1);
    properties.saveNextMaintenanceTime(ACTIVATION_TIME);
    consensus = mock(Consensus.class);
    when(consensus.validBlock(any())).thenReturn(true);
    when(consensus.applyBlock(any())).thenReturn(true);
    ReflectUtils.setFieldValue(dbManager, "consensus", consensus);

    addWitness(legacyAddress, false);
    addWitness(pqAddress, true);
    for (int i = 0; i < 18; ++i) {
      byte[] address = new byte[21];
      address[0] = 0x41;
      address[20] = (byte) i;
      addWitness(ByteString.copyFrom(address), true);
    }
    dbManager.getWitnessScheduleStore().saveActiveWitnesses(schedule);
  }

  @Test
  public void countsPqWitnessUsingCurrentWitnessPermission() {
    properties.saveAllowMultiSign(1);
    byte[] accountKey = pqAddress.toByteArray();
    ByteString witnessKey = schedule.get(2);
    Account account = dbManager.getAccountStore().get(accountKey).getInstance();
    dbManager.getAccountStore().put(accountKey, new AccountCapsule(account.toBuilder()
        .setWitnessPermission(AccountCapsule.createDefaultWitnessPermission(witnessKey)).build()));

    WitnessCapsule witness = dbManager.getWitnessStore().get(accountKey);
    witness.setLatestPqSigner(witnessKey, PQScheme.ML_DSA_44);
    dbManager.getWitnessStore().put(accountKey, witness);
    assertEquals(1, countPqWitness(pqAddress));

    witness.setLatestPqSigner(pqAddress, PQScheme.ML_DSA_44);
    dbManager.getWitnessStore().put(accountKey, witness);
    assertEquals("A signer matching only the SR address must be skipped", 0,
        countPqWitness(pqAddress));

    dbManager.getAccountStore().delete(accountKey);
    assertEquals("A witness with a missing account must be skipped", 0, countPqWitness(pqAddress));
  }

  @Test
  public void rejectsActivationWhenIncomingScheduleHasOnlyEighteenPqWitnesses() throws Exception {
    prepareProposal();
    when(consensus.applyBlock(any())).thenAnswer(invocation -> {
      dbManager.getWitnessScheduleStore().saveActiveWitnesses(
          schedule.subList(0, schedule.size() - 1));
      return true;
    });
    dbManager.pushBlock(legacyBlock(ACTIVATION_TIME));

    assertFalse(properties.forbidEcdsaSign());
    assertEquals(State.DISAPPROVED, proposalState(1));
  }

  @Test
  public void activatesWithNineteenPqWitnessesAndRejectsLegacySignatures() throws Exception {
    prepareProposal();
    BlockCapsule block = legacyBlock(ACTIVATION_TIME);
    dbManager.pushBlock(block);

    assertTrue(properties.forbidEcdsaSign());
    assertEquals(block.getNum(), properties.getEcdsaRetirementBlock());
    assertEquals(State.APPROVED, proposalState(1));
    assertThrows(ValidateSignatureException.class,
        () -> dbManager.pushBlock(legacyBlock(ACTIVATION_TIME + 3000)));

    BlockCapsule pqBlock = nextBlock(ACTIVATION_TIME + 3000, pqAddress);
    pqBlock.setPqAuthSig(signPq(pqBlock.getRawHashBytes()));
    dbManager.pushBlock(pqBlock);
    assertEquals(pqBlock.getBlockId(), chainBaseManager.getHeadBlockId());

    TransferContract transfer = TransferContract.newBuilder()
        .setOwnerAddress(pqAddress).setToAddress(legacyAddress).setAmount(1).build();
    TransactionCapsule unsigned = new TransactionCapsule(transfer, ContractType.TransferContract);
    Transaction purePq = unsigned.getInstance().toBuilder()
        .addPqAuthSig(signPq(unsigned.getTransactionId().getBytes())).build();
    assertTrue(new TransactionCapsule(purePq)
        .validateSignature(dbManager.getAccountStore(), properties));
    TransactionCapsule mixed = new TransactionCapsule(purePq.toBuilder()
        .addSignature(ByteString.copyFrom(legacyKey
            .sign(unsigned.getTransactionId().getBytes()).toByteArray())).build());
    mixed.setVerified(true);
    assertThrows(ValidateSignatureException.class,
        () -> mixed.validateSignature(dbManager.getAccountStore(), properties));
  }

  @Test
  public void rejectsCachedPqTransactionWhenItsSchemeIsDisabled() throws Exception {
    assertFalse(properties.forbidEcdsaSign());
    properties.saveAllowFnDsa512(1);
    TransferContract transfer = TransferContract.newBuilder()
        .setOwnerAddress(pqAddress).setToAddress(legacyAddress).setAmount(1).build();
    TransactionCapsule unsigned = new TransactionCapsule(transfer, ContractType.TransferContract);
    TransactionCapsule transaction = new TransactionCapsule(unsigned.getInstance().toBuilder()
        .addPqAuthSig(signPq(unsigned.getTransactionId().getBytes())).build());
    assertTrue(transaction.validateSignature(dbManager.getAccountStore(), properties));
    assertTrue(transaction.isVerified());

    properties.saveAllowMlDsa44(0);
    assertThrows(ValidateSignatureException.class,
        () -> transaction.validateSignature(dbManager.getAccountStore(), properties));
  }

  @Test
  public void restoresEcdsaAtNextBlockWithFewerThanNineteenPqWitnesses() throws Exception {
    prepareProposal();
    dbManager.pushBlock(legacyBlock(ACTIVATION_TIME));
    assertTrue(properties.forbidEcdsaSign());

    long restoreTime = ACTIVATION_TIME + 3000;
    dbManager.getWitnessScheduleStore().saveActiveWitnesses(
        schedule.subList(0, schedule.size() - 1));
    properties.saveNextMaintenanceTime(restoreTime);
    saveApprovedProposal(2, 0, restoreTime);

    assertThrows(ValidateSignatureException.class, () -> dbManager.pushBlock(
        legacyBlock(restoreTime)));
    BlockCapsule restoreBlock = nextBlock(restoreTime, pqAddress);
    restoreBlock.setPqAuthSig(signPq(restoreBlock.getRawHashBytes()));
    dbManager.pushBlock(restoreBlock);

    assertEquals(State.APPROVED, proposalState(2));
    assertEquals(0L, properties.getEcdsaRetirementBlock());
    assertFalse(properties.forbidEcdsaSign());

    BlockCapsule legacy = legacyBlock(restoreTime + 3000);
    dbManager.pushBlock(legacy);
    assertEquals(legacy.getBlockId(), chainBaseManager.getHeadBlockId());

    TransferContract transfer = TransferContract.newBuilder()
        .setOwnerAddress(legacyAddress).setToAddress(pqAddress).setAmount(1).build();
    TransactionCapsule signed = new TransactionCapsule(transfer, ContractType.TransferContract);
    signed.sign(legacyKey.getPrivKeyBytes());
    assertTrue(signed.validateSignature(dbManager.getAccountStore(), properties));
  }

  @Test
  public void replaysLegacyForkThatDivergesBeforeRetirement() throws Exception {
    BlockCapsule parent = prepareProposal();
    dbManager.pushBlock(legacyBlock(ACTIVATION_TIME));
    assertTrue(properties.forbidEcdsaSign());

    BlockCapsule forkBlock = legacyChildOf(parent, ACTIVATION_TIME - 6000);
    dbManager.pushBlock(forkBlock);
    assertTrue(properties.forbidEcdsaSign());

    BlockCapsule forkHead = legacyChildOf(forkBlock, ACTIVATION_TIME - 3000);
    dbManager.pushBlock(forkHead);
    assertEquals(forkHead.getBlockId(), chainBaseManager.getHeadBlockId());
    assertFalse(properties.forbidEcdsaSign());
    assertEquals(State.PENDING, proposalState(1));
  }

  private int countPqWitness(ByteString address) {
    return PqWitnessReadiness.count(Collections.singletonList(address), dbManager.getWitnessStore(),
        dbManager.getAccountStore(), properties);
  }

  private void addWitness(ByteString address, boolean pqReady) {
    dbManager.getAccountStore().put(address.toByteArray(),
        new AccountCapsule(Account.newBuilder().setAddress(address).build()));
    WitnessCapsule witness = new WitnessCapsule(address);
    if (pqReady) {
      witness.setLatestPqSigner(address, PQScheme.ML_DSA_44);
    }
    dbManager.getWitnessStore().put(address.toByteArray(), witness);
    schedule.add(address);
  }

  private BlockCapsule prepareProposal() throws Exception {
    BlockCapsule parent = legacyBlock(ACTIVATION_TIME - 9000);
    dbManager.pushBlock(parent);
    saveApprovedProposal(1, 1, ACTIVATION_TIME);
    return parent;
  }

  private void saveApprovedProposal(long id, long value, long expirationTime) {
    ProposalCapsule proposal = new ProposalCapsule(legacyAddress, id);
    proposal.setParameters(Collections.singletonMap(FORBID_ECDSA_SIGN.getCode(), value));
    proposal.setExpirationTime(expirationTime);
    dbManager.getWitnessScheduleStore().getActiveWitnesses().forEach(proposal::addApproval);
    dbManager.getProposalStore().put(proposal.createDbKey(), proposal);
    properties.saveLatestProposalNum(id);
  }

  private State proposalState(long id) throws Exception {
    return dbManager.getProposalStore().get(ProposalCapsule.calculateDbKey(id)).getState();
  }

  private BlockCapsule legacyBlock(long timestamp) {
    BlockCapsule block = nextBlock(timestamp, legacyAddress);
    block.sign(legacyKey.getPrivKeyBytes());
    return block;
  }

  private BlockCapsule legacyChildOf(BlockCapsule parent, long timestamp) {
    BlockCapsule block = new BlockCapsule(parent.getNum() + 1, parent.getBlockId(), timestamp,
        legacyAddress);
    block.setMerkleRoot();
    block.sign(legacyKey.getPrivKeyBytes());
    return block;
  }

  private BlockCapsule nextBlock(long timestamp, ByteString witness) {
    BlockCapsule block = new BlockCapsule(properties.getLatestBlockHeaderNumber() + 1,
        properties.getLatestBlockHeaderHash(), timestamp, witness);
    block.setMerkleRoot();
    return block;
  }

  private PQAuthSig signPq(byte[] digest) {
    return PQAuthSig.newBuilder().setScheme(PQScheme.ML_DSA_44)
        .setPublicKey(ByteString.copyFrom(pqKey.getPublicKey()))
        .setSignature(ByteString.copyFrom(pqKey.sign(digest))).build();
  }
}
