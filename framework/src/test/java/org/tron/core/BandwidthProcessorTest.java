package org.tron.core;

import static org.junit.Assert.assertThrows;

import com.google.protobuf.Any;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.Collections;
import lombok.extern.slf4j.Slf4j;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.tron.common.BaseTest;
import org.tron.common.TestConstants;
import org.tron.common.crypto.pqc.FNDSA512;
import org.tron.common.crypto.pqc.MLDSA44;
import org.tron.common.crypto.pqc.PQSchemeRegistry;
import org.tron.common.runtime.RuntimeImpl;
import org.tron.common.utils.ByteArray;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.AssetIssueCapsule;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.capsule.TransactionResultCapsule;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.config.args.Args;
import org.tron.core.db.BandwidthProcessor;
import org.tron.core.db.TransactionTrace;
import org.tron.core.db2.ISession;
import org.tron.core.exception.AccountResourceInsufficientException;
import org.tron.core.exception.ContractValidateException;
import org.tron.core.exception.TooBigTransactionException;
import org.tron.core.exception.TooBigTransactionResultException;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.store.StoreFactory;
import org.tron.protos.Protocol;
import org.tron.protos.Protocol.AccountType;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.PQScheme;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.Protocol.Transaction.Result;
import org.tron.protos.Protocol.Transaction.raw;
import org.tron.protos.contract.AssetIssueContractOuterClass.AssetIssueContract;
import org.tron.protos.contract.AssetIssueContractOuterClass.TransferAssetContract;
import org.tron.protos.contract.BalanceContract.TransferContract;

@Slf4j
public class BandwidthProcessorTest extends BaseTest {

  private static final ForkBlockVersionEnum PQ2 = ForkBlockVersionEnum.VERSION_4_8_3_PQ2;
  private static final String ASSET_NAME;
  private static final String ASSET_NAME_V2;
  private static final String OWNER_ADDRESS;
  private static final String ASSET_ADDRESS;
  private static final String ASSET_ADDRESS_V2;
  private static final String TO_ADDRESS;
  private static final long TOTAL_SUPPLY = 10000000000000L;
  private static final int TRX_NUM = 2;
  private static final int NUM = 2147483647;
  private static final int VOTE_SCORE = 2;
  private static final String DESCRIPTION = "TRX";
  private static final String URL = "https://tron.network";
  private static final long START_TIME;
  private static final long END_TIME;


  static {
    Args.setParam(new String[]{"--output-directory", dbPath()}, TestConstants.TEST_CONF);
    ASSET_NAME = "test_token";
    ASSET_NAME_V2 = "2";
    OWNER_ADDRESS = Wallet.getAddressPreFixString() + "548794500882809695a8a687866e76d4271a1abc";
    TO_ADDRESS = Wallet.getAddressPreFixString() + "abd4b9367799eaa3197fecb144eb71de1e049abc";
    ASSET_ADDRESS = Wallet.getAddressPreFixString() + "548794500882809695a8a687866e76d4271a3456";
    ASSET_ADDRESS_V2 = Wallet.getAddressPreFixString() + "548794500882809695a8a687866e76d4271a7890";
    START_TIME = ZonedDateTime.now().minusDays(1).toInstant().toEpochMilli();
    END_TIME = System.currentTimeMillis();
  }

  /**
   * create temp Capsule test need.
   */
  @Before
  public void createCapsule() {
    AssetIssueCapsule assetIssueCapsule = new AssetIssueCapsule(getAssetIssueContract());
    assetIssueCapsule.setId("1");
    chainBaseManager
        .getAssetIssueStore()
        .put(
            ByteArray.fromString(ASSET_NAME),
            assetIssueCapsule);
    chainBaseManager
        .getAssetIssueV2Store()
        .put(
            ByteArray.fromString("1"),
            assetIssueCapsule);

    AssetIssueCapsule assetIssueCapsuleV2 = new AssetIssueCapsule(getAssetIssueV2Contract());
    chainBaseManager
        .getAssetIssueV2Store()
        .put(
            ByteArray.fromString(ASSET_NAME_V2),
            assetIssueCapsuleV2);

    AccountCapsule ownerCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)),
            AccountType.Normal,
            0L);
    ownerCapsule.addAsset(ASSET_NAME.getBytes(), 100L);
    ownerCapsule.addAsset(ASSET_NAME_V2.getBytes(), 100L);

    AccountCapsule toAccountCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("toAccount"),
            ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)),
            AccountType.Normal,
            0L);

    AccountCapsule assetCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("asset"),
            ByteString.copyFrom(ByteArray.fromHexString(ASSET_ADDRESS)),
            AccountType.AssetIssue,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());

    AccountCapsule assetCapsule2 =
        new AccountCapsule(
            ByteString.copyFromUtf8("asset2"),
            ByteString.copyFrom(ByteArray.fromHexString(ASSET_ADDRESS_V2)),
            AccountType.AssetIssue,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());

    assetCapsule2.addAcquiredDelegatedFrozenBalanceForBandwidth(999999L);

    chainBaseManager.getAccountStore().reset();
    chainBaseManager.getAccountAssetStore().reset();
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);
    chainBaseManager.getAccountStore()
        .put(toAccountCapsule.getAddress().toByteArray(), toAccountCapsule);
    chainBaseManager.getAccountStore().put(assetCapsule.getAddress().toByteArray(), assetCapsule);
    chainBaseManager.getAccountStore().put(assetCapsule2.getAddress().toByteArray(), assetCapsule2);
  }

  private TransferAssetContract getTransferAssetContract() {
    return TransferAssetContract.newBuilder()
        .setAssetName(ByteString.copyFrom(ByteArray.fromString(ASSET_NAME)))
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();
  }

  private TransferAssetContract getTransferAssetV2Contract() {
    return TransferAssetContract.newBuilder()
        .setAssetName(ByteString.copyFrom(ByteArray.fromString(ASSET_NAME_V2)))
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();
  }

  private AssetIssueContract getAssetIssueContract() {
    return AssetIssueContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(ASSET_ADDRESS)))
        .setName(ByteString.copyFromUtf8(ASSET_NAME))
        .setFreeAssetNetLimit(1000L)
        .setPublicFreeAssetNetLimit(1000L)
        .build();
  }

  private AssetIssueContract getAssetIssueV2Contract() {
    return AssetIssueContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(ASSET_ADDRESS_V2)))
        .setName(ByteString.copyFromUtf8(ASSET_NAME_V2))
        .setId(ASSET_NAME_V2)
        .setFreeAssetNetLimit(1000L)
        .setPublicFreeAssetNetLimit(1000L)
        .build();
  }

  private void initAssetIssue(long startTimestmp, long endTimestmp, String assetName) {
    long id = chainBaseManager.getDynamicPropertiesStore().getTokenIdNum() + 1;
    chainBaseManager.getDynamicPropertiesStore().saveTokenIdNum(id);
    AssetIssueContract assetIssueContract =
        AssetIssueContract.newBuilder()
            .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
            .setName(ByteString.copyFrom(ByteArray.fromString(assetName)))
            .setId(Long.toString(id))
            .setTotalSupply(TOTAL_SUPPLY)
            .setTrxNum(TRX_NUM)
            .setNum(NUM)
            .setStartTime(startTimestmp)
            .setEndTime(endTimestmp)
            .setVoteScore(VOTE_SCORE)
            .setDescription(ByteString.copyFrom(ByteArray.fromString(DESCRIPTION)))
            .setUrl(ByteString.copyFrom(ByteArray.fromString(URL)))
            .build();
    AssetIssueCapsule assetIssueCapsule = new AssetIssueCapsule(assetIssueContract);
    AccountCapsule toAccountCapsule = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(TO_ADDRESS));
    if (chainBaseManager.getDynamicPropertiesStore().getAllowSameTokenName() == 1) {
      chainBaseManager.getAssetIssueV2Store()
          .put(assetIssueCapsule.createDbV2Key(), assetIssueCapsule);
      toAccountCapsule.addAssetV2(ByteArray.fromString(String.valueOf(id)), TOTAL_SUPPLY);
    } else {
      chainBaseManager.getAssetIssueStore()
          .put(assetIssueCapsule.createDbKey(), assetIssueCapsule);
      toAccountCapsule.addAsset(assetName.getBytes(), TOTAL_SUPPLY);
    }
    chainBaseManager.getAccountStore()
        .put(toAccountCapsule.getAddress().toByteArray(), toAccountCapsule);
  }


  @Test
  public void testCreateNewAccount() throws Exception {
    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);
    String NOT_EXISTS_ADDRESS =
        Wallet.getAddressPreFixString() + "008794500882809695a8a687866e76d4271a1abc";
    TransferAssetContract transferAssetContract = getTransferAssetContract().toBuilder()
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(NOT_EXISTS_ADDRESS))).build();
    TransactionCapsule trx = new TransactionCapsule(transferAssetContract);

    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore()
        .saveTotalNetWeight(10_000_000L);//only owner has frozen balance

    AccountCapsule ownerCapsule = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    ownerCapsule.setFrozen(10_000_000L, 0L);
    chainBaseManager.getAccountStore().put(ownerCapsule.createDbKey(), ownerCapsule);

    Assert.assertTrue(processor.contractCreateNewAccount(trx.getInstance().getRawData()
        .getContract(0)));
    long bytes = trx.getSerializedSize() + (chainBaseManager.getDynamicPropertiesStore().supportVM()
        ? Constant.MAX_RESULT_SIZE_IN_TX : 0);
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    processor.consume(trx, trace);

    AccountCapsule ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    long netUsage =
        bytes * chainBaseManager.getDynamicPropertiesStore().getCreateNewAccountBandwidthRate();
    Assert.assertEquals(
        netUsage,
        ownerCapsuleNew.getNetUsage());
    Assert.assertEquals(netUsage, trace.getReceipt().getNetUsage());
  }


  @Test
  public void testFree() throws Exception {

    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    TransferAssetContract contract = getTransferAssetContract();
    TransactionCapsule trx = new TransactionCapsule(contract);

    AccountCapsule ownerCapsule = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    TransactionResultCapsule ret = new TransactionResultCapsule();
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    dbManager.consumeBandwidth(trx, trace);

    AccountCapsule ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));

    Assert.assertEquals(122L + (dbManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        ownerCapsuleNew.getFreeNetUsage());
    Assert.assertEquals(508882612L, ownerCapsuleNew.getLatestConsumeFreeTime());//slot
    Assert.assertEquals(1526647838000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(
        122L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        chainBaseManager.getDynamicPropertiesStore().getPublicNetUsage());
    Assert.assertEquals(508882612L,
        chainBaseManager.getDynamicPropertiesStore().getPublicNetTime());
    Assert.assertEquals(0L, ret.getFee());

    chainBaseManager.getDynamicPropertiesStore()
        .saveLatestBlockHeaderTimestamp(1526691038000L); // + 12h

    dbManager.consumeBandwidth(trx, trace);
    ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));

    Assert.assertEquals(61L + 122
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        ownerCapsuleNew.getFreeNetUsage());
    Assert.assertEquals(508897012L,
        ownerCapsuleNew.getLatestConsumeFreeTime()); // 508882612L + 28800L/2
    Assert.assertEquals(1526691038000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(61L + 122L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        chainBaseManager.getDynamicPropertiesStore().getPublicNetUsage());
    Assert.assertEquals(508897012L,
        chainBaseManager.getDynamicPropertiesStore().getPublicNetTime());
    Assert.assertEquals(0L, ret.getFee());
  }


  @Test
  public void testConsumeAssetAccount() throws Exception {
    chainBaseManager.getDynamicPropertiesStore().saveAllowSameTokenName(0);
    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore()
        .saveTotalNetWeight(10_000_000L);//only assetAccount has frozen balance

    TransferAssetContract contract = getTransferAssetContract();
    TransactionCapsule trx = new TransactionCapsule(contract);

    AccountCapsule assetCapsule = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS));
    assetCapsule.setFrozen(10_000_000L, 0L);
    chainBaseManager.getAccountStore().put(assetCapsule.getAddress().toByteArray(), assetCapsule);

    TransactionResultCapsule ret = new TransactionResultCapsule();
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    dbManager.consumeBandwidth(trx, trace);

    AccountCapsule ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    AccountCapsule assetCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS));

    Assert.assertEquals(508882612L, assetCapsuleNew.getLatestConsumeTime());
    Assert.assertEquals(1526647838000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(508882612L,
        ownerCapsuleNew.getLatestAssetOperationTime(ASSET_NAME));
    Assert.assertEquals(
        122L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        ownerCapsuleNew.getFreeAssetNetUsage(ASSET_NAME));
    Assert.assertEquals(
        122L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        ownerCapsuleNew.getFreeAssetNetUsageV2("1"));
    Assert.assertEquals(
        122L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        assetCapsuleNew.getNetUsage());

    Assert.assertEquals(0L, ret.getFee());

    chainBaseManager.getDynamicPropertiesStore()
        .saveLatestBlockHeaderTimestamp(1526691038000L); // + 12h

    dbManager.consumeBandwidth(trx, trace);

    ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    assetCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS));

    Assert.assertEquals(508897012L, assetCapsuleNew.getLatestConsumeTime());
    Assert.assertEquals(1526691038000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(508897012L,
        ownerCapsuleNew.getLatestAssetOperationTime(ASSET_NAME));
    Assert.assertEquals(61L + 122L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        ownerCapsuleNew.getFreeAssetNetUsage(ASSET_NAME));
    Assert.assertEquals(61L + 122L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        ownerCapsuleNew.getFreeAssetNetUsageV2("1"));
    Assert.assertEquals(61L + 122L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        assetCapsuleNew.getNetUsage());
    Assert.assertEquals(0L, ret.getFee());

  }

  @Test
  public void testConsumeAssetAccountV2() throws Exception {
    chainBaseManager.getDynamicPropertiesStore().saveAllowSameTokenName(1);
    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore()
        .saveTotalNetWeight(10_000_000L);//only assetAccount has frozen balance

    TransferAssetContract contract = getTransferAssetV2Contract();
    TransactionCapsule trx = new TransactionCapsule(contract);

    // issuer freeze balance for bandwidth
    AccountCapsule issuerCapsuleV2 = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS_V2));
    issuerCapsuleV2.setFrozen(10_000_000L, 0L);
    chainBaseManager.getAccountStore().put(issuerCapsuleV2.getAddress().toByteArray(),
        issuerCapsuleV2);

    TransactionResultCapsule ret = new TransactionResultCapsule();
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    dbManager.consumeBandwidth(trx, trace);

    AccountCapsule ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    AccountCapsule issuerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS_V2));

    Assert.assertEquals(508882612L, issuerCapsuleNew.getLatestConsumeTime());
    Assert.assertEquals(1526647838000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(508882612L,
        ownerCapsuleNew.getLatestAssetOperationTimeV2(ASSET_NAME_V2));
    Assert.assertEquals(
        113L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        issuerCapsuleNew.getNetUsage());
    Assert.assertEquals(
        113L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        ownerCapsuleNew.getFreeAssetNetUsageV2(ASSET_NAME_V2));

    Assert.assertEquals(508882612L,
        ownerCapsuleNew.getLatestAssetOperationTimeV2(ASSET_NAME_V2));
    Assert.assertEquals(0L, ret.getFee());

    chainBaseManager.getDynamicPropertiesStore()
        .saveLatestBlockHeaderTimestamp(1526691038000L); // + 12h

    dbManager.consumeBandwidth(trx, trace);

    ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    issuerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS_V2));

    Assert.assertEquals(508897012L, issuerCapsuleNew.getLatestConsumeTime());
    Assert.assertEquals(1526691038000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(508897012L,
        ownerCapsuleNew.getLatestAssetOperationTimeV2(ASSET_NAME_V2));
    Assert.assertEquals(56L + 113L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        ownerCapsuleNew.getFreeAssetNetUsageV2(ASSET_NAME_V2));
    Assert.assertEquals(56L + 113L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        issuerCapsuleNew.getNetUsage());
    Assert.assertEquals(0L, ret.getFee());

  }

  @Test
  public void testConsumeOwner() throws Exception {
    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore()
        .saveTotalNetWeight(10_000_000L);//only owner has frozen balance

    TransferAssetContract contract = getTransferAssetContract();
    TransactionCapsule trx = new TransactionCapsule(contract);

    AccountCapsule ownerCapsule = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    ownerCapsule.setFrozen(10_000_000L, 0L);

    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    TransactionResultCapsule ret = new TransactionResultCapsule();
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    dbManager.consumeBandwidth(trx, trace);

    AccountCapsule ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));

    AccountCapsule assetCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(ASSET_ADDRESS));

    Assert.assertEquals(
        122L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0),
        ownerCapsuleNew.getNetUsage());
    Assert.assertEquals(1526647838000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(508882612L, ownerCapsuleNew.getLatestConsumeTime());
    Assert.assertEquals(0L, ret.getFee());

    chainBaseManager.getDynamicPropertiesStore()
        .saveLatestBlockHeaderTimestamp(1526691038000L); // + 12h

    dbManager.consumeBandwidth(trx, trace);

    ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));

    Assert.assertEquals(61L + 122L
            + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX / 2 * 3 : 0),
        ownerCapsuleNew.getNetUsage());
    Assert.assertEquals(1526691038000L, ownerCapsuleNew.getLatestOperationTime());
    Assert.assertEquals(508897012L, ownerCapsuleNew.getLatestConsumeTime());
    Assert.assertEquals(0L, ret.getFee());

  }


  @Test
  public void testUsingFee() throws Exception {

    Args.getInstance().getGenesisBlock().getAssets().forEach(account -> {
      AccountCapsule capsule =
          new AccountCapsule(
              ByteString.copyFromUtf8(""),
              ByteString.copyFrom(account.getAddress()),
              AccountType.AssetIssue,
              100L);
      chainBaseManager.getAccountStore().put(account.getAddress(), capsule);
    });

    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore().saveFreeNetLimit(0L);

    TransferAssetContract contract = getTransferAssetContract();
    TransactionCapsule trx = new TransactionCapsule(contract);

    AccountCapsule ownerCapsule = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));
    ownerCapsule.setBalance(10_000_000L);

    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    TransactionResultCapsule ret = new TransactionResultCapsule();
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    dbManager.consumeBandwidth(trx, trace);

    AccountCapsule ownerCapsuleNew = chainBaseManager.getAccountStore()
        .get(ByteArray.fromHexString(OWNER_ADDRESS));

    long transactionFee =
        (122L + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX
            : 0)) * chainBaseManager
            .getDynamicPropertiesStore().getTransactionFee();
    Assert.assertEquals(transactionFee,
        chainBaseManager.getDynamicPropertiesStore().getTotalTransactionCost());
    Assert.assertEquals(
        10_000_000L - transactionFee,
        ownerCapsuleNew.getBalance());
    Assert.assertEquals(transactionFee, trace.getReceipt().getNetFee());

    chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
    dbManager.consumeBandwidth(trx, trace);
  }

  @Test
  public void testConsumeBandwidthTooBigTransactionResultException() {
    TransferContract transferContract =
        TransferContract.newBuilder()
            .setAmount(10)
            .setOwnerAddress(ByteString.copyFromUtf8("aaa"))
            .setToAddress(ByteString.copyFromUtf8("bbb"))
            .build();
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 6666; i++) {
      sb.append("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }
    Transaction transaction = Transaction.newBuilder().setRawData(raw.newBuilder()
            .setData(ByteString.copyFrom(sb.toString().getBytes(StandardCharsets.UTF_8)))
            .addContract(Contract.newBuilder().setParameter(Any.pack(transferContract))
                .setType(ContractType.TransferContract)))
        .addRet(Result.newBuilder().setAssetIssueID(sb.toString()).build()).build();
    TransactionCapsule trx = new TransactionCapsule(transaction);
    trx.setInBlock(false);
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());
    TooBigTransactionResultException error = assertThrows(
        TooBigTransactionResultException.class, () -> dbManager.consumeBandwidth(trx, trace));
    Assert.assertEquals(String.format(
        "Too big transaction result, TxId %s, the result size is %d bytes, maxResultSize %d",
        trx.getTransactionId(), trx.getResultSizeWithMaxContractRet(),
        Constant.MAX_RESULT_SIZE_IN_TX),
        error.getMessage());
  }

  /**
   * sameTokenName close, consume success assetIssueCapsule.getOwnerAddress() !=
   * fromAccount.getAddress()) contract.getType() = TransferAssetContract
   */
  @Test
  public void sameTokenNameCloseConsumeSuccess() {
    chainBaseManager.getDynamicPropertiesStore().saveAllowSameTokenName(0);
    chainBaseManager.getDynamicPropertiesStore().saveTotalNetWeight(10_000_000L);

    long id = chainBaseManager.getDynamicPropertiesStore().getTokenIdNum() + 1;
    chainBaseManager.getDynamicPropertiesStore().saveTokenIdNum(id);
    AssetIssueContract assetIssueContract =
        AssetIssueContract.newBuilder()
            .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
            .setName(ByteString.copyFrom(ByteArray.fromString(ASSET_NAME)))
            .setId(Long.toString(id))
            .setTotalSupply(TOTAL_SUPPLY)
            .setTrxNum(TRX_NUM)
            .setNum(NUM)
            .setStartTime(START_TIME)
            .setEndTime(END_TIME)
            .setVoteScore(VOTE_SCORE)
            .setDescription(ByteString.copyFrom(ByteArray.fromString(DESCRIPTION)))
            .setUrl(ByteString.copyFrom(ByteArray.fromString(URL)))
            .setPublicFreeAssetNetLimit(2000)
            .setFreeAssetNetLimit(2000)
            .build();
    AssetIssueCapsule assetIssueCapsule = new AssetIssueCapsule(assetIssueContract);
    // V1
    chainBaseManager.getAssetIssueStore().put(assetIssueCapsule.createDbKey(), assetIssueCapsule);
    // V2
    chainBaseManager.getAssetIssueV2Store().put(assetIssueCapsule.createDbV2Key(),
        assetIssueCapsule);

    AccountCapsule ownerCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)),
            AccountType.Normal,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    ownerCapsule.setBalance(10_000_000L);
    long expireTime = System.currentTimeMillis() + 6 * 86_400_000;
    ownerCapsule.setFrozenForBandwidth(2_000_000L, expireTime);
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    AccountCapsule toAddressCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)),
            AccountType.Normal,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    toAddressCapsule.setBalance(10_000_000L);
    long expireTime2 = System.currentTimeMillis() + 6 * 86_400_000;
    toAddressCapsule.setFrozenForBandwidth(2_000_000L, expireTime2);
    chainBaseManager.getAccountStore().put(toAddressCapsule.getAddress().toByteArray(),
        toAddressCapsule);

    TransferAssetContract contract = TransferAssetContract.newBuilder()
        .setAssetName(ByteString.copyFrom(ByteArray.fromString(ASSET_NAME)))
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();

    TransactionCapsule trx = new TransactionCapsule(contract);
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());

    long byteSize = trx.getInstance().toBuilder().clearRet().build().getSerializedSize()
        + Constant.MAX_RESULT_SIZE_IN_TX;

    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);

    try {
      processor.consume(trx, trace);
      Assert.assertEquals(trace.getReceipt().getNetFee(), 0);
      Assert.assertEquals(trace.getReceipt().getNetUsage(), byteSize);
      //V1
      AssetIssueCapsule assetIssueCapsuleV1 =
          chainBaseManager.getAssetIssueStore().get(assetIssueCapsule.createDbKey());
      Assert.assertNotNull(assetIssueCapsuleV1);
      Assert.assertEquals(assetIssueCapsuleV1.getPublicFreeAssetNetUsage(), byteSize);

      AccountCapsule fromAccount =
          chainBaseManager.getAccountStore().get(ByteArray.fromHexString(OWNER_ADDRESS));
      Assert.assertNotNull(fromAccount);
      Assert.assertEquals(fromAccount.getFreeAssetNetUsage(ASSET_NAME), byteSize);
      Assert.assertEquals(fromAccount.getFreeAssetNetUsageV2(String.valueOf(id)), byteSize);

      AccountCapsule ownerAccount =
          chainBaseManager.getAccountStore().get(ByteArray.fromHexString(TO_ADDRESS));
      Assert.assertNotNull(ownerAccount);
      Assert.assertEquals(ownerAccount.getNetUsage(), byteSize);

      //V2
      AssetIssueCapsule assetIssueCapsuleV2 =
          chainBaseManager.getAssetIssueV2Store().get(assetIssueCapsule.createDbV2Key());
      Assert.assertNotNull(assetIssueCapsuleV2);
      Assert.assertEquals(assetIssueCapsuleV2.getPublicFreeAssetNetUsage(), byteSize);
      Assert.assertEquals(fromAccount.getFreeAssetNetUsage(ASSET_NAME), byteSize);
      Assert.assertEquals(fromAccount.getFreeAssetNetUsageV2(String.valueOf(id)), byteSize);
    } catch (ContractValidateException e) {
      Assert.assertFalse(e instanceof ContractValidateException);
    } catch (TooBigTransactionResultException e) {
      Assert.assertFalse(e instanceof TooBigTransactionResultException);
    } catch (AccountResourceInsufficientException e) {
      Assert.assertFalse(e instanceof AccountResourceInsufficientException);
    } catch (TooBigTransactionException e) {
      Assert.fail();
    } finally {
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(OWNER_ADDRESS));
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
      chainBaseManager.getAssetIssueStore().delete(assetIssueCapsule.createDbKey());
      chainBaseManager.getAssetIssueV2Store().delete(assetIssueCapsule.createDbV2Key());
    }
  }

  /**
   * sameTokenName open, consume success assetIssueCapsule.getOwnerAddress() !=
   * fromAccount.getAddress()) contract.getType() = TransferAssetContract
   */
  @Test
  public void sameTokenNameOpenConsumeSuccess() {
    chainBaseManager.getDynamicPropertiesStore().saveAllowSameTokenName(1);
    chainBaseManager.getDynamicPropertiesStore().saveTotalNetWeight(10_000_000L);

    long id = chainBaseManager.getDynamicPropertiesStore().getTokenIdNum() + 1;
    chainBaseManager.getDynamicPropertiesStore().saveTokenIdNum(id);
    AssetIssueContract assetIssueContract =
        AssetIssueContract.newBuilder()
            .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
            .setName(ByteString.copyFrom(ByteArray.fromString(ASSET_NAME)))
            .setId(Long.toString(id))
            .setTotalSupply(TOTAL_SUPPLY)
            .setTrxNum(TRX_NUM)
            .setNum(NUM)
            .setStartTime(START_TIME)
            .setEndTime(END_TIME)
            .setVoteScore(VOTE_SCORE)
            .setDescription(ByteString.copyFrom(ByteArray.fromString(DESCRIPTION)))
            .setUrl(ByteString.copyFrom(ByteArray.fromString(URL)))
            .setPublicFreeAssetNetLimit(2000)
            .setFreeAssetNetLimit(2000)
            .build();
    AssetIssueCapsule assetIssueCapsule = new AssetIssueCapsule(assetIssueContract);
    // V2
    chainBaseManager.getAssetIssueV2Store().put(assetIssueCapsule.createDbV2Key(),
        assetIssueCapsule);

    AccountCapsule ownerCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)),
            AccountType.Normal,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    ownerCapsule.setBalance(10_000_000L);
    long expireTime = System.currentTimeMillis() + 6 * 86_400_000;
    ownerCapsule.setFrozenForBandwidth(2_000_000L, expireTime);
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    AccountCapsule toAddressCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)),
            AccountType.Normal,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    toAddressCapsule.setBalance(10_000_000L);
    long expireTime2 = System.currentTimeMillis() + 6 * 86_400_000;
    toAddressCapsule.setFrozenForBandwidth(2_000_000L, expireTime2);
    chainBaseManager.getAccountStore().put(toAddressCapsule.getAddress().toByteArray(),
        toAddressCapsule);

    TransferAssetContract contract = TransferAssetContract.newBuilder()
        .setAssetName(ByteString.copyFrom(ByteArray.fromString(String.valueOf(id))))
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();

    TransactionCapsule trx = new TransactionCapsule(contract);
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());

    long byteSize = trx.getInstance().toBuilder().clearRet().build().getSerializedSize()
        + Constant.MAX_RESULT_SIZE_IN_TX;

    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);

    try {
      processor.consume(trx, trace);
      Assert.assertEquals(trace.getReceipt().getNetFee(), 0);
      Assert.assertEquals(trace.getReceipt().getNetUsage(), byteSize);
      AccountCapsule ownerAccount =
          chainBaseManager.getAccountStore().get(ByteArray.fromHexString(TO_ADDRESS));
      Assert.assertNotNull(ownerAccount);
      Assert.assertEquals(ownerAccount.getNetUsage(), byteSize);

      //V2
      AssetIssueCapsule assetIssueCapsuleV2 =
          chainBaseManager.getAssetIssueV2Store().get(assetIssueCapsule.createDbV2Key());
      Assert.assertNotNull(assetIssueCapsuleV2);
      Assert.assertEquals(assetIssueCapsuleV2.getPublicFreeAssetNetUsage(), byteSize);

      AccountCapsule fromAccount =
          chainBaseManager.getAccountStore().get(ByteArray.fromHexString(OWNER_ADDRESS));
      Assert.assertNotNull(fromAccount);
      Assert.assertEquals(fromAccount.getFreeAssetNetUsageV2(String.valueOf(id)), byteSize);
      Assert.assertEquals(fromAccount.getFreeAssetNetUsageV2(String.valueOf(id)), byteSize);

    } catch (ContractValidateException e) {
      Assert.assertFalse(e instanceof ContractValidateException);
    } catch (TooBigTransactionResultException e) {
      Assert.assertFalse(e instanceof TooBigTransactionResultException);
    } catch (AccountResourceInsufficientException e) {
      Assert.assertFalse(e instanceof AccountResourceInsufficientException);
    } catch (TooBigTransactionException e) {
      Assert.fail();
    } finally {
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(OWNER_ADDRESS));
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
      chainBaseManager.getAssetIssueStore().delete(assetIssueCapsule.createDbKey());
      chainBaseManager.getAssetIssueV2Store().delete(assetIssueCapsule.createDbV2Key());
    }
  }

  /**
   * sameTokenName close, consume success contract.getType() = TransferContract toAddressAccount
   * isn't exist.
   */
  @Test
  public void sameTokenNameCloseTransferToAccountNotExist() {
    chainBaseManager.getDynamicPropertiesStore().saveAllowSameTokenName(0);
    chainBaseManager.getDynamicPropertiesStore().saveTotalNetWeight(10_000_000L);

    AccountCapsule ownerCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)),
            AccountType.Normal,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    ownerCapsule.setBalance(10_000_000L);
    long expireTime = System.currentTimeMillis() + 6 * 86_400_000;
    ownerCapsule.setFrozenForBandwidth(2_000_000L, expireTime);
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    AccountCapsule toAddressCapsule =
        new AccountCapsule(
            ByteString.copyFromUtf8("owner"),
            ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)),
            AccountType.Normal,
            chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    toAddressCapsule.setBalance(10_000_000L);
    long expireTime2 = System.currentTimeMillis() + 6 * 86_400_000;
    toAddressCapsule.setFrozenForBandwidth(2_000_000L, expireTime2);
    chainBaseManager.getAccountStore().delete(toAddressCapsule.getAddress().toByteArray());

    TransferContract contract = TransferContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();

    TransactionCapsule trx = new TransactionCapsule(contract, chainBaseManager.getAccountStore());
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory
        .getInstance(), new RuntimeImpl());

    long byteSize = trx.getInstance().toBuilder().clearRet().build().getSerializedSize()
        + Constant.MAX_RESULT_SIZE_IN_TX;

    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);

    try {
      processor.consume(trx, trace);

      Assert.assertEquals(trace.getReceipt().getNetFee(), 0);
      Assert.assertEquals(trace.getReceipt().getNetUsage(), byteSize);
      AccountCapsule fromAccount =
          chainBaseManager.getAccountStore().get(ByteArray.fromHexString(OWNER_ADDRESS));
      Assert.assertNotNull(fromAccount);
      Assert.assertEquals(fromAccount.getNetUsage(), byteSize);
    } catch (ContractValidateException e) {
      Assert.assertFalse(e instanceof ContractValidateException);
    } catch (TooBigTransactionResultException e) {
      Assert.assertFalse(e instanceof TooBigTransactionResultException);
    } catch (AccountResourceInsufficientException e) {
      Assert.assertFalse(e instanceof AccountResourceInsufficientException);
    } catch (TooBigTransactionException e) {
      Assert.fail();
    } finally {
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(OWNER_ADDRESS));
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
    }
  }

  @Test
  public void testCalculateGlobalNetLimit() {
    chainBaseManager.getDynamicPropertiesStore().saveTotalNetWeight(6310L);
    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);
    AccountCapsule accountCapsule = chainBaseManager.getAccountStore()
            .get(ByteArray.fromHexString(ASSET_ADDRESS_V2));
    long netLimit = processor.calculateGlobalNetLimit(accountCapsule);
    Assert.assertEquals(0, netLimit);
    long netLimitV2 = processor
            .calculateGlobalNetLimitV2(accountCapsule.getAllFrozenBalanceForBandwidth());
    Assert.assertTrue(netLimitV2 > 0);
  }

  @Test
  public void pqPQAuthWitnessBytesSubtractedInCreateAccountCap() throws Exception {
    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore().saveTotalNetWeight(10_000_000L);

    AccountCapsule ownerCapsule = new AccountCapsule(
        ByteString.copyFromUtf8("owner"),
        ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)),
        AccountType.Normal,
        chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    ownerCapsule.setBalance(10_000_000L);
    long expireTime = ZonedDateTime.now().toInstant().toEpochMilli() + 6 * 86_400_000;
    ownerCapsule.setFrozenForBandwidth(2_000_000L, expireTime);
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));

    TransferContract contract = TransferContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();

    byte[] fakeSig = new byte[FNDSA512.SIGNATURE_MAX_LENGTH];
    byte[] fakePub = new byte[FNDSA512.PUBLIC_KEY_LENGTH];
    Protocol.PQAuthSig pqAuthSig = Protocol.PQAuthSig.newBuilder()
        .setScheme(Protocol.PQScheme.FN_DSA_512)
        .setPublicKey(ByteString.copyFrom(fakePub))
        .setSignature(ByteString.copyFrom(fakeSig))
        .build();

    TransactionCapsule baseTrx = new TransactionCapsule(contract,
        chainBaseManager.getAccountStore());
    Transaction withAuth = baseTrx.getInstance().toBuilder().addPqAuthSig(pqAuthSig).build();
    TransactionCapsule trx = new TransactionCapsule(withAuth);
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory.getInstance(),
        new RuntimeImpl());

    long cap = chainBaseManager.getDynamicPropertiesStore().getMaxCreateAccountTxSize();
    long rawSize = trx.getInstance().toBuilder().clearRet().build().getSerializedSize();
    Assert.assertTrue("test precondition: raw tx must exceed cap with pq_auth_sig", rawSize > cap);

    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);
    try {
      processor.consume(trx, trace);
    } catch (TooBigTransactionException e) {
      Assert.fail("PQ pq_auth_sig bytes should be deducted from create-account cap check");
    } finally {
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(OWNER_ADDRESS));
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
    }
  }

  @Test
  public void pqPQAuthWitnessCountedInBandwidthUsage() throws Exception {
    chainBaseManager.getDynamicPropertiesStore().saveLatestBlockHeaderTimestamp(1526647838000L);
    chainBaseManager.getDynamicPropertiesStore().saveTotalNetWeight(10_000_000L);

    AccountCapsule ownerCapsule = new AccountCapsule(
        ByteString.copyFromUtf8("owner"),
        ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)),
        AccountType.Normal,
        chainBaseManager.getDynamicPropertiesStore().getAssetIssueFee());
    ownerCapsule.setBalance(10_000_000L);
    long expireTime = ZonedDateTime.now().toInstant().toEpochMilli() + 6 * 86_400_000;
    ownerCapsule.setFrozenForBandwidth(2_000_000L, expireTime);
    chainBaseManager.getAccountStore().put(ownerCapsule.getAddress().toByteArray(), ownerCapsule);

    AccountCapsule toAddressCapsule = new AccountCapsule(
        ByteString.copyFromUtf8("to"),
        ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)),
        AccountType.Normal,
        0L);
    chainBaseManager.getAccountStore().put(toAddressCapsule.getAddress().toByteArray(),
        toAddressCapsule);

    TransferContract contract = TransferContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(100L)
        .build();

    byte[] fakeSig = new byte[FNDSA512.SIGNATURE_MAX_LENGTH];
    byte[] fakePub = new byte[FNDSA512.PUBLIC_KEY_LENGTH];
    Protocol.PQAuthSig pqAuthSig = Protocol.PQAuthSig.newBuilder()
        .setScheme(Protocol.PQScheme.FN_DSA_512)
        .setPublicKey(ByteString.copyFrom(fakePub))
        .setSignature(ByteString.copyFrom(fakeSig))
        .build();

    TransactionCapsule baseTrx = new TransactionCapsule(contract,
        chainBaseManager.getAccountStore());
    Transaction withAuth = baseTrx.getInstance().toBuilder().addPqAuthSig(pqAuthSig).build();
    TransactionCapsule trx = new TransactionCapsule(withAuth);
    TransactionTrace trace = new TransactionTrace(trx, StoreFactory.getInstance(),
        new RuntimeImpl());

    long expectedBytes = trx.getInstance().toBuilder().clearRet().build().getSerializedSize()
        + (chainBaseManager.getDynamicPropertiesStore().supportVM()
            ? Constant.MAX_RESULT_SIZE_IN_TX : 0);

    BandwidthProcessor processor = new BandwidthProcessor(chainBaseManager);
    try {
      processor.consume(trx, trace);
      Assert.assertEquals(expectedBytes, trace.getReceipt().getNetUsage());
    } finally {
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(OWNER_ADDRESS));
      chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
    }
  }

  private void setPq2Votes(int votes) {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    store.saveLatestBlockHeaderTimestamp(
        PQ2.getHardForkTime() + store.getMaintenanceTimeInterval());
    byte[] stats = new byte[27];
    Arrays.fill(stats, 0, votes, (byte) 1);
    store.statsByVersion(PQ2.getValue(), stats);
  }

  private void activatePq2() {
    setPq2Votes(22);
    Assert.assertTrue(chainBaseManager.getForkController().pass(PQ2));
  }

  private TransactionCapsule transferWithSignatures(PQScheme scheme, boolean legacySignature) {
    TransferContract transfer = TransferContract.newBuilder()
        .setOwnerAddress(ByteString.copyFrom(ByteArray.fromHexString(OWNER_ADDRESS)))
        .setToAddress(ByteString.copyFrom(ByteArray.fromHexString(TO_ADDRESS)))
        .setAmount(1).build();
    Transaction.Builder tx = Transaction.newBuilder().setRawData(raw.newBuilder()
        .addContract(Contract.newBuilder().setType(ContractType.TransferContract)
            .setParameter(Any.pack(transfer))));
    if (legacySignature) {
      tx.addSignature(ByteString.copyFrom(new byte[65]));
    }
    if (scheme != null) {
      byte[] signature = new byte[PQSchemeRegistry.getSignatureLength(scheme)];
      tx.addPqAuthSig(PQAuthSig.newBuilder().setScheme(scheme)
          .setPublicKey(ByteString.copyFrom(new byte[PQSchemeRegistry.getPublicKeyLength(scheme)]))
          .setSignature(ByteString.copyFrom(signature)));
    }
    return new TransactionCapsule(tx.build());
  }

  private long bandwidthBytes(TransactionCapsule tx) {
    return tx.getSerializedSize() + (chainBaseManager.getDynamicPropertiesStore().supportVM()
        ? Constant.MAX_RESULT_SIZE_IN_TX : 0);
  }

  private TransactionTrace chargeBandwidth(TransactionCapsule tx) throws Exception {
    TransactionTrace trace = new TransactionTrace(tx, StoreFactory.getInstance(),
        new RuntimeImpl());
    dbManager.consumeBandwidth(tx, trace);
    return trace;
  }

  private void prepareNewAccountFee(long balance) {
    // Keep the block timestamp fixed while crossing the 80% witness threshold.
    setPq2Votes(21);
    chainBaseManager.getAccountStore().delete(ByteArray.fromHexString(TO_ADDRESS));
    byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
    AccountCapsule payer = chainBaseManager.getAccountStore().get(owner);
    payer.setBalance(balance);
    chainBaseManager.getAccountStore().put(owner, payer);
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    store.saveAllowBlackHoleOptimization(1);
    store.saveCreateAccountFee(200);
    store.saveTransactionFee(3);
    store.saveCreateNewAccountBandwidthRate(2);
  }

  @Test
  public void pqNewAccountFeeUsesCurrentChainStateAndRollsBack() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      prepareNewAccountFee(1_000_000);
      TransactionCapsule tx = transferWithSignatures(PQScheme.FN_DSA_512, false);
      Assert.assertFalse(chainBaseManager.getForkController().pass(PQ2));
      Assert.assertEquals(200, chargeBandwidth(tx).getReceipt().getNetFee());
      long balance = chainBaseManager.getAccountStore().get(owner).getBalance();
      long total = store.getTotalCreateAccountCost();
      long burned = store.getBurnTrxAmount();
      try (ISession activation = dbManager.getRevokingStore().buildSession()) {
        activatePq2();
        tx.setInBlock(true);
        long expected = bandwidthBytes(tx) * 3;
        Assert.assertEquals(expected, chargeBandwidth(tx).getReceipt().getNetFee());
        Assert.assertEquals(balance - expected,
            chainBaseManager.getAccountStore().get(owner).getBalance());
        Assert.assertEquals(total + expected, store.getTotalCreateAccountCost());
        Assert.assertEquals(burned + expected, store.getBurnTrxAmount());
        store.savePqSignatureBandwidthFactor(50);
      }
      Assert.assertFalse(chainBaseManager.getForkController().pass(PQ2));
      Assert.assertEquals(100, store.getPqSignatureBandwidthFactor());
      Assert.assertEquals(balance, chainBaseManager.getAccountStore().get(owner).getBalance());
      Assert.assertEquals(total, store.getTotalCreateAccountCost());
      Assert.assertEquals(burned, store.getBurnTrxAmount());
      Assert.assertEquals(200, chargeBandwidth(tx).getReceipt().getNetFee());
    }
  }

  @Test
  public void pqTransferRepricedAtBlockExecutionIncludesSeparateActivationFee() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
    byte[] recipient = ByteArray.fromHexString(TO_ADDRESS);
    long initialBalance = 1_000_000;
    long activationFee = 300;
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      prepareNewAccountFee(initialBalance);
      store.saveCreateNewAccountFeeInSystemContract(activationFee);
      store.saveAllowMlDsa44(1);
      MLDSA44 key = new MLDSA44();
      AccountCapsule payer = chainBaseManager.getAccountStore().get(owner);
      payer.updatePermissions(AccountCapsule.createDefaultOwnerPermission(
          ByteString.copyFrom(key.getAddress())), null, Collections.emptyList());
      chainBaseManager.getAccountStore().put(owner, payer);

      TransactionCapsule unsigned = transferWithSignatures(null, false);
      BlockCapsule parent = chainBaseManager.getGenesisBlock();
      unsigned.setReference(parent.getNum(), parent.getBlockId().getBytes());
      long slot = chainBaseManager.getHeadBlockTimeStamp() + 3000;
      unsigned.setExpiration(slot + 60_000);
      Transaction signed = unsigned.getInstance().toBuilder().addPqAuthSig(PQAuthSig.newBuilder()
          .setScheme(key.getScheme()).setPublicKey(ByteString.copyFrom(key.getPublicKey()))
          .setSignature(ByteString.copyFrom(key.sign(unsigned.getTransactionId().getBytes()))))
          .build();
      try (ISession pending = dbManager.getRevokingStore().buildSession()) {
        Protocol.TransactionInfo info = dbManager.processTransaction(
            new TransactionCapsule(signed), null);
        Assert.assertEquals(200, info.getReceipt().getNetFee());
        Assert.assertEquals(200 + activationFee, info.getFee());
      }
      Assert.assertFalse(chainBaseManager.getAccountStore().has(recipient));

      activatePq2();
      store.savePqSignatureBandwidthFactor(200);
      BlockCapsule block = new BlockCapsule(parent.getNum() + 1, parent.getBlockId(),
          slot, parent.getWitnessAddress());
      TransactionCapsule included = new TransactionCapsule(signed);
      long pqBytes = signed.getSerializedSize() - unsigned.getSerializedSize();
      long expectedNetFee = (bandwidthBytes(included) + pqBytes) * 3;
      Protocol.TransactionInfo info = dbManager.processTransaction(included, block);
      Assert.assertEquals(expectedNetFee, info.getReceipt().getNetFee());
      Assert.assertEquals(expectedNetFee + activationFee, info.getFee());
      Assert.assertEquals(initialBalance - info.getFee() - 1,
          chainBaseManager.getAccountStore().get(owner).getBalance());
      Assert.assertEquals(1, chainBaseManager.getAccountStore().get(recipient).getBalance());
    }
  }

  @Test
  public void pqNewAccountFeeRespectsFloorSignatureTypesAndStakedBandwidth() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      prepareNewAccountFee(1_000_000);
      activatePq2();
      for (PQScheme scheme : new PQScheme[]{PQScheme.FN_DSA_512, PQScheme.ML_DSA_44}) {
        TransactionCapsule mixed = transferWithSignatures(scheme, true);
        Assert.assertEquals(bandwidthBytes(mixed) * 3,
            chargeBandwidth(mixed).getReceipt().getNetFee());
      }
      TransactionCapsule legacy = transferWithSignatures(null, true);
      Assert.assertTrue(bandwidthBytes(legacy) * 3 > 200);
      Assert.assertEquals(200, chargeBandwidth(legacy).getReceipt().getNetFee());
      TransactionCapsule pq = transferWithSignatures(PQScheme.ML_DSA_44, false);
      store.savePqSignatureBandwidthFactor(0);
      store.saveTransactionFee(1);
      Assert.assertTrue(bandwidthBytes(transferWithSignatures(null, false)) < 200);
      Assert.assertEquals(200, chargeBandwidth(pq).getReceipt().getNetFee());
      store.saveTransactionFee(0);
      store.saveCreateAccountFee(0);
      Assert.assertEquals(0, chargeBandwidth(pq).getReceipt().getNetFee());

      byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
      AccountCapsule payer = chainBaseManager.getAccountStore().get(owner);
      payer.setFrozenForBandwidth(10_000_000L, 0);
      chainBaseManager.getAccountStore().put(owner, payer);
      store.saveTotalNetWeight(10);
      store.saveTransactionFee(Long.MAX_VALUE);
      TransactionTrace trace = chargeBandwidth(pq);
      Assert.assertEquals(0, trace.getReceipt().getNetFee());
      Assert.assertEquals(2 * bandwidthBytes(transferWithSignatures(null, false)),
          trace.getReceipt().getNetUsage());
    }
  }

  @Test
  public void pqNewAccountFeeUsesBalanceWhenBandwidthCostOverflows() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      long initialBalance = 1_000_000L;
      prepareNewAccountFee(initialBalance);
      activatePq2();
      store.saveCreateNewAccountBandwidthRate(100_000_000_000_000_000L);
      TransactionCapsule tx = transferWithSignatures(PQScheme.ML_DSA_44, false);
      long bytes = bandwidthBytes(tx);
      Assert.assertTrue(bytes > Long.MAX_VALUE / store.getCreateNewAccountBandwidthRate());
      long expectedFee = bytes * store.getTransactionFee();
      long previousTotal = store.getTotalCreateAccountCost();

      TransactionTrace trace = chargeBandwidth(tx);
      Assert.assertEquals(0, trace.getReceipt().getNetUsage());
      Assert.assertEquals(expectedFee, trace.getReceipt().getNetFee());
      Assert.assertEquals(initialBalance - expectedFee, chainBaseManager.getAccountStore()
          .get(ByteArray.fromHexString(OWNER_ADDRESS)).getBalance());
      Assert.assertEquals(previousTotal + expectedFee, store.getTotalCreateAccountCost());
    }
  }

  @Test
  public void pqNewAccountFeeRejectsInsufficientBalanceAndOverflow() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      prepareNewAccountFee(200);
      activatePq2();
      TransactionCapsule tx = transferWithSignatures(PQScheme.ML_DSA_44, false);
      long total = store.getTotalCreateAccountCost();
      AccountResourceInsufficientException insufficient = assertThrows(
          AccountResourceInsufficientException.class, () -> chargeBandwidth(tx));
      Assert.assertTrue(insufficient.getMessage()
          .contains("balance[" + bandwidthBytes(tx) * 3 + "]"));
      store.saveTransactionFee(Long.MAX_VALUE);
      AccountResourceInsufficientException feeOverflow = assertThrows(
          AccountResourceInsufficientException.class, () -> chargeBandwidth(tx));
      Assert.assertTrue(feeOverflow.getMessage().contains("exceeds long range"));
      Assert.assertEquals(total, store.getTotalCreateAccountCost());
      Assert.assertEquals(200, chainBaseManager.getAccountStore()
          .get(ByteArray.fromHexString(OWNER_ADDRESS)).getBalance());
    }
  }

  @Test
  public void pqFactorUsesActualWireBytesAndRoundsOnceForMixedSignatures() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      activatePq2();
      byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
      AccountCapsule payer = chainBaseManager.getAccountStore().get(owner);
      payer.setBalance(100_000_000);
      chainBaseManager.getAccountStore().put(owner, payer);
      store.saveAllowBlackHoleOptimization(1);
      store.saveFreeNetLimit(0);
      store.saveTransactionFee(3);

      TransactionCapsule legacy = transferWithSignatures(null, true);
      PQAuthSig falcon = transferWithSignatures(PQScheme.FN_DSA_512, false)
          .getInstance().getPqAuthSig(0);
      // Falcon signatures vary in length. Do not bill the maximum reserved for block packing.
      PQAuthSig shorter = falcon.toBuilder().setSignature(
          falcon.getSignature().substring(0, falcon.getSignature().size() - 2)).build();
      Transaction mixed = transferWithSignatures(PQScheme.ML_DSA_44, true).getInstance()
          .toBuilder().addPqAuthSig(shorter).build();
      TransactionCapsule tx = new TransactionCapsule(mixed);
      long base = bandwidthBytes(legacy);
      long pqBytes = mixed.getSerializedSize() - legacy.getSerializedSize();

      for (long factor : new long[]{100, 0, 1, 50, 101, 100_000}) {
        store.savePqSignatureBandwidthFactor(factor);
        long expected = (base + (pqBytes * factor + 99) / 100) * 3;
        long previousBalance = chainBaseManager.getAccountStore().get(owner).getBalance();
        long total = store.getTotalTransactionCost();
        TransactionTrace trace = chargeBandwidth(tx);
        Assert.assertEquals(expected, trace.getReceipt().getNetFee());
        Assert.assertEquals(0, trace.getReceipt().getNetUsage());
        Assert.assertEquals(previousBalance - expected,
            chainBaseManager.getAccountStore().get(owner).getBalance());
        Assert.assertEquals(total + expected, store.getTotalTransactionCost());
        Assert.assertEquals(base * 3, chargeBandwidth(legacy).getReceipt().getNetFee());
      }
      store.saveTransactionFee(100_000_000_000_000_000L);
      AccountResourceInsufficientException overflow = assertThrows(
          AccountResourceInsufficientException.class, () -> chargeBandwidth(tx));
      Assert.assertTrue(overflow.getMessage().contains("exceeds long range"));
    }
  }

  @Test
  public void pqFactorAppliesToFreeAndStakedBandwidth() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      activatePq2();
      TransactionCapsule tx = transferWithSignatures(PQScheme.ML_DSA_44, true);
      long base = bandwidthBytes(transferWithSignatures(null, true));
      long pqBytes = bandwidthBytes(tx) - base;
      byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
      store.savePqSignatureBandwidthFactor(50);
      long discounted = base + (pqBytes + 1) / 2;
      store.saveFreeNetLimit(discounted);
      store.savePublicNetLimit(10_000_000);
      store.savePublicNetUsage(0);
      Assert.assertEquals(discounted, chargeBandwidth(tx).getReceipt().getNetUsage());
      AccountCapsule payer = chainBaseManager.getAccountStore().get(owner);
      Assert.assertEquals(discounted, payer.getFreeNetUsage());

      payer.setFrozenForBandwidth(10_000_000L, 0);
      chainBaseManager.getAccountStore().put(owner, payer);
      store.saveTotalNetWeight(10);
      store.savePqSignatureBandwidthFactor(200);
      long markedUp = base + 2 * pqBytes;
      Assert.assertEquals(markedUp, chargeBandwidth(tx).getReceipt().getNetUsage());
      Assert.assertEquals(markedUp, chainBaseManager.getAccountStore().get(owner).getNetUsage());
    }
  }

  @Test
  public void pqNewAccountUsesFullFeeIfStakeFallsShortAndPreservesSizeLimit() throws Exception {
    DynamicPropertiesStore store = chainBaseManager.getDynamicPropertiesStore();
    try (ISession setup = dbManager.getRevokingStore().buildSession(true)) {
      prepareNewAccountFee(1_000_000);
      activatePq2();
      store.savePqSignatureBandwidthFactor(200);
      TransactionCapsule tx = transferWithSignatures(PQScheme.ML_DSA_44, false);
      TransactionCapsule base = transferWithSignatures(null, false);
      long weighted = bandwidthBytes(tx) + tx.getSerializedSize() - base.getSerializedSize();
      byte[] owner = ByteArray.fromHexString(OWNER_ADDRESS);
      AccountCapsule payer = chainBaseManager.getAccountStore().get(owner);
      payer.setFrozenForBandwidth(1_000_000L, 0);
      chainBaseManager.getAccountStore().put(owner, payer);
      store.saveTotalNetWeight(1);
      store.saveTotalNetLimit(weighted * 2 - 1);
      store.saveMaxCreateAccountTxSize(500);
      TransactionTrace trace = chargeBandwidth(tx);
      Assert.assertEquals(weighted * 3, trace.getReceipt().getNetFee());
      Assert.assertEquals(0, trace.getReceipt().getNetUsage());
      Assert.assertEquals(0, chainBaseManager.getAccountStore().get(owner).getNetUsage());

      store.savePqSignatureBandwidthFactor(0);
      Transaction tooLarge = tx.getInstance().toBuilder().setRawData(
          tx.getInstance().getRawData().toBuilder().setData(ByteString.copyFrom(new byte[500])))
          .build();
      assertThrows(TooBigTransactionException.class,
          () -> chargeBandwidth(new TransactionCapsule(tooLarge)));
    }
  }
}
