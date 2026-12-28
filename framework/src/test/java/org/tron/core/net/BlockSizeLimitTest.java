package org.tron.core.net;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;
import static org.tron.core.config.Parameter.ChainConstant.MAX_BLOCK_SIZE_LIMIT;

import org.junit.Rule;
import org.junit.Test;
import org.tron.common.parameter.CommonParameter;
import org.tron.p2p.base.Parameter;

public class BlockSizeLimitTest {

  // Per-peer pending outbound limit of the p2p write budget.
  private static final long PEER_WRITE_BUDGET = 200L * 1024 * 1024;

  @Rule
  public final BlockSizeLimitRule blockSizeLimit = new BlockSizeLimitRule();

  @Test
  public void defaultLimitKeepsTheFixedSizes() {
    assertEquals(2_001_000, BlockSizeLimit.getHistoryMaxBlockMessageSize());
    assertEquals(Parameter.MAX_MESSAGE_LENGTH, BlockSizeLimit.getP2pBlockMessageLimit());
    assertEquals(100, BlockSizeLimit.getSyncFetchPerPeer());
    assertEquals(500, BlockSizeLimit.getMaxPendingBlocks(500));
    assertEquals(200, fetchBlockTimeout(200));
    assertEquals(100, fetchBlockTimeout(100));
  }

  @Test
  public void derivedSizesFollowTheLimit() {
    blockSizeLimit.set(5_000_000);
    assertEquals(5_001_000, BlockSizeLimit.getHistoryMaxBlockMessageSize());
    // A 5 MB block message still fits in the default p2p limit.
    assertEquals(Parameter.MAX_MESSAGE_LENGTH, BlockSizeLimit.getP2pBlockMessageLimit());
    assertEquals(40, BlockSizeLimit.getSyncFetchPerPeer());
    assertEquals(200, BlockSizeLimit.getMaxPendingBlocks(500));
    assertEquals(400, fetchBlockTimeout(200));
    assertEquals(400, fetchBlockTimeout(100));
    // A configured value above 400 ms is kept.
    assertEquals(1_000, fetchBlockTimeout(1_000));

    blockSizeLimit.set(MAX_BLOCK_SIZE_LIMIT);
    assertEquals(20_001_000, BlockSizeLimit.getHistoryMaxBlockMessageSize());
    assertEquals(20_002_000, BlockSizeLimit.getP2pBlockMessageLimit());
    assertEquals(10, BlockSizeLimit.getSyncFetchPerPeer());
    assertEquals(50, BlockSizeLimit.getMaxPendingBlocks(500));
    // The smallest configurable sync cache, 50 blocks, still covers five.
    assertEquals(5, BlockSizeLimit.getMaxPendingBlocks(50));
    assertEquals(600, fetchBlockTimeout(200));
  }

  @Test
  public void fetchTimeoutRisesAgainAboveTenMegabytes() {
    blockSizeLimit.set(10_000_000);
    assertEquals(400, fetchBlockTimeout(200));
    assertEquals(500, fetchBlockTimeout(500));

    blockSizeLimit.set(10_000_001);
    assertEquals(600, fetchBlockTimeout(200));
    assertEquals(600, fetchBlockTimeout(500));
    // A configured value above 600 ms is kept.
    assertEquals(1_000, fetchBlockTimeout(1_000));
  }

  private static long fetchBlockTimeout(int configured) {
    CommonParameter parameter = CommonParameter.getInstance();
    int previous = parameter.fetchBlockTimeout;
    parameter.fetchBlockTimeout = configured;
    try {
      return BlockSizeLimit.getFetchBlockTimeout();
    } finally {
      parameter.fetchBlockTimeout = previous;
    }
  }

  @Test
  public void oneSyncRequestStaysWithinThePeerWriteBudget() {
    for (long size = BLOCK_SIZE; size <= MAX_BLOCK_SIZE_LIMIT; size += 1_000_000) {
      blockSizeLimit.set(size);
      long requestBytes = (long) BlockSizeLimit.getSyncFetchPerPeer()
          * BlockSizeLimit.getHistoryMaxBlockMessageSize();
      assertTrue("limit " + size + " requests " + requestBytes + " bytes",
          requestBytes <= PEER_WRITE_BUDGET);
    }
  }

  @Test
  public void blockQueryResponseLimitFitsAFullBlock() {
    int configured = 26_214_400;
    // At BLOCK_SIZE every configured limit is kept, even one below 2.5 times the block.
    assertEquals(configured, BlockSizeLimit.getBlockQueryResponseLimit(configured));
    assertEquals(1_000_000, BlockSizeLimit.getBlockQueryResponseLimit(1_000_000));

    blockSizeLimit.set(10_000_000);
    assertEquals(configured, BlockSizeLimit.getBlockQueryResponseLimit(configured));
    assertEquals(25_000_000, BlockSizeLimit.getBlockQueryResponseLimit(1_000_000));

    blockSizeLimit.set(MAX_BLOCK_SIZE_LIMIT);
    assertEquals(50_000_000, BlockSizeLimit.getBlockQueryResponseLimit(configured));
    // A larger configured limit is kept, and so is no limit.
    assertEquals(60_000_000, BlockSizeLimit.getBlockQueryResponseLimit(60_000_000));
    assertEquals(0, BlockSizeLimit.getBlockQueryResponseLimit(0));
    assertEquals(-1, BlockSizeLimit.getBlockQueryResponseLimit(-1));
  }

  @Test
  public void scaleByBlockSizeKeepsTheBytesCovered() {
    assertEquals(100, BlockSizeLimit.scaleByBlockSize(100, BLOCK_SIZE));
    assertEquals(66, BlockSizeLimit.scaleByBlockSize(100, 3_000_000));
    assertEquals(100, BlockSizeLimit.scaleByBlockSize(1000, MAX_BLOCK_SIZE_LIMIT));
  }
}
