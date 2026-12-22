package org.tron.core.net;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;
import static org.tron.core.config.Parameter.ChainConstant.MAX_BLOCK_SIZE_LIMIT;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;
import org.tron.common.parameter.CommonParameter;
import org.tron.core.net.message.MessageTypes;
import org.tron.p2p.P2pConfig;
import org.tron.p2p.base.Parameter;

public class BlockSizeLimitTest {

  // Per-peer pending outbound limit of the p2p write budget.
  private static final long PEER_WRITE_BUDGET = 200L * 1024 * 1024;

  private P2pConfig previousConfig;
  private P2pConfig config;

  @Before
  public void setUp() {
    previousConfig = CommonParameter.getInstance().p2pConfig;
    config = Mockito.mock(P2pConfig.class);
    CommonParameter.getInstance().p2pConfig = config;
  }

  @After
  public void tearDown() {
    BlockSizeLimit.update(BLOCK_SIZE);
    CommonParameter.getInstance().p2pConfig = previousConfig;
  }

  @Test
  public void defaultLimitKeepsTheFixedSizes() {
    BlockSizeLimit.update(BLOCK_SIZE);

    assertEquals(2_001_000, BlockSizeLimit.getMaxBlockMessageSize());
    assertEquals(Parameter.MAX_MESSAGE_LENGTH, BlockSizeLimit.getMaxBlockFrameLength());
    assertEquals(100, BlockSizeLimit.getSyncFetchPerPeer());
    assertEquals(500, BlockSizeLimit.getMaxPendingBlocks(500));
    assertEquals(200, BlockSizeLimit.getFetchBlockTimeout(200));
    assertEquals(100, BlockSizeLimit.getFetchBlockTimeout(100));
    Mockito.verify(config)
        .setMaxMessageLength(MessageTypes.BLOCK.asByte(), Parameter.MAX_MESSAGE_LENGTH);
    Mockito.verifyNoMoreInteractions(config);
  }

  @Test
  public void derivedSizesFollowTheLimit() {
    BlockSizeLimit.update(5_000_000);
    assertEquals(5_001_000, BlockSizeLimit.getMaxBlockMessageSize());
    // A 5 MB block message still fits in the default p2p limit.
    assertEquals(Parameter.MAX_MESSAGE_LENGTH, BlockSizeLimit.getMaxBlockFrameLength());
    Mockito.verify(config)
        .setMaxMessageLength(MessageTypes.BLOCK.asByte(), Parameter.MAX_MESSAGE_LENGTH);
    assertEquals(40, BlockSizeLimit.getSyncFetchPerPeer());
    assertEquals(200, BlockSizeLimit.getMaxPendingBlocks(500));
    assertEquals(400, BlockSizeLimit.getFetchBlockTimeout(200));
    assertEquals(400, BlockSizeLimit.getFetchBlockTimeout(100));
    // A configured value above 400 ms is kept.
    assertEquals(1_000, BlockSizeLimit.getFetchBlockTimeout(1_000));

    BlockSizeLimit.update(MAX_BLOCK_SIZE_LIMIT);
    assertEquals(20_001_000, BlockSizeLimit.getMaxBlockMessageSize());
    assertEquals(20_002_000, BlockSizeLimit.getMaxBlockFrameLength());
    // Only the limit of block messages is raised.
    Mockito.verify(config).setMaxMessageLength(MessageTypes.BLOCK.asByte(), 20_002_000);
    Mockito.verifyNoMoreInteractions(config);
    assertEquals(10, BlockSizeLimit.getSyncFetchPerPeer());
    assertEquals(50, BlockSizeLimit.getMaxPendingBlocks(500));
    // The smallest configurable sync cache, 50 blocks, still covers five.
    assertEquals(5, BlockSizeLimit.getMaxPendingBlocks(50));
    assertEquals(400, BlockSizeLimit.getFetchBlockTimeout(200));
  }

  @Test
  public void oneSyncRequestStaysWithinThePeerWriteBudget() {
    for (long size = BLOCK_SIZE; size <= MAX_BLOCK_SIZE_LIMIT; size += 1_000_000) {
      BlockSizeLimit.update(size);
      long requestBytes = (long) BlockSizeLimit.getSyncFetchPerPeer()
          * BlockSizeLimit.getMaxBlockMessageSize();
      assertTrue("limit " + size + " requests " + requestBytes + " bytes",
          requestBytes <= PEER_WRITE_BUDGET);
    }
  }

  @Test
  public void blockQueryResponseLimitFitsAFullBlock() {
    int configured = 26_214_400;
    // At BLOCK_SIZE every configured limit is kept, even one below 2.5 times the block.
    BlockSizeLimit.update(BLOCK_SIZE);
    assertEquals(configured, BlockSizeLimit.getBlockQueryResponseLimit(configured));
    assertEquals(1_000_000, BlockSizeLimit.getBlockQueryResponseLimit(1_000_000));

    BlockSizeLimit.update(10_000_000);
    assertEquals(configured, BlockSizeLimit.getBlockQueryResponseLimit(configured));
    assertEquals(25_000_000, BlockSizeLimit.getBlockQueryResponseLimit(1_000_000));

    BlockSizeLimit.update(MAX_BLOCK_SIZE_LIMIT);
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
