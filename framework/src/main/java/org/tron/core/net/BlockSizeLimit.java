package org.tron.core.net;

import static org.tron.core.Constant.ONE_THOUSAND;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;
import static org.tron.core.config.Parameter.NetConstants.MAX_BLOCK_FETCH_PER_PEER;

import org.tron.common.math.StrictMathWrapper;
import org.tron.common.parameter.CommonParameter;
import org.tron.core.ChainBaseManager;
import org.tron.p2p.base.Parameter;

/**
 * Network sizes derived from the highest MAX_BLOCK_SIZE value, which is read from the database
 * on every use.
 *
 * <p>Each derived size equals its fixed default at BLOCK_SIZE. Block counts shrink as the
 * limit grows, so the bytes they cover stay bounded.
 */
public final class BlockSizeLimit {

  // Room for the message type byte and the p2p compression wrapper around a block message.
  private static final int P2P_OVERHEAD = ONE_THOUSAND;

  // Most bytes of full blocks a syncing node fetches ahead of processing.
  private static final long MAX_PENDING_BYTES = 1_000_000_000; // 1 GB

  // Fetch timeout for block sizes between 2 MB and 10 MB.
  private static final long RAISED_FETCH_BLOCK_TIMEOUT = 400;

  // Fetch timeout for block sizes above 10 MB: two round trips of about 225 ms plus the transfer.
  private static final long LARGE_FETCH_BLOCK_TIMEOUT = 600;
  private static final long LARGE_BLOCK_SIZE = 10_000_000; // 10 MB

  private BlockSizeLimit() {
  }

  private static long getHistoryMaxBlockSize() {
    return ChainBaseManager.getInstance().getDynamicPropertiesStore()
        .getHistoryHighestMaxBlockSize();
  }

  /** Largest block message accepted from the network; 1,000 bytes cover the header. */
  public static int getHistoryMaxBlockMessageSize() {
    return (int) (getHistoryMaxBlockSize() + ONE_THOUSAND);
  }

  /**
   * The p2p limit for block messages. By default, p2p rejects messages over 5 MB; when the block
   * size limit exceeds 5 MB, the p2p limit is raised for blocks only.
   */
  public static int getP2pBlockMessageLimit() {
    return StrictMathWrapper.max(Parameter.MAX_MESSAGE_LENGTH,
        getHistoryMaxBlockMessageSize() + P2P_OVERHEAD);
  }

  /** Blocks per sync request; one request covers at most 100 default-size blocks of bytes. */
  public static int getSyncFetchPerPeer() {
    return (int) scaleByBlockSize(MAX_BLOCK_FETCH_PER_PEER, getHistoryMaxBlockSize());
  }

  /** Blocks a syncing node fetches ahead of processing: the configured count, up to 1 GB. */
  public static int getMaxPendingBlocks(int configured) {
    return (int) StrictMathWrapper.min(MAX_PENDING_BYTES / getHistoryMaxBlockSize(), configured);
  }

  /**
   * Fetch timeout for an advertised block: the configured value at BLOCK_SIZE, at least 400 ms
   * above it, and at least 600 ms above 10 MB.
   */
  public static long getFetchBlockTimeout() {
    long configured = CommonParameter.getInstance().fetchBlockTimeout;
    long blockSize = getHistoryMaxBlockSize();
    if (blockSize <= BLOCK_SIZE) {
      return configured;
    }
    return StrictMathWrapper.max(configured, blockSize <= LARGE_BLOCK_SIZE
        ? RAISED_FETCH_BLOCK_TIMEOUT : LARGE_FETCH_BLOCK_TIMEOUT);
  }

  /**
   * Scales a count of blocks at the default limit to blocks at {@code blockSize}, keeping the
   * bytes they cover the same.
   */
  public static long scaleByBlockSize(long count, long blockSize) {
    return count * BLOCK_SIZE / blockSize;
  }
}
