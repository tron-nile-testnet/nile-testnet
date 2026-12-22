package org.tron.core.net;

import static org.tron.core.Constant.ONE_THOUSAND;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;
import static org.tron.core.config.Parameter.NetConstants.MAX_BLOCK_FETCH_PER_PEER;

import org.tron.common.math.StrictMathWrapper;
import org.tron.common.parameter.CommonParameter;
import org.tron.core.net.message.MessageTypes;
import org.tron.p2p.P2pConfig;
import org.tron.p2p.base.Parameter;

/**
 * The highest MAX_BLOCK_SIZE value of the head state, as the network layer applies it, and the
 * network sizes derived from it. Manager updates it at startup and after every block that
 * changes the head.
 *
 * <p>Each derived size equals its fixed default at BLOCK_SIZE. Block counts shrink in
 * proportion as the limit grows, so the bytes they cover stay the same.
 */
public final class BlockSizeLimit {

  // Room for the message type byte and the p2p compression wrapper around a block message.
  private static final int FRAME_OVERHEAD = ONE_THOUSAND;

  // Fetch timeout tested with 5 MB and 10 MB blocks.
  private static final long RAISED_FETCH_BLOCK_TIMEOUT = 400;

  private static volatile long historyHighestMaxBlockSize = BLOCK_SIZE;

  private BlockSizeLimit() {
  }

  /** Sets the limit and raises the p2p limit of block messages, and of no other type, with it. */
  public static void update(long size) {
    historyHighestMaxBlockSize = size;
    P2pConfig config = CommonParameter.getInstance().getP2pConfig();
    if (config != null) {
      config.setMaxMessageLength(MessageTypes.BLOCK.asByte(), getMaxBlockFrameLength());
    }
  }

  /** Largest block message accepted from the network; 1,000 bytes cover the header. */
  public static int getMaxBlockMessageSize() {
    return (int) (historyHighestMaxBlockSize + ONE_THOUSAND);
  }

  /** The p2p limit of a block message: the default, raised when a block no longer fits in it. */
  public static int getMaxBlockFrameLength() {
    return StrictMathWrapper.max(Parameter.MAX_MESSAGE_LENGTH,
        getMaxBlockMessageSize() + FRAME_OVERHEAD);
  }

  /** Blocks per sync request; one request covers at most 100 default-size blocks of bytes. */
  public static int getSyncFetchPerPeer() {
    return (int) scaleByBlockSize(MAX_BLOCK_FETCH_PER_PEER, historyHighestMaxBlockSize);
  }

  /** Blocks a syncing node fetches ahead of processing, from the configured default. */
  public static int getMaxPendingBlocks(int configured) {
    return (int) scaleByBlockSize(configured, historyHighestMaxBlockSize);
  }

  /**
   * Fetch timeout for an advertised block: the configured value at BLOCK_SIZE, and at least
   * 400 ms above it.
   */
  public static long getFetchBlockTimeout(long configured) {
    return historyHighestMaxBlockSize <= BLOCK_SIZE
        ? configured : StrictMathWrapper.max(configured, RAISED_FETCH_BLOCK_TIMEOUT);
  }

  /**
   * JSON-RPC response limit for a block query. At BLOCK_SIZE it is the configured limit; above
   * BLOCK_SIZE it is at least 2.5 times the block size limit, since a block with full
   * transactions takes about 2.1 times its size in JSON (signatures, public keys and call data
   * are hex-encoded). A configured limit of zero or less means no limit and is kept.
   */
  public static int getBlockQueryResponseLimit(int configured) {
    long blockSize = historyHighestMaxBlockSize;
    if (configured <= 0 || blockSize <= BLOCK_SIZE) {
      return configured;
    }
    return (int) StrictMathWrapper.min(Integer.MAX_VALUE,
        StrictMathWrapper.max(configured, blockSize * 5 / 2));
  }

  /**
   * Scales a count of blocks at the default limit to blocks at {@code blockSize}, keeping the
   * bytes they cover the same.
   */
  public static long scaleByBlockSize(long count, long blockSize) {
    return count * BLOCK_SIZE / blockSize;
  }
}
