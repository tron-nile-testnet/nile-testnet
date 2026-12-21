package org.tron.consensus.dpos;

import com.google.protobuf.ByteString;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.tron.common.crypto.pqc.PQSchemeRegistry;
import org.tron.common.prometheus.MetricKeys;
import org.tron.common.prometheus.MetricLabels;
import org.tron.common.prometheus.Metrics;
import org.tron.common.utils.StringUtil;
import org.tron.consensus.ConsensusDelegate;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.protos.Protocol.BlockHeader;
import org.tron.protos.Protocol.PQAuthSig;
import org.tron.protos.Protocol.PQScheme;

@Slf4j(topic = "consensus")
@Component
public class StatisticManager {

  @Autowired
  private ConsensusDelegate consensusDelegate;

  @Autowired
  private DposSlot dposSlot;

  public void applyBlock(BlockCapsule blockCapsule) {
    WitnessCapsule wc;
    long blockNum = blockCapsule.getNum();
    long blockTime = blockCapsule.getTimeStamp();
    byte[] blockWitness = blockCapsule.getWitnessAddress().toByteArray();
    wc = consensusDelegate.getWitness(blockWitness);
    wc.setTotalProduced(wc.getTotalProduced() + 1);
    Metrics.counterInc(MetricKeys.Counter.MINER, 1, StringUtil.encode58Check(blockWitness),
        MetricLabels.Counter.MINE_SUCCESS);
    wc.setLatestBlockNum(blockNum);
    wc.setLatestSlotNum(dposSlot.getAbSlot(blockTime));
    BlockHeader header = blockCapsule.getInstance().getBlockHeader();
    if (header.hasPqAuthSig()
        && (header.getRawData().getVersion() >= ForkBlockVersionEnum.VERSION_4_8_3_PQ2.getValue()
            || consensusDelegate.getDynamicPropertiesStore().forbidEcdsaSign())) {
      PQAuthSig auth = header.getPqAuthSig();
      wc.setLatestPqSigner(ByteString.copyFrom(
          PQSchemeRegistry.computeAddress(auth.getScheme(), auth.getPublicKey().toByteArray())),
          auth.getScheme());
    } else if (!wc.getLatestPqSignerAddress().isEmpty()) {
      wc.setLatestPqSigner(ByteString.EMPTY, PQScheme.UNKNOWN_PQ_SCHEME);
    }
    consensusDelegate.saveWitness(wc);

    long slot = 1;
    if (blockNum != 1) {
      slot = dposSlot.getSlot(blockTime);
    }
    for (int i = 1; i < slot; ++i) {
      byte[] witness = dposSlot.getScheduledWitness(i).toByteArray();
      wc = consensusDelegate.getWitness(witness);
      wc.setTotalMissed(wc.getTotalMissed() + 1);
      Metrics.counterInc(MetricKeys.Counter.MINER, 1, StringUtil.encode58Check(wc.getAddress()
              .toByteArray()),
          MetricLabels.Counter.MINE_MISS);
      consensusDelegate.saveWitness(wc);
      logger.info("Current block: {}, witness: {}, totalMissed: {}", blockNum,
          StringUtil.encode58Check(wc.getAddress()
              .toByteArray()), wc.getTotalMissed());
      consensusDelegate.applyBlock(false);
    }
    consensusDelegate.applyBlock(true);
  }
}
