package org.tron.core.consensus;

import static org.tron.core.utils.ProposalUtil.ProposalType.FORBID_ECDSA_SIGN;

import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.db.Manager;
import org.tron.protos.Protocol.Proposal.State;

@Slf4j(topic = "witness")
public class ProposalController {

  @Setter
  @Getter
  private Manager manager;

  public static ProposalController createInstance(Manager manager) {
    ProposalController instance = new ProposalController();
    instance.setManager(manager);
    return instance;
  }


  public List<ProposalCapsule> processProposals() {
    List<ProposalCapsule> deferred = new ArrayList<>();
    long latestProposalNum = manager.getDynamicPropertiesStore().getLatestProposalNum();
    if (latestProposalNum == 0) {
      logger.info("latestProposalNum is 0, return");
      return deferred;
    }

    long proposalNum = latestProposalNum;

    ProposalCapsule proposalCapsule;

    while (proposalNum > 0) {
      try {
        proposalCapsule = manager.getProposalStore()
            .get(ProposalCapsule.calculateDbKey(proposalNum));
      } catch (Exception ex) {
        logger.error("", ex);
        proposalNum--;
        continue;
      }

      if (proposalCapsule.hasProcessed()) {
        logger
            .info("Proposal has processed, id:[{}], skip it and before it",
                proposalCapsule.getID());
        //proposals with number less than this one, have been processed before
        break;
      }

      if (proposalCapsule.hasCanceled()) {
        logger.info("Proposal has canceled, id:[{}], skip it", proposalCapsule.getID());
        proposalNum--;
        continue;
      }

      long currentTime = manager.getDynamicPropertiesStore().getNextMaintenanceTime();
      if (proposalCapsule.hasExpired(currentTime)) {
        boolean hasApprovals = hasMostApprovals(proposalCapsule);
        boolean affectsEcdsa = proposalCapsule.getParameters()
            .containsKey(FORBID_ECDSA_SIGN.getCode());
        if (hasApprovals && affectsEcdsa) {
          // Votes refer to the outgoing schedule. Readiness refers to the incoming schedule.
          deferred.add(proposalCapsule);
        } else {
          processProposal(proposalCapsule, hasApprovals);
        }
        proposalNum--;
        continue;
      }

      proposalNum--;
      logger.info("Proposal has not expired, id:[{}], skip it", proposalCapsule.getID());
    }
    logger.info("Processing proposals done, oldest proposal[{}]", proposalNum);
    return deferred;
  }

  public void processDeferredProposals(List<ProposalCapsule> proposals) {
    proposals.forEach(proposal -> processProposal(proposal, true));
  }

  private boolean hasMostApprovals(ProposalCapsule proposalCapsule) {
    List<ByteString> activeWitnesses = this.manager.getWitnessScheduleStore().getActiveWitnesses();
    return proposalCapsule.hasMostApprovals(activeWitnesses);
  }

  private void processProposal(ProposalCapsule proposalCapsule, boolean hasApprovals) {
    if (hasApprovals && setDynamicParameters(proposalCapsule)) {
      logger.info(
          "Processing proposal,id:{}, applied parameters {} and set proposal state as APPROVED",
          proposalCapsule.getID(), proposalCapsule.getParameters());
      proposalCapsule.setState(State.APPROVED);
      manager.getProposalStore().put(proposalCapsule.createDbKey(), proposalCapsule);
    } else {
      logger.info(
          "Processing proposal,id:{}, approval or activation requirements unmet, "
              + "set proposal state as DISAPPROVED",
          proposalCapsule.getID());
      proposalCapsule.setState(State.DISAPPROVED);
      manager.getProposalStore().put(proposalCapsule.createDbKey(), proposalCapsule);
    }

  }

  public boolean setDynamicParameters(ProposalCapsule proposalCapsule) {
    return ProposalService.process(manager, proposalCapsule);
  }

}
