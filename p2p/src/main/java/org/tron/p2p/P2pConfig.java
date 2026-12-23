package org.tron.p2p;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.IntSupplier;
import lombok.Data;
import org.tron.p2p.base.Parameter;
import org.tron.p2p.dns.update.PublishConfig;
import org.tron.p2p.utils.NetUtil;

@Data
public class P2pConfig {

  private List<InetSocketAddress> seedNodes = new CopyOnWriteArrayList<>();
  private List<InetSocketAddress> activeNodes = new CopyOnWriteArrayList<>();
  private List<InetAddress> trustNodes = new CopyOnWriteArrayList<>();
  // Initial policy for P2pService.start; runtime updates only change ConnectionPolicy.
  private Set<InetAddress> blockedIps = Collections.emptySet();
  private byte[] nodeID = NetUtil.getNodeId();
  private String ip = NetUtil.getExternalIpV4();
  private String lanIp = NetUtil.getLanIP();
  private String ipv6 = NetUtil.getExternalIpV6();
  private int port = 18888;
  private int networkId = 1;
  private int minConnections = 8;
  private int maxConnections = 50;
  private int minActiveConnections = 2;
  private int maxConnectionsWithSameIp = 2;
  private boolean discoverEnable = true;
  private boolean disconnectionPolicyEnable = false;
  private boolean nodeDetectEnable = false;
  // Limits of the message types that do not use Parameter.MAX_MESSAGE_LENGTH.
  private final Map<Byte, IntSupplier> maxMessageLengths = new ConcurrentHashMap<>();

  //dns read config
  private List<String> treeUrls = new ArrayList<>();

  //dns publish config
  private PublishConfig publishConfig = new PublishConfig();

  public void setActiveNodes(List<InetSocketAddress> activeNodes) {
    this.activeNodes = new CopyOnWriteArrayList<>(activeNodes);
  }

  /** Sets the limit of one message type, read on every check; other types keep the default. */
  public void setMaxMessageLength(byte type, IntSupplier length) {
    maxMessageLengths.put(type, length);
  }
}
