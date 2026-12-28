package org.tron.common.application;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.tron.core.config.Parameter.ChainConstant.MAX_BLOCK_SIZE_LIMIT;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.tron.common.parameter.CommonParameter;
import org.tron.core.consensus.ConsensusService;
import org.tron.core.exception.TronError;
import org.tron.core.net.BlockSizeLimitRule;
import org.tron.core.net.TronNetService;
import org.tron.core.services.event.EventService;

public class ApplicationImplTest {

  @Rule
  public final BlockSizeLimitRule blockSizeLimit = new BlockSizeLimitRule();

  private final CommonParameter parameter = CommonParameter.getInstance();
  private final boolean savedEnable = parameter.jsonRpcHttpFullNodeEnable;
  private final int savedMaxResponseSize = parameter.jsonRpcMaxResponseSize;
  private final boolean savedSolidityNode = parameter.solidityNode;

  @Before
  public void setUp() {
    parameter.jsonRpcHttpFullNodeEnable = true;
    parameter.jsonRpcMaxResponseSize = 26_214_400;
    parameter.solidityNode = false;
  }

  @After
  public void tearDown() {
    parameter.jsonRpcHttpFullNodeEnable = savedEnable;
    parameter.jsonRpcMaxResponseSize = savedMaxResponseSize;
    parameter.solidityNode = savedSolidityNode;
  }

  @Test
  public void startupFailsWhenJsonRpcCannotReturnAFullBlock() {
    blockSizeLimit.set(MAX_BLOCK_SIZE_LIMIT);
    ServiceContainer services = mock(ServiceContainer.class);
    TronError error = Assert.assertThrows(TronError.class, () -> startup(services));
    Assert.assertEquals(TronError.ErrCode.PARAMETER_INIT, error.getErrCode());
    Assert.assertEquals("node.jsonrpc.maxResponseSize is 26214400, but MAX_BLOCK_SIZE has been "
        + "raised to 20000000; set it to at least 50000000", error.getMessage());
    verify(services, never()).start();

    parameter.jsonRpcMaxResponseSize = 49_999_999;
    Assert.assertThrows(TronError.class, () -> startup(services));
    parameter.jsonRpcMaxResponseSize = 50_000_000;
    startup(services);
    verify(services).start();
  }

  @Test
  public void startupKeepsOtherJsonRpcSettings() {
    // The default response limit fits blocks up to 10,485,760 bytes.
    blockSizeLimit.set(10_485_760);
    assertStarts();

    // A small limit is allowed until the block size limit is raised.
    parameter.jsonRpcMaxResponseSize = 1_000_000;
    blockSizeLimit.set(2_000_000);
    assertStarts();

    blockSizeLimit.set(MAX_BLOCK_SIZE_LIMIT);
    parameter.jsonRpcMaxResponseSize = 0;
    assertStarts();

    parameter.jsonRpcMaxResponseSize = 1_000_000;
    parameter.jsonRpcHttpFullNodeEnable = false;
    assertStarts();

    // JSON-RPC does not run on a SolidityNode.
    parameter.jsonRpcHttpFullNodeEnable = true;
    parameter.solidityNode = true;
    assertStarts();
  }

  private void assertStarts() {
    ServiceContainer services = mock(ServiceContainer.class);
    startup(services);
    verify(services).start();
  }

  private void startup(ServiceContainer services) {
    ApplicationImpl application = new ApplicationImpl();
    ReflectionTestUtils.setField(application, "services", services);
    ReflectionTestUtils.setField(application, "eventService", mock(EventService.class));
    ReflectionTestUtils.setField(application, "consensusService", mock(ConsensusService.class));
    ReflectionTestUtils.setField(application, "tronNetService", mock(TronNetService.class));
    application.startup();
  }
}
