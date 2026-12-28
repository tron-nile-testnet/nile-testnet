package org.tron.core.services.http.servlets;

import static org.tron.common.utils.client.utils.HttpMethed.createRequest;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;
import static org.tron.core.config.Parameter.ChainConstant.MAX_BLOCK_SIZE_LIMIT;

import java.io.UnsupportedEncodingException;
import javax.annotation.Resource;
import org.apache.http.client.methods.HttpGet;
import org.junit.After;
import org.junit.Assert;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.tron.common.BaseTest;
import org.tron.common.TestConstants;
import org.tron.core.Wallet;
import org.tron.core.config.args.Args;

public class BlockRangeLimitServletTest extends BaseTest {

  @Resource
  private Wallet wallet;

  @Resource
  private GetBlockByLimitNextServlet getBlockByLimitNextServlet;

  @Resource
  private GetBlockByLatestNumServlet getBlockByLatestNumServlet;

  static {
    Args.setParam(new String[] {"--output-directory", dbPath()}, TestConstants.TEST_CONF);
  }

  @After
  public void tearDown() {
    chainBaseManager.getDynamicPropertiesStore().saveMaxBlockSize(BLOCK_SIZE);
    chainBaseManager.getDynamicPropertiesStore()
        .delete("HISTORY_HIGHEST_MAX_BLOCK_SIZE".getBytes());
  }

  @Test
  public void rangeLimitFollowsTheHighestBlockSizeLimit() throws Exception {
    Assert.assertEquals(100, wallet.getBlockRangeLimit());
    // The genesis block is the only block, so an accepted query always returns it.
    Assert.assertTrue(limitNext(0, 100).contains("block"));
    Assert.assertEquals("{}", limitNext(0, 101));
    Assert.assertTrue(latestNum(99).contains("block"));
    Assert.assertEquals("{}", latestNum(100));

    chainBaseManager.getDynamicPropertiesStore().saveMaxBlockSize(5_000_000L);
    Assert.assertEquals(40, wallet.getBlockRangeLimit());
    Assert.assertTrue(limitNext(0, 40).contains("block"));
    Assert.assertEquals(overLimit(40), limitNext(0, 41));
    Assert.assertEquals(overLimit(40), limitNext(0, 101));
    Assert.assertEquals("{}", limitNext(1, 1));
    Assert.assertTrue(latestNum(39).contains("block"));
    Assert.assertEquals(overLimit(39), latestNum(40));
    Assert.assertEquals("{}", latestNum(0));

    chainBaseManager.getDynamicPropertiesStore().saveMaxBlockSize(MAX_BLOCK_SIZE_LIMIT);
    Assert.assertEquals(10, wallet.getBlockRangeLimit());

    // Blocks from before the value was lowered can still be queried.
    chainBaseManager.getDynamicPropertiesStore().saveMaxBlockSize(BLOCK_SIZE);
    Assert.assertEquals(10, wallet.getBlockRangeLimit());
    Assert.assertTrue(limitNext(0, 10).contains("block"));
    Assert.assertEquals(overLimit(10), limitNext(0, 11));
  }

  private static String overLimit(long max) {
    return "{\"Error\":\"at most " + max + " blocks per call with existing max block size\"}";
  }

  private String limitNext(long startNum, long endNum) throws UnsupportedEncodingException {
    MockHttpServletRequest request = createRequest(HttpGet.METHOD_NAME);
    request.addParameter("startNum", String.valueOf(startNum));
    request.addParameter("endNum", String.valueOf(endNum));
    MockHttpServletResponse response = new MockHttpServletResponse();
    getBlockByLimitNextServlet.doGet(request, response);
    return response.getContentAsString().trim();
  }

  private String latestNum(long num) throws UnsupportedEncodingException {
    MockHttpServletRequest request = createRequest(HttpGet.METHOD_NAME);
    request.addParameter("num", String.valueOf(num));
    MockHttpServletResponse response = new MockHttpServletResponse();
    getBlockByLatestNumServlet.doGet(request, response);
    return response.getContentAsString().trim();
  }
}
