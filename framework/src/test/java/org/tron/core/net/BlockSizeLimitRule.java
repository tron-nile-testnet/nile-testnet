package org.tron.core.net;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

import org.junit.rules.ExternalResource;
import org.springframework.test.util.ReflectionTestUtils;
import org.tron.core.ChainBaseManager;
import org.tron.core.store.DynamicPropertiesStore;

/** Supplies the value that BlockSizeLimit reads to tests that run without a database. */
public class BlockSizeLimitRule extends ExternalResource {

  private static final String INSTANCE = "chainBaseManager";

  private final DynamicPropertiesStore store = mock(DynamicPropertiesStore.class);
  private Object previous;

  /** Sets the highest BLOCK_SIZE_LIMIT value; it is BLOCK_SIZE at the start of every test. */
  public void set(long size) {
    when(store.getHistoryHighestBlockSizeLimit()).thenReturn(size);
  }

  @Override
  protected void before() {
    set(BLOCK_SIZE);
    ChainBaseManager manager = mock(ChainBaseManager.class);
    when(manager.getDynamicPropertiesStore()).thenReturn(store);
    previous = ReflectionTestUtils.getField(ChainBaseManager.class, INSTANCE);
    ReflectionTestUtils.setField(ChainBaseManager.class, INSTANCE, manager);
  }

  @Override
  protected void after() {
    ReflectionTestUtils.setField(ChainBaseManager.class, INSTANCE, previous);
  }
}
